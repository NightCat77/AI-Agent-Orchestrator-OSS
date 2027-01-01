"""Fail-closed filesystem and operation policy. No arbitrary shell execution."""
from __future__ import annotations

import ast
import hashlib
import os
import re
from pathlib import Path

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_FILES = 2000
EXCLUDED_DIRS = {'.git', '.venv', 'venv', '__pycache__', 'node_modules', '.pytest_cache', '.mypy_cache', '.ruff_cache', 'runtime', '.runtime', '.orchestrator', 'artifacts', '.aws', '.ssh', '.codex', '.agents'}
SENSITIVE_NAMES = {'.env', '.netrc', '.npmrc', 'credentials', 'credentials.json', 'secrets.json', 'id_rsa', 'id_ed25519'}
ALLOWED_OPERATIONS = frozenset({'plan', 'research', 'inventory', 'architecture', 'report', 'generate_report', 'generate_artifact', 'qa', 'acceptance', 'product_acceptance', 'freeze', 'clean', 'security', 'final_qa', 'chatgpt', 'windows', 'android'})


class SecurityError(ValueError):
    """The requested operation exceeds an executor boundary."""


def validate_operation(operation: str) -> str:
    if operation not in ALLOWED_OPERATIONS:
        raise SecurityError('Operation is not in the executor allowlist')
    return operation


def safe_path(root: str | Path, relative: str | Path, *, must_exist: bool = False) -> Path:
    """Resolve a relative path, rejecting traversal, absolute paths and symlinks."""
    base = Path(root).resolve(strict=True)
    rel = Path(relative)
    if rel.is_absolute() or '..' in rel.parts or '\\' in str(relative) or '\x00' in str(relative):
        raise SecurityError('Absolute paths and traversal are forbidden')
    current = base
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise SecurityError('Symlinks are not followed')
    resolved = current.resolve(strict=must_exist)
    if not resolved.is_relative_to(base):
        raise SecurityError('Path escapes the authorized root')
    return resolved


def is_sensitive_name(path: Path) -> bool:
    name = path.name.lower()
    return name in SENSITIVE_NAMES or (name.startswith('.env.') and name not in {'.env.example', '.env.sample'}) or name.endswith(('.pem', '.key', '.p12', '.pfx', '.sqlite', '.sqlite3', '.db'))


def inventory(root: str | Path, *, exclude: list[str] | None = None) -> dict:
    base = Path(root).resolve(strict=True)
    excluded_roots = [Path(p).resolve() for p in exclude or []]
    files, omitted, total = [], [], 0
    for directory, dirs, names in os.walk(base, followlinks=False):
        parent = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not (parent / d).is_symlink() and not any((parent / d).resolve().is_relative_to(e) for e in excluded_roots))
        for name in sorted(names):
            path = parent / name
            rel = path.relative_to(base).as_posix()
            if path.is_symlink():
                omitted.append({'path': rel, 'reason': 'symlink'})
                continue
            if is_sensitive_name(path):
                omitted.append({'path': rel, 'reason': 'sensitive or runtime file excluded'})
                continue
            if any(path.resolve().is_relative_to(e) for e in excluded_roots):
                continue
            if not path.is_file():
                continue
            size = path.stat().st_size
            if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES or len(files) >= MAX_FILES:
                omitted.append({'path': rel, 'reason': 'scan budget exceeded'})
                continue
            data = read_source(base, rel)
            total += len(data)
            files.append({'path': rel, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return {'files': files, 'omitted': omitted, 'total_bytes': total, 'limits': {'file_bytes': MAX_FILE_BYTES, 'total_bytes': MAX_TOTAL_BYTES, 'files': MAX_FILES}}


def read_source(root: str | Path, relative: str) -> bytes:
    path = safe_path(root, relative, must_exist=True)
    if is_sensitive_name(path) or any(part in EXCLUDED_DIRS for part in Path(relative).parts):
        raise SecurityError('Credential and runtime files are outside source-read permissions')
    if path.stat().st_size > MAX_FILE_BYTES:
        raise SecurityError('File exceeds the source-read budget')
    # Walk each component through directory descriptors. O_NOFOLLOW on every
    # component closes intermediate-directory symlink replacement races on POSIX.
    if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
        raise SecurityError('Secure source reads require POSIX no-follow descriptors')
    parts = Path(relative).parts
    if not parts:
        raise SecurityError('A source file path is required')
    descriptors = [os.open(Path(root).resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)]
    try:
        for component in parts[:-1]:
            descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptors[-1]))
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptors[-1])
        with os.fdopen(fd, 'rb') as stream:
            result = stream.read(MAX_FILE_BYTES + 1)
        if len(result) > MAX_FILE_BYTES:
            raise SecurityError('File exceeds the source-read budget')
        return result
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def deny_shell(command: object) -> None:
    raise SecurityError('Arbitrary shell commands are never authorized')


# Match high-confidence credential shapes. Findings never include matched values.
SECRET_PATTERNS = [
    re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b'),
    re.compile(r'\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{30,}\b'),
    re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\Z)'),
    # Explicit credential assignments, not arbitrary words or low-entropy text.
    # Values shorter than 12 characters/encoded or unlabelled secrets remain
    # outside this bounded detector; callers must never claim general DLP.
    re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization)[\"']?\s*[:=]\s*[\"']?[^\s\"'<>;,{}]{12,}"),
]


SENSITIVE_FIELDS = frozenset({'password', 'passwd', 'api_key', 'apikey', 'access_token',
    'refresh_token', 'client_secret', 'authorization', 'cookie', 'set_cookie', 'secret', 'token'})


def redact_text(text: str) -> str:
    for pattern in SECRET_PATTERNS:
        text = pattern.sub('[REDACTED]', text)
    return text


def redact_value(value):
    """Redact values before truncation/serialization; never alter source intents.

    Journal/dispatch callers compare the sanitized copy and reject unsafe writes.
    This function does not read environment variables or discover credentials.
    """
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            safe_key = redact_text(str(key))
            sensitive = str(key).casefold().replace('-', '_') in SENSITIVE_FIELDS
            if sensitive and item not in (None, '', 'UNKNOWN', '[REDACTED]'):
                result[safe_key] = '[REDACTED]'
            else:
                result[safe_key] = redact_value(item)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(item) for item in value]
    return value


def scan_repository(root: str | Path, *, exclude: list[str] | None = None) -> dict:
    listing = inventory(root, exclude=exclude)
    findings = []
    for entry in listing['files']:
        path = entry['path']
        data = read_source(root, path)
        if b'\x00' in data:
            continue
        text = data.decode('utf-8', errors='replace')
        for line_no, line in enumerate(text.splitlines(), 1):
            if any(pattern.search(line) for pattern in SECRET_PATTERNS):
                findings.append({'severity': 'critical', 'kind': 'credential-pattern', 'path': path, 'line': line_no, 'message': 'Potential credential detected; value redacted'})
        if path.endswith('.py'):
            try:
                tree = ast.parse(text, filename=path)
            except SyntaxError:
                findings.append({'severity': 'high', 'kind': 'invalid-python', 'path': path, 'message': 'Source cannot be parsed'})
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = ast.unparse(node.func)
                unsafe = name in {'os.system', 'os.popen', 'eval', 'exec'} or any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
                if unsafe:
                    findings.append({'severity': 'high', 'kind': 'unsafe-execution', 'path': path, 'line': node.lineno, 'message': 'Dynamic code or shell execution requires removal or explicit review'})
    limits_hit = any(item['reason'] == 'scan budget exceeded' for item in listing['omitted'])
    return {'passed': not findings and not limits_hit, 'files_scanned': len(listing['files']), 'findings': findings, 'omitted': listing['omitted'], 'coverage_complete': not limits_hit, 'checks': ['credential shape scan (redacted)', 'Python AST unsafe execution scan', 'source permissions and symlink boundaries', 'bounded file access'], 'limitations': ['Static scan is not a penetration test or dependency vulnerability database', 'Credential files and runtime databases are excluded from source content inspection', 'External package CVEs, authenticated hosts, browser actions and update distribution are not verified']}
