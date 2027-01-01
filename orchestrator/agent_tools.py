"""Role-scoped tool boundary for model agents. Model text never becomes a shell.

Policy is a copied, operator-owned mission configuration; tool arguments cannot
change it. Every invocation emits bounded, redacted evidence, including denials.
"""
from __future__ import annotations

import copy
import difflib
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .security import (EXCLUDED_DIRS, SECRET_PATTERNS, SecurityError, inventory,
                       is_sensitive_name, read_source, safe_path, scan_repository, redact_text)

MAX_CONTENT = 256 * 1024
LOCK = threading.RLock()
READ = {'read_file', 'list_files', 'git_diff'}
PERMISSIONS = {
    'ORCHESTRATOR': READ,
    'ARCHITECT': READ,
    'RESEARCH': READ,
    'CODE': READ | {'write_file', 'run_tests'},
    'QA': READ | {'run_tests'},
    'PRODUCT_ACCEPTANCE': READ | {'run_tests'},
    'SECURITY': READ | {'run_tests', 'security_scan'},
    'CLEANER': READ | {'cleanup_candidates', 'delete_owned_temporary'},
}
BLOCKED_PARTS = EXCLUDED_DIRS | {'.github', '.gitlab', '.circleci', 'policy', 'policies'}
BLOCKED_NAMES = {'AGENTS.md', 'pyproject.toml', 'setup.py', 'setup.cfg', 'sitecustomize.py', 'usercustomize.py', '.orchestrator-policy.json'}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def redact(text: str) -> str:
    return redact_text(text)


def validate_test_pattern(value):
    import re
    if not isinstance(value, str) or re.fullmatch(r'test[A-Za-z0-9_*?-]{0,80}\.py', value) is None:
        raise SecurityError('Operator test pattern must be a bounded unittest basename, never a path or command')
    return value


class ToolBroker:
    def __init__(self, project_root, artifacts_dir, policy, event_callback=None, *, before_action=None):
        self.root = Path(project_root).resolve(strict=True)
        self.artifacts = Path(artifacts_dir).resolve()
        self.policy = copy.deepcopy(policy)
        validate_test_pattern(self.policy.get('test_pattern', 'test*.py'))
        self.event_callback = event_callback
        self.before_action = before_action
        self._calls = []
        paths = self.policy.get('writable_paths', [])
        if not isinstance(paths, list) or not all(isinstance(p, str) and p and not Path(p).is_absolute() and '..' not in Path(p).parts for p in paths):
            raise SecurityError('Operator writable_paths must be explicit relative paths')

    def schemas(self, role):
        properties = {
            'read_file': {'path': {'type': 'string'}},
            'list_files': {}, 'git_diff': {}, 'security_scan': {}, 'cleanup_candidates': {},
            'write_file': {'path': {'type': 'string'}, 'content': {'type': 'string'}, 'expected_sha256': {'type': ['string', 'null']}},
            'delete_owned_temporary': {'path': {'type': 'string'}, 'expected_sha256': {'type': 'string'}},
            'run_tests': {'test_source': {'type': 'string', 'description': 'Optional independent unittest source, installed ONLY in disposable test snapshot.'}},
        }
        return [{'name': name, 'description': self._description(name), 'parameters': {'type': 'object', 'properties': properties[name], 'required': [] if name == 'run_tests' else list(properties[name]), 'additionalProperties': False}} for name in sorted(PERMISSIONS.get(role, set()))]

    @staticmethod
    def _description(name):
        return {
            'write_file': 'Atomic allowlisted source write. Supply current read_file SHA; null only for a new file. No shell.',
            'run_tests': 'Run fixed unittest discovery in isolated disposable snapshot. No arbitrary commands. Fail closed if sandbox unavailable.',
            'security_scan': 'Run real bounded static source security scans; no changes.',
            'cleanup_candidates': 'List operator-owned temporary files and hash proof; no deletion.',
            'delete_owned_temporary': 'Delete only operator-owned unchanged temporary file after feature freeze.',
            'read_file': 'Read nonsensitive project source with SHA256.', 'list_files': 'Inventory nonsensitive project source.',
            'git_diff': 'Read actual tracked and untracked source diff against Git HEAD.',
        }[name]

    def call(self, role, name, args):
        started = time.monotonic()
        event = {'role': role, 'tool': name, 'arguments': self._safe_arguments(args), 'policy_sha256': digest(json.dumps(self.policy, sort_keys=True).encode())}
        try:
            if self.before_action is not None:
                self.before_action()
            if name not in PERMISSIONS.get(role, set()):
                raise SecurityError('Tool not authorized for this role')
            if not isinstance(args, dict):
                raise SecurityError('Tool arguments must be an object')
            schema = next(s for s in self.schemas(role) if s['name'] == name)['parameters']
            if set(args) - set(schema['properties']) or set(schema['required']) - set(args):
                raise SecurityError('Unexpected or missing tool arguments')
            result = getattr(self, '_' + name)(**args)
            event.update({'status': 'completed', 'result': self._event_result(result)})
            return result
        except Exception as exc:
            event.update({'status': 'denied' if isinstance(exc, SecurityError) else 'failed', 'error': redact(str(exc))[:2000]})
            raise
        finally:
            event['duration_ms'] = round((time.monotonic() - started) * 1000)
            self._calls.append(event)
            if self.event_callback:
                self.event_callback('tool_call', event)

    @staticmethod
    def _safe_arguments(args):
        if not isinstance(args, dict):
            return {'invalid_type': type(args).__name__}
        return {str(k): {'sha256': digest(v.encode()), 'bytes': len(v.encode())} if k in {'content', 'test_source'} and isinstance(v, str) else redact(str(v))[:300] for k, v in args.items()}

    @staticmethod
    def _event_result(result):
        return {k: redact(str(v))[:16000] if k in {'content', 'output', 'diff'} else v for k, v in result.items() if k != 'content'}

    def _path(self, relative, *, write=False, exists=False):
        if not isinstance(relative, str) or not relative or relative == '.':
            raise SecurityError('A relative file path is required')
        path = safe_path(self.root, relative, must_exist=exists)
        parts = Path(relative).parts
        if any(p in EXCLUDED_DIRS for p in parts) or is_sensitive_name(path):
            raise SecurityError('Sensitive/runtime paths are not authorized')
        if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
            raise SecurityError('Only regular non-hardlinked source files are authorized')
        if write:
            if any(p in BLOCKED_PARTS for p in parts) or path.name in BLOCKED_NAMES or path.name.startswith('.env'):
                raise SecurityError('Policy, CI and runtime writes are forbidden')
            if not any(relative.startswith(p) if p.endswith('/') else relative == p for p in self.policy.get('writable_paths', [])):
                raise SecurityError('Path is not in operator writable_paths')
        return path

    def _read_file(self, path):
        self._path(path, exists=True)
        data = read_source(self.root, path)
        content = data.decode('utf-8')
        if any(p.search(content) for p in SECRET_PATTERNS):
            raise SecurityError('Credential-shaped source content cannot enter model context')
        return {'path': path, 'content': content, 'sha256': digest(data)}

    def _list_files(self):
        return inventory(self.root, exclude=[str(self.artifacts)])

    def _write_file(self, path, content, expected_sha256):
        if not isinstance(content, str) or len(content.encode()) > MAX_CONTENT:
            raise SecurityError('File content must be bounded UTF-8 text')
        if any(p.search(content) for p in SECRET_PATTERNS):
            raise SecurityError('Credential-shaped source write rejected')
        if expected_sha256 is not None and (not isinstance(expected_sha256, str) or len(expected_sha256) != 64):
            raise SecurityError('Expected SHA256 required, or null for new file')
        if self.policy.get('feature_frozen'):
            raise SecurityError('Feature freeze forbids source changes')
        with LOCK:
            self._path(path, write=True)
            descriptors = [os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)]
            temporary = None
            try:
                parts = Path(path).parts
                for part in parts[:-1]:
                    try:
                        os.mkdir(part, 0o700, dir_fd=descriptors[-1])
                    except FileExistsError:
                        pass
                    descriptors.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptors[-1]))
                parent, name = descriptors[-1], parts[-1]
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                except FileNotFoundError:
                    before = None
                else:
                    with os.fdopen(fd, 'rb') as stream:
                        before = stream.read(MAX_CONTENT + 1)
                    if len(before) > MAX_CONTENT:
                        raise SecurityError('Existing source exceeds write budget')
                if before is not None and any(pattern.search(before.decode('utf-8', errors='replace')) for pattern in SECRET_PATTERNS):
                    raise SecurityError('Credential-bearing original source cannot be overwritten by an agent')
                if (digest(before) if before is not None else None) != expected_sha256:
                    raise SecurityError('Source changed: expected_sha256 mismatch')
                temporary = '.agent-write-' + os.urandom(12).hex()
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(content.encode())
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
                temporary = None
                os.fsync(parent)
            finally:
                if temporary:
                    os.unlink(temporary, dir_fd=descriptors[-1])
                for fd in reversed(descriptors):
                    os.close(fd)
        delta = ''.join(difflib.unified_diff((before or b'').decode('utf-8', errors='replace').splitlines(True), content.splitlines(True), fromfile='a/' + path, tofile='b/' + path))
        return {'path': path, 'before_sha256': expected_sha256, 'sha256': digest(content.encode()), 'bytes': len(content.encode()), 'diff': redact(delta)}

    def _git(self, arguments):
        env = {'PATH': os.defpath, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0', 'GIT_LITERAL_PATHSPECS': '1', 'LC_ALL': 'C'}
        result = subprocess.run(['git', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', *arguments], cwd=self.root, env=env, capture_output=True, timeout=10)
        if result.returncode:
            raise SecurityError('Git evidence unavailable: initialize and commit the disposable project first')
        return result.stdout

    def _git_diff(self):
        listing = self._list_files()
        paths = [f['path'] for f in listing['files']]
        tracked = set(self._git(['ls-files', '-z']).decode().split('\0'))
        diff = self._git(['diff', '--no-ext-diff', '--no-textconv', 'HEAD', '--', *paths]).decode(errors='replace') if paths else ''
        for path in paths:
            if path not in tracked:
                data = self._read_file(path)['content']
                diff += ''.join(difflib.unified_diff([], data.splitlines(True), fromfile='/dev/null', tofile='b/' + path))
        return {'diff': redact(diff)[:MAX_CONTENT], 'sha256': digest(diff.encode()), 'truncated': len(diff) > MAX_CONTENT}

    def _run_tests(self, test_source=None):
        if test_source is not None and (not isinstance(test_source, str) or len(test_source.encode()) > MAX_CONTENT):
            raise SecurityError('Independent tests must be bounded source text')
        listing = self._list_files()
        if listing['omitted']:
            raise SecurityError('Test snapshot incomplete: resolve omitted source files first')
        with tempfile.TemporaryDirectory(prefix='agent-isolated-tests-') as directory:
            base = Path(directory)
            snapshot, scratch = base / 'source', base / 'scratch'
            snapshot.mkdir()
            scratch.mkdir()
            hashes = {}
            for entry in listing['files']:
                relative = entry['path']
                self._path(relative, exists=True)
                data = read_source(self.root, relative)
                if digest(data) != entry['sha256']:
                    raise SecurityError('Source changed while preparing test snapshot')
                target = snapshot / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                hashes[relative] = entry['sha256']
            tests = snapshot / 'tests'
            tests.mkdir(exist_ok=True)
            (tests / '__init__.py').touch()
            if test_source is not None:
                (snapshot / '_independent_review.py').write_text(test_source)
            env = {'PATH': os.defpath, 'LANG': 'C.UTF-8', 'TMPDIR': str(scratch), 'HOME': str(scratch)}
            harness = str(Path(__file__).with_name('test_sandbox.py').resolve())
            def run_harness(independent=False):
                with tempfile.TemporaryFile() as output:
                    process = subprocess.Popen([sys.executable, '-I', harness, str(snapshot), str(scratch), self.policy.get('test_pattern', 'test*.py'), *(['--independent'] if independent else [])], cwd=scratch, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
                    timed_out = False
                    try:
                        process.wait(timeout=min(max(float(self.policy.get('test_timeout', 20)), 1), 60))
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                    output.seek(0)
                    text = redact(output.read(128 * 1024).decode(errors='replace'))
                sandbox_available = '"sandbox_available": true' in text
                # A successful process exit alone is insufficient: a project import
                # can exit before unittest runs. Require the harness completion line.
                try:
                    completion = json.loads(text.rstrip().splitlines()[-1])
                except (ValueError, IndexError):
                    completion = {}
                completed = (isinstance(completion, dict) and completion.get('passed') is True
                             and type(completion.get('tests_run')) is int and completion['tests_run'] > 0)
                return {'passed': process.returncode == 0 and sandbox_available and completed and not timed_out,
                    'returncode': process.returncode, 'timed_out': timed_out, 'sandbox_available': sandbox_available,
                    'tests_run': completion.get('tests_run', 0), 'output': text}
            primary = run_harness()
            independent = run_harness(True) if test_source is not None else None
            runs = [primary] + ([independent] if independent else [])
            # Output is test evidence, never an authorization or permission source.
            return {'passed': all(run['passed'] for run in runs),
                    'returncode': next((run['returncode'] for run in runs if run['returncode']), 0),
                    'timed_out': any(run['timed_out'] for run in runs), 'sandbox_available': all(run['sandbox_available'] for run in runs),
                    'tests_run': sum(run['tests_run'] for run in runs),
                    'independent_review': independent, 'output': '\n'.join(run['output'] for run in runs), 'snapshot_sha256': digest(json.dumps(hashes, sort_keys=True).encode()),
                    'source_hashes': hashes, 'independent_tests_sha256': digest(test_source.encode()) if test_source else None,
                    'command': 'python -I trusted-test-harness <snapshot> <scratch>',
                    'test_pattern': self.policy.get('test_pattern', 'test*.py'),
                    'limitations': ['Python test assertions are review evidence, not a formal correctness proof', 'Only stdlib unittest projects; network and child processes are denied']}

    def _security_scan(self):
        return scan_repository(self.root, exclude=[str(self.artifacts)])

    def _cleanup_candidates(self):
        candidates = []
        for path, expected in self.policy.get('owned_temporary', {}).items():
            try:
                actual = self._read_file(path)['sha256']
                candidates.append({'path': path, 'sha256': actual, 'owned_sha256': expected, 'proven_unchanged': actual == expected, 'deletable': bool(self.policy.get('feature_frozen')) and actual == expected})
            except (OSError, ValueError) as exc:
                candidates.append({'path': path, 'deletable': False, 'review': redact(str(exc))})
        return {'feature_frozen': bool(self.policy.get('feature_frozen')), 'candidates': candidates,
                'policy': 'No ownership proof => no deletion. Dead code/dependencies/branches require operator review.'}

    def _delete_owned_temporary(self, path, expected_sha256):
        with LOCK:
            if not self.policy.get('feature_frozen') or self.policy.get('owned_temporary', {}).get(path) != expected_sha256:
                raise SecurityError('Cleanup requires feature freeze and operator-owned hash proof')
            target = self._path(path, write=True, exists=True)
            if self._read_file(path)['sha256'] != expected_sha256:
                raise SecurityError('Temporary artifact changed; deletion requires review')
            # Parent descriptor protects against symlink substitution during deletion.
            descriptors = [os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)]
            try:
                for part in Path(path).parts[:-1]:
                    descriptors.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptors[-1]))
                fd = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptors[-1])
                with os.fdopen(fd, 'rb') as stream:
                    if digest(stream.read(MAX_CONTENT + 1)) != expected_sha256:
                        raise SecurityError('Temporary artifact changed during deletion')
                os.unlink(target.name, dir_fd=descriptors[-1])
                os.fsync(descriptors[-1])
            finally:
                for fd in reversed(descriptors):
                    os.close(fd)
        return {'deleted': path, 'sha256': expected_sha256, 'proof': 'operator-owned hash matched after feature freeze'}
