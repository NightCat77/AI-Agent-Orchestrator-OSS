"""Windows inventory plus bounded project-control MCP facade.

The seven accepted Phase 4B1 Windows inventory calls remain read-only and cross:
WSL Python -> Windows PowerShell -> Invoke-CommandInDesktopPackage ->
package-context PowerShell -> WindowsHostBridge.exe -> named pipe -> WindowsHost.exe.

Project-control calls never accept arbitrary shell text. They can only fast-forward
the trusted repository, launch tracked unchanged scripts/ files as the current user,
inspect persistent job state, and read bounded text inside the repository.
"""
from __future__ import annotations

import argparse
import base64
import hmac
import os
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl


PROTOCOL = "AAO-WINDOWS-HOST/1"
PACKAGE_FAMILY_NAME = "OpenAI.Codex_2p2nqsd0c76g0"
APP_ID = "CodexCoreCommandRunner"
HOST_VERSION = "0.5.0"
HOST_SHA256 = "DF59A23F63C68F22B4D8BD7D72BE1DE7AAEAF58A5F6389C99D7CED4CC3E6AF4F"
BRIDGE_SHA256 = "C43F717AAED82B2D39B137E12F9070D43F0A89F331AE329370EC49835E56A7CC"
RUNTIME_SUFFIX = r"AI-Agent-Orchestrator\WindowsHost"
PAGE_SIZE = 32
WINDOWS_CALL_TIMEOUT_SECONDS = 70
PROJECT_ALLOWED_BRANCHES = frozenset({"main", "feat/persistent-agent-orchestrator"})
JOB_ID_RE = re.compile(r"^job_[0-9a-f]{16}$")
MAX_JOB_ARGS = 24
MAX_JOB_ARG_CHARS = 512
MAX_PROJECT_READ_BYTES = 128 * 1024

READ_ONLY_OPERATIONS = frozenset(
    {
        "system_info",
        "os_version",
        "disk_summary",
        "list_processes",
        "services_query",
        "startup_items_query",
        "installed_apps_query",
    }
)
PAGED_OPERATIONS = frozenset(
    {
        "list_processes",
        "services_query",
        "startup_items_query",
        "installed_apps_query",
    }
)

_READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_PROJECT_SYNC = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_PROJECT_EXEC = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

class StaticBearerVerifier(TokenVerifier):
    """HTTP-only bearer gate. stdio transport is unaffected."""

    async def verify_token(self, token: str) -> AccessToken | None:
        expected = os.environ.get("MCP_BEARER_TOKEN", "")
        if not expected or not hmac.compare_digest(token, expected):
            return None
        return AccessToken(
            token=token,
            client_id="chatgpt",
            scopes=["mcp:read"],
            subject="local-windows-owner",
        )


mcp = MCPServer(
    "AI-Agent-Orchestrator Windows + Project Control",
    token_verifier=StaticBearerVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl("https://local.invalid"),
        resource_server_url=None,
        required_scopes=["mcp:read"],
        validate_token_resource=False,
    ),
)


class WindowsBridgeError(RuntimeError):
    """A bounded, non-secret Windows transport or protocol failure."""


def _deadline_utc() -> str:
    deadline = datetime.now(timezone.utc) + timedelta(seconds=20)
    # Host parses exactly seven fractional second digits.
    return deadline.strftime("%Y-%m-%dT%H:%M:%S.") + f"{deadline.microsecond:06d}0Z"


def _request(operation: str, arguments: dict[str, Any]) -> tuple[str, bytes]:
    if operation not in READ_ONLY_OPERATIONS:
        raise WindowsBridgeError("Operation is not in the read-only MCP allowlist")
    request_id = str(uuid.uuid4())
    body = {
        "protocol": PROTOCOL,
        "request_id": request_id,
        "idempotency_key": str(uuid.uuid4()),
        "mission_id": "mcp-server",
        "task_id": f"mcp-{operation}",
        "attempt": 1,
        "role": "WINDOWS",
        "grant_id": "control",
        "operation": operation,
        "deadline_utc": _deadline_utc(),
        "arguments": arguments,
    }
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not raw or len(raw) > 65536:
        raise WindowsBridgeError("Windows Host request exceeds the protocol frame bound")
    return request_id, raw


def _encoded_powershell() -> str:
    script = rf"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module Appx -ErrorAction Stop

$PackageFamilyName = '{PACKAGE_FAMILY_NAME}'
$AppId = '{APP_ID}'
$ExpectedHostHash = '{HOST_SHA256}'
$ExpectedBridgeHash = '{BRIDGE_SHA256}'
$RuntimeSuffix = '{RUNTIME_SUFFIX}'

$handoff = $null
$inputStream = [Console]::OpenStandardInput()
$memory = New-Object System.IO.MemoryStream
$inputStream.CopyTo($memory)
$requestBytes = $memory.ToArray()
if ($requestBytes.Length -le 0 -or $requestBytes.Length -gt 65536) {{
    throw 'REQUEST_FRAME_INVALID'
}}

$package = Get-AppxPackage -ErrorAction Stop |
    Where-Object {{ $_.PackageFamilyName -eq $PackageFamilyName }} |
    Select-Object -First 1
if (-not $package) {{
    throw 'PACKAGE_NOT_FOUND'
}}

$handoff = Join-Path ([System.IO.Path]::GetTempPath()) ('AAO-MCP-' + [Guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($handoff) | Out-Null

$requestPath = Join-Path $handoff 'request.json'
$stdoutPath = Join-Path $handoff 'stdout.bin'
$stderrPath = Join-Path $handoff 'stderr.bin'
$exitPath = Join-Path $handoff 'exit.txt'
$innerPath = Join-Path $handoff 'invoke.ps1'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {{
    [System.IO.File]::WriteAllBytes($requestPath, $requestBytes)

    $inner = @'
param(
    [Parameter(Mandatory=$true)][string]$RequestPath,
    [Parameter(Mandatory=$true)][string]$StdoutPath,
    [Parameter(Mandatory=$true)][string]$StderrPath,
    [Parameter(Mandatory=$true)][string]$ExitPath,
    [Parameter(Mandatory=$true)][string]$ExpectedHostHash,
    [Parameter(Mandatory=$true)][string]$ExpectedBridgeHash,
    [Parameter(Mandatory=$true)][string]$RuntimeSuffix
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Complete-Handoff {{
    param([int]$Code, [string]$StdoutText, [string]$StderrText)
    if ($null -eq $StdoutText) {{ $StdoutText = '' }}
    if ($null -eq $StderrText) {{ $StderrText = '' }}
    [System.IO.File]::WriteAllText($StdoutPath, $StdoutText, $utf8NoBom)
    [System.IO.File]::WriteAllText($StderrPath, $StderrText, $utf8NoBom)
    [System.IO.File]::WriteAllText($ExitPath, [string]$Code, [System.Text.Encoding]::ASCII)
}}

function Get-MatchingHostProcesses {{
    param([Parameter(Mandatory=$true)][string]$HostExe)
    $hostFull = [System.IO.Path]::GetFullPath($HostExe)
    $matches = @()
    foreach ($candidate in [System.Diagnostics.Process]::GetProcessesByName('WindowsHost')) {{
        try {{
            $candidatePath = $candidate.MainModule.FileName
            if ($candidatePath -and [string]::Equals(
                [System.IO.Path]::GetFullPath($candidatePath),
                $hostFull,
                [System.StringComparison]::OrdinalIgnoreCase
            )) {{
                $matches += $candidate
            }}
        }} catch {{
            # A process whose executable path cannot be verified is never trusted as our Host.
        }}
    }}
    return @($matches)
}}

try {{
    $runtimeRoot = Join-Path $env:LOCALAPPDATA $RuntimeSuffix
    $hostExe = Join-Path $runtimeRoot 'WindowsHost.exe'
    $bridgeExe = Join-Path $runtimeRoot 'WindowsHostBridge.exe'

    if (-not (Test-Path -LiteralPath $hostExe -PathType Leaf)) {{
        Complete-Handoff 120 '' 'HOST_EXE_NOT_FOUND'
        exit 120
    }}
    if (-not (Test-Path -LiteralPath $bridgeExe -PathType Leaf)) {{
        Complete-Handoff 121 '' 'BRIDGE_EXE_NOT_FOUND'
        exit 121
    }}

    $hostHash = (Get-FileHash -LiteralPath $hostExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
    $bridgeHash = (Get-FileHash -LiteralPath $bridgeExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()

    if ($hostHash -ne $ExpectedHostHash) {{
        Complete-Handoff 122 '' 'HOST_SHA256_MISMATCH'
        exit 122
    }}
    if ($bridgeHash -ne $ExpectedBridgeHash) {{
        Complete-Handoff 123 '' 'BRIDGE_SHA256_MISMATCH'
        exit 123
    }}

    $matchingHosts = @(Get-MatchingHostProcesses -HostExe $hostExe)
    if ($matchingHosts.Count -gt 1) {{
        Complete-Handoff 127 '' 'HOST_MULTIPLE_PROCESSES'
        exit 127
    }}

    if ($matchingHosts.Count -eq 0) {{
        $hostPsi = New-Object System.Diagnostics.ProcessStartInfo
        $hostPsi.FileName = $hostExe
        $hostPsi.UseShellExecute = $false
        $hostPsi.CreateNoWindow = $true

        $hostProcess = New-Object System.Diagnostics.Process
        $hostProcess.StartInfo = $hostPsi

        if (-not $hostProcess.Start()) {{
            Complete-Handoff 128 '' 'HOST_START_FAILED'
            exit 128
        }}

        $hostDeadline = [DateTime]::UtcNow.AddSeconds(5)
        while ([DateTime]::UtcNow -lt $hostDeadline) {{
            if ($hostProcess.HasExited) {{
                Complete-Handoff 129 '' ('HOST_EXITED_EARLY:' + $hostProcess.ExitCode)
                exit 129
            }}
            $matchingHosts = @(Get-MatchingHostProcesses -HostExe $hostExe)
            if ($matchingHosts.Count -eq 1) {{ break }}
            Start-Sleep -Milliseconds 50
        }}

        if ($matchingHosts.Count -ne 1) {{
            Complete-Handoff 130 '' 'HOST_START_TIMEOUT'
            exit 130
        }}

        # Bridge itself waits up to 3 seconds for the named pipe, so no blind polling is needed here.
        Start-Sleep -Milliseconds 150
    }}

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bridgeExe
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $utf8NoBom
    $psi.StandardErrorEncoding = $utf8NoBom

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi

    if (-not $process.Start()) {{
        Complete-Handoff 124 '' 'BRIDGE_START_FAILED'
        exit 124
    }}

    $request = [System.IO.File]::ReadAllBytes($RequestPath)
    $process.StandardInput.BaseStream.Write($request, 0, $request.Length)
    $process.StandardInput.BaseStream.Flush()
    $process.StandardInput.Close()

    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()

    if (-not $process.WaitForExit(40000)) {{
        try {{ $process.Kill() }} catch {{}}
        Complete-Handoff 125 '' 'BRIDGE_TIMEOUT'
        exit 125
    }}

    $stdoutText = $stdoutTask.GetAwaiter().GetResult()
    $stderrText = $stderrTask.GetAwaiter().GetResult()
    Complete-Handoff $process.ExitCode $stdoutText $stderrText
    exit $process.ExitCode
}}
catch {{
    Complete-Handoff 126 '' ('PACKAGE_CHILD_ERROR:' + $_.Exception.GetType().Name)
    exit 126
}}
'@

    [System.IO.File]::WriteAllText($innerPath, $inner, $utf8NoBom)

    $innerArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $innerPath + '"' +
        ' -RequestPath "' + $requestPath + '"' +
        ' -StdoutPath "' + $stdoutPath + '"' +
        ' -StderrPath "' + $stderrPath + '"' +
        ' -ExitPath "' + $exitPath + '"' +
        ' -ExpectedHostHash "' + $ExpectedHostHash + '"' +
        ' -ExpectedBridgeHash "' + $ExpectedBridgeHash + '"' +
        ' -RuntimeSuffix "' + $RuntimeSuffix + '"'

    $invokeArgs = @{{
        PackageFamilyName = $PackageFamilyName
        AppId = $AppId
        Command = 'powershell.exe'
        Args = $innerArgs
        PreventBreakaway = $true
        ErrorAction = 'Stop'
    }}
    Invoke-CommandInDesktopPackage @invokeArgs | Out-Null

    $deadline = [DateTime]::UtcNow.AddSeconds(55)
    while (-not (Test-Path -LiteralPath $exitPath -PathType Leaf)) {{
        if ([DateTime]::UtcNow -ge $deadline) {{
            throw 'PACKAGE_CHILD_TIMEOUT'
        }}
        Start-Sleep -Milliseconds 50
    }}

    $exitText = [System.IO.File]::ReadAllText($exitPath, [System.Text.Encoding]::ASCII).Trim()
    $bridgeExit = 0
    if (-not [int]::TryParse($exitText, [ref]$bridgeExit)) {{
        throw 'BRIDGE_EXIT_INVALID'
    }}

    if (Test-Path -LiteralPath $stdoutPath -PathType Leaf) {{
        $stdoutBytes = [System.IO.File]::ReadAllBytes($stdoutPath)
        $stdout = [Console]::OpenStandardOutput()
        $stdout.Write($stdoutBytes, 0, $stdoutBytes.Length)
        $stdout.Flush()
    }}
    if (Test-Path -LiteralPath $stderrPath -PathType Leaf) {{
        $stderrBytes = [System.IO.File]::ReadAllBytes($stderrPath)
        $stderr = [Console]::OpenStandardError()
        $stderr.Write($stderrBytes, 0, $stderrBytes.Length)
        $stderr.Flush()
    }}
    exit $bridgeExit
}}
catch {{
    $message = [System.Text.Encoding]::UTF8.GetBytes(('PACKAGE_WRAPPER_ERROR:' + $_.Exception.GetType().Name))
    $stderr = [Console]::OpenStandardError()
    $stderr.Write($message, 0, $message.Length)
    $stderr.Flush()
    exit 127
}}
finally {{
    if ($handoff -and (Test-Path -LiteralPath $handoff)) {{
        Remove-Item -LiteralPath $handoff -Recurse -Force -ErrorAction SilentlyContinue
    }}
}}
"""
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


ENCODED_POWERSHELL = _encoded_powershell()


def _safe_stderr(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ").strip()
    return text[:500]


def _validate_response(operation: str, request_id: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WindowsBridgeError("Windows Host response is not a JSON object")
    if value.get("protocol") != PROTOCOL or value.get("request_id") != request_id:
        raise WindowsBridgeError("Windows Host response identity mismatch")
    if value.get("status") != "succeeded":
        raise WindowsBridgeError("Windows Host returned a non-success status")
    if value.get("host_version") != HOST_VERSION:
        raise WindowsBridgeError("Windows Host version does not match the pinned MCP contract")
    if value.get("operation_version") != 1 or value.get("execution_started") is not True:
        raise WindowsBridgeError("Windows Host execution evidence is incomplete")
    if value.get("side_effects") != []:
        raise WindowsBridgeError("Read-only MCP call reported side effects")

    evidence = value.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise WindowsBridgeError("Windows Host response lacks transport evidence")
    proof = evidence[0]
    if not isinstance(proof, dict):
        raise WindowsBridgeError("Windows Host transport evidence is malformed")
    for key in ("identity_verified", "pipe_acl_user_only", "remote_clients_rejected"):
        if proof.get(key) is not True:
            raise WindowsBridgeError(f"Windows Host transport evidence failed: {key}")

    result = value.get("result")
    if not isinstance(result, dict):
        raise WindowsBridgeError("Windows Host result is not an object")

    required: dict[str, set[str]] = {
        "system_info": {
            "architecture",
            "logical_processors",
            "page_size",
            "physical_memory_bytes",
            "available_physical_memory_bytes",
            "memory_load_percent",
            "computer_name",
        },
        "os_version": {
            "available",
            "source",
            "caption",
            "version",
            "build_number",
            "os_architecture",
        },
        "disk_summary": {"items", "truncated", "next_offset"},
        "list_processes": {"items", "total_count", "truncated", "next_offset", "partial", "error_count"},
        "services_query": {"items", "total_count", "truncated", "next_offset", "partial", "error_count"},
        "startup_items_query": {"items", "total_count", "truncated", "next_offset", "partial", "error_count"},
        "installed_apps_query": {"items", "total_count", "truncated", "next_offset", "partial", "error_count"},
    }
    if not required[operation].issubset(result):
        raise WindowsBridgeError("Windows Host result does not match the expected operation schema")
    return result


def _invoke_once(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    request_id, raw = _request(operation, arguments)
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                ENCODED_POWERSHELL,
            ],
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=WINDOWS_CALL_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        raise WindowsBridgeError("powershell.exe is unavailable through WSL interop") from None
    except subprocess.TimeoutExpired:
        raise WindowsBridgeError("WSL-to-Windows Bridge invocation exceeded its timeout") from None

    if len(completed.stdout) > 65536:
        raise WindowsBridgeError("WindowsHostBridge stdout exceeds the protocol frame bound")

    try:
        value = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        value = None

    if completed.returncode != 0:
        status = value.get("status") if isinstance(value, dict) else None
        result = value.get("result") if isinstance(value, dict) else None
        error_code = result.get("error_code") if isinstance(result, dict) else None
        stderr = _safe_stderr(completed.stderr)
        detail = f", status={status}" if isinstance(status, str) else ""
        if isinstance(error_code, str):
            detail += f", error_code={error_code}"
        if stderr:
            detail += f", stderr={stderr}"
        raise WindowsBridgeError(f"WindowsHostBridge failed with exit code {completed.returncode}{detail}")

    if completed.stderr:
        raise WindowsBridgeError(f"WindowsHostBridge produced unexpected stderr: {_safe_stderr(completed.stderr)}")

    return _validate_response(operation, request_id, value)


def _paged(operation: str) -> dict[str, Any]:
    items: list[Any] = []
    offset = 0
    pages = 0
    totals: list[int] = []
    partial = False
    error_count = 0

    while True:
        page = _invoke_once(operation, {"offset": offset, "limit": PAGE_SIZE})
        page_items = page.get("items")
        total_count = page.get("total_count")
        truncated = page.get("truncated")
        next_offset = page.get("next_offset")
        page_partial = page.get("partial")
        page_error_count = page.get("error_count")

        if not isinstance(page_items, list):
            raise WindowsBridgeError("Paged Windows result has invalid items")
        if isinstance(total_count, bool) or not isinstance(total_count, int) or total_count < 0:
            raise WindowsBridgeError("Paged Windows result has invalid total_count")
        if not isinstance(truncated, bool) or not isinstance(page_partial, bool):
            raise WindowsBridgeError("Paged Windows result has invalid flags")
        if isinstance(page_error_count, bool) or not isinstance(page_error_count, int) or page_error_count < 0:
            raise WindowsBridgeError("Paged Windows result has invalid error_count")

        pages += 1
        totals.append(total_count)
        partial = partial or page_partial
        error_count = max(error_count, page_error_count)
        items.extend(page_items)

        if not truncated:
            if next_offset is not None:
                raise WindowsBridgeError("Final Windows page unexpectedly contains next_offset")
            break

        if isinstance(next_offset, bool) or not isinstance(next_offset, int):
            raise WindowsBridgeError("Paged Windows result has invalid next_offset")
        expected = offset + len(page_items)
        if next_offset != expected or next_offset <= offset or next_offset > 1_000_000:
            raise WindowsBridgeError("Paged Windows result did not advance monotonically")
        offset = next_offset

    return {
        "items": items,
        "total_count": totals[-1] if totals else 0,
        "collected_count": len(items),
        "truncated": False,
        "next_offset": None,
        "partial": partial,
        "error_count": error_count,
        "pages_fetched": pages,
        "reported_total_count_changed_during_read": len(set(totals)) > 1,
    }


def _call(operation: str) -> dict[str, Any]:
    try:
        if operation in PAGED_OPERATIONS:
            return _paged(operation)
        return _invoke_once(operation, {})
    except WindowsBridgeError as exc:
        return {
            "status": "failed",
            "operation": operation,
            "error": str(exc),
        }
    except Exception as exc:
        # Keep unexpected Python/WSL failures observable to ChatGPT without
        # leaking local paths, command lines, environment values, or secrets.
        return {
            "status": "failed",
            "operation": operation,
            "error": f"Unexpected MCP transport failure ({type(exc).__name__})",
        }


def _project_root() -> Path:
    configured = os.environ.get("AAO_PROJECT_ROOT")
    root = Path(configured).expanduser() if configured else Path.home() / "AI-Agent-Orchestrator"
    if root.is_symlink() or not root.is_dir() or not (root / ".git").is_dir():
        raise WindowsBridgeError("Trusted project repository is unavailable")
    return root.resolve()


def _git(root: Path, *arguments: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise WindowsBridgeError("Trusted project git operation could not complete") from None


def _git_text(root: Path, *arguments: str, timeout: int = 60) -> str:
    completed = _git(root, *arguments, timeout=timeout)
    if completed.returncode != 0:
        raise WindowsBridgeError("Trusted project git operation failed")
    return completed.stdout.strip()


def _project_head(root: Path) -> str:
    head = _git_text(root, "rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise WindowsBridgeError("Trusted project HEAD is invalid")
    return head


def _validate_project_args(arguments: list[str] | None) -> list[str]:
    if arguments is None:
        return []
    if not isinstance(arguments, list) or len(arguments) > MAX_JOB_ARGS:
        raise WindowsBridgeError("Project script arguments exceed the allowed count")
    validated = []
    for value in arguments:
        if not isinstance(value, str) or len(value) > MAX_JOB_ARG_CHARS:
            raise WindowsBridgeError("Project script argument is invalid")
        if any(ord(character) < 32 and character not in ("\t",) for character in value):
            raise WindowsBridgeError("Project script argument contains control characters")
        validated.append(value)
    return validated


def _resolve_project_script(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or len(relative) > 240:
        raise WindowsBridgeError("Project script path is invalid")
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts or not candidate.parts or candidate.parts[0] != "scripts":
        raise WindowsBridgeError("Project execution is restricted to version-controlled scripts/")
    target = (root / candidate).resolve()
    scripts_root = (root / "scripts").resolve()
    if not target.is_relative_to(scripts_root) or target.is_symlink() or not target.is_file():
        raise WindowsBridgeError("Project script is unavailable or escaped scripts/")
    if target.suffix not in {".py", ".sh"}:
        raise WindowsBridgeError("Only tracked Python or Bash project scripts may execute")
    tracked = _git(root, "ls-files", "--error-unmatch", "--", relative)
    dirty = _git(root, "status", "--porcelain", "--untracked-files=no", "--", relative)
    if tracked.returncode != 0 or dirty.returncode != 0 or dirty.stdout.strip():
        raise WindowsBridgeError("Project script must be tracked and unchanged at HEAD")
    return target


def _job_root() -> Path:
    root = Path.home() / ".local" / "state" / "AI-Agent-Orchestrator" / "mcp-jobs"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink():
        raise WindowsBridgeError("Project job state root may not be a symlink")
    return root.resolve()


def _write_private_json(path: Path, value: dict[str, Any]) -> None:
    encoded = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _redact_control_text(value: str) -> str:
    value = re.sub(r"sk-[A-Za-z0-9_-]{10,}", "[REDACTED]", value)
    value = re.sub(
        r"(?i)\b(?:api[_-]?key|token|secret|password)\s*[=:]\s*\S+",
        "[REDACTED]",
        value,
    )
    return value


def _control_failure(operation: str, exc: Exception) -> dict[str, Any]:
    return {
        "status": "failed",
        "operation": operation,
        "error": _redact_control_text(str(exc))[:500],
    }


@mcp.tool(
    title="Windows system information",
    description="Read CPU architecture, processor count, page size, physical memory and computer name from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def system_info() -> dict[str, Any]:
    """Return authenticated read-only Windows system information."""
    return _call("system_info")


@mcp.tool(
    title="Windows OS version",
    description="Read the authoritative Windows caption, version, build number and architecture from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def os_version() -> dict[str, Any]:
    """Return authenticated read-only Windows operating-system facts."""
    return _call("os_version")


@mcp.tool(
    title="Windows disk summary",
    description="Read local Windows drive type, capacity, free space and filesystem facts from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def disk_summary() -> dict[str, Any]:
    """Return authenticated read-only Windows disk information."""
    return _call("disk_summary")


@mcp.tool(
    title="Windows process list",
    description="Read the full paginated Windows process inventory from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def list_processes() -> dict[str, Any]:
    """Return the complete paginated read-only Windows process inventory."""
    return _call("list_processes")


@mcp.tool(
    title="Windows services",
    description="Read the full paginated Windows service inventory from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def services_query() -> dict[str, Any]:
    """Return the complete paginated read-only Windows service inventory."""
    return _call("services_query")


@mcp.tool(
    title="Windows startup items",
    description="Read the full paginated Windows startup inventory from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def startup_items_query() -> dict[str, Any]:
    """Return the complete paginated read-only Windows startup-item inventory."""
    return _call("startup_items_query")


@mcp.tool(
    title="Windows installed applications",
    description="Read the full paginated installed-application inventory from the authenticated Windows Host.",
    annotations=_READ_ONLY,
)
def installed_apps_query() -> dict[str, Any]:
    """Return the complete paginated read-only Windows installed-application inventory."""
    return _call("installed_apps_query")



@mcp.tool(
    title="Project Git status",
    description="Read the trusted AI-Agent-Orchestrator WSL repository branch, HEAD and tracked-worktree state.",
    annotations=_READ_ONLY,
)
def project_status() -> dict[str, Any]:
    try:
        root = _project_root()
        return {
            "status": "succeeded",
            "branch": _git_text(root, "branch", "--show-current"),
            "head": _project_head(root),
            "tracked_worktree_dirty": bool(
                _git_text(root, "status", "--porcelain", "--untracked-files=no")
            ),
        }
    except Exception as exc:
        return _control_failure("project_status", exc)


@mcp.tool(
    title="Fast-forward project from GitHub",
    description="Fetch and fast-forward the current trusted AI-Agent-Orchestrator branch from origin. Only main and the accepted integration branch are allowed; dirty tracked files or divergence are refused.",
    annotations=_PROJECT_SYNC,
)
def project_sync() -> dict[str, Any]:
    try:
        root = _project_root()
        branch = _git_text(root, "branch", "--show-current")
        if branch not in PROJECT_ALLOWED_BRANCHES:
            raise WindowsBridgeError("Trusted project is not on an allowed synchronization branch")
        if _git_text(root, "status", "--porcelain", "--untracked-files=no"):
            raise WindowsBridgeError("Trusted project has tracked local changes; sync refused")
        before = _project_head(root)
        fetched = _git(root, "fetch", "origin", branch, timeout=120)
        if fetched.returncode != 0:
            raise WindowsBridgeError("Trusted project fetch failed")
        remote = _git_text(root, "rev-parse", "FETCH_HEAD")
        ancestry = _git(root, "merge-base", "--is-ancestor", before, remote)
        if ancestry.returncode == 1:
            raise WindowsBridgeError("Trusted project cannot fast-forward to fetched branch")
        if ancestry.returncode != 0:
            raise WindowsBridgeError("Trusted project ancestry check failed")
        if before != remote:
            merged = _git(root, "merge", "--ff-only", "FETCH_HEAD", timeout=120)
            if merged.returncode != 0:
                raise WindowsBridgeError("Trusted project fast-forward failed")
        after = _project_head(root)
        return {
            "status": "succeeded",
            "branch": branch,
            "before": before,
            "after": after,
            "updated": before != after,
        }
    except Exception as exc:
        return _control_failure("project_sync", exc)


@mcp.tool(
    title="Start trusted project script",
    description="Start a tracked, unchanged Python or Bash script under AI-Agent-Orchestrator/scripts as a persistent background job. No arbitrary shell text is accepted.",
    annotations=_PROJECT_EXEC,
)
def project_start_script(
    script: str,
    args: list[str] | None = None,
    expected_head: str | None = None,
) -> dict[str, Any]:
    try:
        root = _project_root()
        head = _project_head(root)
        if _git_text(root, "status", "--porcelain", "--untracked-files=no"):
            raise WindowsBridgeError("Trusted project has tracked local changes; execution refused")
        if expected_head is not None and expected_head != head:
            raise WindowsBridgeError("Trusted project HEAD does not match expected_head")
        target = _resolve_project_script(root, script)
        validated_args = _validate_project_args(args)
        job_id = "job_" + uuid.uuid4().hex[:16]
        job_dir = _job_root() / job_id
        job_dir.mkdir(mode=0o700)
        metadata = {
            "job_id": job_id,
            "script": script,
            "args": validated_args,
            "head": head,
            "created_unix": time.time(),
        }
        helper = Path(__file__).with_name("job_runner.py").resolve()
        if helper.is_symlink() or not helper.is_file():
            raise WindowsBridgeError("Trusted project job runner is unavailable")
        process = subprocess.Popen(
            [
                sys.executable,
                str(helper),
                "--job-dir",
                str(job_dir),
                "--repo",
                str(root),
                "--script",
                str(target.relative_to(root)),
                "--args-json",
                json.dumps(validated_args, ensure_ascii=False),
            ],
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        metadata["pid"] = process.pid
        _write_private_json(job_dir / "metadata.json", metadata)
        return {
            "status": "started",
            "job_id": job_id,
            "pid": process.pid,
            "script": script,
            "head": head,
        }
    except Exception as exc:
        return _control_failure("project_start_script", exc)


@mcp.tool(
    title="Project job status",
    description="Read completion state and a redacted bounded log tail for a project job previously started by project_start_script.",
    annotations=_READ_ONLY,
)
def project_job_status(job_id: str, tail_lines: int = 60) -> dict[str, Any]:
    try:
        if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id):
            raise WindowsBridgeError("Project job id is invalid")
        if isinstance(tail_lines, bool) or not isinstance(tail_lines, int) or not 1 <= tail_lines <= 200:
            raise WindowsBridgeError("tail_lines must be an integer from 1 to 200")
        job_dir = (_job_root() / job_id).resolve()
        if job_dir.parent != _job_root() or job_dir.is_symlink() or not job_dir.is_dir():
            raise WindowsBridgeError("Project job does not exist")
        metadata_path = job_dir / "metadata.json"
        if not metadata_path.is_file():
            raise WindowsBridgeError("Project job metadata is unavailable")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        result_path = job_dir / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.is_file() else None
        pid = metadata.get("pid")
        running = False
        if result is None and isinstance(pid, int) and pid > 1:
            try:
                os.kill(pid, 0)
                running = True
            except OSError:
                running = False
        log_path = job_dir / "job.log"
        tail = ""
        if log_path.is_file():
            with log_path.open("rb") as stream:
                size = log_path.stat().st_size
                stream.seek(max(0, size - 32768))
                tail = stream.read(32768).decode("utf-8", errors="replace")
            tail = "\n".join(tail.splitlines()[-tail_lines:])
            tail = _redact_control_text(tail)
        state = "completed" if result is not None else ("running" if running else "interrupted")
        return {
            "status": "succeeded",
            "job_id": job_id,
            "state": state,
            "metadata": metadata,
            "result": result,
            "log_tail": tail,
        }
    except Exception as exc:
        return _control_failure("project_job_status", exc)


@mcp.tool(
    title="Read trusted project file",
    description="Read a bounded UTF-8 acceptance/result text file under .runtime/ or test-results/ in the trusted AI-Agent-Orchestrator repository. Symlinks and path traversal are rejected.",
    annotations=_READ_ONLY,
)
def project_read_file(relative_path: str) -> dict[str, Any]:
    try:
        root = _project_root()
        if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 500:
            raise WindowsBridgeError("Project read path is invalid")
        candidate = Path(relative_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise WindowsBridgeError("Project read path escaped the trusted repository")
        if not candidate.parts or candidate.parts[0] not in {".runtime", "test-results"}:
            raise WindowsBridgeError("Project reads are restricted to runtime/test evidence")
        target = (root / candidate).resolve()
        if not target.is_relative_to(root) or target.is_symlink() or not target.is_file():
            raise WindowsBridgeError("Project read target is unavailable")
        size = target.stat().st_size
        if size > MAX_PROJECT_READ_BYTES:
            raise WindowsBridgeError("Project read target exceeds the bounded text size")
        data = target.read_bytes()
        try:
            text_value = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise WindowsBridgeError("Project read target is not UTF-8 text") from None
        return {
            "status": "succeeded",
            "path": relative_path,
            "size_bytes": size,
            "content": _redact_control_text(text_value),
        }
    except Exception as exc:
        return _control_failure("project_read_file", exc)


def _main() -> None:
    parser = argparse.ArgumentParser(description="AI-Agent-Orchestrator Windows and trusted project-control MCP server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host; loopback only")
    parser.add_argument("--port", type=int, default=8766, help="HTTP bind port")
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run()
        return

    if args.host not in {"127.0.0.1", "::1"}:
        raise SystemExit("HTTP transport is restricted to loopback (127.0.0.1 or ::1)")
    if not 1 <= args.port <= 65535:
        raise SystemExit("HTTP port must be between 1 and 65535")
    bearer = os.environ.get("MCP_BEARER_TOKEN", "")
    if len(bearer) < 32:
        raise SystemExit("MCP_BEARER_TOKEN must be set to a secret of at least 32 characters for HTTP mode")

    mcp.run(
        transport="streamable-http",
        host=args.host,
        port=args.port,
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
    )


if __name__ == "__main__":
    _main()
