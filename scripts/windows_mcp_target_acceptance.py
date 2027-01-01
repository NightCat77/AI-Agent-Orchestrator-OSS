#!/usr/bin/env python3
"""Real target-PC lifecycle acceptance for the Windows MCP bridge/host path."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess
import tempfile
import time
import uuid


def _load_server(project: Path):
    path = project / "mcp-server" / "server.py"
    spec = importlib.util.spec_from_file_location("windows_mcp_target_server", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("MCP_SERVER_IMPORT_SPEC_FAILED")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _powershell_json(script: str, timeout: int = 30):
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            encoded,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("POWERSHELL_PROBE_FAILED")
    # Windows PowerShell invoked through WSL may emit benign CLIXML/information
    # records on stderr even when the command succeeded. Treat exit code + strict
    # JSON stdout as the acceptance boundary instead of requiring empty stderr.
    try:
        return json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("POWERSHELL_PROBE_JSON_INVALID") from exc


def _host_snapshot():
    script = r"""
$ErrorActionPreference = 'Stop'
$pids = @(
  [System.Diagnostics.Process]::GetProcessesByName('WindowsHost') |
    ForEach-Object { $_.Id }
)
[ordered]@{ count = $pids.Count; pids = @($pids) } |
  ConvertTo-Json -Depth 4 -Compress
"""
    return _powershell_json(script)


def _hash_pair(host_path: str) -> dict:
    if (
        not isinstance(host_path, str)
        or not host_path
        or any(ord(character) < 32 for character in host_path)
        or not host_path.casefold().endswith(
            "\\ai-agent-orchestrator\\windowshost\\windowshost.exe"
        )
    ):
        raise RuntimeError("HOST_IMAGE_PATH_INVALID")
    bridge_path = str(PureWindowsPath(host_path).with_name("WindowsHostBridge.exe"))
    host_b64 = base64.b64encode(host_path.encode("utf-8")).decode("ascii")
    bridge_b64 = base64.b64encode(bridge_path.encode("utf-8")).decode("ascii")
    script = f"""
$ErrorActionPreference = 'Stop'
$hostPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{host_b64}'))
$bridgePath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{bridge_b64}'))
[ordered]@{{
  host_path = $hostPath
  host_sha256 = (Get-FileHash -LiteralPath $hostPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
  bridge_path = $bridgePath
  bridge_sha256 = (Get-FileHash -LiteralPath $bridgePath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}} | ConvertTo-Json -Depth 4 -Compress
"""
    return _powershell_json(script)


def _host_inventory_item(server) -> dict:
    inventory = server._call("list_processes")
    if inventory.get("status") == "failed":
        raise RuntimeError("HOST_PROCESS_INVENTORY_FAILED")
    matches = [
        item
        for item in inventory.get("items", [])
        if isinstance(item, dict)
        and str(item.get("process_name", "")).casefold() == "windowshost"
        and item.get("running") is True
        and isinstance(item.get("image_path"), str)
        and item["image_path"].casefold().endswith(
            "\\ai-agent-orchestrator\\windowshost\\windowshost.exe"
        )
    ]
    if len(matches) != 1:
        raise RuntimeError("EXPECTED_ONE_AUTHENTICATED_HOST_INVENTORY_ITEM")
    return matches[0]


def _deadline_utc() -> str:
    deadline = datetime.now(timezone.utc) + timedelta(seconds=20)
    return deadline.strftime("%Y-%m-%dT%H:%M:%S.") + f"{deadline.microsecond:06d}0Z"


def _shutdown_host(server) -> dict:
    request_id = str(uuid.uuid4())
    body = {
        "protocol": server.PROTOCOL,
        "request_id": request_id,
        "idempotency_key": str(uuid.uuid4()),
        "mission_id": "target-pc-mcp-acceptance",
        "task_id": "host-shutdown-proof",
        "attempt": 1,
        "role": "WINDOWS",
        "grant_id": "control",
        "operation": "host_shutdown",
        "deadline_utc": _deadline_utc(),
        "arguments": {},
    }
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            server.ENCODED_POWERSHELL,
        ],
        input=raw,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=server.WINDOWS_CALL_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("HOST_SHUTDOWN_BRIDGE_FAILED")
    try:
        value = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("HOST_SHUTDOWN_JSON_INVALID") from exc
    if (
        value.get("protocol") != server.PROTOCOL
        or value.get("request_id") != request_id
        or value.get("status") != "succeeded"
        or value.get("host_version") != server.HOST_VERSION
        or value.get("result", {}).get("shutting_down") is not True
    ):
        raise RuntimeError("HOST_SHUTDOWN_RESPONSE_INVALID")
    return {
        "status": value.get("status"),
        "host_version": value.get("host_version"),
        "shutting_down": True,
        "side_effects": value.get("side_effects"),
    }


def _wait_host_count(expected: int, timeout: float = 6.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _host_snapshot()
        if last.get("count") == expected:
            return last
        time.sleep(0.1)
    raise RuntimeError(f"HOST_COUNT_TIMEOUT_EXPECTED_{expected}")


def _write_private(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".windows-mcp-target-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run real target-PC Windows MCP lifecycle acceptance")
    parser.parse_args(argv)

    project = Path(__file__).resolve().parents[1]
    evidence_path = project / ".runtime" / (
        "windows-mcp-target-acceptance-" + time.strftime("%Y%m%dT%H%M%S") + ".json"
    )
    evidence = {
        "status": "FAIL",
        "started_unix": time.time(),
        "checks": {},
    }

    try:
        server = _load_server(project)

        # The Host is intentionally on-demand. Establish the accepted starting
        # state through the same autostart path instead of requiring a stale
        # pre-existing Host process.
        preflight = server._call("system_info")
        if preflight.get("status") == "failed" or not preflight.get("computer_name"):
            raise RuntimeError("SYSTEM_INFO_PREFLIGHT_AUTOSTART_FAILED")
        evidence["preflight_system_info"] = preflight
        before = _wait_host_count(1)
        evidence["checks"]["preflight_exactly_one_host"] = before.get("count") == 1
        authenticated_host = _host_inventory_item(server)
        actual = _hash_pair(authenticated_host["image_path"])
        evidence["authenticated_host_process"] = {
            "pid": authenticated_host.get("pid"),
            "image_path": authenticated_host.get("image_path"),
        }
        evidence["actual_hashes"] = {
            "host_sha256": actual.get("host_sha256"),
            "bridge_sha256": actual.get("bridge_sha256"),
        }
        evidence["pinned_hashes"] = {
            "host_sha256": server.HOST_SHA256,
            "bridge_sha256": server.BRIDGE_SHA256,
        }
        evidence["checks"]["hashes_match"] = (
            actual.get("host_sha256") == server.HOST_SHA256
            and actual.get("bridge_sha256") == server.BRIDGE_SHA256
        )
        if not evidence["checks"]["hashes_match"]:
            raise RuntimeError("PINNED_HASH_MISMATCH")

        shutdown = _shutdown_host(server)
        evidence["shutdown"] = shutdown
        _wait_host_count(0)
        evidence["checks"]["host_really_stopped"] = True

        restarted = server._call("system_info")
        if restarted.get("status") == "failed" or not restarted.get("computer_name"):
            raise RuntimeError("SYSTEM_INFO_AUTOSTART_FAILED")
        after_restart = _wait_host_count(1)
        evidence["checks"]["system_info_autostart"] = True
        evidence["checks"]["exactly_one_host_after_autostart"] = after_restart.get("count") == 1
        evidence["system_info"] = restarted

        expected_hash = server.HOST_SHA256
        expected_encoded = server.ENCODED_POWERSHELL
        try:
            server.HOST_SHA256 = "0" * 64
            server.ENCODED_POWERSHELL = server._encoded_powershell()
            failed = server._call("system_info")
        finally:
            server.HOST_SHA256 = expected_hash
            server.ENCODED_POWERSHELL = expected_encoded

        evidence["intentional_failure"] = failed
        evidence["checks"]["structured_hash_failure"] = (
            failed.get("status") == "failed"
            and "HOST_SHA256_MISMATCH" in str(failed.get("error", ""))
        )
        if not evidence["checks"]["structured_hash_failure"]:
            raise RuntimeError("STRUCTURED_HASH_FAILURE_NOT_PROVED")

        recovered = server._call("system_info")
        evidence["checks"]["recovered_after_failure"] = (
            recovered.get("status") != "failed"
            and recovered.get("computer_name") == restarted.get("computer_name")
        )
        if not evidence["checks"]["recovered_after_failure"]:
            raise RuntimeError("POST_FAILURE_RECOVERY_FAILED")

        evidence["windows_read_only_operations"] = sorted(server.READ_ONLY_OPERATIONS)
        evidence["checks"]["exactly_seven_windows_read_only_operations"] = (
            len(server.READ_ONLY_OPERATIONS) == 7
            and "host_shutdown" not in server.READ_ONLY_OPERATIONS
        )
        if not evidence["checks"]["exactly_seven_windows_read_only_operations"]:
            raise RuntimeError("WINDOWS_TOOL_BOUNDARY_INVALID")

        evidence["status"] = "PASS" if all(evidence["checks"].values()) else "FAIL"
        evidence["finished_unix"] = time.time()
        _write_private(evidence_path, evidence)
        print("STATUS=" + evidence["status"])
        print("EVIDENCE=" + str(evidence_path.relative_to(project)))
        print("CHECKS=" + json.dumps(evidence["checks"], sort_keys=True))
        return 0 if evidence["status"] == "PASS" else 2
    except Exception as exc:
        evidence["status"] = "FAIL"
        evidence["error_type"] = type(exc).__name__
        evidence["error"] = str(exc)[:500]
        evidence["finished_unix"] = time.time()
        try:
            _write_private(evidence_path, evidence)
        except Exception:
            pass
        print("STATUS=FAIL")
        print("EVIDENCE=" + str(evidence_path.relative_to(project)))
        print("ERROR_TYPE=" + type(exc).__name__)
        print("ERROR=" + str(exc)[:500])
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
