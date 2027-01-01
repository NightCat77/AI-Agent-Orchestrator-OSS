#!/usr/bin/env python3
"""Capture bounded read-only evidence for Secure MCP Tunnel autostart diagnostics."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import time

PROJECT = Path(__file__).resolve().parents[1]
STATE = Path.home() / ".local/state/AI-Agent-Orchestrator"
CONFIG = Path.home() / ".config/ai-agent-orchestrator/tunnel.env"
OUTPUT = PROJECT / ".runtime/tunnel-autostart-diagnostic.json"


def redact(text: str) -> str:
    text = re.sub(r"sk-[A-Za-z0-9._-]{12,}", "[REDACTED_KEY]", text)
    text = re.sub(r"(CONTROL_PLANE_API_KEY\s*=\s*)\S+", r"\1[REDACTED]", text)
    return text


def run(*args: str) -> dict:
    completed = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20, check=False)
    return {
        "returncode": completed.returncode,
        "stdout": redact(completed.stdout)[-12000:],
        "stderr": redact(completed.stderr)[-4000:],
    }


def proc_matches() -> list[dict]:
    rows = []
    uid = os.getuid()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
            if int(uid_line.split()[1]) != uid:
                continue
            command = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
            if "tunnel-client run --profile windows-pc" in command or "tunnel_daemon.sh" in command:
                rows.append({"pid": int(entry.name), "command": redact(command)[:1200]})
        except (FileNotFoundError, PermissionError, ProcessLookupError, StopIteration, ValueError, OSError):
            continue
    return sorted(rows, key=lambda row: row["pid"])


def startup_file() -> dict:
    ps = run(
        "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        '[Environment]::GetFolderPath("Startup")',
    )
    windows_path = ps["stdout"].replace("\r", "").strip().splitlines()
    if ps["returncode"] != 0 or not windows_path:
        return {"path_lookup": ps, "exists": False}
    startup_dir = windows_path[-1]
    converted = run("wslpath", "-u", startup_dir)
    if converted["returncode"] != 0:
        return {"path_lookup": ps, "wslpath": converted, "exists": False}
    path = Path(converted["stdout"].strip()) / "AI-Agent-Orchestrator-Tunnel.cmd"
    result = {"windows_startup": startup_dir, "path": str(path), "exists": path.is_file()}
    if path.is_file():
        result["content"] = path.read_text(encoding="utf-8", errors="replace")[:8000]
    return result


def main() -> int:
    log = STATE / "tunnel-daemon.log"
    evidence = {
        "captured_unix": time.time(),
        "processes": proc_matches(),
        "config_exists": CONFIG.is_file(),
        "config_mode": oct(CONFIG.stat().st_mode & 0o777) if CONFIG.is_file() else None,
        "daemon_log_exists": log.is_file(),
        "daemon_log_tail": redact(log.read_text(encoding="utf-8", errors="replace")[-20000:]) if log.is_file() else "",
        "startup": startup_file(),
        "tunnel_client_path": run("bash", "-lc", "command -v tunnel-client || test -x ~/.local/bin/tunnel-client && printf '%s\\n' ~/.local/bin/tunnel-client"),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    OUTPUT.write_text(json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    OUTPUT.chmod(0o600)
    print("STATUS=PASS")
    print("PROCESS_COUNT=" + str(len(evidence["processes"])))
    print("STARTUP_EXISTS=" + str(evidence["startup"].get("exists")))
    print("CONFIG_EXISTS=" + str(evidence["config_exists"]))
    print("EVIDENCE=.runtime/tunnel-autostart-diagnostic.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
