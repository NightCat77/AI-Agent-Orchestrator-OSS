#!/usr/bin/env python3
"""Real target-PC acceptance for the read-only "Проверь мой ПК" mission.

This runner performs no Windows writes. It configures the already accepted local
Gemma/Ollama runtime, starts the project-owned Ollama server only when needed,
runs a fresh Windows read-only mission, and verifies the persisted acceptance
artifact before returning success.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid


MODEL = "gemma4:12b-it-q4_K_M"
ENDPOINT = "http://127.0.0.1:11434"
GOAL = "Проверь мой ПК"


def _port_open() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 11434), timeout=0.5):
            return True
    except OSError:
        return False


def _wait_for_ollama(process: subprocess.Popen | None, timeout: float = 45.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _port_open():
            return
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Ollama exited before readiness with code {process.returncode}")
        time.sleep(0.25)
    raise RuntimeError("Ollama did not become ready on 127.0.0.1:11434 within 45 seconds")


def _configure_model() -> None:
    os.environ["LOCAL_MODEL_ENDPOINT"] = ENDPOINT
    os.environ["LOCAL_MODEL"] = MODEL
    os.environ["LOCAL_STRONG_MODEL"] = MODEL
    os.environ["LOCAL_MODEL_TIMEOUT"] = "3600"
    os.environ["LOCAL_MODEL_HEALTH_TTL"] = "1800"


def _latest_task_errors(engine, mission_id: str) -> list[dict]:
    errors = []
    for task in engine.store.tasks(mission_id):
        if task.get("status") in {"FAILED", "BLOCKED"}:
            errors.append({
                "key": task.get("key"),
                "status": task.get("status"),
                "error": task.get("error"),
            })
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the real Windows PC read-only acceptance mission")
    parser.add_argument(
        "--keep-started-ollama",
        action="store_true",
        help="Leave Ollama running if this script had to start it",
    )
    args = parser.parse_args(argv)

    project = Path(__file__).resolve().parents[1]
    if sys.platform != "linux":
        print("STATUS=BLOCKED")
        print("ERROR=This acceptance runner must execute inside WSL/Linux.")
        return 2

    powershell = subprocess.run(
        ["bash", "-lc", "command -v powershell.exe"],
        cwd=project,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=10,
    )
    if powershell.returncode != 0:
        print("STATUS=BLOCKED")
        print("ERROR=powershell.exe is not reachable through WSL interop.")
        return 2

    _configure_model()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
    state_dir = project / ".runtime" / ("windows-pc-acceptance-" + run_id)
    state_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    print("STATE_DIR=" + str(state_dir), flush=True)
    ollama_log = state_dir / "ollama.log"

    started_ollama: subprocess.Popen | None = None
    engine = None
    mission_id = None
    try:
        if not _port_open():
            log_stream = ollama_log.open("wb")
            try:
                started_ollama = subprocess.Popen(
                    [sys.executable, str(project / "scripts" / "start_local_ollama.py")],
                    cwd=project,
                    stdin=subprocess.DEVNULL,
                    stdout=log_stream,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            finally:
                log_stream.close()
        _wait_for_ollama(started_ollama)

        from orchestrator.engine import Engine

        engine = Engine(project, state_dir=state_dir)
        mission = engine.create_mission(GOAL)
        mission_id = mission["id"]
        print("MISSION_ID=" + mission_id, flush=True)
        print("PHASE=running_windows_readonly_mission", flush=True)
        if mission.get("mode") != "windows_readonly":
            raise RuntimeError("Planner did not select windows_readonly for the canonical goal")

        result = engine.run(mission_id)
        artifacts = state_dir / "artifacts" / mission_id
        acceptance_path = artifacts / "windows_acceptance.json"
        report_path = artifacts / "windows_report.md"

        acceptance = None
        if acceptance_path.is_file():
            acceptance = json.loads(acceptance_path.read_text(encoding="utf-8"))

        passed = (
            result.get("status") == "CLOSED"
            and isinstance(acceptance, dict)
            and acceptance.get("passed") is True
            and isinstance(acceptance.get("criteria"), dict)
            and acceptance["criteria"]
            and all(acceptance["criteria"].values())
            and report_path.is_file()
            and report_path.stat().st_size > 0
        )

        print("STATUS=" + ("PASS" if passed else "FAIL"))
        print("MISSION_ID=" + mission_id)
        print("MISSION_STATUS=" + str(result.get("status")))
        print("STATE_DIR=" + str(state_dir))
        print("ACCEPTANCE=" + str(acceptance_path))
        print("REPORT=" + str(report_path))
        if acceptance is not None:
            print("CRITERIA=" + json.dumps(acceptance.get("criteria", {}), ensure_ascii=False, sort_keys=True))
        if not passed:
            print("TASK_ERRORS=" + json.dumps(_latest_task_errors(engine, mission_id), ensure_ascii=False))
            return 2
        return 0
    except Exception as exc:
        print("STATUS=FAIL")
        if mission_id:
            print("MISSION_ID=" + mission_id)
        print("STATE_DIR=" + str(state_dir))
        print("ERROR_TYPE=" + type(exc).__name__)
        print("ERROR=" + str(exc).replace("\n", " ")[:1200])
        if engine is not None and mission_id is not None:
            print("TASK_ERRORS=" + json.dumps(_latest_task_errors(engine, mission_id), ensure_ascii=False))
        return 2
    finally:
        if engine is not None:
            try:
                engine.close()
            except Exception:
                pass
        if started_ollama is not None and not args.keep_started_ollama and started_ollama.poll() is None:
            started_ollama.terminate()
            try:
                started_ollama.wait(timeout=10)
            except subprocess.TimeoutExpired:
                started_ollama.kill()
                started_ollama.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
