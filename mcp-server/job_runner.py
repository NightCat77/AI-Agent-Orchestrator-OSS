#!/usr/bin/env python3
"""Detached execution worker for trusted version-controlled project scripts."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


MAX_RUNTIME_SECONDS = 6 * 60 * 60
SECRET_ENV_NAMES = {
    "CONTROL_PLANE_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_ADMIN_KEY",
    "MCP_BEARER_TOKEN",
}


def _atomic_json(path: Path, value: dict) -> None:
    encoded = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".result-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _resolve(repo: Path, relative: str) -> Path:
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts or not candidate.parts or candidate.parts[0] != "scripts":
        raise RuntimeError("SCRIPT_PATH_REJECTED")
    target = (repo / candidate).resolve()
    scripts = (repo / "scripts").resolve()
    if not target.is_relative_to(scripts) or target.is_symlink() or not target.is_file():
        raise RuntimeError("SCRIPT_TARGET_REJECTED")
    if target.suffix not in {".py", ".sh"}:
        raise RuntimeError("SCRIPT_TYPE_REJECTED")
    return target


def _command(target: Path, arguments: list[str]) -> list[str]:
    if target.suffix == ".py":
        return [sys.executable, str(target), *arguments]
    return ["/bin/bash", str(target), *arguments]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--job-dir", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--script", required=True)
    parser.add_argument("--args-json", required=True)
    args = parser.parse_args(argv)

    job_dir = Path(args.job_dir).resolve()
    repo = Path(args.repo).resolve()
    result_path = job_dir / "result.json"
    log_path = job_dir / "job.log"
    started = time.time()

    try:
        if job_dir.is_symlink() or not job_dir.is_dir() or repo.is_symlink() or not (repo / ".git").is_dir():
            raise RuntimeError("JOB_BOUNDARY_REJECTED")
        values = json.loads(args.args_json)
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise RuntimeError("SCRIPT_ARGUMENTS_REJECTED")
        target = _resolve(repo, args.script)
        environment = dict(os.environ)
        for name in SECRET_ENV_NAMES:
            environment.pop(name, None)
        existing_pythonpath = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = (
            str(repo) if not existing_pythonpath else str(repo) + os.pathsep + existing_pythonpath
        )

        with log_path.open("wb") as stream:
            os.chmod(log_path, 0o600)
            try:
                completed = subprocess.run(
                    _command(target, values),
                    cwd=repo,
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    env=environment,
                    timeout=MAX_RUNTIME_SECONDS,
                    check=False,
                    start_new_session=True,
                )
                result = {
                    "status": "completed" if completed.returncode == 0 else "failed",
                    "exit_code": completed.returncode,
                    "started_unix": started,
                    "finished_unix": time.time(),
                }
            except subprocess.TimeoutExpired:
                result = {
                    "status": "timeout",
                    "exit_code": 124,
                    "started_unix": started,
                    "finished_unix": time.time(),
                }
        _atomic_json(result_path, result)
        return 0
    except Exception as exc:
        try:
            _atomic_json(
                result_path,
                {
                    "status": "worker_error",
                    "exit_code": 127,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:300],
                    "started_unix": started,
                    "finished_unix": time.time(),
                },
            )
        except Exception:
            pass
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
