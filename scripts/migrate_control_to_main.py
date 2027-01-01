#!/usr/bin/env python3
"""Move the trusted target-PC checkout from the integration branch to exact main."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_SOURCE_BRANCHES = {"main", "feat/persistent-agent-orchestrator"}


def _git(root: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )


def _text(root: Path, *args: str) -> str:
    result = _git(root, *args)
    if result.returncode != 0:
        raise RuntimeError("git operation failed: " + " ".join(args[:2]))
    return result.stdout.strip()


def _write_private(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".control-main-", dir=path.parent)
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


def _request_tunnel_restart() -> list[int]:
    stopped: list[int] = []
    own_uid = os.getuid()
    proc_root = Path("/proc")
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
            real_uid = int(uid_line.split()[1])
            if real_uid != own_uid:
                continue
            raw = (entry / "cmdline").read_bytes()
            command = raw.replace(b"\0", b" ").decode("utf-8", errors="replace")
            if "tunnel-client run --profile windows-pc" not in command:
                continue
            pid = int(entry.name)
            os.kill(pid, signal.SIGTERM)
            stopped.append(pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError, StopIteration, ValueError, OSError):
            continue
    return stopped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Migrate AI-Agent-Orchestrator control checkout to exact origin/main")
    parser.add_argument("--expected-main-head", required=True)
    args = parser.parse_args(argv)

    if not SHA_RE.fullmatch(args.expected_main_head):
        print("STATUS=FAIL")
        print("ERROR=EXPECTED_MAIN_HEAD_INVALID")
        return 2

    root = Path(__file__).resolve().parents[1]
    if root.is_symlink() or not (root / ".git").is_dir():
        print("STATUS=FAIL")
        print("ERROR=REPO_BOUNDARY_INVALID")
        return 2

    branch = _text(root, "branch", "--show-current")
    if branch not in ALLOWED_SOURCE_BRANCHES:
        print("STATUS=FAIL")
        print("ERROR=SOURCE_BRANCH_NOT_ALLOWED")
        return 2
    if _text(root, "status", "--porcelain", "--untracked-files=no"):
        print("STATUS=FAIL")
        print("ERROR=TRACKED_WORKTREE_DIRTY")
        return 2

    before = _text(root, "rev-parse", "HEAD")
    fetched = _git(root, "fetch", "origin", "main:refs/remotes/origin/main")
    if fetched.returncode != 0:
        print("STATUS=FAIL")
        print("ERROR=MAIN_FETCH_FAILED")
        return 2
    remote = _text(root, "rev-parse", "FETCH_HEAD")
    if remote != args.expected_main_head:
        print("STATUS=FAIL")
        print("ERROR=MAIN_HEAD_MISMATCH")
        return 2

    ancestry = _git(root, "merge-base", "--is-ancestor", before, remote)
    if ancestry.returncode != 0:
        print("STATUS=FAIL")
        print("ERROR=CURRENT_HEAD_NOT_IN_MAIN")
        return 2

    checkout = _git(root, "checkout", "-B", "main", remote)
    if checkout.returncode != 0:
        print("STATUS=FAIL")
        print("ERROR=MAIN_CHECKOUT_FAILED")
        return 2
    # project_sync fetches the current allowed branch explicitly from origin,
    # so local upstream metadata is not a correctness or recovery requirement.

    after = _text(root, "rev-parse", "HEAD")
    if after != remote or _text(root, "branch", "--show-current") != "main":
        print("STATUS=FAIL")
        print("ERROR=MAIN_POSTCHECK_FAILED")
        return 2

    evidence = {
        "status": "PASS",
        "before_branch": branch,
        "before_head": before,
        "after_branch": "main",
        "after_head": after,
        "expected_main_head": args.expected_main_head,
        "finished_unix": time.time(),
        "tunnel_restart_requested": False,
        "tunnel_pids_signalled": [],
    }
    evidence_path = root / ".runtime" / "control-main-migration.json"
    _write_private(evidence_path, evidence)

    stopped = _request_tunnel_restart()
    evidence["tunnel_restart_requested"] = True
    evidence["tunnel_pids_signalled"] = stopped
    _write_private(evidence_path, evidence)

    print("STATUS=PASS")
    print("BRANCH=main")
    print("HEAD=" + after)
    print("TUNNEL_RESTART_REQUESTED=yes")
    print("EVIDENCE=.runtime/control-main-migration.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
