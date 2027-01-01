"""Prepare/export real session-driven acceptance. This script never spawns AI.

Actual native tools must be invoked by the current Codex session, after control
claims. It cannot emulate agent availability or satisfy the live gate itself.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orchestrator.engine import Engine, git_identity
from orchestrator.store import now

GOAL = ("Add a --compact option to the existing status CLI command. "
        "Default status output must remain backward-compatible pretty JSON. "
        "With --compact, emit the same JSON data as one compact JSON line. "
        "The command must remain read-only. Add independent tests for default and compact output.")
POLICY = {"writable_paths": ["orchestrator/__main__.py", "tests/test_status_compact.py"],
          "test_pattern": "test_status_compact.py"}
CAPABILITIES = {"model_overrides": True, "reasoning_effort_overrides": True,
    "models": {name: {"reasoning_efforts": ["low", "medium", "high"]}
               for name in ("gpt-6.1-sol", "gpt-6-luna")}}


def git(root, *arguments):
    proc = subprocess.run(["git", "-C", str(root), *arguments], capture_output=True, text=True, timeout=30)
    if proc.returncode:
        raise RuntimeError("Git acceptance operation failed: " + proc.stderr[:1000])
    return proc.stdout


def prepare(repo, output):
    identity = git_identity(repo)
    if identity["git_branch"] != "main" or git(repo, "status", "--porcelain", "--untracked-files=no").strip():
        raise ValueError("Prepare requires clean tracked candidate on main")
    if output.exists():
        raise ValueError("Acceptance directory already exists; resume it, never duplicate or overwrite")
    output.mkdir(parents=True)
    target = output / "repository"
    proc = subprocess.run(["git", "clone", "--no-hardlinks", "--branch", "main", "--", str(repo), str(target)],
                          capture_output=True, text=True, timeout=60)
    if proc.returncode:
        raise RuntimeError("Disposable local clone failed")
    if git(target, "rev-parse", "HEAD").strip() != identity["git_sha"]:
        raise ValueError("Disposable clone is not the candidate HEAD")
    if "--compact" in (target / "orchestrator/__main__.py").read_text():
        raise ValueError("Equivalent compact option exists; owner requires documented bounded substitution")
    engine = Engine(target, state_dir=output / "state")
    try:
        mission = engine.native.create(GOAL, policy=POLICY, coordinator={
            "identity": "ASTRA", "native_session_id": "/root", "model": "UNKNOWN",
            "reasoning_effort": "UNKNOWN", "selection_owner": "Codex UI",
            "host_capabilities": CAPABILITIES}, max_repairs=2)
        # The same real mission provides integrated lifecycle + budget acceptance:
        # finish PLAN, pause before a later dependency, replenish and reuse PLAN.
        engine.configure_mission_budget(mission["id"], {"model_calls": 1})
        record = {"prepared_at": now(), "candidate": identity, "mission_id": mission["id"],
            "goal": GOAL, "policy": POLICY, "repository": str(target), "state_dir": str(output / "state"),
            "host": "current supported Codex collaboration session", "coordinator": "/root",
            "effective_coordinator_model": "UNKNOWN", "phase5_status": "NOT CLOSED",
            "watchdog_design": "Integrated real native mission: one completed native PLAN, pre-ARCH pause, same-mission budget increase/resume, then full lifecycle"}
        (output / "acceptance-context.json").write_text(json.dumps(record, ensure_ascii=False, indent=2))
        (output / "initial-state.json").write_text(json.dumps(engine.snapshot(), ensure_ascii=False, indent=2))
        return record
    finally:
        engine.close()


def budget_proof(output, snapshot, mid):
    """Read-back of real control snapshots + durable events, never generated PASS."""
    paths = [output / name for name in ("budget-pause-state.json", "budget-resume-state.json")]
    if not all(p.is_file() for p in paths):
        return {"passed": False, "reason": "Actual pause/resume snapshots missing"}
    paused, resumed = [json.loads(p.read_text()) for p in paths]
    def mission(state):
        return next(m for m in state["missions"] if m["id"] == mid)
    def plan(state):
        return next(t for t in state["tasks"] if t["mission_id"] == mid and t["key"] == "dev_plan")
    original = plan(paused)
    later = plan(resumed)
    final = plan(snapshot)
    pauses = [e for e in snapshot["events"] if e["mission_id"] == mid and e["type"] == "limit_pause"]
    policies = sorted([e for e in snapshot["events"] if e["mission_id"] == mid and e["type"] == "limit_policy_configured"], key=lambda e:e["id"])
    wd = next(w for w in paused["watchdogs"] if w["mission_id"] == mid)
    rd = next(w for w in resumed["watchdogs"] if w["mission_id"] == mid)
    same = lambda t: t["id"] == original["id"] and t["attempt"] == original["attempt"] and t["result"] == original["result"] and t["status"] == "DONE"
    pdispatch = [d for d in paused["native_control"]["dispatches"] if d["mission_id"] == mid]
    rdispatch = [d for d in resumed["native_control"]["dispatches"] if d["mission_id"] == mid]
    launched = [d for d in pdispatch if d.get("native_agent_id") not in (None, "UNKNOWN")]
    refused = [d for d in pdispatch if d.get("status") == "PAUSED_LIMIT"]
    checks = {"same_mission": mission(paused)["id"] == mission(resumed)["id"] == mid,
        "paused_limit": mission(paused)["status"] == "PAUSED_LIMIT",
        "completed_real_native_task": original["status"] == "DONE" and len(launched) == 1 and launched[0]["task_key"] == "dev_plan",
        "one_call_before_pause": wd["resources"]["model_calls"]["accounted"] == 1 and wd["budgets"].get("model_calls") == 1,
        "no_later_dispatch_during_pause": pdispatch == rdispatch and len(launched) == 1 and bool(refused) and all(d.get("native_agent_id") is None and d.get("reservation_id") is None for d in refused),
        "consumption_not_reset": rd["resources"]["model_calls"]["accounted"] == 1,
        "done_result_reused": same(later) and same(final),
        "one_plan_attempt": len([a for a in snapshot["attempts"] if a["task_id"] == original["id"]]) == 1,
        "durable_pause_before_budget_increase": bool(pauses) and len(policies) >= 2 and policies[0]["data"]["budgets"].get("model_calls") == 1 and policies[-1]["data"]["budgets"].get("model_calls",0) > 1 and min(e["id"] for e in pauses) < policies[-1]["id"],
        "checkpoint_exists": any(c["mission_id"] == mid and "PAUSED_LIMIT" in c["reason"] for c in paused["checkpoints"]),
        "final_continuation": mission(snapshot)["status"] == "CLOSED"}
    return {"passed": all(checks.values()), "checks": checks, "mission_id": mid,
        "completed_task_id": original["id"], "attempt": original["attempt"],
        "native_agent_id": launched[0].get("native_agent_id") if launched else None,
        "subscription_allowance": "UNKNOWN", "evidence": [str(p) for p in paths]}


def export(output):
    context = json.loads((output / "acceptance-context.json").read_text())
    engine = Engine(Path(context["repository"]), state_dir=Path(context["state_dir"]))
    try:
        snapshot = engine.snapshot()
        mid = context["mission_id"]
        mission = engine.store.mission(mid)
        native = engine.native.snapshot(mid)
        diff = git(engine.project_root, "diff", "--binary")
        (output / "state-snapshot.json").write_text(json.dumps(snapshot, ensure_ascii=False, indent=2))
        (output / "native-evidence.json").write_text(json.dumps(native, ensure_ascii=False, indent=2))
        (output / "code-agent.diff").write_text(diff)
        (output / "watchdog-usage.json").write_text(json.dumps(engine.watchdog.report(mid), ensure_ascii=False, indent=2))
        tasks = [t for t in snapshot["tasks"] if t["mission_id"] == mid and not t.get("superseded")]
        dispatches = [d for d in native.get("dispatches", []) if d["mission_id"] == mid]
        roles = {d.get("role") for d in dispatches if d.get("native_agent_id") and d["native_agent_id"] != "UNKNOWN"}
        required = {"ARCHITECT", "RESEARCH", "CODE", "QA", "PRODUCT_ACCEPTANCE", "CLEANER", "SECURITY"}
        scoped = set(POLICY["writable_paths"])
        changed = set(git(engine.project_root, "diff", "--name-only").splitlines())
        # Newly created untracked tests are separately inspected; Git diff alone omits them.
        untracked = set(git(engine.project_root, "ls-files", "--others", "--exclude-standard").splitlines())
        actual = changed | untracked
        checks = {"mission_closed": mission["status"] == "CLOSED", "all_active_tasks_done": bool(tasks) and all(t["status"] == "DONE" for t in tasks),
            "real_native_handles_for_roles": required <= roles,
            "actual_source_diff": bool(diff) and "orchestrator/__main__.py" in actual,
            "target_scope": actual <= scoped,
            "independent_final_qa": any(d.get("task_key") == "dev_final_qa" for d in dispatches),
            "freeze": (engine.artifacts_root / mid / "source-freeze.json").is_file(),
            "cleaner": bool(mission["clean"])}
        watchdog = budget_proof(output, snapshot, mid)
        (output / "watchdog-acceptance.json").write_text(json.dumps(watchdog, ensure_ascii=False, indent=2))
        checks["real_internal_budget_pause_resume"] = watchdog["passed"]
        report = {"timestamp": now(), "mission_id": mid, "candidate_head": context["candidate"]["git_sha"],
            "status": "PASS" if all(checks.values()) else "NOT PASSED", "checks": checks,
            "actual_files": sorted(actual), "native_roles": sorted(roles),
            "native_evidence": str(output / "native-evidence.json"),
            "note": "Session-reported actual native handles/results; deterministic gates persisted. Manual independent read-back remains mandatory."}
        (output / "acceptance-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
        return report
    finally:
        engine.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "export"))
    parser.add_argument("--output", default=".runtime/phase5-codex-native-acceptance")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    output = (repo / args.output).resolve()
    if not output.is_relative_to(repo / ".runtime") or output == repo / ".runtime":
        raise ValueError("Acceptance evidence must be inside .runtime")
    result = prepare(repo, output) if args.action == "prepare" else export(output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") != "NOT PASSED" else 1

if __name__ == "__main__":
    raise SystemExit(main())
