"""Command-line control for persisted missions."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import tempfile


def emit(value):
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Persistent capability-aware agent orchestrator")
    parser.add_argument("--project", default=".", help="Trusted repository/project root")
    parser.add_argument("--state-dir", help="Persistent private state directory (default .runtime)")
    parser.add_argument("--workers", type=int, default=4)
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Serve the local dashboard")
    serve.add_argument("--port", type=int, default=8765)
    mission = sub.add_parser("mission", help="Plan an ordinary-language goal")
    mission.add_argument("goal")
    mission.add_argument("--plan-only", action="store_true")
    develop = sub.add_parser("develop", help="Model-backed code development with scoped tools")
    develop.add_argument("goal")
    develop.add_argument("--writable", action="append", help="Operator-authorized path or directory prefix; repeat per path")
    develop.add_argument("--max-repairs", type=int, default=2)
    develop.add_argument("--plan-only", action="store_true")
    resume = sub.add_parser("resume", aliases=["Продолжи проект"], help="Resume unfinished work")
    resume.add_argument("mission_id", nargs="?")
    resume.add_argument("--accept-git-change", action="store_true", help="Record explicit acceptance of Git drift")
    stop = sub.add_parser("stop", help="Persist a cooperative stop request")
    stop.add_argument("mission_id")
    budget = sub.add_parser("budget", help="Set explicit mission budgets without resetting consumption")
    budget.add_argument("mission_id")
    for resource in ('model_calls', 'input_tokens', 'output_tokens', 'total_tokens', 'wall_seconds'):
        budget.add_argument('--' + resource.replace('_', '-'), type=int)
        budget.add_argument('--reserve-' + resource.replace('_', '-'), type=int)
    from .native_cli import register
    register(sub)
    sub.add_parser("status")
    sub.add_parser("self-test", help="Execute a real lifecycle mission and restart/resume check in a temporary fixture")
    args = parser.parse_args(argv)
    if args.command == "self-test":
        emit(self_test())
        return 0
    from .engine import Engine
    engine = Engine(Path(args.project).resolve(), state_dir=Path(args.state_dir).resolve() if args.state_dir else None,
                    max_workers=args.workers)
    if args.command == "native":
        from .native_cli import execute
        return execute(engine, args.action, args.input, emit)
    if args.command == "serve":
        from .server import make_server
        server = make_server(engine, port=args.port)
        print(f"Dashboard: http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            for mission_id in list(server.app.workers):
                engine.stop(mission_id)
        finally:
            server.server_close()
        return 0
    if args.command == "status":
        emit(engine.snapshot())
        return 0
    if args.command == "budget":
        resources = ('model_calls', 'input_tokens', 'output_tokens', 'total_tokens', 'wall_seconds')
        budgets = {name: getattr(args, name) for name in resources if getattr(args, name) is not None}
        reserves = {name: getattr(args, 'reserve_' + name) for name in resources if getattr(args, 'reserve_' + name) is not None}
        if not budgets and not reserves:
            parser.error('budget requires at least one explicit resource or reserve')
        emit(engine.configure_mission_budget(args.mission_id, budgets, reserves))
        return 0
    if args.command == "mission":
        mission = engine.create_mission(args.goal)
        result = mission if args.plan_only else engine.run(mission["id"])
    elif args.command == "develop":
        policy = {'writable_paths': args.writable} if args.writable else None
        mission = engine.create_development_mission(args.goal, policy=policy, max_repairs=args.max_repairs)
        result = mission if args.plan_only else engine.run(mission['id'])
    elif args.command == "stop":
        engine.stop(args.mission_id)
        result = {"stop_requested": args.mission_id}
    else:
        mission_id = args.mission_id
        if not mission_id:
            missions = engine.snapshot()["missions"]
            pending = [m for m in missions if m.get("status") != "CLOSED"]
            if not pending:
                emit({"message": "No unfinished missions"})
                return 0
            mission_id = pending[-1]["id"]
        result = engine.run(mission_id, accept_git_change=args.accept_git_change)
    emit(result)
    return 0 if result.get("status") not in ("FAILED", "BLOCKED") else 2


def self_test():
    from .engine import Engine
    with tempfile.TemporaryDirectory(prefix="orchestrator-selftest-") as temporary:
        root = Path(temporary)
        project = root / "project"
        project.mkdir()
        (project / "README.md").write_text("# Fixture project\nA tiny project for independent lifecycle validation.\n")
        (project / "sample.py").write_text('def add(a, b):\n    return a + b\n')
        state_dir = root / "state"
        first = Engine(project, state_dir=state_dir)
        mission = first.create_mission("Analyze this repository and generate an evidence-backed audit report")
        first.run(mission["id"], max_steps=2)
        before = first.snapshot()
        finished = {t["id"]: t.get("attempt", t.get("attempts")) for t in before["tasks"] if t["status"] == "DONE"}
        second = Engine(project, state_dir=state_dir)
        result = second.run(mission["id"])
        after = second.snapshot()
        assert result["status"] == "CLOSED", result
        for task in after["tasks"]:
            if task["id"] in finished:
                assert task.get("attempt", task.get("attempts")) == finished[task["id"]], "DONE task reran"
        attempts = [(t["id"], t.get("attempt", t.get("attempts"))) for t in after["tasks"]]
        third = Engine(project, state_dir=state_dir)
        third.run(mission["id"])
        assert attempts == [(t["id"], t.get("attempt", t.get("attempts"))) for t in third.snapshot()["tasks"]]
        return {"result": "PASS", "mission_id": mission["id"], "status": result["status"],
                "tasks": len(after["tasks"]), "roles": sorted({t["role"] for t in after["tasks"]}),
                "evidence_records": len(after.get("evidence", [])), "resume": "PASS",
                "done_not_duplicated": True,
                "note": "Fixture removed after verification. Full subprocess crash/restart and security tests: unittest discover."}


if __name__ == "__main__":
    raise SystemExit(main())
