"""Operator-local native CLI integration, labelled host simulation, not live proof."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from orchestrator.__main__ import main
from orchestrator.engine import Engine, ExecutionError


class NativeCLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "README.md").write_text("# Real temporary input for CLI boundary tests\n")
        self.state = self.root / "state"

    def action(self, action, payload):
        p = self.root / "input.json"
        p.write_text(json.dumps(payload))
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main(["--project", str(self.project), "--state-dir", str(self.state), "native", action, "--input", str(p)])
        return code, json.loads(stream.getvalue())

    def test_native_create_then_fresh_cli_read_has_same_graph_without_provider(self):
        code, mission = self.action("create", {"goal": "Add bounded feature", "policy": {"writable_paths": ["src/", "tests/"]}})
        self.assertEqual(code, 0, mission)
        self.assertEqual(mission["mode"], "codex_native")
        code, ready = self.action("ready", {"mission_id": mission["id"]})
        self.assertEqual(code, 0, ready)
        engine = Engine(self.project, state_dir=self.state)
        self.addCleanup(engine.close)
        self.assertEqual(engine.store.mission(mission["id"])["mode"], "codex_native")
        self.assertEqual(len(engine.store.tasks(mission["id"])), 11)
        self.assertEqual(engine.watchdog.report(mission["id"])["resources"]["model_calls"]["accounted"], 0)
        with self.assertRaisesRegex(ExecutionError, "session-driven"):
            engine.run(mission["id"])
        snapshot = engine.snapshot()
        self.assertIn("native_control", snapshot)
        self.assertFalse(snapshot["runtime"]["native_integration"]["python_launches_codex"])
        self.assertEqual(snapshot["runtime"]["native_integration"]["subscription_allowance"], "UNKNOWN")

    def test_native_action_bad_identity_reports_redacted_error_and_no_work(self):
        code, result = self.action("claim", {"mission_id": "unknown", "task_id": "unknown"})
        self.assertEqual(code, 2)
        self.assertIn("error", result)
        engine = Engine(self.project, state_dir=self.state)
        self.addCleanup(engine.close)
        self.assertEqual(engine.store.query("SELECT * FROM missions"), [])

    def test_retry_review_is_fixed_cli_action_and_rejects_ineligible_task(self):
        code, mission = self.action('create', {'goal': 'CLI bounded final review retry fixture'})
        self.assertEqual(code, 0, mission)
        engine = Engine(self.project, state_dir=self.state)
        tasks = engine.store.tasks(mission['id'])
        final = next(t for t in tasks if t['key'] == 'dev_final_qa')
        engine.close()
        code, result = self.action('retry_review', {'mission_id': mission['id'], 'task_id': final['id'],
            'reason': 'SIMULATED local CLI decision', 'failed_call_id': 'independent-review'})
        self.assertEqual(code, 2, result)
        self.assertEqual(result['native_action'], 'retry_review')
        self.assertIn('terminal failed', result['error'])

    def test_native_oversized_json_is_rejected_before_dispatch(self):
        p = self.root / "input.json"
        p.write_text(" " * 262145)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["--project", str(self.project), "--state-dir", str(self.state), "native", "create", "--input", str(p)])
        self.assertEqual(result, 2)
        self.assertIn("256 KiB", json.loads(output.getvalue())["error"])

    def test_malformed_native_json_uses_redacted_error_without_traceback(self):
        p = self.root / "input.json"
        p.write_text('{"password": "not-valid-json')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["--project", str(self.project), "--state-dir", str(self.state), "native", "create", "--input", str(p)])
        self.assertEqual(result, 2)
        self.assertNotIn("not-valid-json", output.getvalue())
        self.assertIn("error", json.loads(output.getvalue()))
