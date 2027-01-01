from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SERVER_PATH = Path(__file__).resolve().parents[1] / "server.py"
SPEC = importlib.util.spec_from_file_location("windows_mcp_server_under_test", SERVER_PATH)
assert SPEC is not None and SPEC.loader is not None
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class CallBoundaryTests(unittest.TestCase):
    def test_success_result_passes_through(self) -> None:
        expected = {"architecture": "x64"}
        with patch.object(server, "_invoke_once", return_value=expected):
            self.assertEqual(server._call("system_info"), expected)

    def test_expected_bridge_error_is_structured(self) -> None:
        with patch.object(
            server,
            "_invoke_once",
            side_effect=server.WindowsBridgeError("bridge failed safely"),
        ):
            self.assertEqual(
                server._call("system_info"),
                {
                    "status": "failed",
                    "operation": "system_info",
                    "error": "bridge failed safely",
                },
            )

    def test_unexpected_error_is_structured_and_sanitized(self) -> None:
        secret_message = r"C:\\Users\\owner\\private\\token.txt"
        with patch.object(server, "_invoke_once", side_effect=OSError(secret_message)):
            result = server._call("system_info")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["operation"], "system_info")
        self.assertEqual(
            result["error"],
            "Unexpected MCP transport failure (OSError)",
        )
        self.assertNotIn(secret_message, result["error"])

    def test_unexpected_paged_error_is_structured(self) -> None:
        with patch.object(server, "_paged", side_effect=RuntimeError("internal detail")):
            result = server._call("list_processes")
        self.assertEqual(
            result,
            {
                "status": "failed",
                "operation": "list_processes",
                "error": "Unexpected MCP transport failure (RuntimeError)",
            },
        )


class ProjectControlBoundaryTests(unittest.TestCase):
    def test_project_script_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            with self.assertRaises(server.WindowsBridgeError):
                server._resolve_project_script(root, "../outside.py")

    def test_project_script_rejects_untracked_extension_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            target = scripts / "danger.exe"
            target.write_bytes(b"MZ")
            with self.assertRaises(server.WindowsBridgeError):
                server._resolve_project_script(root, "scripts/danger.exe")

    def test_project_args_are_bounded(self) -> None:
        self.assertEqual(server._validate_project_args(["--flag", "value"]), ["--flag", "value"])
        with self.assertRaises(server.WindowsBridgeError):
            server._validate_project_args(["bad\narg"])
        with self.assertRaises(server.WindowsBridgeError):
            server._validate_project_args(["x"] * (server.MAX_JOB_ARGS + 1))

    def test_job_identifier_is_narrow(self) -> None:
        self.assertTrue(server.JOB_ID_RE.fullmatch("job_0123456789abcdef"))
        self.assertIsNone(server.JOB_ID_RE.fullmatch("../job_0123456789abcdef"))

    def test_project_sync_branches_are_explicitly_bounded(self) -> None:
        self.assertEqual(
            server.PROJECT_ALLOWED_BRANCHES,
            frozenset({"main", "feat/persistent-agent-orchestrator"}),
        )


if __name__ == "__main__":
    unittest.main()
