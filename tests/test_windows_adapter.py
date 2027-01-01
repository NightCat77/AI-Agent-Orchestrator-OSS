from __future__ import annotations

import base64
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orchestrator.adapters import (
    AdapterUnavailable,
    WINDOWS_BRIDGE_SHA256,
    WINDOWS_ENCODED_POWERSHELL,
    WINDOWS_HOST_SHA256,
    WindowsAdapter,
)


def _envelope(operation: str, request_id: str, result: dict) -> dict:
    return {
        "protocol": "AAO-WINDOWS-HOST/1",
        "session_id": "session",
        "request_id": request_id,
        "status": "succeeded",
        "started_at": "2026-10-06T00:00:00Z",
        "finished_at": "2026-10-06T00:00:01Z",
        "result": result,
        "diagnostics": [],
        "evidence": [{
            "identity_verified": True,
            "pipe_acl_user_only": True,
            "remote_clients_rejected": True,
        }],
        "side_effects": [],
        "execution_started": True,
        "host_version": "0.5.0",
        "operation_version": 1,
    }


class WindowsAdapterTests(unittest.TestCase):
    def test_system_info_uses_pinned_package_bridge_contract(self) -> None:
        expected = {
            "architecture": "x64",
            "logical_processors": 12,
            "page_size": 4096,
            "physical_memory_bytes": 17102303232,
            "available_physical_memory_bytes": 6000000000,
            "memory_load_percent": 64,
            "computer_name": "DESKTOP-TEST",
        }

        def fake_run(command, **kwargs):
            request = json.loads(kwargs["input"].decode("utf-8"))
            self.assertEqual(request["operation"], "system_info")
            self.assertEqual(request["arguments"], {})
            self.assertEqual(request["role"], "WINDOWS")
            self.assertEqual(request["grant_id"], "control")
            response = _envelope("system_info", request["request_id"], expected)
            return SimpleNamespace(returncode=0, stdout=json.dumps(response).encode(), stderr=b"")

        with patch("orchestrator.adapters.subprocess.run", side_effect=fake_run):
            actual = WindowsAdapter().execute("system_info")
        self.assertEqual(actual, expected)
        decoded_script = base64.b64decode(WINDOWS_ENCODED_POWERSHELL).decode("utf-16le")
        self.assertIn(WINDOWS_HOST_SHA256, decoded_script)
        self.assertIn(WINDOWS_BRIDGE_SHA256, decoded_script)
        self.assertIn("Invoke-CommandInDesktopPackage", decoded_script)
        self.assertIn("HOST_START_FAILED", decoded_script)

    def test_host_shutdown_and_arguments_are_not_exposed(self) -> None:
        adapter = WindowsAdapter()
        with self.assertRaises(AdapterUnavailable):
            adapter.execute("host_shutdown")
        with self.assertRaises(AdapterUnavailable):
            adapter.execute("system_info", {"command": "anything"})

    def test_bridge_failure_is_fail_closed(self) -> None:
        response = {
            "status": "rejected",
            "result": {"error_code": "AUTH_INVALID"},
        }
        completed = SimpleNamespace(
            returncode=2,
            stdout=json.dumps(response).encode(),
            stderr=b"",
        )
        with patch("orchestrator.adapters.subprocess.run", return_value=completed):
            with self.assertRaisesRegex(AdapterUnavailable, "AUTH_INVALID"):
                WindowsAdapter().execute("system_info")

    def test_paged_tool_fetches_until_not_truncated(self) -> None:
        adapter = WindowsAdapter()
        pages = [
            {
                "items": [{"pid": 1}, {"pid": 2}],
                "total_count": 3,
                "truncated": True,
                "next_offset": 2,
                "partial": False,
                "error_count": 0,
            },
            {
                "items": [{"pid": 3}],
                "total_count": 3,
                "truncated": False,
                "next_offset": None,
                "partial": True,
                "error_count": 1,
            },
        ]
        with patch.object(adapter, "_invoke_once", side_effect=pages) as invoke:
            result = adapter.execute("list_processes")
        self.assertEqual(result["items"], [{"pid": 1}, {"pid": 2}, {"pid": 3}])
        self.assertEqual(result["collected_count"], 3)
        self.assertEqual(result["pages_fetched"], 2)
        self.assertTrue(result["partial"])
        self.assertEqual(result["error_count"], 1)
        self.assertEqual(
            [call.args[1] for call in invoke.call_args_list],
            [{"offset": 0, "limit": 32}, {"offset": 2, "limit": 32}],
        )

    def test_independent_os_verification_uses_cim_json(self) -> None:
        value = {
            "caption": "Microsoft Windows 11 Pro",
            "version": "10.0.26100",
            "build_number": "26100",
            "os_architecture": "64-bit",
        }
        completed = SimpleNamespace(returncode=0, stdout=json.dumps(value).encode(), stderr=b"")
        with patch("orchestrator.adapters.subprocess.run", return_value=completed) as run:
            actual = WindowsAdapter().independent_os_version()
        self.assertEqual(actual, value)
        encoded = run.call_args.args[0][-1]
        self.assertIsInstance(encoded, str)
        self.assertGreater(len(encoded), 100)

    def test_status_never_claims_online_without_probe(self) -> None:
        with patch("orchestrator.adapters.shutil.which", return_value="/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"):
            status = WindowsAdapter().status()
        self.assertEqual(status["status"], "Configured (not probed)")
        self.assertEqual(len(status["capabilities"]), 7)
        self.assertNotIn("host_shutdown", status["capabilities"])


if __name__ == "__main__":
    unittest.main()
