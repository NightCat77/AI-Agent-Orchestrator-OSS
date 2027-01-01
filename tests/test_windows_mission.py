from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from orchestrator.engine import Engine
from orchestrator.planner import plan


SYSTEM = {
    "architecture": "x64",
    "logical_processors": 12,
    "page_size": 4096,
    "physical_memory_bytes": 17102303232,
    "available_physical_memory_bytes": 6100000000,
    "memory_load_percent": 64,
    "computer_name": "DESKTOP-TEST",
}
OS_VERSION = {
    "available": True,
    "source": "local_root_cimv2_Win32_OperatingSystem",
    "caption": "Microsoft Windows 11 Pro",
    "version": "10.0.26100",
    "build_number": "26100",
    "os_architecture": "64-bit",
}
DISKS = {
    "items": [{
        "root": "C:\\",
        "drive_type": "fixed",
        "filesystem": "NTFS",
        "total_bytes": 1000000000000,
        "free_bytes": 500000000000,
        "available_bytes": 500000000000,
        "volume_serial": 123,
        "accessible": True,
    }],
    "truncated": False,
    "next_offset": None,
}
PROCESSES = {
    "items": [
        {"pid": 1, "process_name": "one", "accessible": True},
        {"pid": 2, "process_name": "two", "accessible": True},
    ],
    "total_count": 2,
    "collected_count": 2,
    "truncated": False,
    "next_offset": None,
    "partial": False,
    "error_count": 0,
    "pages_fetched": 1,
    "reported_total_count_changed_during_read": False,
}
SERVICES = {
    "items": [
        {"service_name": "SvcA", "display_name": "Service A", "state": "Running", "start_mode": "Auto", "process_id": 10},
        {"service_name": "SvcB", "display_name": "Service B", "state": "Stopped", "start_mode": "Manual", "process_id": 0},
    ],
    "total_count": 2,
    "collected_count": 2,
    "truncated": False,
    "next_offset": None,
    "partial": False,
    "error_count": 0,
    "pages_fetched": 1,
    "reported_total_count_changed_during_read": False,
}
STARTUP = {
    "items": [{"name": "StartupA", "command": "app.exe", "source": "registry_run", "scope": "machine", "location": "Run", "registry_view": "64"}],
    "total_count": 1,
    "collected_count": 1,
    "truncated": False,
    "next_offset": None,
    "partial": False,
    "error_count": 0,
    "pages_fetched": 1,
    "reported_total_count_changed_during_read": False,
}
APPS = {
    "items": [
        {"name": "App A", "version": "1.0", "publisher": "Vendor A", "install_date": "20261001"},
        {"name": "App B", "version": "2.0", "publisher": "Vendor B", "install_date": "20261002"},
    ],
    "total_count": 2,
    "collected_count": 2,
    "truncated": False,
    "next_offset": None,
    "partial": False,
    "error_count": 0,
    "pages_fetched": 1,
    "reported_total_count_changed_during_read": False,
}

RESULTS = {
    "system_info": SYSTEM,
    "os_version": OS_VERSION,
    "disk_summary": DISKS,
    "list_processes": PROCESSES,
    "services_query": SERVICES,
    "startup_items_query": STARTUP,
    "installed_apps_query": APPS,
}


class FakeWindowsAdapter:
    def __init__(self, mismatch: bool = False):
        self.calls = []
        self.mismatch = mismatch

    def status(self):
        return {
            "id": "windows",
            "name": "Windows tool host",
            "status": "Configured (not probed)",
            "backend": "test-double",
            "capabilities": list(RESULTS),
            "limitations": ["read-only"],
        }

    def execute(self, operation, payload=None):
        if operation not in RESULTS:
            raise AssertionError("Unexpected Windows operation: " + str(operation))
        if payload not in (None, {}):
            raise AssertionError("Unexpected payload")
        self.calls.append(operation)
        return json.loads(json.dumps(RESULTS[operation]))

    def independent_os_version(self):
        value = {
            "caption": OS_VERSION["caption"],
            "version": OS_VERSION["version"],
            "build_number": OS_VERSION["build_number"],
            "os_architecture": OS_VERSION["os_architecture"],
        }
        if self.mismatch:
            value["build_number"] = "99999"
        return value


class FakeLocalProvider:
    def __init__(self):
        self.calls = 0
        self.metrics = {}
        self.last_envelope = None

    def status(self):
        return {
            "backend": "local-openai-compatible",
            "model": "local-test-model",
            "strong_model": "local-test-model",
            "available": True,
            "status": "Connected",
            "reason": None,
        }

    def complete(self, request):
        self.calls += 1
        if request.get("response_profile") != "windows_findings":
            raise AssertionError("Windows mission must request the windows_findings profile")
        self.metrics = {
            "model": "local-test-model",
            "finish_reason": "stop",
            "max_tokens": 4500,
            "reasoning_effort": "none",
            "temperature": 0,
            "usage": {"prompt_tokens": 1200, "completion_tokens": 420, "total_tokens": 1620},
            "timings": {},
        }
        if "signals" in request.get("input", {}):
            return {"selected_signal_ids": ["os:identity", "memory:snapshot", "disk:1:capacity", "processes:coverage", "services:coverage"]}
        return {
            "findings": [
                {
                    "category": "system",
                    "assessment": "attention",
                    "observation": "Загрузка памяти 64% заметна, но доступная память всё ещё остаётся значительной.",
                    "evidence_ids": ["system:summary"],
                    "recommendation": "Следить за ростом загрузки памяти при обычной рабочей нагрузке.",
                },
                {
                    "category": "disk",
                    "assessment": "normal",
                    "observation": "На системном диске свободна примерно половина объёма, критического дефицита места не видно.",
                    "evidence_ids": ["disk:1"],
                    "recommendation": "Действий не требуется; достаточно обычного контроля свободного места.",
                },
                {
                    "category": "processes",
                    "assessment": "suspicious",
                    "observation": "Snapshot содержит два процесса и не отмечает частичность списка процессов.",
                    "evidence_ids": ["processes:summary"],
                    "recommendation": "Использовать этот список как текущий снимок, а не как долговременную статистику.",
                },
                {
                    "category": "startup",
                    "assessment": "suspicious",
                    "observation": "В тестовом snapshot присутствует один элемент автозагрузки StartupA.",
                    "evidence_ids": ["startup:1"],
                    "recommendation": "Проверять необходимость автозапуска, если время входа в Windows ухудшится.",
                },
                {
                    "category": "applications",
                    "assessment": "normal",
                    "observation": "В snapshot явно присутствует приложение App A версии 1.0 от Vendor A.",
                    "evidence_ids": ["app:1"],
                    "recommendation": "Сохранять обновления приложения в рамках обычного обслуживания.",
                },
            ]
        }


class WindowsMissionTests(unittest.TestCase):
    def test_planner_auto_selects_windows_readonly_scenario(self):
        tasks = plan("Проверь мой ПК")
        self.assertEqual(getattr(tasks, "mode", None), "windows_readonly")
        self.assertEqual(
            {task["payload"].get("tool") for task in tasks if task["operation"] == "windows_tool"},
            set(RESULTS),
        )
        self.assertFalse(any(task["payload"].get("tool") == "host_shutdown" for task in tasks))

    def test_broader_windows_action_is_still_blocked(self):
        tasks = plan("Проверь мой ПК и перезагрузи Windows")
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["status"], "BLOCKED")
        self.assertEqual(tasks[0]["role"], "WINDOWS")

    def test_real_user_flow_closes_only_after_report_and_independent_verification(self):
        with tempfile.TemporaryDirectory(prefix="windows-mission-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir()
            (project / "README.md").write_text("# fixture\n")
            adapter = FakeWindowsAdapter()
            provider = FakeLocalProvider()
            engine = Engine(
                project,
                state_dir=root / "state",
                windows_adapter=adapter,
                agent_provider=provider,
            )
            try:
                mission = engine.create_mission("Проверь мой ПК")
                self.assertEqual(mission["mode"], "windows_readonly")
                result = engine.run(mission["id"])
                self.assertEqual(result["status"], "CLOSED")
                self.assertEqual(set(adapter.calls), set(RESULTS))
                self.assertEqual(len(adapter.calls), 7)
                self.assertEqual(provider.calls, 1)

                artifacts = root / "state" / "artifacts" / mission["id"]
                report = (artifacts / "windows_report.md").read_text()
                self.assertIn("DESKTOP-TEST", report)
                self.assertIn("26100", report)
                self.assertIn("В снимке занято 64% памяти", report)
                self.assertIn("## AI-анализ модели", report)
                self.assertIn("system:summary", report)
                self.assertIn("Read-only проверка завершена без изменения Windows.", report)
                self.assertTrue((artifacts / "windows_os_verification.json").is_file())
                self.assertTrue((artifacts / "windows_model_analysis.json").is_file())
                self.assertTrue((artifacts / "windows_model_request.json").is_file())
                acceptance = json.loads((artifacts / "windows_acceptance.json").read_text())
                self.assertTrue(acceptance["passed"])
                self.assertTrue(all(acceptance["criteria"].values()))
                for tool in RESULTS:
                    self.assertTrue((artifacts / ("windows_" + tool + ".json")).is_file())
            finally:
                engine.close()


    def test_model_failure_persists_raw_diagnostics(self):
        class FailingProvider(FakeLocalProvider):
            def complete(self, request):
                self.calls += 1
                self.metrics = {
                    "model": "local-test-model",
                    "finish_reason": "length",
                    "max_tokens": 1800,
                    "temperature": 0.1,
                    "usage": {"prompt_tokens": 3362, "completion_tokens": 1800, "total_tokens": 5162},
                    "timings": {},
                }
                self.last_envelope = {
                    "model": "local-test-model",
                    "choices": [{"finish_reason": "length", "message": {"content": "{\\\"findings\\\":["}}],
                    "usage": dict(self.metrics["usage"]),
                }
                raise RuntimeError("synthetic truncated findings response")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "repo"
            project.mkdir()
            adapter = FakeWindowsAdapter()
            provider = FailingProvider()
            engine = Engine(
                project,
                state_dir=root / "state",
                windows_adapter=adapter,
                agent_provider=provider,
            )
            try:
                mission = engine.create_mission("Проверь мой ПК")
                result = engine.run(mission["id"])
                self.assertEqual(result["status"], "FAILED")
                artifacts = root / "state" / "artifacts" / mission["id"]
                request = json.loads((artifacts / "windows_model_request.json").read_text())
                analysis = json.loads((artifacts / "windows_model_analysis.json").read_text())
                self.assertEqual(request["response_profile"], "windows_findings")
                self.assertTrue(analysis["failed"])
                self.assertEqual(analysis["error_type"], "RuntimeError")
                self.assertEqual(provider.calls, 1)
                self.assertEqual(analysis["metrics"]["finish_reason"], "length")
                self.assertEqual(analysis["raw_envelope"]["choices"][0]["finish_reason"], "length")
            finally:
                engine.close()

    def test_grounding_rejection_never_retries_and_preserves_response(self):
        class InitiallyUngroundedProvider(FakeLocalProvider):
            def complete(self, request):
                response = super().complete(request)
                if self.calls == 1:
                    response["selected_signal_ids"][0] = "unknown:999"
                return response

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "repo"
            project.mkdir()
            provider = InitiallyUngroundedProvider()
            engine = Engine(project, state_dir=root / "state",
                            windows_adapter=FakeWindowsAdapter(), agent_provider=provider)
            try:
                mission = engine.create_mission("Проверь мой ПК")
                result = engine.run(mission["id"])
                self.assertEqual(result["status"], "FAILED")
                self.assertEqual(provider.calls, 1)
                artifacts = root / "state" / "artifacts" / mission["id"]
                request = json.loads((artifacts / "windows_model_request.json").read_text())
                analysis = json.loads((artifacts / "windows_model_analysis.json").read_text())
                self.assertEqual(request["model_attempt"], 1)
                self.assertNotIn("semantic_correction", request["input"])
                self.assertTrue(analysis["failed"])
                self.assertEqual(analysis["error_type"], "WindowsSignalError")
                self.assertEqual(analysis["response"]["selected_signal_ids"][0], "unknown:999")
            finally:
                engine.close()

    def test_large_inventory_is_bounded_without_losing_raw_counts(self):
        from orchestrator import windows_mission

        large_results = json.loads(json.dumps(RESULTS))
        large_results["list_processes"] = {
            **PROCESSES,
            "items": [
                {
                    "pid": index,
                    "process_name": "proc-" + str(index) + "-" + ("x" * 400),
                    "accessible": True,
                }
                for index in range(300)
            ],
            "total_count": 300,
            "collected_count": 300,
        }
        large_results["services_query"] = {
            **SERVICES,
            "items": [
                {
                    "service_name": "svc-" + str(index) + "-" + ("y" * 400),
                    "display_name": "Service " + str(index) + ("z" * 400),
                    "state": "Running",
                    "start_mode": "Auto",
                    "process_id": index,
                }
                for index in range(300)
            ],
            "total_count": 300,
            "collected_count": 300,
        }
        large_results["installed_apps_query"] = {
            **APPS,
            "items": [
                {
                    "name": "app-" + str(index) + "-" + ("a" * 400),
                    "version": "1.0",
                    "publisher": "publisher-" + ("b" * 400),
                    "install_date": "20261006",
                }
                for index in range(300)
            ],
            "total_count": 300,
            "collected_count": 300,
        }

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in large_results.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {
                "passed": True,
                "source": "fixture",
                "host": {},
                "independent": {},
                "comparisons": {},
            }
        }
        compact = windows_mission._compact_inventory({
            "dependency_results": dependency_results,
        })
        encoded = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
        self.assertLessEqual(len(encoded), windows_mission.REPORT_INPUT_BUDGET)
        self.assertEqual(compact["processes"]["total_count"], 300)
        self.assertEqual(compact["services"]["total_count"], 300)
        self.assertEqual(compact["installed_apps"]["total_count"], 300)
        self.assertTrue(
            any(
                row["omitted_from_model_input"] > 0
                for row in compact["report_input_sampling"].values()
            )
        )
        self.assertTrue(
            all(
                row["full_raw_evidence_retained"] is True
                for row in compact["report_input_sampling"].values()
            )
        )

    def test_empty_model_findings_are_a_hard_failure(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {
                "passed": True,
                "source": "fixture",
                "host": {},
                "independent": {},
                "comparisons": {},
            }
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        invalid = {"findings": []}
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(invalid, inventory)

    def test_findings_reject_truncated_recommendation(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][0]["recommendation"] = "Проверьте этот элемент в"
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(response, inventory)

    def test_findings_must_reference_real_snapshot_evidence(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][0]["evidence_ids"] = ["app:999"]
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(response, inventory)

    def test_findings_reject_snapshot_object_without_matching_evidence_id(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        inventory["services"]["running_or_automatic_sample"].append({
            "evidence_id": "service:6",
            "service_name": "BITS",
            "display_name": "Background Intelligent Transfer Service (BITS)",
            "state": "Running",
            "start_mode": "Auto",
            "process_id": 99,
        })
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][4] = {
            "category": "services",
            "assessment": "normal",
            "observation": "Служба BITS находится в состоянии Running с типом запуска Auto.",
            "evidence_ids": ["service:1"],
            "recommendation": "Действий не требуется; служба работает в ожидаемом состоянии.",
        }
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(response, inventory)

    def test_findings_accept_snapshot_object_with_matching_evidence_id(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        inventory["services"]["running_or_automatic_sample"].append({
            "evidence_id": "service:6",
            "service_name": "BITS",
            "display_name": "Background Intelligent Transfer Service (BITS)",
            "state": "Running",
            "start_mode": "Auto",
            "process_id": 99,
        })
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][4] = {
            "category": "services",
            "assessment": "normal",
            "observation": "Служба BITS находится в состоянии Running с типом запуска Auto.",
            "evidence_ids": ["service:6"],
            "recommendation": "Действий не требуется; служба работает в ожидаемом состоянии.",
        }
        findings = windows_mission._validate_model_findings(response, inventory)
        self.assertEqual(findings[4]["evidence_ids"], ["service:6"])

    def test_findings_reject_derived_numeric_value_without_matching_evidence(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][1]["observation"] = (
            "На системном диске свободно около 500 ГБ, поэтому критического дефицита места не видно."
        )
        response["findings"][1]["evidence_ids"] = ["system:summary"]
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(response, inventory)

    def test_findings_accept_derived_numeric_value_with_matching_evidence(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][1]["observation"] = (
            "На системном диске свободно около 500 ГБ, поэтому критического дефицита места не видно."
        )
        response["findings"][1]["evidence_ids"] = ["disk:1"]
        findings = windows_mission._validate_model_findings(response, inventory)
        self.assertEqual(findings[1]["evidence_ids"], ["disk:1"])

    def test_grounding_is_scoped_to_finding_category(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][0]["observation"] = (
            "Windows 11 Pro build 26100 uses 64-bit architecture with 12 logical processors and about 16 GB RAM."
        )
        response["findings"][0]["evidence_ids"] = ["os:version", "system:summary"]
        findings = windows_mission._validate_model_findings(response, inventory)
        self.assertEqual(findings[0]["category"], "system")

    def test_grounding_rejects_unsupported_numeric_claims(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][1]["observation"] = (
            "На диске C: якобы свободно 953 ГБ и 100% пространства, что не соответствует snapshot."
        )
        response["findings"][1]["evidence_ids"] = ["disk:1"]
        with self.assertRaises(windows_mission.WindowsMissionError):
            windows_mission._validate_model_findings(response, inventory)

    def test_grounding_accepts_supported_disk_percentage_and_size(self):
        from orchestrator import windows_mission

        dependency_results = {
            "windows_" + name: {"data": {"tool": name, "result": value}}
            for name, value in RESULTS.items()
        }
        dependency_results["windows_verify_os"] = {
            "data": {"passed": True, "source": "fixture", "host": {}, "independent": {}, "comparisons": {}}
        }
        inventory = windows_mission._compact_inventory({"dependency_results": dependency_results})
        response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
        response["findings"][1]["observation"] = (
            "На системном диске свободно около 500 ГБ, то есть примерно 50% общего объёма."
        )
        response["findings"][1]["evidence_ids"] = ["disk:1"]
        findings = windows_mission._validate_model_findings(response, inventory)
        self.assertEqual(findings[1]["evidence_ids"], ["disk:1"])

    def test_os_mismatch_prevents_done(self):
        with tempfile.TemporaryDirectory(prefix="windows-mission-mismatch-") as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir()
            (project / "README.md").write_text("# fixture\n")
            engine = Engine(
                project,
                state_dir=root / "state",
                windows_adapter=FakeWindowsAdapter(mismatch=True),
                agent_provider=FakeLocalProvider(),
            )
            try:
                mission = engine.create_mission("Проверь мой ПК")
                result = engine.run(mission["id"])
                self.assertNotEqual(result["status"], "CLOSED")
                tasks = {task["key"]: task for task in engine.store.tasks(mission["id"])}
                self.assertEqual(tasks["windows_verify_os"]["status"], "FAILED")
                self.assertNotEqual(tasks["windows_report"]["status"], "DONE")
            finally:
                engine.close()


if __name__ == "__main__":
    unittest.main()
