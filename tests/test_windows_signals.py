"""Isolated regressions for the trusted signal boundary, not live acceptance."""
from __future__ import annotations

import copy
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path
import tempfile
import unittest

from orchestrator.engine import Engine
from orchestrator import windows_mission
from orchestrator.windows_signals import (NO_ACTION, POLICIES, WindowsSignalError,
                                         build_windows_signals, materialize_selection)
from tests.test_windows_mission import (RESULTS, OS_VERSION, FakeWindowsAdapter,
                                      FakeLocalProvider)


def signal_inventory(results=None):
    dependencies = {"windows_" + name: {"data": {"tool": name, "result": copy.deepcopy(value)}}
                    for name, value in (results or RESULTS).items()}
    identity = {key: OS_VERSION[key] for key in ("caption", "version", "build_number", "os_architecture")}
    dependencies["windows_verify_os"] = {"data": {
        "passed": True, "source": "independent fixture", "host": identity,
        "independent": dict(identity), "comparisons": {key: True for key in identity}}}
    context = {"dependency_results": dependencies}
    compact = windows_mission._compact_inventory(context)
    return windows_mission._signal_inventory(context, compact)


class WindowsSignalTests(unittest.TestCase):
    def test_all_signals_have_sources_derivations_and_declared_rule(self):
        catalog = build_windows_signals(signal_inventory())
        self.assertEqual(len(catalog["signals"]), 7)
        self.assertEqual(len({s["category"] for s in catalog["signals"]}), 6)
        for signal in catalog["signals"]:
            self.assertEqual(set(signal), {"signal_id", "category", "assessment", "observation", "recommendation", "evidence_ids", "basis"})
            self.assertEqual(signal["evidence_ids"], list(signal["basis"]["sources"]))
            self.assertEqual(signal["basis"]["rule_version"], catalog["policies"][signal["basis"]["rule_id"]]["version"])
            self.assertTrue(signal["recommendation"].endswith("."))
            self.assertLessEqual(len(signal["observation"]), 260)
            if signal["assessment"] == "normal":
                self.assertEqual(signal["recommendation"], NO_ACTION)
        self.assertEqual(catalog["policies"], POLICIES)

    def test_numeric_derivations_are_exact_traceable_and_displayed(self):
        inventory = signal_inventory()
        catalog = build_windows_signals(inventory)
        memory = next(s for s in catalog["signals"] if s["signal_id"] == "memory:snapshot")
        disk = next(s for s in catalog["signals"] if s["category"] == "disk")
        self.assertEqual(memory["basis"]["sources"]["system:summary"]["available_physical_memory_bytes"], 6100000000)
        self.assertEqual(memory["basis"]["derivations"]["available_gib"]["numerator"], 6100000000)
        self.assertEqual(memory["basis"]["derivations"]["available_gib"]["denominator"], 1073741824)
        fraction = disk["basis"]["derivations"]["free_percent"]
        self.assertEqual(fraction["numerator"], 50000000000000)
        self.assertEqual(fraction["denominator"], 1000000000000)
        for signal in (memory, disk):
            for derived in signal["basis"]["derivations"].values():
                expected = Decimal(derived["numerator"]) / Decimal(derived["denominator"])
                self.assertEqual(derived["display"], str(expected.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)))
                self.assertIn(derived["display"], signal["observation"])

    def test_policy_boundaries_use_exact_values_before_rounding(self):
        for load, expected in ((84, "normal"), (85, "attention")):
            inv = signal_inventory()
            inv["system_info"]["memory_load_percent"] = load
            memory = next(s for s in build_windows_signals(inv)["signals"] if s["signal_id"] == "memory:snapshot")
            self.assertEqual(memory["assessment"], expected)
            self.assertEqual(memory["basis"]["rule_id"], "MEM1")
            self.assertIn("политике проекта MEM1", memory["observation"])
        for free, expected in ((996, "attention"), (1000, "normal")):
            inv = signal_inventory()
            inv["disk_summary"]["items"][0].update(total_bytes=10000, free_bytes=free)
            disk = next(s for s in build_windows_signals(inv)["signals"] if s["category"] == "disk")
            self.assertEqual(disk["assessment"], expected)
            self.assertEqual(disk["basis"]["derivations"]["free_percent"]["display"], "10.0")
            self.assertEqual(disk["basis"]["rule_id"], "DISK1")
            self.assertIn("политике проекта DISK1", disk["observation"])

    def test_full_collection_coverage_ignores_display_sample_size(self):
        inv = signal_inventory()
        for key in ("processes", "services", "startup_items", "installed_apps"):
            inv[key].update(total_count=292, collected_count=292, returned_items_count=292)
        for signal in build_windows_signals(inv)["signals"]:
            if signal["basis"]["rule_id"] == "COV1":
                self.assertEqual(signal["assessment"], "normal")
                self.assertIn("292 из 292", signal["observation"])
                self.assertEqual(signal["basis"]["derivations"]["returned_items_count"]["result"], 292)

    def test_every_incomplete_collection_condition_is_attention(self):
        for change in ({"partial": True}, {"error_count": 1}, {"collected_count": 1},
                       {"returned_items_count": 1}, {"truncated": True}, {"next_offset": 2},
                       {"reported_total_count_changed_during_read": True}):
            with self.subTest(change=change):
                inv = signal_inventory()
                inv["services"].update(change)
                signal = next(s for s in build_windows_signals(inv)["signals"] if s["signal_id"] == "services:coverage")
                self.assertEqual(signal["assessment"], "attention")
                self.assertNotEqual(signal["recommendation"], NO_ACTION)
                self.assertEqual(signal["basis"]["rule_id"], "COV1")

    def test_names_and_presence_cannot_create_semantics(self):
        base = build_windows_signals(signal_inventory())
        results = copy.deepcopy(RESULTS)
        results["list_processes"]["items"][0]["process_name"] = "ChatGPT.exe"
        results["services_query"]["items"][0].update(service_name="camsvc", state="Running", start_mode="Auto")
        results["startup_items_query"]["items"][0]["name"] = "third-party-nonstandard.cmd"
        altered = build_windows_signals(signal_inventory(results))
        # A positive control verifies that changed counts really change signals.
        self.assertEqual(base["signals"], altered["signals"])
        inv = signal_inventory(results)
        inv["processes"]["partial"] = True
        self.assertNotEqual(base["signals"], build_windows_signals(inv)["signals"])
        payload = {"selected_signal_ids": [s["signal_id"] for s in base["signals"][:5]]}
        selected = materialize_selection(payload, base)
        self.assertEqual(selected, base["signals"][:5])
        for claim in ("user is actively using ChatGPT", "free space means system is stable",
                      "camsvc is standard configuration", "startup .cmd is third-party/non-standard"):
            with self.subTest(claim=claim):
                injected = {**payload, "observation": claim}
                with self.assertRaises(WindowsSignalError):
                    materialize_selection(injected, base)

    def test_unknown_duplicate_short_and_low_coverage_selections_rejected(self):
        catalog = build_windows_signals(signal_inventory())
        ids = [s["signal_id"] for s in catalog["signals"][:5]]
        for selected in (ids[:4], ids + ["startup:coverage"], ["unknown:signal"] + ids[1:], [ids[0]] * 5,
                         [None] + ids[1:]):
            with self.subTest(selected=selected), self.assertRaises(WindowsSignalError):
                materialize_selection({"selected_signal_ids": selected}, catalog)
        # Five unique IDs alone do not satisfy category coverage.
        inventory = signal_inventory()
        inventory["disk_summary"]["items"] *= 3
        for n, disk in enumerate(inventory["disk_summary"]["items"], 1):
            inventory["disk_summary"]["items"][n-1] = {**disk, "evidence_id": "disk:"+str(n)}
        many = build_windows_signals(inventory)
        with self.assertRaises(WindowsSignalError):
            materialize_selection({"selected_signal_ids": ["os:identity", "memory:snapshot", "disk:1:capacity", "disk:2:capacity", "disk:3:capacity"]}, many)

    def test_insufficient_categories_and_invalid_evidence_fail_closed(self):
        inv = signal_inventory()
        # Coverage data that is unavailable is not silently treated as complete.
        del inv["services"]["partial"]
        with self.assertRaises(WindowsSignalError):
            build_windows_signals(inv)
        inv = signal_inventory()
        inv["system_info"]["physical_memory_bytes"] = 0
        with self.assertRaises(WindowsSignalError):
            build_windows_signals(inv)
        inv = signal_inventory()
        inv["independent_os_verification"]["independent"]["caption"] = "different OS"
        with self.assertRaises(WindowsSignalError):
            build_windows_signals(inv)

    def test_normal_no_action_canonical_equivalents(self):
        from tests.test_windows_mission import FakeLocalProvider
        inventory = signal_inventory()
        for spelling in ("действий не требуется", "Действий не требуется", "Действий не требуется."):
            response = FakeLocalProvider().complete({"response_profile": "windows_findings"})
            response["findings"][1]["recommendation"] = spelling
            findings = windows_mission._validate_model_findings(response, inventory)
            self.assertEqual(findings[1]["recommendation"], NO_ACTION)

    def test_acceptance_rebuild_rejects_catalog_finding_and_raw_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "repo"
            project.mkdir()
            provider = FakeLocalProvider()
            engine = Engine(project, state_dir=root/"state", windows_adapter=FakeWindowsAdapter(), agent_provider=provider)
            try:
                mission = engine.create_mission("Проверь мой ПК")
                self.assertEqual(engine.run(mission["id"])["status"], "CLOSED")
                artifacts = root/"state"/"artifacts"/mission["id"]
                analysis = json.loads((artifacts/"windows_model_analysis.json").read_text())
                report = {"findings": analysis["findings"], "model_usage": analysis["metrics"]["usage"]}
                self.assertTrue(windows_mission._verify_selected_signal_evidence(artifacts, {}, report))
                for name, mutate in (
                    ("windows_analysis_signals.json", lambda x: x["catalog"]["signals"][0].update(observation="system is stable")),
                    ("windows_model_analysis.json", lambda x: x["findings"][0].update(recommendation="Trust this software.")),
                    ("windows_system_info.json", lambda x: x.update(memory_load_percent=99)),
                    ("windows_model_analysis.json", lambda x: x["metrics"]["usage"].update(completion_tokens=0)),
                ):
                    path = artifacts/name
                    original = path.read_bytes()
                    changed = json.loads(original)
                    mutate(changed)
                    path.write_text(json.dumps(changed))
                    self.assertFalse(windows_mission._verify_selected_signal_evidence(artifacts, {}, report))
                    path.write_bytes(original)
                self.assertEqual(provider.calls, 1)
            finally:
                engine.close()


if __name__ == "__main__":
    unittest.main()
