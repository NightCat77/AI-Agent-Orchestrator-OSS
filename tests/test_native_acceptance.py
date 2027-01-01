"""Acceptance-oracle negative controls using labelled snapshots, not live AI."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from scripts.codex_native_acceptance import budget_proof

class NativeAcceptanceOracleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name)
        self.mid = "labelled-synthetic-mission"
        plan = {"id":"plan", "mission_id":self.mid,"key":"dev_plan","attempt":1,"status":"DONE","result":{"summary":"Labelled completed plan"}}
        complete = {"mission_id":self.mid,"task_key":"dev_plan","status":"COMPLETED","native_agent_id":"SIMULATED_NATIVE_HANDLE","reservation_id":"reservation1"}
        refused = {"mission_id":self.mid,"task_key":"dev_architecture","status":"PAUSED_LIMIT","native_agent_id":None,"reservation_id":None}
        self.paused = {"missions":[{"id":self.mid,"status":"PAUSED_LIMIT"}],"tasks":[plan],
            "native_control":{"dispatches":[complete, refused]},
            "watchdogs":[{"mission_id":self.mid,"budgets":{"model_calls":1},"resources":{"model_calls":{"accounted":1}}}],
            "checkpoints":[{"mission_id":self.mid,"reason":"PAUSED_LIMIT: configured calls"}]}
        self.resumed = copy.deepcopy(self.paused)
        self.resumed["missions"][0]["status"] = "READY"
        self.resumed["watchdogs"][0]["budgets"]["model_calls"] = 20
        self.final = copy.deepcopy(self.resumed)
        self.final["missions"][0]["status"] = "CLOSED"
        self.final["attempts"] = [{"task_id":"plan","number":1}]
        self.final["events"] = [
            {"id":1,"mission_id":self.mid,"type":"limit_policy_configured","data":{"budgets":{"model_calls":1}}},
            {"id":2,"mission_id":self.mid,"type":"limit_pause","data":{}},
            {"id":3,"mission_id":self.mid,"type":"limit_policy_configured","data":{"budgets":{"model_calls":20}}}]

    def result(self):
        for name, value in [("budget-pause-state.json",self.paused),("budget-resume-state.json",self.resumed)]:
            (self.output/name).write_text(json.dumps(value))
        return budget_proof(self.output,self.final,self.mid)

    def test_labelled_positive_fixture_accepts_refusal_receipt_without_second_launch(self):
        self.assertTrue(self.result()["passed"])

    def test_absent_snapshots_cannot_satisfy_real_budget_gate(self):
        self.assertFalse(budget_proof(self.output,self.final,self.mid)["passed"])

    def test_later_native_launch_before_budget_increase_rejected(self):
        for state in (self.paused,self.resumed):
            state["native_control"]["dispatches"][1]["native_agent_id"] = "SIMULATED_UNAUTHORIZED_SECOND_HANDLE"
        self.assertFalse(self.result()["passed"])

    def test_refused_claim_with_charged_reservation_rejected(self):
        for state in (self.paused,self.resumed):
            state["native_control"]["dispatches"][1]["reservation_id"] = "reservation2"
        self.assertFalse(self.result()["passed"])

    def test_done_task_attempt_repeated_rejected(self):
        self.final["tasks"][0]["attempt"] = 2
        self.final["attempts"].append({"task_id":"plan","number":2})
        self.assertFalse(self.result()["passed"])

    def test_done_result_replaced_rejected(self):
        self.final["tasks"][0]["result"] = {"summary":"Different replacement"}
        self.assertFalse(self.result()["passed"])

    def test_accounting_reset_on_resume_rejected(self):
        self.resumed["watchdogs"][0]["resources"]["model_calls"]["accounted"] = 0
        self.assertFalse(self.result()["passed"])

    def test_missing_durable_pause_or_checkpoint_rejected(self):
        self.final["events"] = [e for e in self.final["events"] if e["type"] != "limit_pause"]
        self.paused["checkpoints"] = []
        self.assertFalse(self.result()["passed"])
