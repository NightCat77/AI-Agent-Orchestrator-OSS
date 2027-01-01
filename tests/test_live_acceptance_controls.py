"""Acceptance process controls; no model doubles are presented as live proof."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from orchestrator.engine import Engine
from scripts import development_acceptance
from scripts.development_acceptance import ContractTestProvider, GOAL, POLICY, build_fixture, completed_tasks_preserved, main, parallel_attempt_evidence, pause_reason, resume_timeout, scheduler_budget, run_acceptance


def task(role, status='READY', attempt=0, **extra):
    return dict(role=role, status=status, attempt=attempt, **extra)


class LiveAcceptanceControlsTests(unittest.TestCase):
    def test_independent_pairs_use_two_slots(self):
        self.assertEqual(scheduler_budget([task('ARCHITECT'), task('RESEARCH')]), 2)
        self.assertEqual(scheduler_budget([task('QA', 'REVIEW'), task('PRODUCT_ACCEPTANCE', 'REVIEW')]), 2)

    def test_other_work_never_crosses_a_checkpoint(self):
        self.assertEqual(scheduler_budget([task('CODE'), task('SECURITY')]), 1)
        self.assertEqual(scheduler_budget([task('QA'), task('PRODUCT_ACCEPTANCE'), task('ORCHESTRATOR')]), 1)
        self.assertEqual(scheduler_budget([task('ARCHITECT'), task('RESEARCH', superseded=True)]), 1)

    def test_clean_live_implementation_pauses_before_review(self):
        tasks = [task('CODE', 'DONE', 1), task('QA', 'REVIEW'), task('PRODUCT_ACCEPTANCE', 'REVIEW')]
        self.assertEqual(pause_reason(tasks, [], contract_test=False), 'code_completed_before_independent_review')
        self.assertIsNone(pause_reason(tasks, [], contract_test=True))

    def test_pause_requires_finished_code_and_unstarted_review(self):
        self.assertIsNone(pause_reason([task('CODE', 'RUNNING', 1), task('QA', 'REVIEW')], [], contract_test=False))
        self.assertIsNone(pause_reason([task('CODE', 'DONE', 1), task('QA', 'DONE', 1)], [], contract_test=False))
        self.assertIsNone(pause_reason([task('CODE', 'DONE', 1, superseded=True), task('QA', 'REVIEW')], [], contract_test=False))

    def test_real_repair_event_takes_priority_in_both_modes(self):
        events = [{'type': 'repair_scheduled'}]
        for contract_test in (False, True):
            self.assertEqual(pause_reason([], events, contract_test=contract_test), 'repair_scheduled')

    def test_resume_timeout_accepts_slow_cpu_budget_with_strict_bound(self):
        self.assertEqual(resume_timeout('180'), 180)
        self.assertEqual(resume_timeout(14400), 14400)
        for invalid in (0, -1, 14401, '1.5', 1.5, True, None, 'unlimited'):
            with self.subTest(invalid=invalid), self.assertRaises(argparse.ArgumentTypeError):
                resume_timeout(invalid)

    def test_invalid_budget_rejected_before_any_fixture_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'evidence'
            with self.assertRaises(argparse.ArgumentTypeError):
                run_acceptance(output, resume_timeout_seconds=14401)
            self.assertFalse(output.exists())

    def test_cli_forwards_explicit_resume_budget(self):
        with patch('sys.argv', ['development_acceptance.py', '--output', 'evidence', '--resume-timeout', '14400']), \
             patch('scripts.development_acceptance.run_acceptance', return_value={'status': 'LIVE_ACCEPTANCE_BLOCKED'}) as run, \
             patch('builtins.print'):
            self.assertEqual(main(), 2)
            run.assert_called_once_with(Path('evidence'), contract_test=False, resume_timeout_seconds=14400)

    def test_overlap_report_uses_persisted_intervals(self):
        snapshot = {'tasks': [{'id': 'a', 'role': 'ARCHITECT'}, {'id': 'r', 'role': 'RESEARCH'}],
                    'attempts': [{'id': 'one', 'task_id': 'a', 'started_at': '2026-10-04T12:00:00', 'ended_at': '2026-10-04T12:00:10'},
                                 {'id': 'two', 'task_id': 'r', 'started_at': '2026-10-04T12:00:01', 'ended_at': '2026-10-04T12:00:11'}]}
        self.assertTrue(parallel_attempt_evidence(snapshot)[0]['overlap'])
        snapshot['attempts'][1]['started_at'] = '2026-10-04T12:00:10'
        self.assertFalse(parallel_attempt_evidence(snapshot)[0]['overlap'])

    def test_mid_code_pause_repair_in_new_process_preserves_completed_execution(self):
        # Explicit CONTRACT TEST only: real fixture writes/tests and repair,
        # exercising the clean-code checkpoint path before reviewers reject it.
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            repository = build_fixture(output)
            engine = Engine(repository, output / 'state', agent_provider=ContractTestProvider())
            try:
                mission = engine.create_development_mission(GOAL, policy=POLICY)
                for _ in range(10):
                    engine.run(mission['id'], max_steps=scheduler_budget(engine.store.tasks(mission['id'])))
                    snapshot = engine.snapshot()
                    if pause_reason(snapshot['tasks'], snapshot['events'], contract_test=False):
                        break
                self.assertEqual(pause_reason(snapshot['tasks'], snapshot['events'], contract_test=False),
                                 'code_completed_before_independent_review')
                done = {item['id']: item for item in snapshot['tasks'] if item['status'] == 'DONE'}
                before_attempts = snapshot['attempts']
                code = next(item for item in done.values() if item['role'] == 'CODE')
                self.assertFalse(code['superseded'])
            finally:
                engine.close()
            worker = subprocess.run([sys.executable, str(Path(development_acceptance.__file__).resolve()),
                                     '--output', str(output), '--resume-mission', mission['id'], '--contract-test'],
                                    capture_output=True, text=True, timeout=180)
            self.assertEqual(worker.returncode, 0, worker.stderr)
            self.assertEqual(json.loads(worker.stdout)['status'], 'CLOSED')
            restarted = Engine(repository, output / 'state', agent_provider=ContractTestProvider())
            try:
                final = restarted.snapshot()
            finally:
                restarted.close()
            self.assertTrue(next(item for item in final['tasks'] if item['id'] == code['id'])['superseded'])
            self.assertTrue(completed_tasks_preserved(done, before_attempts, final))
            # Result tampering and any duplicate execution remain failures.
            tampered = copy.deepcopy(final)
            next(item for item in tampered['tasks'] if item['id'] == code['id'])['result'] = {'forged': True}
            self.assertFalse(completed_tasks_preserved(done, before_attempts, tampered))
            duplicate = copy.deepcopy(final)
            duplicate['attempts'].append(dict(next(item for item in before_attempts if item['task_id'] == code['id']), id='duplicate'))
            self.assertFalse(completed_tasks_preserved(done, before_attempts, duplicate))
            undocumented = copy.deepcopy(final)
            undocumented['events'] = [item for item in undocumented['events'] if item['type'] != 'repair_scheduled']
            self.assertFalse(completed_tasks_preserved(done, before_attempts, undocumented))
