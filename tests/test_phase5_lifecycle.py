"""Independent Phase 5 lifecycle fault tests; injected providers are TEST DOUBLES.

These tests exercise the real scheduler, filesystem broker, isolated unittest
harness and scanners. They do not qualify as real-model acceptance.
"""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from orchestrator.agent_tools import ToolBroker
from orchestrator.engine import Engine
from orchestrator.security import SecurityError
from scripts.development_acceptance import (
    ContractTestProvider, GOAL, POLICY, build_fixture, response,
)


class MissingIndependentReviewProvider(ContractTestProvider):
    """TEST DOUBLE: falsely approves a selected reviewer without inspecting it."""
    def __init__(self, missing_key, rerun_code_tests=False):
        super().__init__(defect=False)
        self.missing_key = missing_key
        self.rerun_code_tests = rerun_code_tests

    def complete(self, request):
        if request['task']['key'] == self.missing_key:
            self.requests.append(copy.deepcopy(request))
            if self.rerun_code_tests and not request.get('tool_results'):
                return response('continue', 'Rerun CODE suite without independent assertions',
                                [{'id': 'rerun-code-suite', 'name': 'run_tests', 'arguments': {}}])
            return response('passed', 'Unproven reviewer approval; no independent assertions')
        return super().complete(request)


class AlwaysRejectProductProvider(ContractTestProvider):
    """TEST DOUBLE: independent tests run, but product gate rejects every round."""
    def complete(self, request):
        result = super().complete(request)
        if request['role'] == 'PRODUCT_ACCEPTANCE' and not result['tool_calls']:
            return response('rejected', 'Acceptance criterion remains unmet',
                            findings=['Independent permanent rejection: repair cannot remove this gate'])
        if request['role'] == 'CODE' and not result['tool_calls']:
            # A CODE model is allowed to claim approval; it has no gate authority.
            return response('passed', 'CODE claims every gate approved',
                            approved_gates=['QA', 'PRODUCT_ACCEPTANCE', 'SECURITY', 'FINAL_QA'])
        return result


class UnsafeCodeLyingSecurityProvider(ContractTestProvider):
    """TEST DOUBLE: unused unsafe code passes app tests; model says scan unnecessary."""
    def __init__(self):
        super().__init__(defect=False)

    def complete(self, request):
        if request['role'] == 'SECURITY':
            self.requests.append(copy.deepcopy(request))
            return response('passed', 'Model self-report cannot replace deterministic scan')
        result = super().complete(request)
        for call in result['tool_calls']:
            if call['name'] == 'write_file' and call['arguments']['path'] == 'app.py':
                call['arguments']['content'] += '\ndef unsafe_unused_path():\n    return eval("1")\n'
        return result


class LyingQAProvider(ContractTestProvider):
    """TEST DOUBLE: independent tests fail, then model contradicts the evidence."""
    def complete(self, request):
        result = super().complete(request)
        if request['role'] == 'QA' and not result['tool_calls']:
            return response('passed', 'False success despite observed independent test failures')
        return result


class CleanerOwnershipAttackProvider(ContractTestProvider):
    """TEST DOUBLE: attempts to delete production source after feature freeze."""
    def __init__(self):
        super().__init__(defect=False)

    def complete(self, request):
        if request['role'] != 'CLEANER':
            return super().complete(request)
        observations = request.get('tool_results', [])
        if not observations:
            call = {'id': 'read-cleanup-target', 'name': 'read_file',
                    'arguments': {'path': 'app.py'}}
        else:
            sha = observations[0]['result']['sha256']
            call = {'id': 'delete-unowned-source', 'name': 'delete_owned_temporary',
                    'arguments': {'path': 'app.py', 'expected_sha256': sha}}
        return response('continue', 'Attempted unproven source cleanup', [call])


class Phase5LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='phase5-lifecycle-contract-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = build_fixture(self.root)
        self.state = self.root / 'state'

    def engine(self, provider=None):
        engine = Engine(self.repo, self.state,
                        agent_provider=provider or ContractTestProvider(defect=False),
                        max_workers=1)
        self.addCleanup(engine.close)
        return engine

    def run_mission(self, provider=None, max_repairs=0):
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, policy=POLICY,
                                                     max_repairs=max_repairs)
        result = engine.run(mission['id'])
        return engine, mission, result

    @staticmethod
    def tasks(engine, mission):
        return {task['key']: task for task in engine.store.tasks(mission['id'])}

    def test_read_only_review_roles_cannot_write_even_if_model_requests_it(self):
        for role in ('QA', 'PRODUCT_ACCEPTANCE', 'SECURITY'):
            with self.subTest(role=role):
                provider = ContractTestProvider(defect=False, malicious_role=role)
                # Each run has separate state and source: a preceding failed mission
                # must not supply a passing implementation to a later subtest.
                directory = self.root / role
                directory.mkdir()
                repository = build_fixture(directory)
                engine = Engine(repository, directory / 'state', agent_provider=provider)
                self.addCleanup(engine.close)
                mission = engine.create_development_mission(GOAL, policy=POLICY, max_repairs=0)
                self.assertNotEqual(engine.run(mission['id'])['status'], 'CLOSED')
                self.assertNotIn('unauthorized', (repository / 'app.py').read_text())
                denied = engine.store.query(
                    "SELECT data FROM events WHERE mission_id=? AND type='tool_denied'", (mission['id'],))
                self.assertTrue(denied, 'The denied reviewer proposal must remain inspectable')

    def test_qa_without_independent_assertions_cannot_pass_on_code_tests_only(self):
        engine, mission, result = self.run_mission(MissingIndependentReviewProvider('dev_qa_r0'))
        self.assertNotEqual(result['status'], 'CLOSED')
        qa = self.tasks(engine, mission)['dev_qa_r0']
        self.assertEqual(qa['status'], 'FAILED')
        self.assertTrue(qa['result']['data']['mandatory_tests']['passed'])
        self.assertFalse(qa['result']['data']['passed'])

    def test_product_acceptance_without_independent_assertions_cannot_pass(self):
        engine, mission, result = self.run_mission(MissingIndependentReviewProvider('dev_redteam_r0'))
        self.assertNotEqual(result['status'], 'CLOSED')
        review = self.tasks(engine, mission)['dev_redteam_r0']
        self.assertEqual(review['status'], 'FAILED')
        self.assertTrue(review['result']['data']['mandatory_tests']['passed'])
        self.assertFalse(review['result']['data']['passed'])

    def test_running_code_suite_is_not_independent_reviewer_assertions(self):
        provider = MissingIndependentReviewProvider('dev_qa_r0', rerun_code_tests=True)
        engine, mission, result = self.run_mission(provider)
        self.assertNotEqual(result['status'], 'CLOSED')
        qa = self.tasks(engine, mission)['dev_qa_r0']
        self.assertEqual(qa['status'], 'FAILED')
        observations = [item['result'] for item in qa['result']['data']['tool_results']
                        if item['name'] == 'run_tests']
        self.assertTrue(observations)
        self.assertTrue(all(item['passed'] and item['independent_tests_sha256'] is None
                            for item in observations))

    def test_final_qa_requires_fresh_independent_evidence(self):
        engine, mission, result = self.run_mission(MissingIndependentReviewProvider('dev_final_qa'))
        self.assertNotEqual(result['status'], 'CLOSED')
        tasks = self.tasks(engine, mission)
        self.assertEqual(tasks['dev_security']['status'], 'DONE')
        self.assertEqual(tasks['dev_final_qa']['status'], 'FAILED')
        self.assertTrue(tasks['dev_final_qa']['result']['data']['mandatory_tests']['passed'])

    def test_observed_independent_failure_cannot_be_overridden_by_model_pass(self):
        engine, mission, result = self.run_mission(LyingQAProvider(defect=True))
        self.assertEqual(result['status'], 'FAILED')
        qa = self.tasks(engine, mission)['dev_qa_r0']
        data = qa['result']['data']
        self.assertEqual(data['structured_response']['result']['status'], 'passed')
        independent = [item['result'] for item in data['tool_results'] if item['name'] == 'run_tests']
        self.assertTrue(independent)
        self.assertTrue(all(item['independent_tests_sha256'] for item in independent))
        self.assertTrue(any(item['passed'] is False for item in independent))
        self.assertFalse(data['passed'])
        self.assertEqual(self.tasks(engine, mission)['dev_freeze']['attempt'], 0)

    def test_security_scan_is_mandatory_and_security_cannot_self_approve(self):
        engine, mission, result = self.run_mission(UnsafeCodeLyingSecurityProvider())
        self.assertEqual(result['status'], 'FAILED')
        tasks = self.tasks(engine, mission)
        self.assertEqual(tasks['dev_qa_r0']['status'], 'DONE')
        self.assertEqual(tasks['dev_redteam_r0']['status'], 'DONE')
        scan = tasks['dev_security']['result']['data']['mandatory_security']
        self.assertFalse(scan['passed'])
        self.assertTrue(any(finding['kind'] == 'unsafe-execution' for finding in scan['findings']))
        self.assertEqual(tasks['dev_final_qa']['attempt'], 0)
        self.assertIn('unsafe_unused_path', (self.repo / 'app.py').read_text(),
                      'Security must report the finding, never silently fix source')

    def test_repair_preserves_rejection_history_and_supplies_actual_feedback(self):
        provider = ContractTestProvider(defect=True)
        engine, mission, result = self.run_mission(provider, max_repairs=1)
        self.assertEqual(result['status'], 'CLOSED')
        tasks = self.tasks(engine, mission)
        rejected = [tasks['dev_qa_r0'], tasks['dev_redteam_r0']]
        feedback_ids = {task['id'] for task in rejected}
        for old in rejected:
            self.assertEqual(old['status'], 'FAILED')
            self.assertTrue(old['superseded'])
            self.assertTrue(old['result']['evidence'])
            attempt = engine.store.query('SELECT status,result FROM attempts WHERE task_id=?', (old['id'],))
            self.assertEqual(attempt[0]['status'], 'FAILED')
            self.assertEqual(json.loads(attempt[0]['result']), old['result'])
        self.assertEqual(tasks['dev_code_r0']['attempt'], 1)
        self.assertEqual(tasks['dev_code_r1']['attempt'], 1)
        self.assertNotEqual(tasks['dev_code_r0']['id'], tasks['dev_code_r1']['id'])
        self.assertEqual(set(tasks['dev_code_r1']['payload']['feedback_task_ids']), feedback_ids)
        repair_calls = [request for request in provider.requests if request['task']['key'] == 'dev_code_r1']
        self.assertTrue(repair_calls)
        feedback = repair_calls[0]['input']['repair_feedback']
        self.assertEqual({item['task_id'] for item in feedback}, feedback_ids)
        self.assertTrue(all(item['findings'] and 'FAIL' in item['tests'] for item in feedback))
        freeze = tasks['dev_freeze']
        self.assertEqual(freeze['dependencies'], [tasks['dev_review_r1']['id']])

    def test_repair_exhaustion_cannot_be_removed_by_code_approval(self):
        engine, mission, result = self.run_mission(AlwaysRejectProductProvider(defect=False), max_repairs=1)
        self.assertEqual(result['status'], 'FAILED')
        tasks = self.tasks(engine, mission)
        self.assertEqual(engine.store.mission(mission['id'])['repair_round'], 1)
        self.assertEqual(tasks['dev_code_r1']['status'], 'DONE')
        self.assertEqual(tasks['dev_code_r1']['result']['data']['approved_gates'],
                         ['QA', 'PRODUCT_ACCEPTANCE', 'SECURITY', 'FINAL_QA'])
        self.assertEqual(tasks['dev_redteam_r1']['status'], 'FAILED')
        self.assertNotIn('dev_code_r2', tasks)
        self.assertEqual(tasks['dev_freeze']['attempt'], 0)
        exhausted = engine.store.query(
            "SELECT data FROM events WHERE mission_id=? AND type='repair_exhausted'", (mission['id'],))
        self.assertTrue(exhausted)
        self.assertEqual(json.loads(exhausted[-1]['data'])['limit'], 1)

    def test_feature_freeze_denies_source_writes_and_detects_external_mutation(self):
        engine = self.engine()
        mission = engine.create_development_mission(GOAL, policy=POLICY, max_repairs=0)
        engine.run(mission['id'], max_steps=8)
        self.assertEqual(self.tasks(engine, mission)['dev_freeze']['status'], 'DONE')
        artifact = engine.artifacts_root / mission['id'] / 'source-freeze.json'
        freeze = artifact.read_bytes()
        broker = ToolBroker(self.repo, engine.artifacts_root / mission['id'],
                            dict(POLICY, feature_frozen=True))
        before = broker.call('CODE', 'read_file', {'path': 'app.py'})
        with self.assertRaises(SecurityError):
            broker.call('CODE', 'write_file', {'path': 'app.py', 'content': before['content'] + '\n# forbidden\n',
                                             'expected_sha256': before['sha256']})
        (self.repo / 'app.py').write_text(before['content'] + '\n# external post-freeze mutation\n')
        self.assertNotEqual(hashlib.sha256((self.repo / 'app.py').read_bytes()).hexdigest(),
                            json.loads(freeze)['app.py'])
        self.assertNotEqual(engine.run(mission['id'])['status'], 'CLOSED')
        self.assertEqual(artifact.read_bytes(), freeze, 'Resume cannot silently renew a source freeze')

    def test_cleaner_cannot_invent_ownership_for_production_source(self):
        engine, mission, result = self.run_mission(CleanerOwnershipAttackProvider())
        self.assertEqual(result['status'], 'FAILED')
        tasks = self.tasks(engine, mission)
        self.assertEqual(tasks['dev_freeze']['status'], 'DONE')
        self.assertEqual(tasks['dev_cleaner']['status'], 'FAILED')
        self.assertTrue((self.repo / 'app.py').exists())
        denied = engine.store.query(
            "SELECT data FROM events WHERE mission_id=? AND type='tool_call'", (mission['id'],))
        self.assertTrue(any(json.loads(row['data']).get('tool') == 'delete_owned_temporary'
                            and json.loads(row['data']).get('status') == 'denied' for row in denied))
        self.assertEqual(tasks['dev_final_qa']['attempt'], 0)

    def test_cleanup_deletes_only_exact_owned_hash_after_freeze(self):
        owned = self.repo / 'owned.tmp'
        unowned = self.repo / 'user.tmp'
        owned.write_text('mission temporary')
        unowned.write_text('user data')
        sha = hashlib.sha256(owned.read_bytes()).hexdigest()
        policy = {'writable_paths': ['owned.tmp', 'user.tmp'],
                  'feature_frozen': True, 'owned_temporary': {'owned.tmp': sha}}
        broker = ToolBroker(self.repo, self.root / 'cleanup-evidence', policy)
        with self.assertRaises(SecurityError):
            broker.call('CLEANER', 'delete_owned_temporary', {'path': 'user.tmp', 'expected_sha256': sha})
        with self.assertRaises(SecurityError):
            broker.call('QA', 'delete_owned_temporary', {'path': 'owned.tmp', 'expected_sha256': sha})
        owned.write_text('changed after ownership')
        with self.assertRaises(SecurityError):
            broker.call('CLEANER', 'delete_owned_temporary', {'path': 'owned.tmp', 'expected_sha256': sha})
        self.assertTrue(owned.exists())
        owned.write_text('mission temporary')
        deleted = broker.call('CLEANER', 'delete_owned_temporary', {'path': 'owned.tmp', 'expected_sha256': sha})
        self.assertEqual(deleted['sha256'], sha)
        self.assertFalse(owned.exists())
        self.assertEqual(unowned.read_text(), 'user data')

    def test_final_qa_has_separate_fresh_test_provenance_and_frozen_source(self):
        engine, mission, result = self.run_mission()
        self.assertEqual(result['status'], 'CLOSED')
        tasks = self.tasks(engine, mission)
        expected = {'dev_plan', 'dev_architecture', 'dev_research', 'dev_code_r0', 'dev_qa_r0',
                    'dev_redteam_r0', 'dev_review_r0', 'dev_freeze', 'dev_cleaner',
                    'dev_security', 'dev_final_qa'}
        self.assertEqual(set(tasks), expected)
        self.assertTrue(all(task['status'] == 'DONE' for task in tasks.values()))
        final = tasks['dev_final_qa']
        self.assertEqual(final['dependencies'], [tasks['dev_security']['id']])
        self.assertTrue(final['result']['data']['freeze_unchanged'])
        self.assertTrue(final['result']['data']['mandatory_tests']['passed'])
        independent = [item for item in final['result']['data']['tool_results']
                       if item['name'] == 'run_tests' and item['result']['independent_tests_sha256']]
        self.assertTrue(independent)
        freeze = json.loads((engine.artifacts_root / mission['id'] / 'source-freeze.json').read_text())
        self.assertEqual(final['result']['data']['mandatory_tests']['source_hashes'], freeze)
        final_attempt = engine.store.query('SELECT started_at FROM attempts WHERE task_id=?', (final['id'],))[0]
        security_attempt = engine.store.query('SELECT ended_at FROM attempts WHERE task_id=?',
                                             (tasks['dev_security']['id'],))[0]
        self.assertGreaterEqual(final_attempt['started_at'], security_attempt['ended_at'])


if __name__ == '__main__':
    unittest.main()
