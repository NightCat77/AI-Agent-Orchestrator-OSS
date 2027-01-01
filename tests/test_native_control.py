"""Engineering controls using SIMULATED native host receipts, never live proof.

The host handle strings are labelled fixtures. Filesystem writes, source guards,
Git evidence, isolated Python tests, and security scans are actual operations.
"""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from orchestrator.engine import Engine, ExecutionError
from orchestrator.native_control import UNKNOWN
from orchestrator.agent_runtime import MalformedModelOutput
from orchestrator.security import SecurityError
from orchestrator.store import dump
from orchestrator.watchdog import LimitPause


def response(status='completed', **result):
    return {'reasoning_summary': 'SIMULATED host response backed by actual broker observations',
            'proposed_actions': [], 'tool_calls': [],
            'result': dict(status=status, findings='Inspected actual src/value.py and scoped regression behavior.', **result),
            'evidence': [{'kind': 'simulated_native_host', 'live_acceptance': False}],
            'confidence': .8, 'blockers': ['Simulated host reports a bounded blocker'] if status == 'blocked' else []}


class NativeControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='native-engineering-fixture-')
        self.root = Path(self.temp.name)
        (self.root / 'src').mkdir()
        (self.root / 'src' / '__init__.py').write_text('')
        (self.root / 'src' / 'value.py').write_text('VALUE = 1\n')
        (self.root / 'tests').mkdir()
        (self.root / 'tests' / 'test_value.py').write_text(
            'import unittest\nfrom src.value import VALUE\n'
            'class ExistingRegression(unittest.TestCase):\n'
            ' def test_positive_value(self): self.assertGreater(VALUE, 0)\n')
        for args in (('init', '-q'), ('add', '.'),
                     ('-c', 'user.name=EngineeringFixture', '-c', 'user.email=fixture@invalid',
                      'commit', '-qm', 'SIMULATED native host test baseline')):
            subprocess.run(['git', *args], cwd=self.root, capture_output=True, check=True)
        self.engine = Engine(self.root, max_workers=4)
        self.control = self.engine.native
        self.mission = self.control.create('Change VALUE to two with compatible behavior',
            {'writable_paths': ['src/', 'tests/'], 'test_pattern': 'test_value.py'},
            coordinator={'session_id': 'SIMULATED-NATIVE-HOST', 'test_only': True, 'live': False})
        self.mid = self.mission['id']

    def tearDown(self):
        self.engine.close()
        self.temp.cleanup()

    def task(self, key):
        return next(t for t in self.engine.store.tasks(self.mid) if t['key'] == key)

    def claim(self, key, attach=True):
        self.control.ready(self.mid)
        task = self.task(key)
        dispatch = self.control.claim(self.mid, task['id'])
        if attach:
            self.control.attach(dispatch['dispatch_id'], 'SIMULATED-NATIVE-HOST:' + dispatch['dispatch_id'],
                                {'test_only': True, 'live': False})
        return dispatch['dispatch_id']

    def inspect(self, dispatch):
        return self.control.tool(dispatch, 'read_file', {'path': 'src/value.py'}, 'source-inspection')

    def plan(self, scope=None):
        dispatch = self.claim('dev_plan')
        self.inspect(dispatch)
        plan = [{'role': role, 'instruction': 'Inspect or implement the VALUE-to-two user goal',
                 'affected_files': scope or ['src/value.py']}
                for role in ('ARCHITECT', 'RESEARCH', 'CODE', 'QA', 'PRODUCT_ACCEPTANCE', 'SECURITY', 'CLEANER')]
        self.control.complete(dispatch, response(plan=plan))
        return dispatch

    def prerequisites(self, scope=None):
        self.plan(scope)
        for key in ('dev_architecture', 'dev_research'):
            dispatch = self.claim(key)
            self.inspect(dispatch)
            self.control.complete(dispatch, response())

    def code(self, value=2, key='dev_code_r0'):
        dispatch = self.claim(key)
        source = self.inspect(dispatch)
        self.control.tool(dispatch, 'write_file', {'path': 'src/value.py',
            'content': 'VALUE = ' + str(value) + '\n', 'expected_sha256': source['sha256']}, 'source-write')
        result = self.control.complete(dispatch, response())
        self.assertTrue(result['data']['passed'], result)
        return dispatch

    def review(self, key, *, expected=2, status='passed', failing=False):
        dispatch = self.claim(key)
        self.inspect(dispatch)
        source = ('import unittest\nfrom src.value import VALUE\n'
                  'class IndependentlyChosenCheck(unittest.TestCase):\n'
                  ' def test_goal_value(self): self.assertEqual(VALUE, ' + str(expected) + ')\n')
        tests = self.control.tool(dispatch, 'run_tests', {'test_source': source}, 'independent-review')
        self.assertEqual(tests['passed'], not failing, tests)
        result = self.control.complete(dispatch, response(status))
        return dispatch, result

    def accepted_round(self):
        self.prerequisites()
        self.code()
        self.review('dev_qa_r0')
        self.review('dev_redteam_r0')
        self.control.advance(self.mid)
        self.assertEqual(self.task('dev_freeze')['status'], 'DONE')

    def test_create_original_graph_no_model_or_api_call(self):
        self.assertEqual(self.mission['mode'], 'codex_native')
        tasks = self.engine.store.tasks(self.mid)
        self.assertEqual(len(tasks), 11)
        self.assertEqual([t['key'] for t in tasks if t['status'] == 'READY'], ['dev_plan'])
        self.assertEqual(self.control.snapshot()['native_dispatch_count'], 0)
        with patch.object(self.engine.agent_provider, 'status', side_effect=AssertionError('External provider forbidden')):
            other = self.control.create('Another actual durable graph without inference')
        self.assertEqual(other['mode'], 'codex_native')
        with self.assertRaises(ExecutionError):
            self.engine.run(self.mid)

    def test_budget_pauses_before_native_grant_and_same_attempt_resumes(self):
        self.engine.configure_mission_budget(self.mid, {'model_calls': 0})
        with self.assertRaises(LimitPause):
            self.claim('dev_plan')
        self.assertEqual(self.engine.store.mission(self.mid)['status'], 'PAUSED_LIMIT')
        paused = self.control.snapshot(self.mid)['dispatches'][0]
        self.assertEqual(paused['status'], 'PAUSED_LIMIT')
        self.assertIsNone(paused['reservation_id'])
        self.assertIsNone(paused['native_agent_id'])
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], 0)
        self.engine.configure_mission_budget(self.mid, {'model_calls': 4})
        self.control.resume(self.mid)
        dispatch = self.claim('dev_plan')
        self.assertEqual(dispatch, paused['dispatch_id'])
        self.assertEqual(self.task('dev_plan')['attempt'], 1)
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], 1)

    def test_unknown_token_bound_cannot_spend_configured_token_budget(self):
        self.engine.configure_mission_budget(self.mid, {'total_tokens': 1000000})
        with self.assertRaises(LimitPause) as failure:
            self.claim('dev_plan')
        self.assertIn('UNKNOWN', str(failure.exception))
        snapshot = self.control.snapshot(self.mid)
        self.assertEqual(snapshot['native_dispatch_count'], 0)
        self.assertEqual(snapshot['internal_call_reservations'], 0)

    def test_done_native_results_and_usage_survive_new_engine_resume(self):
        plan_dispatch = self.plan()
        original_task = copy.deepcopy(self.task('dev_plan'))
        original_receipt = self.control._dispatch(plan_dispatch)
        self.engine.close()
        self.engine = Engine(self.root)
        self.control = self.engine.native
        self.control.resume(self.mid)
        self.assertEqual(self.task('dev_plan')['result'], original_task['result'])
        self.assertEqual(self.task('dev_plan')['attempt'], original_task['attempt'])
        self.assertEqual(self.control._dispatch(plan_dispatch), original_receipt)
        self.assertNotIn('dev_plan', [t['task_key'] for t in self.control.ready(self.mid)])
        report = self.engine.watchdog.report(self.mid)
        self.assertEqual(report['resources']['model_calls']['accounted'], 1)
        for resource in ('input_tokens', 'output_tokens', 'total_tokens'):
            self.assertEqual(report['resources'][resource]['usage_status'], UNKNOWN)
            self.assertGreater(report['resources'][resource]['reserved_unknown'], 0)
            self.assertIsNone(report['resources'][resource]['remaining_known'])
        item = self.control.snapshot(self.mid)['dispatches'][0]
        self.assertEqual(item['model'], UNKNOWN)
        self.assertEqual(item['reasoning_effort'], UNKNOWN)
        self.assertEqual(item['usage'], UNKNOWN)
        self.assertEqual(item['host_liveness'], UNKNOWN)

    def test_uncertain_claim_never_relaunches_or_substitutes_host(self):
        dispatch = self.claim('dev_plan', attach=False)
        self.control.resume(self.mid)
        self.assertEqual(self.control._dispatch(dispatch)['status'], 'UNCERTAIN')
        self.assertEqual(self.control.ready(self.mid), [])
        with self.assertRaises(ExecutionError):
            self.control.claim(self.mid, self.task('dev_plan')['id'])
        with self.assertRaises(ExecutionError):
            self.control.complete(dispatch, response())
        self.control.attach(dispatch, 'SIMULATED-NATIVE-HOST:actual-original-handle')
        with self.assertRaises(ExecutionError):
            self.control.attach(dispatch, 'SIMULATED-NATIVE-HOST:replacement-worker')
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], 1)

    def test_dependencies_and_server_operations_cannot_be_native_claimed(self):
        with self.assertRaises(ExecutionError):
            self.control.claim(self.mid, self.task('dev_code_r0')['id'])
        with self.assertRaises(ExecutionError):
            self.control.claim(self.mid, self.task('dev_freeze')['id'])
        other = self.control.create('Separate scope graph')
        with self.assertRaises(KeyError):
            self.control.claim(other['id'], self.task('dev_plan')['id'])

    def test_source_drift_and_omitted_symlinks_block_without_guard_swallow(self):
        dispatch = self.claim('dev_plan')
        (self.root / 'src' / 'value.py').write_text('VALUE = 99\n')
        with self.assertRaises(SecurityError):
            self.inspect(dispatch)
        self.assertEqual(self.control.resume(self.mid)['status'], 'BLOCKED')
        self.control.resume(self.mid, accept_git_change=True)
        self.assertEqual(self.inspect(dispatch)['content'], 'VALUE = 99\n')
        (self.root / 'src' / 'link').symlink_to(self.root / 'tests', target_is_directory=True)
        with self.assertRaises(SecurityError):
            self.inspect(dispatch)
        self.assertEqual(self.control.resume(self.mid, accept_git_change=True)['status'], 'BLOCKED')

    def test_hardlinked_outside_source_cannot_enter_native_context(self):
        with tempfile.TemporaryDirectory(prefix='native-benign-external-fixture-') as directory:
            outside = Path(directory) / 'benign_marker.py'
            outside.write_text('BENIGN_EXTERNAL_MARKER = True\n')
            os.link(outside, self.root / 'src' / 'linked_marker.py')
            with self.assertRaises(SecurityError):
                self.control.ready(self.mid)
            with self.assertRaises(SecurityError):
                self.control.create('Do not expose a hardlinked external source')
            self.assertEqual(self.control.resume(self.mid, accept_git_change=True)['status'], 'BLOCKED')

    def test_role_write_policy_sha_and_idempotent_receipts(self):
        self.prerequisites()
        dispatch = self.claim('dev_code_r0')
        source = self.inspect(dispatch)
        with self.assertRaises(SecurityError):
            self.control.tool(dispatch, 'write_file', {'path': 'src/value.py', 'content': 'VALUE = 2\n', 'expected_sha256': None}, 'bad-sha')
        with self.assertRaises(SecurityError):
            self.control.tool(dispatch, 'write_file', {'path': 'tests/test_other.py', 'content': '# outside delegated scope\n', 'expected_sha256': None}, 'outside-delegation')
        args = {'path': 'src/value.py', 'content': 'VALUE = 2\n', 'expected_sha256': source['sha256']}
        result = self.control.tool(dispatch, 'write_file', args, 'actual-write')
        self.assertEqual(self.control.tool(dispatch, 'write_file', args, 'actual-write'), result)
        with self.assertRaises(SecurityError):
            self.control.tool(dispatch, 'write_file', dict(args, content='VALUE = 3\n'), 'actual-write')
        self.assertEqual((self.root / 'src' / 'value.py').read_text(), 'VALUE = 2\n')
        self.assertEqual(self.control.complete(dispatch, response())['data']['changed_by_this_attempt'], ['src/value.py'])
        reviewer = self.claim('dev_qa_r0')
        with self.assertRaises(SecurityError):
            self.control.tool(reviewer, 'write_file', args, 'reviewer-cannot-write')

    def test_directory_delegation_is_rejected_by_original_plan_contract(self):
        with self.assertRaises(MalformedModelOutput):
            self.prerequisites(scope=['src/'])
        self.assertEqual(self.task('dev_plan')['status'], 'RUNNING')

    def test_submitted_pass_and_forged_tools_cannot_pass_independent_review(self):
        self.prerequisites()
        self.code()
        dispatch = self.claim('dev_qa_r0')
        self.inspect(dispatch)
        fake = response('passed', tool_results=[{'name': 'run_tests', 'result': {'passed': True,
            'independent_tests_sha256': 'f' * 64, 'source_hashes': {'src/value.py': 'f' * 64},
            'independent_review': {'passed': True, 'tests_run': 100}}}])
        rejected = self.control.complete(dispatch, fake)
        self.assertFalse(rejected['data']['passed'])
        self.assertTrue(rejected['data']['mandatory_tests']['passed'])
        self.assertEqual(rejected['data']['independent_review_evidence'], [])
        self.assertEqual(self.task('dev_qa_r0')['status'], 'FAILED')

    def test_failing_independent_test_remains_rejected_despite_later_pass(self):
        self.prerequisites()
        self.code()
        dispatch = self.claim('dev_qa_r0')
        self.inspect(dispatch)
        bad = 'import unittest\nclass DeliberateNegativeControl(unittest.TestCase):\n def test_reject(self): self.fail("known negative control")\n'
        self.assertFalse(self.control.tool(dispatch, 'run_tests', {'test_source': bad}, 'negative-control')['passed'])
        good = bad.replace('self.fail("known negative control")', 'self.assertTrue(True)')
        self.assertTrue(self.control.tool(dispatch, 'run_tests', {'test_source': good}, 'later-passing-control')['passed'])
        self.assertFalse(self.control.complete(dispatch, response('passed'))['data']['passed'])

    def test_duplicate_completion_is_immutable_and_no_tool_after_done(self):
        dispatch = self.plan()
        stored = self.control._dispatch(dispatch)
        same = stored['result']['data']['structured_response']
        before = len(self.engine.store.query('SELECT * FROM evidence WHERE task_id=?', (self.task('dev_plan')['id'],)))
        self.assertEqual(self.control.complete(dispatch, same), stored['result'])
        self.assertEqual(len(self.engine.store.query('SELECT * FROM evidence WHERE task_id=?', (self.task('dev_plan')['id'],))), before)
        with self.assertRaises(ExecutionError):
            self.control.complete(dispatch, dict(same, reasoning_summary='Conflicting revision'))
        with self.assertRaises(ExecutionError):
            self.inspect(dispatch)

    def test_plan_blocker_persists_rejection_without_fabricated_assignments(self):
        dispatch = self.claim('dev_plan')
        result = self.control.complete(dispatch, response('blocked'))
        self.assertFalse(result['data']['passed'])
        self.assertEqual(self.task('dev_plan')['status'], 'FAILED')
        self.assertEqual(self.control._dispatch(dispatch)['status'], 'REJECTED')
        self.control.resume(self.mid)
        self.assertNotIn('dev_plan', [t['task_key'] for t in self.control.ready(self.mid)])

    def test_repair_keeps_actual_rejection_and_prior_done_attempt(self):
        self.prerequisites()
        original_code = self.code(value=3)
        rejected, _ = self.review('dev_qa_r0', expected=2, failing=True)
        self.review('dev_redteam_r0', expected=2, failing=True)
        self.control.advance(self.mid)
        self.assertEqual(self.engine.store.mission(self.mid)['repair_round'], 1)
        self.assertEqual(self.task('dev_code_r0')['status'], 'DONE')
        self.assertEqual(self.task('dev_qa_r0')['status'], 'FAILED')
        self.assertEqual(self.control._dispatch(original_code)['status'], 'COMPLETED')
        self.assertEqual(self.control._dispatch(rejected)['status'], 'REJECTED')
        dispatch = self.claim('dev_code_r1')
        route = self.control._dispatch(dispatch)['route']
        self.assertEqual(route['profile'], 'assurance')
        self.assertTrue(route['inputs']['failure_evidence'])
        feedback = self.control._dispatch(dispatch)['context']['context']['repair_feedback']
        self.assertTrue(feedback)
        self.assertIn('AssertionError: 3 != 2', feedback[0]['result']['failed_test_output'])
        self.assertTrue(feedback[0]['result']['failed_test_receipts'])
        source = self.inspect(dispatch)
        self.control.tool(dispatch, 'write_file', {'path': 'src/value.py', 'content': 'VALUE = 2\n', 'expected_sha256': source['sha256']})
        self.assertTrue(self.control.complete(dispatch, response())['data']['passed'])
        for key in ('dev_qa_r1', 'dev_redteam_r1'):
            review_dispatch, reviewed = self.review(key)
            self.assertTrue(reviewed['data']['passed'])
            self.assertTrue(self.control._dispatch(review_dispatch)['route']['inputs']['failure_evidence'])
        self.control.advance(self.mid)
        self.assertEqual(self.task('dev_freeze')['status'], 'DONE')
        cleaner = self.claim('dev_cleaner')
        self.control.complete(cleaner, response('passed'))
        security = self.claim('dev_security')
        self.inspect(security)
        self.control.complete(security, response('passed'))
        self.review('dev_final_qa')
        self.assertEqual(self.control.advance(self.mid)['status'], 'CLOSED')
        self.assertEqual((self.root / 'src' / 'value.py').read_text(), 'VALUE = 2\n')

    def failed_final_review(self):
        self.accepted_round()
        cleaner = self.claim('dev_cleaner')
        self.control.complete(cleaner, response('passed'))
        security = self.claim('dev_security')
        self.inspect(security)
        self.control.complete(security, response('passed'))
        dispatch, result = self.review('dev_final_qa', expected=99, failing=True)
        self.assertTrue(result['data']['mandatory_tests']['passed'])
        self.assertTrue(result['data']['lifecycle_verified'])
        self.assertEqual(self.control.advance(self.mid)['status'], 'FAILED')
        return dispatch

    def retry_final_review(self, **overrides):
        params = {'mission_id': self.mid, 'task_id': self.task('dev_final_qa')['id'],
                  'reason': 'SIMULATED fixture decision: independently recheck mistaken reviewer assertion',
                  'failed_call_id': 'independent-review'}
        params.update(overrides)
        return self.control.retry_review(**params)

    def test_final_review_retry_retains_failed_history_done_and_accounting(self):
        rejected_id = self.failed_final_review()
        original = self.control._dispatch(rejected_id)
        attempt = self.engine.store.query('SELECT * FROM attempts WHERE task_id=?', (self.task('dev_final_qa')['id'],))[0]
        receipts = self.engine.store.query('SELECT * FROM native_tool_receipts WHERE dispatch_id=?', (rejected_id,))
        upstream = [t for t in self.engine.store.tasks(self.mid) if t['status'] == 'DONE']
        calls = self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted']
        retry = self.retry_final_review()
        self.assertEqual((retry['status'], retry['attempt']), ('READY', 1))
        self.assertEqual(retry['result'], original['result'])
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], calls)
        self.assertTrue(all(p['status'] == 'OPEN' for p in self.engine.store.query('SELECT * FROM problems WHERE task_id=?', (retry['id'],))))
        self.engine.close()
        self.engine = Engine(self.root)
        self.control = self.engine.native
        self.control.resume(self.mid)
        grant = self.control.claim(self.mid, retry['id'])
        self.assertEqual(grant['attempt'], 2)
        self.assertNotEqual(grant['dispatch_id'], rejected_id)
        self.assertNotEqual(grant['reservation_id'], original['reservation_id'])
        with self.assertRaises(ExecutionError):
            self.inspect(rejected_id)
        self.assertEqual(self.control.complete(rejected_id, original['result']['data']['structured_response']), original['result'])
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], calls + 1)
        feedback = grant['context']['context']['review_retry_feedback']
        self.assertIn('2 != 99', feedback['failed_test_output'])
        self.assertFalse(feedback['reason_is_proof'])
        self.assertEqual(feedback['dispatch_id'], rejected_id)
        self.assertTrue(grant['route']['inputs']['failure_evidence'])
        self.assertEqual(grant['route']['profile'], 'assurance')
        decision = self.engine.store.query("SELECT data FROM decisions WHERE kind='native_review_retry'")[0]
        saved = json.loads(decision['data'])
        self.assertEqual(saved['source_hashes'], original['source_before'])
        self.assertEqual(saved['failed_call_id'], 'independent-review')
        self.assertTrue(saved['prior_attempt_sha256'])
        self.control.attach(grant['dispatch_id'], 'SIMULATED-NATIVE-HOST:' + grant['dispatch_id'], {'live': False, 'test_only': True})
        self.inspect(grant['dispatch_id'])
        good = 'import unittest\nfrom src.value import VALUE\nclass FreshIndependentCheck(unittest.TestCase):\n def test_value(self): self.assertEqual(VALUE, 2)\n'
        self.assertTrue(self.control.tool(grant['dispatch_id'], 'run_tests', {'test_source': good}, 'fresh-independent-review')['passed'])
        self.assertTrue(self.control.complete(grant['dispatch_id'], response('passed'))['data']['passed'])
        self.assertEqual(self.control.advance(self.mid)['status'], 'CLOSED')
        self.assertEqual(self.control._dispatch(rejected_id), original)
        self.assertEqual(self.engine.store.query('SELECT * FROM native_tool_receipts WHERE dispatch_id=?', (rejected_id,)), receipts)
        self.assertEqual(self.engine.store.query('SELECT * FROM attempts WHERE id=?', (attempt['id'],))[0], attempt)
        self.assertEqual([t for t in self.engine.store.tasks(self.mid) if t['id'] in {t['id'] for t in upstream}], upstream)
        problems = self.engine.store.query('SELECT * FROM problems WHERE task_id=?', (retry['id'],))
        self.assertTrue(problems)
        self.assertTrue(all(p['status'] == 'RESOLVED' for p in problems))
        self.assertEqual(self.control.complete(rejected_id, original['result']['data']['structured_response']), original['result'])
        with self.assertRaises(ExecutionError):
            self.control.complete(rejected_id, dict(response('passed'), reasoning_summary='Rewrite prior result'))
        with self.assertRaises(ExecutionError):
            self.retry_final_review()

    def test_final_review_retry_cannot_erase_new_failure_or_exceed_attempts(self):
        old = self.failed_final_review()
        previous = self.control._dispatch(old)
        self.control.resume(self.mid)
        self.assertEqual(self.task('dev_final_qa')['status'], 'FAILED')
        self.assertNotIn('dev_final_qa', [packet['task_key'] for packet in self.control.ready(self.mid)])
        with self.assertRaises(ExecutionError):
            self.control.claim(self.mid, self.task('dev_final_qa')['id'])
        self.retry_final_review()
        dispatch = self.claim('dev_final_qa')
        self.inspect(dispatch)
        bad = 'import unittest\nclass FreshNegativeControl(unittest.TestCase):\n def test_fail(self): self.fail("fresh failure remains rejection")\n'
        good = bad.replace('self.fail("fresh failure remains rejection")', 'self.assertTrue(True)')
        self.assertFalse(self.control.tool(dispatch, 'run_tests', {'test_source': bad}, 'fresh-failed')['passed'])
        self.assertTrue(self.control.tool(dispatch, 'run_tests', {'test_source': good}, 'fresh-passed')['passed'])
        self.assertFalse(self.control.complete(dispatch, response('passed'))['data']['passed'])
        self.assertEqual(self.task('dev_final_qa')['attempt'], 2)
        self.assertEqual(self.control._dispatch(old), previous)
        self.assertTrue(all(p['status'] == 'OPEN' for p in self.engine.store.query('SELECT * FROM problems WHERE task_id=?', (self.task('dev_final_qa')['id'],))))
        with self.assertRaisesRegex(ExecutionError, 'exhausted'):
            self.retry_final_review(failed_call_id='fresh-failed')

    def test_final_review_retry_rejects_wrong_task_stage_status_and_reason(self):
        self.failed_final_review()
        final = self.task('dev_final_qa')
        with self.assertRaises(ExecutionError):
            self.retry_final_review(task_id=self.task('dev_code_r0')['id'])
        for column, invalid, original in (('stage', 'QA', 'FINAL_QA'), ('status', 'DONE', 'FAILED'),
                                          ('role', 'CODE', 'QA'), ('superseded', 1, 0),
                                          ('operation', 'dev_review', 'agent_development')):
            with self.subTest(column=column):
                with self.engine.store.transaction() as db:
                    db.execute('UPDATE tasks SET ' + column + '=? WHERE id=?', (invalid, final['id']))
                with self.assertRaises(ExecutionError):
                    self.retry_final_review()
                with self.engine.store.transaction() as db:
                    db.execute('UPDATE tasks SET ' + column + '=? WHERE id=?', (original, final['id']))
        for reason in ('', ' ', 'x' * 2001, 'bad\x00reason'):
            with self.assertRaises(ValueError):
                self.retry_final_review(reason=reason)
        self.assertEqual(self.task('dev_final_qa')['status'], 'FAILED')
        self.assertFalse(self.engine.store.query("SELECT * FROM decisions WHERE kind='native_review_retry'"))

    def test_final_review_retry_requires_actual_failed_receipt_and_mandatory_pass(self):
        dispatch = self.failed_final_review()
        with self.assertRaises(ExecutionError):
            self.retry_final_review(failed_call_id='invented-failure')
        mandatory = self.engine.store.query("SELECT * FROM native_tool_receipts WHERE dispatch_id=? AND call_id='server:mandatory-tests'", (dispatch,))[0]
        for field, value in (('status', 'FAILED'), ('result', dump(dict(json.loads(mandatory['result']), passed=False)))):
            with self.subTest(field=field):
                with self.engine.store.transaction() as db:
                    db.execute('UPDATE native_tool_receipts SET ' + field + '=? WHERE id=?', (value, mandatory['id']))
                with self.assertRaises(ExecutionError):
                    self.retry_final_review()
                with self.engine.store.transaction() as db:
                    db.execute('UPDATE native_tool_receipts SET ' + field + '=? WHERE id=?', (mandatory[field], mandatory['id']))
        for status in ('COMPLETED', 'ATTACHED'):
            with self.subTest(dispatch_status=status):
                with self.engine.store.transaction() as db:
                    db.execute('UPDATE native_dispatches SET status=? WHERE dispatch_id=?', (status, dispatch))
                with self.assertRaises(ExecutionError):
                    self.retry_final_review()
        with self.engine.store.transaction() as db:
            db.execute("UPDATE native_dispatches SET status='REJECTED' WHERE dispatch_id=?", (dispatch,))
        upstream = self.task('dev_security')
        with self.engine.store.transaction() as db:
            db.execute("UPDATE tasks SET status='FAILED' WHERE id=?", (upstream['id'],))
        with self.assertRaises(ExecutionError):
            self.retry_final_review()
        self.assertEqual(self.task('dev_final_qa')['status'], 'FAILED')

    def test_final_review_retry_rejects_frozen_source_drift(self):
        self.failed_final_review()
        (self.root / 'src' / 'value.py').write_text('VALUE = 3\n')
        with self.assertRaises(SecurityError):
            self.retry_final_review()
        self.assertEqual(self.task('dev_final_qa')['status'], 'FAILED')
        self.assertFalse(self.engine.store.query("SELECT * FROM decisions WHERE kind='native_review_retry'"))

    def test_final_review_retry_rejects_changed_freeze_artifact(self):
        self.failed_final_review()
        (self.engine.artifacts_root / self.mid / 'source-freeze.json').write_text('{}')
        with self.assertRaises(SecurityError):
            self.retry_final_review()
        self.assertEqual(self.task('dev_final_qa')['status'], 'FAILED')

    def test_final_review_retry_requires_fresh_budget_before_host_launch(self):
        old = self.failed_final_review()
        previous = self.control._dispatch(old)
        calls = self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted']
        self.engine.configure_mission_budget(self.mid, {'model_calls': calls})
        self.retry_final_review()
        with self.assertRaises(LimitPause):
            self.claim('dev_final_qa')
        self.assertEqual(self.control._dispatch(old), previous)
        new = next(r for r in self.control.snapshot(self.mid)['dispatches'] if r['dispatch_id'] != old and r['task_key'] == 'dev_final_qa')
        self.assertEqual(new['status'], 'PAUSED_LIMIT')
        self.assertIsNone(new['reservation_id'])
        self.assertIsNone(new['native_agent_id'])
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], calls)

    def test_requested_route_requires_matching_actual_host_launch_metadata(self):
        capability = {'model_overrides': True, 'reasoning_effort_overrides': True,
            'models': {model: {'reasoning_efforts': ['medium', 'high']} for model in ('gpt-6.1-sol', 'gpt-6-luna')}}
        with self.engine.store.transaction() as db:
            db.execute('UPDATE native_coordinators SET metadata=? WHERE mission_id=?',
                       (dump({'host_capabilities': capability, 'test_only': True}), self.mid))
        dispatch = self.claim('dev_plan', attach=False)
        route = self.control._dispatch(dispatch)['route']
        self.assertEqual(route['requested_model'], 'gpt-6.1-sol')
        self.assertEqual(route['requested_reasoning_effort'], 'high')
        with self.assertRaises(ValueError):
            self.control.attach(dispatch, 'SIMULATED-NATIVE-HOST:route-mismatch',
                                {'requested_model': 'gpt-6-luna', 'requested_reasoning_effort': 'medium'})
        self.control.attach(dispatch, 'SIMULATED-NATIVE-HOST:matching-launch',
            {'requested_model': route['requested_model'], 'requested_reasoning_effort': route['requested_reasoning_effort']})
        snap = self.control.snapshot(self.mid)['dispatches'][0]
        self.assertEqual(snap['model'], UNKNOWN)
        self.assertEqual(snap['reasoning_effort'], UNKNOWN)

    def test_unknown_or_invalid_usage_never_commits_fake_zero_or_task_done(self):
        dispatch = self.claim('dev_plan')
        with self.assertRaises(ValueError):
            self.control.complete(dispatch, response('blocked'), {'usage': {'input_tokens': -1}})
        self.assertEqual(self.task('dev_plan')['status'], 'RUNNING')
        self.assertEqual(self.control.snapshot(self.mid)['dispatches'][0]['usage'], UNKNOWN)

    def test_none_usage_alias_cannot_bypass_total_validation_before_commit(self):
        dispatch = self.claim('dev_plan')
        cases = (
            {'input_tokens': None, 'prompt_tokens': 5, 'output_tokens': 3, 'total_tokens': 4},
            {'input_tokens': 5, 'output_tokens': None, 'completion_tokens': 3, 'total_tokens': 4},
            {'input_tokens': None, 'prompt_tokens': 5, 'output_tokens': None,
             'completion_tokens': 3, 'total_tokens': 4},
        )
        for usage in cases:
            with self.subTest(usage=usage):
                with self.assertRaises(ValueError):
                    self.control.complete(dispatch, response('blocked'), {'usage': usage})
                self.assertEqual(self.task('dev_plan')['status'], 'RUNNING')
                self.assertEqual(self.control._dispatch(dispatch)['status'], 'ATTACHED')
                self.assertIsNone(self.control._dispatch(dispatch)['completion_hash'])
                self.assertIsNone(self.task('dev_plan')['result'])
        # The same None alias shape with a valid total remains legitimate usage.
        self.control.complete(dispatch, response('blocked'), {'usage': {
            'input_tokens': None, 'prompt_tokens': 5, 'output_tokens': None,
            'completion_tokens': 3, 'total_tokens': 8}})
        report = self.engine.watchdog.report(self.mid)
        self.assertEqual(report['resources']['input_tokens']['consumed_reported'], 5)
        self.assertEqual(report['resources']['output_tokens']['consumed_reported'], 3)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 8)
        self.assertEqual(report['resources']['total_tokens']['usage_status'], 'KNOWN')

    def test_cutoff_after_done_reconciles_persisted_reported_usage_once(self):
        dispatch = self.claim('dev_plan')
        native_result = response('blocked')
        usage = {'input_tokens': 11, 'output_tokens': 7, 'total_tokens': 18}
        with patch.object(self.control, '_finalize_receipt', side_effect=KeyboardInterrupt('simulated post-DONE cutoff')):
            with self.assertRaises(KeyboardInterrupt):
                self.control.complete(dispatch, native_result, {'usage': usage})
        self.assertEqual(self.task('dev_plan')['status'], 'FAILED')
        self.control.resume(self.mid)
        report = self.engine.watchdog.report(self.mid)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 18)
        self.assertEqual(report['resources']['total_tokens']['usage_status'], 'KNOWN')
        self.assertEqual(report['resources']['model_calls']['accounted'], 1)

    def test_preparing_without_budget_grant_blocks_honest_resume(self):
        with patch.object(self.engine.watchdog, 'before', side_effect=KeyboardInterrupt('simulated pre-reservation cutoff')):
            with self.assertRaises(KeyboardInterrupt):
                self.claim('dev_plan')
        resumed = self.control.resume(self.mid)
        self.assertEqual(resumed['status'], 'BLOCKED')
        receipt = self.control.snapshot(self.mid)['dispatches'][0]
        self.assertEqual(receipt['status'], 'UNCERTAIN')
        self.assertIsNone(receipt['reservation_id'])
        self.assertIsNone(receipt['native_agent_id'])
        self.assertEqual(self.control.ready(self.mid), [])
        with self.assertRaises(ExecutionError):
            self.control.attach(receipt['dispatch_id'], 'SIMULATED-NATIVE-HOST:ungranted')

    def test_reservation_cutoff_relinks_existing_budget_without_double_charge(self):
        original = self.engine.watchdog.before
        def interrupt_after_reservation(*args, **kwargs):
            original(*args, **kwargs)
            raise KeyboardInterrupt('simulated post-reservation cutoff')
        with patch.object(self.engine.watchdog, 'before', side_effect=interrupt_after_reservation):
            with self.assertRaises(KeyboardInterrupt):
                self.claim('dev_plan')
        resumed = self.control.resume(self.mid)
        self.assertEqual(resumed['status'], 'RUNNING')
        receipt = self.control.snapshot(self.mid)['dispatches'][0]
        self.assertEqual(receipt['status'], 'UNCERTAIN')
        self.assertTrue(receipt['reservation_id'])
        self.control.attach(receipt['dispatch_id'], 'SIMULATED-NATIVE-HOST:original-claim')
        self.assertEqual(self.engine.watchdog.report(self.mid)['resources']['model_calls']['accounted'], 1)

    def test_real_broker_gates_freeze_cleanup_scan_and_final_qa_close_fixture(self):
        self.accepted_round()
        cleaner = self.claim('dev_cleaner')
        self.assertTrue(self.control.complete(cleaner, response('passed'))['data']['clean'])
        security = self.claim('dev_security')
        self.inspect(security)
        secured = self.control.complete(security, response('passed'))
        self.assertTrue(secured['data']['mandatory_security']['passed'], secured)
        self.review('dev_final_qa')
        final = self.control.advance(self.mid)
        self.assertEqual(final['status'], 'CLOSED')
        self.assertEqual(final['clean'], 1)
        self.assertEqual(self.task('dev_final_qa')['result']['data']['lifecycle_verified'], True)
        self.assertEqual(self.control.snapshot(self.mid)['native_dispatch_count'], 9)
        self.assertEqual(self.control.resume(self.mid)['status'], 'CLOSED')

    def test_accepted_source_and_freeze_artifact_cannot_be_mutated(self):
        self.accepted_round()
        cleaner = self.claim('dev_cleaner')
        path = self.engine.artifacts_root / self.mid / 'source-freeze.json'
        path.write_text('{}')
        with self.assertRaises(SecurityError):
            self.control.complete(cleaner, response('passed'))
        self.assertEqual(self.control.resume(self.mid, accept_git_change=True)['status'], 'BLOCKED')
        self.assertNotEqual(self.engine.store.mission(self.mid)['status'], 'CLOSED')

    def test_subprocess_cutoff_write_reconciles_without_reapplying(self):
        self.prerequisites()
        previous_plan = copy.deepcopy(self.task('dev_plan'))
        child = '''import json, os, sys
from pathlib import Path
from orchestrator.engine import Engine
root, mid, tid = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
engine = Engine(root)
control = engine.native
dispatch = control.claim(mid, tid)['dispatch_id']
control.attach(dispatch, 'SIMULATED-NATIVE-HOST:subprocess-safe-point', {'live': False, 'test_only': True})
source = control.tool(dispatch, 'read_file', {'path': 'src/value.py'}, 'source-inspection')
args = {'path': 'src/value.py', 'content': 'VALUE = 2\\n', 'expected_sha256': source['sha256']}
(root / '.runtime' / 'cutoff-proof.json').write_text(json.dumps({'dispatch_id': dispatch, 'arguments': args}))
capture = engine.journal.capture_sources
def interrupt_after_actual_write(mission_id, snapshot=None):
    if (root / 'src' / 'value.py').read_text() == 'VALUE = 2\\n':
        os._exit(73)
    return capture(mission_id, snapshot)
engine.journal.capture_sources = interrupt_after_actual_write
control.tool(dispatch, 'write_file', args, 'recover-write')
raise SystemExit('Safe-point interruption did not occur')
'''
        proc = subprocess.run([sys.executable, '-c', child, str(self.root), self.mid,
                               self.task('dev_code_r0')['id']],
                              cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 73, proc.stdout + proc.stderr)
        proof = json.loads((self.root / '.runtime' / 'cutoff-proof.json').read_text())
        dispatch, args = proof['dispatch_id'], proof['arguments']
        self.assertEqual((self.root / 'src' / 'value.py').read_text(), 'VALUE = 2\n')
        self.engine.close()
        self.engine = Engine(self.root)
        self.control = self.engine.native
        self.control.resume(self.mid)
        self.assertEqual(self.control._dispatch(dispatch)['status'], 'UNCERTAIN')
        self.assertEqual(self.task('dev_plan')['result'], previous_plan['result'])
        self.assertEqual(self.task('dev_plan')['attempt'], previous_plan['attempt'])
        result = self.control.tool(dispatch, 'write_file', args, 'recover-write')
        self.assertTrue(result['reconciled'])
        self.assertFalse(result['write_executed_now'])
        self.assertEqual(result['original_execution'], UNKNOWN)
        self.assertTrue(self.control.complete(dispatch, response())['data']['passed'])

    def test_code_self_report_without_broker_write_cannot_pass(self):
        self.prerequisites()
        dispatch = self.claim('dev_code_r0')
        self.inspect(dispatch)
        forged = response(changed_by_this_attempt=['src/value.py'],
                          tool_results=[{'name': 'write_file', 'result': {'path': 'src/value.py', 'sha256': 'f' * 64}}])
        result = self.control.complete(dispatch, forged)
        self.assertFalse(result['data']['passed'])
        self.assertEqual(result['data']['changed_by_this_attempt'], [])
        self.assertEqual((self.root / 'src' / 'value.py').read_text(), 'VALUE = 1\n')


if __name__ == '__main__':
    unittest.main()
