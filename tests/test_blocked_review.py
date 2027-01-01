"""Targeted lifecycle semantics; injected persisted results are not live AI proof."""
import unittest
from concurrent.futures import Future
from orchestrator.engine import Engine, ExecutionError, GateRejected
from orchestrator.development import execute, recover_repairs
from orchestrator.store import dump
from scripts.development_acceptance import ContractTestProvider, GOAL, POLICY
from tests.helpers import RepositoryCase


class BlockedReviewTests(RepositoryCase):
    def setUp(self):
        super().setUp()
        self.engine = Engine(self.repo, self.state, agent_provider=ContractTestProvider())
        self.addCleanup(self.engine.close)
        self.mission = self.engine.create_development_mission(GOAL, policy=POLICY)
        with self.engine.store.transaction() as db:
            db.execute("UPDATE tasks SET status='DONE',result=? WHERE mission_id=? AND key IN ('dev_plan','dev_architecture','dev_research','dev_code_r0')",
                       (dump(self.result(True)), self.mission['id']))

    def result(self, passed):
        return {'summary': 'Actual review PASS' if passed else 'Actual review rejected',
                'data': {'passed': passed}, 'evidence': [{'kind': 'persisted-test-review'}]}

    def update(self, key, status, result=None, error=None):
        with self.engine.store.transaction() as db:
            db.execute('UPDATE tasks SET status=?,result=?,error=? WHERE mission_id=? AND key=?',
                       (status, dump(result) if result is not None else None, error, self.mission['id'], key))

    def task(self, key):
        return next(t for t in self.engine.store.tasks(self.mission['id']) if t['key'] == key)

    def events(self):
        return [dict(r) for r in self.engine.store.query('SELECT * FROM events WHERE mission_id=?', (self.mission['id'],))]

    def assert_no_repair_or_rejection(self):
        self.assertEqual(self.engine.store.mission(self.mission['id'])['repair_round'], 0)
        self.assertFalse(any(e['type'] in {'review_rejected','repair_scheduled','repair_exhausted'} for e in self.events()))
        self.assertFalse(any('GateRejected' in (t['error'] or '') for t in self.engine.store.tasks(self.mission['id'])))

    def code_failure(self):
        self.update('dev_code_r0', 'FAILED', error='SecurityError: Source changed: expected_sha256 mismatch')
        self.engine.run(self.mission['id'], max_steps=1)

    def test_code_failure_blocks_unexecuted_review_without_attempt(self):
        self.code_failure()
        for key in ['dev_qa_r0','dev_redteam_r0','dev_review_r0']:
            t=self.task(key)
            self.assertEqual((t['status'], t['attempt'], t['result']), ('BLOCKED',0,None))
        self.assertIn('expected_sha256 mismatch', self.task('dev_code_r0')['error'])
        self.assert_no_repair_or_rejection()

    def test_code_failure_never_creates_fake_repair_exhausted_on_resume(self):
        self.code_failure()
        recover_repairs(self.engine, self.mission['id'])
        self.engine.run(self.mission['id'], max_steps=1)
        self.assert_no_repair_or_rejection()
        self.assertEqual(self.task('dev_review_r0')['attempt'], 0)

    def genuine_reviews(self, rejecting=None):
        for key in ['dev_qa_r0','dev_redteam_r0']:
            passed = key != rejecting
            self.update(key, 'DONE' if passed else 'FAILED', self.result(passed), None if passed else 'GateRejected: real reviewer result')
        self.engine.run(self.mission['id'], max_steps=1)

    def assert_genuine_repair(self):
        review=self.task('dev_review_r0')
        self.assertEqual((review['status'],review['attempt']), ('FAILED',1))
        self.assertIsNotNone(review['result'])
        self.assertEqual(self.engine.store.mission(self.mission['id'])['repair_round'],1)
        self.assertEqual(sum(e['type']=='repair_scheduled' for e in self.events()),1)
        self.assertEqual(self.task('dev_code_r1')['attempt'],0)

    def test_genuine_qa_rejection_still_schedules_bounded_repair(self):
        self.genuine_reviews('dev_qa_r0')
        self.assert_genuine_repair()

    def test_genuine_redteam_rejection_still_schedules_bounded_repair(self):
        self.genuine_reviews('dev_redteam_r0')
        self.assert_genuine_repair()

    def test_genuine_both_pass_aggregates_normally(self):
        self.genuine_reviews()
        self.assertEqual((self.task('dev_review_r0')['status'],self.task('dev_review_r0')['attempt']),('DONE',1))
        self.assert_no_repair_or_rejection()

    def test_technical_reviewer_failure_null_blocks_and_defense_rejects(self):
        self.update('dev_qa_r0','FAILED',error='ProviderTimeout: reviewer did not return a result')
        self.update('dev_redteam_r0','DONE',self.result(True))
        self.engine.run(self.mission['id'], max_steps=1)
        review=self.task('dev_review_r0')
        self.assertEqual((review['status'],review['attempt']),('BLOCKED',0))
        with self.assertRaisesRegex(ExecutionError,'requires actual reviewer results') as caught:
            execute(self.engine, review, self.engine.store.mission(self.mission['id']), {})
        self.assertNotIsInstance(caught.exception, GateRejected)
        self.assertFalse(hasattr(caught.exception,'result'))
        self.assertIn('ProviderTimeout',self.task('dev_qa_r0')['error'])
        self.assert_no_repair_or_rejection()
