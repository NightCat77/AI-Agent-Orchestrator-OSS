"""Real development integration with explicitly injected CONTRACT TEST provider.

Live model availability is checked separately; a skipped local sandbox test is not PASS.
CI sets PHASE2_REQUIRE_SANDBOX=1 so unsupported isolation fails the workflow.
"""
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from orchestrator.agent_runtime import OfflineProvider
from orchestrator.agent_tools import ToolBroker
from orchestrator.engine import Engine
from orchestrator.context import build_context
from scripts.development_acceptance import ContractTestProvider, POLICY, GOAL, build_fixture, run_acceptance

class DevelopmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=build_fixture(self.root);self.state=self.root/'state'
    def engine(self,provider=None):
        e=Engine(self.repo,self.state,agent_provider=provider or ContractTestProvider());self.addCleanup(e.close);return e
    def require_sandbox(self):
        result=ToolBroker(self.repo,self.root/'artifacts',POLICY).call('QA','run_tests',{})
        if not result['sandbox_available']:
            if os.environ.get('PHASE2_REQUIRE_SANDBOX')=='1':self.fail(result['output'])
            self.skipTest('Linux Landlock/seccomp unavailable in this execution sandbox; required in CI')
        self.assertTrue(result['passed'],result['output'])
    def test_offline_persists_blocked_graph_without_code_execution(self):
        e=self.engine(OfflineProvider());m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertEqual(e.run(m['id'])['status'],'BLOCKED')
        self.assertTrue(all(t['attempt']==0 for t in e.store.tasks(m['id'])))
        self.assertNotIn('def multiply',(self.repo/'app.py').read_text())
        self.assertEqual(e.snapshot()['runtime']['model_provider']['status'],'Offline')
    def test_malformed_output_is_not_retried(self):
        e=self.engine(ContractTestProvider(malformed_role='ORCHESTRATOR'));m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertNotEqual(e.run(m['id'])['status'],'CLOSED')
        self.assertEqual(e.store.tasks(m['id'])[0]['attempt'],1)
    def test_timeout_retry_limit(self):
        e=self.engine(ContractTestProvider(timeout_role='ORCHESTRATOR'));m=e.create_development_mission(GOAL,policy=POLICY)
        e.run(m['id']);self.assertEqual(e.store.tasks(m['id'])[0]['attempt'],2)
    def test_context_is_bounded_and_contains_provenance(self):
        e=self.engine();m=e.create_development_mission(GOAL,policy=POLICY)
        with e.store.transaction() as db:
            e.store.event(db,m['id'],'irrelevant','x'*100000)
        c=build_context(e.store,e.store.tasks(m['id'])[0],m,self.repo)
        self.assertLessEqual(len(json.dumps(c)),25000);self.assertIn('selected',c['retrieval'])
        self.assertNotIn('x'*1000,json.dumps(c))
    def test_architect_and_research_really_overlap(self):
        provider=ContractTestProvider(barrier=threading.Barrier(2))
        e=self.engine(provider);m=e.create_development_mission(GOAL,policy=POLICY)
        e.run(m['id'],max_steps=3)
        a,b=provider.intervals.values();self.assertLess(max(a[0],b[0]),min(a[1],b[1]))
        self.assertEqual(len([t for t in e.store.tasks(m['id']) if t['status']=='DONE']),3)
    def test_real_code_rejection_repair_and_resume(self):
        self.require_sandbox()
        report=run_acceptance(self.root/'acceptance',contract_test=True)
        self.assertEqual(report['status'],'CONTRACT_TEST_PASS',report)
        self.assertTrue(report['not_live_ai_proof']);self.assertTrue(report['resume']['paused_during_repair'])
        self.assertTrue(all(report['resume'].values()))
        s=json.loads((self.root/'acceptance/state-snapshot.json').read_text())
        first=next(t for t in s['tasks'] if t['key']=='dev_qa_r0')
        self.assertEqual(first['status'],'FAILED');self.assertTrue(first['result']['evidence']);self.assertTrue(first['superseded'])
        self.assertIn('return left * right',(self.root/'acceptance/code-agent.diff').read_text())
    def test_redteam_can_reject_passing_code(self):
        self.require_sandbox();e=self.engine(ContractTestProvider(defect=False,reject_redteam=True));m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertEqual(e.run(m['id'])['status'],'CLOSED',e.store.tasks(m['id']))
        self.assertEqual(e.store.mission(m['id'])['repair_round'],1)
    def test_security_rejection_prevents_closure(self):
        self.require_sandbox();e=self.engine(ContractTestProvider(defect=False,reject_security=True));m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertEqual(e.run(m['id'])['status'],'FAILED')
        final=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_final_qa');self.assertEqual(final['attempt'],0)
    def test_qa_cannot_silently_repair_code(self):
        self.require_sandbox();e=self.engine(ContractTestProvider(defect=False,malicious_role='QA'));m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertNotEqual(e.run(m['id'])['status'],'CLOSED');self.assertNotIn('unauthorized',(self.repo/'app.py').read_text())
    def test_repair_transition_crash_is_recovered_once(self):
        from orchestrator.development import recover_repairs
        from orchestrator.store import dump
        e=self.engine();m=e.create_development_mission(GOAL,policy=POLICY)
        rejected=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_review_r0')
        result={'summary':'Persisted independent rejection','data':{'passed':False,'repairable':True},'evidence':[{'kind':'test rejection'}]}
        with e.store.transaction() as db:
            db.execute("UPDATE tasks SET status='FAILED',result=? WHERE id=?",(dump(result),rejected['id']))
        e.close()
        resumed=self.engine()
        recover_repairs(resumed,m['id']);recover_repairs(resumed,m['id'])
        self.assertEqual(resumed.store.mission(m['id'])['repair_round'],1)
        tasks=resumed.store.tasks(m['id'])
        self.assertEqual(len([t for t in tasks if t['key']=='dev_code_r1']),1)
        self.assertEqual(next(t for t in tasks if t['id']==rejected['id'])['result'],result)
    def test_repair_budget_prevents_new_revision(self):
        from orchestrator.development import schedule_repair
        e=self.engine();m=e.create_development_mission(GOAL,policy=POLICY,max_repairs=0)
        rejected=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_review_r0')
        self.assertFalse(schedule_repair(e,rejected,{'summary':'rejected','data':{'repairable':True}}))
        self.assertEqual(e.store.mission(m['id'])['repair_round'],0)
        self.assertFalse(any(t['key']=='dev_code_r1' for t in e.store.tasks(m['id'])))
    def test_failed_independent_tests_override_model_pass(self):
        from scripts.development_acceptance import response
        class LyingReviewer(ContractTestProvider):
            def complete(self,request):
                result=super().complete(request)
                if request['role']=='QA' and result['result']['status']=='rejected':
                    return response('passed','Unsubstantiated model PASS')
                return result
        self.require_sandbox()
        e=self.engine(LyingReviewer());m=e.create_development_mission(GOAL,policy=POLICY,max_repairs=0)
        self.assertEqual(e.run(m['id'])['status'],'FAILED')
        qa=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_qa_r0')
        self.assertEqual(qa['status'],'FAILED')
        self.assertEqual(qa['result']['data']['structured_response']['result']['status'],'passed')

    def test_model_plan_is_really_delegated_and_cannot_grant_privileges(self):
        from orchestrator.development import validate_plan
        from orchestrator.agent_runtime import MalformedModelOutput
        e=self.engine();m=e.create_development_mission(GOAL,policy=POLICY)
        e.run(m['id'],max_steps=1)
        code=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_code_r0')
        self.assertIn('Implement multiply',code['payload']['instruction'])
        self.assertIn('app.py',code['payload']['affected_files'])
        self.assertEqual(json.loads(e.store.mission(m['id'])['policy']),POLICY)
        with self.assertRaises(MalformedModelOutput):
            validate_plan([{'role':'SHELL','instruction':'execute commands','affected_files':[]}]*3,self.repo)
    def test_preexisting_diff_is_not_code_agent_evidence(self):
        from scripts.development_acceptance import response
        class NoWriteCode(ContractTestProvider):
            def complete(self,request):
                if request['role']=='CODE':return response(summary='Claimed modification without a tool')
                return super().complete(request)
        (self.repo/'app.py').write_text((self.repo/'app.py').read_text()+'\n# pre-existing user edit\n')
        e=self.engine(NoWriteCode());m=e.create_development_mission(GOAL,policy=POLICY)
        self.assertEqual(e.run(m['id'])['status'],'FAILED')
        code=next(t for t in e.store.tasks(m['id']) if t['key']=='dev_code_r0')
        self.assertEqual(code['status'],'FAILED')
        self.assertEqual(code['result']['data']['changed_by_this_attempt'],[])
