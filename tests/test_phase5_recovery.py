"""Phase5 recovery fault injection; all providers here are labelled TEST DOUBLES."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from orchestrator.engine import Engine
from scripts.development_acceptance import ContractTestProvider, GOAL, POLICY, build_fixture


class RestartableContractProvider(ContractTestProvider):
    """TEST DOUBLE derives its deterministic protocol step from durable observations."""
    def __init__(self):
        super().__init__(defect=False)
        self.metrics = {}

    def complete(self, request):
        self._steps[request['task']['id']] = len(request.get('tool_results', []))
        route = request['route']
        self.metrics = {'model': route['model'], 'reasoning_effort': route['reasoning_effort'],
            'max_tokens': route['max_tokens'], 'temperature': route['temperature'],
            'usage': {'prompt_tokens': 11, 'completion_tokens': 7, 'total_tokens': 18}, 'finish_reason': 'stop'}
        return super().complete(request)


def crash_worker(repository, state, mission_id):
    import orchestrator.development as development
    original = development.emit
    def cut(engine, task, kind, message, data):
        original(engine, task, kind, message, data)
        if kind == 'tool_call' and data.get('tool') == 'write_file' and data.get('status') == 'completed':
            os._exit(73)  # Real abrupt process exit after atomic write, before result checkpoint.
    development.emit = cut
    engine = Engine(Path(repository), Path(state), agent_provider=RestartableContractProvider(), max_workers=1)
    engine.run(mission_id)
    raise AssertionError('Fault injection did not execute')


def hard_cutoff_acceptance(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    repo = build_fixture(directory)
    state = directory/'state'
    engine = Engine(repo, state, agent_provider=RestartableContractProvider(), max_workers=1)
    mission = engine.create_development_mission(GOAL, POLICY)
    engine.run(mission['id'], max_steps=3)
    done = {t['id']:t['attempt'] for t in engine.store.tasks(mission['id']) if t['status']=='DONE'}
    assert len(done) == 3
    engine.close()
    child = subprocess.run([sys.executable, '-m', 'tests.test_phase5_recovery', '--worker', str(repo), str(state), mission['id']],
        capture_output=True, text=True, timeout=30)
    assert child.returncode == 73, (child.returncode, child.stderr[-2000:])
    resumed = Engine(repo, state, agent_provider=RestartableContractProvider(), max_workers=1)
    before = resumed.store.tasks(mission['id'])
    assert any(t['status']=='RUNNING' for t in before)
    result = resumed.run(mission['id'])
    after = resumed.store.tasks(mission['id'])
    assert result['status']=='CLOSED', [(t['key'],t['status'],t['error']) for t in after]
    assert all(t['attempt']==done[t['id']] for t in after if t['id'] in done)
    interrupted = resumed.store.query("SELECT * FROM attempts WHERE status='INTERRUPTED'")
    assert len(interrupted)==1
    events = resumed.store.query('SELECT type,data FROM events WHERE mission_id=?', (mission['id'],))
    writes = [json.loads(e['data']) for e in events if e['type']=='tool_call' and json.loads(e['data']).get('tool')=='write_file']
    assert len(writes)==2, len(writes)
    reconciled = [json.loads(e['data']) for e in events if e['type']=='write_intent_reconciled']
    assert len(reconciled)==1 and reconciled[0]['original_execution']=='UNKNOWN'
    proof={'mode':'contract_fault_injection_NOT_live_AI','mission_id':mission['id'],
        'child_exit':child.returncode, 'status':result['status'], 'DONE_before':done,
        'DONE_after':{t['id']:t['attempt'] for t in after if t['id'] in done},
        'interrupted_attempts':interrupted, 'reconciled_write':reconciled,
        'physical_write_events':len(writes),'no_duplicate_write':True,'events':events}
    (directory/'hard-cutoff-evidence.json').write_text(json.dumps(proof,indent=2))
    resumed.close()
    return proof


class Phase5RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.repo=build_fixture(self.root)
        self.state=self.root/'state'

    def engine(self, provider=None):
        engine=Engine(self.repo,self.state,agent_provider=provider or RestartableContractProvider(),max_workers=1)
        self.addCleanup(engine.close)
        return engine

    def test_limit_pause_mid_code_preserves_done_and_no_duplicate_writes(self):
        provider=RestartableContractProvider(); engine=self.engine(provider)
        mission=engine.create_development_mission(GOAL,POLICY)
        engine.configure_mission_budget(mission['id'], {'model_calls':7})
        self.assertEqual(engine.run(mission['id'])['status'],'PAUSED_LIMIT')
        self.assertEqual(len(provider.requests),7)
        before={t['id']:t['attempt'] for t in engine.store.tasks(mission['id']) if t['status']=='DONE'}
        self.assertEqual(len(before),3)
        self.assertTrue(engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?',(mission['id'],)))
        paused=next(t for t in engine.store.tasks(mission['id']) if t['status']=='PAUSED_LIMIT')
        self.assertEqual(paused['key'],'dev_code_r0')
        self.assertEqual(len(engine.journal.load(paused['id'])['called']),2)
        again=self.engine();again.configure_mission_budget(mission['id'],{'model_calls':80})
        self.assertEqual(again.run(mission['id'])['status'],'CLOSED')
        self.assertTrue(all(t['attempt']==before[t['id']] for t in again.store.tasks(mission['id']) if t['id'] in before))
        writes=[json.loads(e['data']) for e in again.store.query("SELECT data FROM events WHERE type='tool_call'") if json.loads(e['data']).get('tool')=='write_file']
        self.assertEqual(len(writes),2)
        self.assertEqual(next(t for t in again.store.tasks(mission['id']) if t['id']==paused['id'])['attempt'],1)
        report=again.watchdog.report(mission['id'])
        self.assertGreater(len(report['reservations']),7)
        self.assertEqual(report['external_subscription_quota'],'UNKNOWN')

    def test_route_persisted_matches_actual_provider_receipt(self):
        provider=RestartableContractProvider();engine=self.engine(provider)
        mission=engine.create_development_mission(GOAL,POLICY)
        engine.run(mission['id'],max_steps=1)
        decisions=[json.loads(e['data']) for e in engine.store.query("SELECT data FROM events WHERE type='routing_decision'")]
        self.assertEqual(len(decisions),len(provider.requests))
        self.assertEqual(decisions,[r['route'] for r in provider.requests])
        for route in decisions:
            self.assertEqual(route['backend'],'contract-test-double')
            self.assertTrue(route['test_only'])

    def test_external_worktree_change_blocks_without_another_call(self):
        provider=RestartableContractProvider();engine=self.engine(provider)
        mission=engine.create_development_mission(GOAL,POLICY)
        engine.run(mission['id'],max_steps=1)
        calls=len(provider.requests)
        (self.repo/'README.md').write_text('External modification\n')
        self.assertEqual(engine.run(mission['id'])['status'],'BLOCKED')
        self.assertEqual(len(provider.requests),calls)
        self.assertTrue(engine.store.query("SELECT * FROM events WHERE type='source_drift'"))
        self.assertEqual(engine.run(mission['id'],accept_git_change=True)['status'],'CLOSED')

    def test_real_process_cutoff_reconciles_pending_write(self):
        proof=hard_cutoff_acceptance(self.root/'cutoff')
        self.assertEqual(proof['child_exit'],73)
        self.assertEqual(proof['DONE_before'],proof['DONE_after'])
        self.assertTrue(proof['no_duplicate_write'])


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':
        crash_worker(*sys.argv[2:])
    else:
        unittest.main()
