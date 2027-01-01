"""Real own-process SIGKILL/restart tests; model/host replies are TEST DOUBLES.

No live AI, native-agent liveness, Windows reboot or external service failure is
claimed. Only isolated controllers are signalled, after a bounded pipe barrier.
Set PHASE6_RECOVERY_EVIDENCE to retain disposable DBs and all negative snapshots.
"""
from __future__ import annotations
import json
import hashlib
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

from orchestrator.engine import Engine, ExecutionError
from orchestrator.store import dump
from scripts.development_acceptance import (build_fixture, GOAL, POLICY,
    INDEPENDENT_TESTS, CODE_TESTS)
from tests.test_phase5_recovery import RestartableContractProvider
from tests.test_native_control import response as native_response


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False))


def barrier(case):
    print(json.dumps({'barrier': case, 'pid': os.getpid(),
        'timestamp': datetime.now(timezone.utc).isoformat()}), flush=True)
    # A single OS-level wait, not a status/sleep loop. Parent kills this PID only.
    signal.pause()
    raise AssertionError('Barrier unexpectedly resumed')


def task(engine, mid, key):
    return next(t for t in engine.store.tasks(mid) if t['key'] == key)


def snapshot(engine, mid):
    tables = ('attempts', 'evidence', 'events', 'checkpoints', 'agent_sessions',
              'source_guards', 'native_dispatches', 'native_tool_receipts')
    return {'mission': engine.store.mission(mid), 'tasks': engine.store.tasks(mid),
        'tables': {name: engine.store.query('SELECT * FROM ' + name) for name in tables},
        'integrity': engine.store.query('PRAGMA integrity_check'),
        'foreign_keys': engine.store.query('PRAGMA foreign_key_check'),
        'sources': engine.native._sources(),
        'artifact_sha256': {str(p.relative_to(engine.state_dir)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in engine.artifacts_root.rglob('*') if p.is_file()}}


def observe_writes(directory):
    """Independently count actual successful atomic replacements, across processes."""
    import orchestrator.agent_tools as tools
    original = tools.os.replace
    def replace(source, destination, **kw):
        result = original(source, destination, **kw)
        if str(source).startswith('.agent-write-'):
            with (directory/'physical-writes.jsonl').open('a') as output:
                output.write(json.dumps({'pid': os.getpid(), 'destination': str(destination)}) + '\n')
                output.flush()
                os.fsync(output.fileno())
        return result
    tools.os.replace = replace


def claim(engine, mid, key):
    engine.native.ready(mid)
    grant = engine.native.claim(mid, task(engine, mid, key)['id'])
    engine.native.attach(grant['dispatch_id'], 'SIMULATED-RECOVERY-HOST:' + grant['dispatch_id'],
        {'test_only': True, 'live': False})
    return grant['dispatch_id']


def finish_native(engine, mid, dispatch):
    """Labelled protocol double, actual role broker/tests/scans/freeze unchanged."""
    row = engine.native._dispatch(dispatch)
    key, role = row['task_key'], row['role']
    control = engine.native
    if role != 'CLEANER':
        read = control.tool(dispatch, 'read_file', {'path': 'app.py'}, 'inspect-app')
    if key == 'dev_plan':
        plan = [{'role': r, 'instruction': 'Implement or independently verify numeric multiply preserving add',
            'affected_files': ['app.py', 'tests/test_app.py']}
            for r in ('ARCHITECT','RESEARCH','CODE','QA','PRODUCT_ACCEPTANCE','CLEANER','SECURITY')]
        result = native_response(plan=plan)
    elif role == 'CODE':
        control.tool(dispatch, 'write_file', {'path':'app.py',
            'content':'def add(left, right):\n    return left + right\n\ndef multiply(left, right):\n    return left * right\n',
            'expected_sha256':read['sha256']}, 'write-app')
        tests = control.tool(dispatch, 'read_file', {'path':'tests/test_app.py'}, 'inspect-tests')
        control.tool(dispatch, 'write_file', {'path':'tests/test_app.py',
            'content':tests['content'] + '\n' + CODE_TESTS,
            'expected_sha256':tests['sha256']}, 'write-tests')
        result = native_response()
    elif role in {'QA','PRODUCT_ACCEPTANCE'}:
        check = control.tool(dispatch, 'run_tests', {'test_source':INDEPENDENT_TESTS}, 'independent-tests')
        assert check['passed'], check
        result = native_response('passed')
    elif role == 'SECURITY':
        check = control.tool(dispatch, 'security_scan', {}, 'inspect-security')
        assert check['passed'], check
        result = native_response('passed')
    elif role == 'CLEANER':
        control.tool(dispatch, 'cleanup_candidates', {}, 'inspect-owned-temporary')
        result = native_response('passed', clean=True)
    else:
        result = native_response(affected_files=['app.py','tests/test_app.py'])
    completed = control.complete(dispatch, result)
    assert completed['data']['passed'], completed


def continue_native(engine, mid):
    # Finite graph traversal; every iteration completes a real ready task, no waiting/polling.
    for _ in range(15):
        mission = engine.native.advance(mid)
        if mission['status'] == 'CLOSED':
            return mission
        ready = engine.native.ready(mid)
        assert ready, (mission, engine.store.tasks(mid))
        grant = ready[0]
        finish_native(engine, mid, claim(engine, mid, grant['task_key']))
    raise AssertionError('Bounded lifecycle did not close')


def worker(mode, case, directory):
    directory = Path(directory)
    spec = json.loads((directory/'spec.json').read_text())
    engine = Engine(Path(spec['repository']), Path(spec['state']),
        agent_provider=RestartableContractProvider(), max_workers=1)
    mid = spec['mission_id']
    observe_writes(directory)
    if mode == 'resume':
        pre = snapshot(engine, mid)
        if case.startswith('native_'):
            engine.native.resume(mid)
            uncertain = snapshot(engine, mid)
            save(directory/'uncertain.json', uncertain)
            active = [r for r in engine.store.query('SELECT * FROM native_dispatches') if r['status']=='UNCERTAIN']
            for row in active if engine.store.mission(mid)['status']!='BLOCKED' else []:
                assert row['native_agent_id'], row
                assert row['task_key'] not in [g['task_key'] for g in engine.native.ready(mid)]
                with unittest.TestCase().assertRaises(ExecutionError):
                    engine.native.claim(mid, row['task_id'])
                finish_native(engine, mid, row['dispatch_id'])
            result = engine.store.mission(mid) if engine.store.mission(mid)['status']=='BLOCKED' else continue_native(engine, mid)
        else:
            result = engine.run(mid)
        post = snapshot(engine, mid)
        save(directory/'resume.json', {'pid':os.getpid(),'before':pre,'after':post,'result':result})
        engine.close()
        return
    if case.startswith('native_'):
        if case in {'native_attached','native_external_drift'}:
            claim(engine, mid, 'dev_architecture')
            barrier(case)
        dispatch = claim(engine, mid, 'dev_code_r0')
        if case == 'native_write_receipt':
            from orchestrator.agent_tools import ToolBroker
            original = ToolBroker._write_file
            def write(broker, *a, **kw):
                original(broker, *a, **kw)
                barrier(case)  # Replaced file, receipt/journal completion still pending.
            ToolBroker._write_file = write
        else:
            engine.native._finalize_receipt = lambda *a, **kw: barrier(case)
        finish_native(engine, mid, dispatch)
        raise AssertionError('Native crash boundary not reached')
    if case in {'before_inference','external_drift','git_drift','frozen_checkpoint'}:
        original = engine.agent_provider.complete
        def complete(request):
            if request['role']==('CLEANER' if case=='frozen_checkpoint' else 'CODE'):
                barrier(case)
            return original(request)
        engine.agent_provider.complete = complete
    elif case == 'durable_final_response':
        original = engine.journal.save
        def journal_save(t, state):
            original(t,state)
            response = state.get('pending_response') or {}
            if t['role']=='CODE' and response and not response.get('tool_calls'):
                barrier(case)
        engine.journal.save = journal_save
    elif case == 'after_atomic_write':
        import orchestrator.development as development
        original = development.emit
        def emit(e,t,kind,message,data):
            original(e,t,kind,message,data)
            if kind=='tool_call' and data.get('tool')=='write_file' and data.get('status')=='completed':
                barrier(case)
        development.emit = emit
    elif case == 'session_transaction':
        from contextlib import contextmanager
        original = engine.store.transaction
        code_id = task(engine, mid, 'dev_code_r0')['id']
        @contextmanager
        def transaction():
            with original() as db:
                old = db.execute('SELECT state FROM agent_sessions WHERE task_id=?', (code_id,)).fetchone()
                yield db
                new = db.execute('SELECT state FROM agent_sessions WHERE task_id=?', (code_id,)).fetchone()
                before = json.loads(old[0]).get('pending_response') if old else None
                after = json.loads(new[0]).get('pending_response') if new else None
                if after is not None and before is None:
                    barrier(case)  # INSERT OR REPLACE executed; commit has not occurred.
        engine.store.transaction = transaction
    elif case == 'checkpoint_transaction':
        original = engine.store.event
        def event(db, mission_id, kind, *a, **kw):
            result = original(db,mission_id,kind,*a,**kw)
            if kind=='checkpoint' and task(engine,mid,'dev_code_r0')['status']=='RUNNING':
                barrier(case)  # Both inserts occurred, transaction has not committed.
            return result
        engine.store.event = event
    elif case == 'committed_task':
        original = engine.store.checkpoint
        def checkpoint(mission_id, reason, **kw):
            if reason=='Completed dev_code_r0':
                barrier(case)  # Task/evidence transaction committed, checkpoint not yet saved.
            return original(mission_id,reason,**kw)
        engine.store.checkpoint = checkpoint
    else:
        raise AssertionError(case)
    engine.run(mid)
    raise AssertionError('Development crash boundary not reached')


@unittest.skipUnless(sys.platform.startswith('linux'), 'Real SIGKILL and production isolation require Linux/WSL')
class ProcessCheckpointRecoveryTests(unittest.TestCase):
    def scenario(self, case):
        if os.environ.get('PHASE6_RECOVERY_EVIDENCE'):
            root = Path(os.environ['PHASE6_RECOVERY_EVIDENCE'])/'runs'
            root.mkdir(parents=True,exist_ok=True)
            directory = Path(tempfile.mkdtemp(prefix=case+'-',dir=root))
        else:
            temporary = tempfile.TemporaryDirectory(prefix='process-recovery-')
            self.addCleanup(temporary.cleanup)
            directory = Path(temporary.name)
        repo = build_fixture(directory)
        (directory/'original-app.txt').write_text((repo/'app.py').read_text())
        state = directory/'state'
        with_engine = Engine(repo,state,agent_provider=RestartableContractProvider(),max_workers=1)
        if case.startswith('native_'):
            mission = with_engine.native.create(GOAL,POLICY,
                coordinator={'session_id':'SIMULATED-RECOVERY-COORDINATOR','test_only':True,'live':False})
            mid = mission['id']
            finish_native(with_engine,mid,claim(with_engine,mid,'dev_plan'))
            if case not in {'native_attached','native_external_drift'}:
                for key in ('dev_architecture','dev_research'):
                    finish_native(with_engine,mid,claim(with_engine,mid,key))
        else:
            mission = with_engine.create_development_mission(GOAL,POLICY)
            mid = mission['id']
            with_engine.run(mid,max_steps=8 if case=='frozen_checkpoint' else 3)
            if case=='frozen_checkpoint':
                self.assertEqual(task(with_engine,mid,'dev_freeze')['status'],'DONE')
        baseline = snapshot(with_engine,mid)
        if case=='frozen_checkpoint':
            self.assertTrue(baseline['artifact_sha256'])
        save(directory/'baseline.json',baseline)
        save(directory/'spec.json',{'repository':str(repo),'state':str(state),'mission_id':mid})
        with_engine.close()
        command = [sys.executable,'-m','tests.test_process_checkpoint_recovery','--worker','crash',case,str(directory)]
        with (directory/'crash-stderr.log').open('w') as errors:
            child = subprocess.Popen(command,stdout=subprocess.PIPE,stderr=errors,text=True)
            try:
                selector = selectors.DefaultSelector(); selector.register(child.stdout,selectors.EVENT_READ)
                try:
                    self.assertTrue(selector.select(timeout=40),'Crash barrier timed out')
                    line = child.stdout.readline()
                finally:
                    selector.close()
                self.assertTrue(line, (directory/'crash-stderr.log').read_text())
                mark = json.loads(line)
                self.assertEqual(mark['pid'],child.pid)
                self.assertEqual(mark['barrier'],case)
                child.kill()  # Actual SIGKILL of only this owned Popen child.
                child.communicate(timeout=5)
                self.assertEqual(child.returncode,-signal.SIGKILL)
            finally:
                if child.poll() is None:
                    child.kill();child.communicate(timeout=5)
                child.stdout.close()
        inspect = Engine(repo,state,agent_provider=RestartableContractProvider(),max_workers=1)
        negative = snapshot(inspect,mid)
        save(directory/'negative.json',negative)
        inspect.close()
        self.assertNotEqual(negative['mission']['status'],'CLOSED')
        self.assertEqual(negative['integrity'],[{'integrity_check':'ok'}])
        self.assertEqual(negative['foreign_keys'],[])
        self.assertTrue(negative['tables']['checkpoints'])
        if case=='checkpoint_transaction':
            self.assertEqual(negative['tables']['checkpoints'],baseline['tables']['checkpoints'])
            events=[r for r in negative['tables']['events'] if r['type']=='checkpoint']
            self.assertEqual(events,[r for r in baseline['tables']['events'] if r['type']=='checkpoint'])
            self.assertEqual(len(events),len(negative['tables']['checkpoints']))
        if case=='session_transaction':
            code = next(t for t in negative['tasks'] if t['key']=='dev_code_r0')
            stored = next(r for r in negative['tables']['agent_sessions'] if r['task_id']==code['id'])
            self.assertIsNone(json.loads(stored['state'])['pending_response'])
            self.assertTrue(any(e['type']=='model_result' and e['task_id']==code['id'] for e in negative['tables']['events']))
        if case=='durable_final_response':
            running=next(t for t in negative['tasks'] if t['key']=='dev_code_r0')
            journal=next(s for s in negative['tables']['agent_sessions'] if s['task_id']==running['id'])
            self.assertTrue(json.loads(journal['state'])['pending_response'])
        if case=='native_write_receipt':
            self.assertEqual([r['status'] for r in negative['tables']['native_tool_receipts'] if r['name']=='write_file'],['PENDING'])
        if case in {'external_drift','native_external_drift'}:
            (repo/'app.py').write_text('# external modification after crash\n')
        if case=='git_drift':
            subprocess.run(['git','switch','-c','external-change'],cwd=repo,capture_output=True,check=True)
        command[4] = 'resume'
        # New OS process (not merely a new Engine instance in this parent).
        resumed = subprocess.run(command,capture_output=True,text=True,timeout=55)
        save(directory/'resume-process.json',{'command':command,'exit_code':resumed.returncode,
            'stdout':resumed.stdout,'stderr':resumed.stderr})
        self.assertEqual(resumed.returncode,0,resumed.stderr[-5000:])
        receipt=json.loads((directory/'resume.json').read_text())
        post=receipt['after']
        self.assertNotEqual(receipt['pid'],mark['pid'])
        self.assertEqual(post['mission']['id'],mid)
        self.assertEqual(post['integrity'],[{'integrity_check':'ok'}])
        self.assertEqual(post['foreign_keys'],[])
        # Byte-for-byte logical records for all committed history, including extra
        # work committed just before process death. New records may only append.
        for prior in (baseline,negative):
            done={t['id']:t for t in prior['tasks'] if t['status']=='DONE'}
            current={t['id']:t for t in post['tasks']}
            for tid,t in done.items():
                self.assertEqual(current[tid],t)
            for table in ('evidence','events','checkpoints'):
                after={r['id']:r for r in post['tables'][table]}
                self.assertTrue(all(after.get(r['id'])==r for r in prior['tables'][table]),table)
            for artifact,sha in prior['artifact_sha256'].items():
                self.assertEqual(post['artifact_sha256'].get(artifact),sha)
            for attempt in prior['tables']['attempts']:
                if attempt['status']=='DONE':
                    self.assertIn(attempt,post['tables']['attempts'])
        if case in {'external_drift','native_external_drift','git_drift'}:
            self.assertEqual(receipt['result']['status'],'BLOCKED')
            if case!='git_drift':
                self.assertEqual((repo/'app.py').read_text(),'# external modification after crash\n')
            self.assertFalse((directory/'physical-writes.jsonl').exists())
        else:
            self.assertEqual(receipt['result']['status'],'CLOSED')
            if case=='frozen_checkpoint':
                self.assertFalse((directory/'physical-writes.jsonl').exists())
                self.assertEqual(baseline['sources'],post['sources'])
                self.assertEqual(baseline['artifact_sha256'],post['artifact_sha256'])
            else:
                writes=[json.loads(s) for s in (directory/'physical-writes.jsonl').read_text().splitlines()]
                self.assertEqual(sorted(w['destination'] for w in writes),['app.py','test_app.py'])
            self.assertEqual(len([t for t in post['tasks'] if t['status']=='DONE']),len(post['tasks']))
        if case in {'before_inference','durable_final_response','after_atomic_write','checkpoint_transaction','session_transaction','external_drift','git_drift','frozen_checkpoint'}:
            self.assertEqual(len([a for a in post['tables']['attempts'] if a['status']=='INTERRUPTED']),1)
        if case=='durable_final_response':
            before_calls=[e for e in negative['tables']['events'] if e['type']=='model_requested' and e['task_id']==running['id']]
            after_calls=[e for e in post['tables']['events'] if e['type']=='model_requested' and e['task_id']==running['id']]
            self.assertEqual(before_calls,after_calls)  # Persisted final response reused.
        if case in {'after_atomic_write','native_write_receipt'}:
            reconciled=[json.loads(e['data']) for e in post['tables']['events'] if e['type']=='write_intent_reconciled']
            self.assertEqual(len(reconciled),1)
            self.assertEqual(reconciled[0]['original_execution'],'UNKNOWN')
        if case.startswith('native_'):
            uncertain=json.loads((directory/'uncertain.json').read_text())
            old={r['dispatch_id']:r for r in negative['tables']['native_dispatches']}
            final={r['dispatch_id']:r for r in post['tables']['native_dispatches']}
            for did,row in old.items():
                self.assertEqual(final[did]['native_agent_id'],row['native_agent_id'])
                self.assertEqual(final[did]['attempt'],row['attempt'])
                self.assertEqual(final[did]['context'],row['context'])
            if case!='native_completion_receipt':
                active=[r for r in uncertain['tables']['native_dispatches'] if r['status']=='UNCERTAIN']
                self.assertEqual(len(active),1)
                self.assertTrue(active[0]['native_agent_id'].startswith('SIMULATED-RECOVERY-HOST:'))
            self.assertEqual(len(post['tables']['native_dispatches']),2 if case=='native_external_drift' else 9)
            ids=[r['call_id']+r['dispatch_id'] for r in post['tables']['native_tool_receipts']]
            self.assertEqual(len(ids),len(set(ids)))
        blocked_status = None
        if case in {'external_drift','native_external_drift','git_drift'}:
            blocked_status = receipt['result']['status']
            old_calls=[e for e in negative['tables']['events'] if e['type']=='model_requested']
            self.assertEqual(old_calls,[e for e in post['tables']['events'] if e['type']=='model_requested'])
            # Explicit fault removal by the test operator, AFTER preserving the
            # fail-closed verdict. This is not an agent/source correction.
            if case=='git_drift':
                subprocess.run(['git','switch','main'],cwd=repo,capture_output=True,check=True)
            else:
                (repo/'app.py').write_text((directory/'original-app.txt').read_text())
            save(directory/'operator-fault-removal.json',{'action':'Restore exact pre-fault source/branch; no acceptance bypass',
                'blocked_pid':receipt['pid'],'mission_id':mid})
            again=subprocess.run(command,capture_output=True,text=True,timeout=55)
            save(directory/'after-fault-removal-process.json',{'exit_code':again.returncode,'stdout':again.stdout,'stderr':again.stderr})
            self.assertEqual(again.returncode,0,again.stderr[-5000:])
            final=json.loads((directory/'resume.json').read_text())
            save(directory/'blocked-resume.json',receipt)
            self.assertNotEqual(final['pid'],receipt['pid'])
            self.assertEqual(final['result']['id'],mid)
            self.assertEqual(final['result']['status'],'CLOSED')
            for t in post['tasks']:
                if t['status']=='DONE':
                    self.assertIn(t,final['after']['tasks'])
            for name in ('evidence','events','checkpoints'):
                lookup={r['id']:r for r in final['after']['tables'][name]}
                self.assertTrue(all(lookup.get(r['id'])==r for r in post['tables'][name]))
            for a in post['tables']['attempts']:
                if a['status'] in {'DONE','INTERRUPTED'}:
                    self.assertIn(a,final['after']['tables']['attempts'])
            writes=[json.loads(line) for line in (directory/'physical-writes.jsonl').read_text().splitlines()]
            self.assertEqual(sorted(w['destination'] for w in writes),['app.py','test_app.py'])
            self.assertEqual(len(writes),2)
            self.assertEqual(final['after']['integrity'],[{'integrity_check':'ok'}])
            self.assertEqual(final['after']['foreign_keys'],[])
            if case=='native_external_drift':
                handles={r['dispatch_id']:r['native_agent_id'] for r in post['tables']['native_dispatches']}
                for r in final['after']['tables']['native_dispatches']:
                    if r['dispatch_id'] in handles:
                        self.assertEqual(r['native_agent_id'],handles[r['dispatch_id']])
            receipt=final
        proof={'scenario':case,'status':'PASS','provenance':'REAL own-controller SIGKILL; TEST DOUBLE model/native host responses; NOT live-AI acceptance',
            'mission_id':mid,'crashed_pid':mark['pid'],'crash_exit':child.returncode,'resumed_pid':receipt['pid'],
            'resume_exit':resumed.returncode,'final_status':receipt['result']['status'],'blocked_before_explicit_fault_removal':blocked_status,
            'barrier':mark,'same_mission':True,'done_history_evidence_preserved':True,
            'no_duplicate_atomic_replacements':True,'evidence_dir':str(directory)}
        save(directory/'proof.json',proof)
        print(json.dumps(proof),flush=True)
        print('RECOVERY_SCENARIO_PASS ' + case,flush=True)
        return proof

    def test_frozen_checkpoint(self): self.scenario('frozen_checkpoint')
    def test_before_inference(self): self.scenario('before_inference')
    def test_durable_final_response(self): self.scenario('durable_final_response')
    def test_after_atomic_write(self): self.scenario('after_atomic_write')
    def test_checkpoint_transaction(self): self.scenario('checkpoint_transaction')
    def test_session_transaction(self): self.scenario('session_transaction')
    def test_committed_task(self): self.scenario('committed_task')
    def test_native_attached(self): self.scenario('native_attached')
    def test_native_write_receipt(self): self.scenario('native_write_receipt')
    def test_native_completion_receipt(self): self.scenario('native_completion_receipt')
    def test_native_external_drift(self): self.scenario('native_external_drift')
    def test_git_drift(self): self.scenario('git_drift')
    def test_external_drift(self): self.scenario('external_drift')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--worker':
        worker(*sys.argv[2:])
    else:
        unittest.main()