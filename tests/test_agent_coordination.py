"""TASK5 real isolated processes; simulated AI/native protocol, NO live model.

All barriers use blocking pipes/events with deadlines, never status polling.
Only child PIDs created by this module may be signalled. Production Git, tunnel,
WindowsHost and Codex are never process targets. Evidence roots are excluded.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

from orchestrator.engine import Engine
from orchestrator.executors import execute
from orchestrator.store import now
import tests.test_native_control as native_fixture

PROJECT=Path(__file__).resolve().parents[1]


def emit(value):
    print(json.dumps(value),flush=True)


def worker():
    spec=json.loads(sys.stdin.readline())
    if spec['action']=='executor':
        emit({'ready':True,'pid':os.getpid(),'time':time.monotonic()})
        assert sys.stdin.readline().strip()=='GO'
        if spec.get('fault')=='exit':os._exit(74)
        if spec.get('fault')=='hang':signal.pause();raise AssertionError('Unexpected signal return')
        emit({'ok':True,'result':execute(spec['task'],spec['context']),'time':time.monotonic()})
        return
    engine=Engine(Path(spec['repo']),Path(spec['state']),max_workers=spec.get('max_workers',4))
    # Observation only: call actual atomic replace, then append its receipt.
    real_replace=os.replace
    def observed_replace(src,dst,*a,**kw):
        result=real_replace(src,dst,*a,**kw)
        fd=os.open(spec['replacements'],os.O_CREAT|os.O_WRONLY|os.O_APPEND,0o600)
        try:os.write(fd,(json.dumps({'pid':os.getpid(),'dst':str(dst),'time':time.monotonic()})+'\n').encode())
        finally:os.close(fd)
        return result
    os.replace=observed_replace
    emit({'ready':True,'pid':os.getpid(),'time':time.monotonic()})
    assert sys.stdin.readline().strip()=='GO'
    try:
        action=spec['action'];control=engine.native
        if action=='claim':result=control.claim(spec['mid'],spec['tid'])
        elif action=='attach':result=control.attach(spec['dispatch'],spec['handle'],{'test_only':True,'live':False})
        elif action=='tool':result=control.tool(spec['dispatch'],spec['name'],spec['arguments'],spec['call_id'])
        elif action=='complete':result=control.complete(spec['dispatch'],spec['response'])
        elif action=='resume':result=control.resume(spec['mid'])
        elif action=='advance':result=control.advance(spec['mid'])
        elif action=='host':
            control.tool(spec['dispatch'],'read_file',{'path':'src/value.py'},'worker-inspection')
            emit({'host_started':True,'pid':os.getpid()})
            if spec['fault']=='exit':os._exit(74)
            signal.pause();raise AssertionError('Unexpected host signal return')
        else:raise ValueError('Unknown test action')
        if spec.get('interrupt_delivery'):
            emit({'result_durable':True,'pid':os.getpid()});signal.pause()
        emit({'ok':True,'result':result,'pid':os.getpid(),'time':time.monotonic()})
    except Exception as exc:
        emit({'ok':False,'error_type':type(exc).__name__,'error':str(exc),'pid':os.getpid()})
    finally:
        os.replace=real_replace;engine.close()


class AgentCoordinationTests(unittest.TestCase):
    def setUp(self):
        self.name=self._testMethodName
        evidence=os.environ.get('PHASE6_COORDINATION_EVIDENCE')
        if evidence:
            self.base=Path(evidence)/'runs'/(self.name+'-'+uuid.uuid4().hex[:8]);self.base.mkdir(parents=True,mode=0o700)
        else:
            temp=tempfile.TemporaryDirectory(prefix='phase6-coordination-');self.addCleanup(temp.cleanup);self.base=Path(temp.name)
        self.repo=self.base/'repository';self.repo.mkdir()
        (self.repo/'src').mkdir();(self.repo/'src/__init__.py').write_text('')
        (self.repo/'src/value.py').write_text('VALUE = 1\n')
        (self.repo/'README.md').write_text('# Disposable actual coordination repository\n')
        (self.repo/'tests').mkdir();(self.repo/'tests/test_value.py').write_text('import unittest\nfrom src.value import VALUE\nclass Check(unittest.TestCase):\n def test_positive(self): self.assertGreater(VALUE,0)\n')
        for cmd in (['init','-q'],['add','.'],['-c','user.name=CoordinationFixture','-c','user.email=fixture@invalid','commit','-qm','Isolated baseline']):
            subprocess.run(['git',*cmd],cwd=self.repo,check=True,capture_output=True,timeout=10)
        self.state=self.base/'state';self.engine=Engine(self.repo,self.state,max_workers=4);self.addCleanup(self.engine.close)
        self.processes=[];self.operations=[];self.addCleanup(self.cleanup_processes)
        self.initial_git=self.git();self.initial_index=(self.repo/'.git/index').read_bytes()
        self.replace_log=self.base/'physical-replacements.jsonl'

    def git(self):
        return subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.repo,text=True).strip()

    def cleanup_processes(self):
        for p in self.processes:
            if p.poll() is None:p.kill();p.wait(timeout=5)
            for f in (p.stdin,p.stdout,p.stderr):
                if f:f.close()

    def read(self,p,timeout=15):
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout,selectors.EVENT_READ)
            self.assertTrue(selector.select(timeout),'Child barrier deadline exceeded')
        line=p.stdout.readline();self.assertTrue(line,'Child exited before barrier')
        return json.loads(line)

    def spawn(self,action,**fields):
        spec={'action':action,'repo':str(self.repo),'state':str(self.state),'replacements':str(self.replace_log),**fields}
        env=dict(os.environ,PYTHONPATH=str(PROJECT))
        p=subprocess.Popen([sys.executable,'-m','tests.test_agent_coordination','--worker'],cwd=PROJECT,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.processes.append(p);p.stdin.write(json.dumps(spec)+'\n');p.stdin.flush()
        ready=self.read(p);self.assertTrue(ready['ready']);self.assertEqual(ready['pid'],p.pid)
        self.operations.append({'pid':p.pid,'action':action,'ready':ready,'spec':spec})
        return p

    def release(self,*processes):
        for p in processes:p.stdin.write('GO\n');p.stdin.flush()

    def finish(self,p,timeout=20):
        stdout,stderr=p.communicate(timeout=timeout)
        self.assertEqual(p.returncode,0,stderr)
        data=json.loads(stdout.strip().splitlines()[-1])
        self.operations.append({'pid':p.pid,'exit':p.returncode,'result':data,'stderr':stderr})
        return data

    def invoke(self,action,**fields):
        p=self.spawn(action,**fields);self.release(p);return self.finish(p)

    def native(self,code=False):
        self.mission=self.engine.native.create('Change VALUE to two with compatible behavior',{'writable_paths':['src/','tests/'],'test_pattern':'test_value.py'},coordinator={'test_only':True,'live':False,'session_id':'SIMULATED-TASK5-HOST'})
        self.mid=self.mission['id'];dispatch=self.claim('dev_plan')
        self.engine.native.tool(dispatch,'read_file',{'path':'src/value.py'},'plan-read')
        plan=[{'role':role,'instruction':'Inspect or implement the VALUE-to-two goal','affected_files':['src/value.py']} for role in ('ARCHITECT','RESEARCH','CODE','QA','PRODUCT_ACCEPTANCE','SECURITY','CLEANER')]
        self.engine.native.complete(dispatch,native_fixture.response(plan=plan))
        if code:
            for key in ('dev_architecture','dev_research'):
                d=self.claim(key);self.engine.native.tool(d,'read_file',{'path':'src/value.py'},'inspect');self.engine.native.complete(d,native_fixture.response())
            return self.claim('dev_code_r0')

    def task(self,key):
        return next(t for t in self.engine.store.tasks(self.mid) if t['key']==key)

    def claim(self,key):
        self.engine.native.ready(self.mid);d=self.engine.native.claim(self.mid,self.task(key)['id'])['dispatch_id']
        self.engine.native.attach(d,'SIMULATED-TASK5-HOST:'+d,{'test_only':True,'live':False});return d

    def receipt(self,d):
        return self.engine.store.query('SELECT * FROM native_dispatches WHERE dispatch_id=?',(d,))[0]

    def preserved(self):
        return {'attempts':self.engine.store.query('SELECT * FROM attempts ORDER BY id'),'evidence':self.engine.store.query('SELECT * FROM evidence ORDER BY id'),'receipts':self.engine.store.query('SELECT * FROM native_tool_receipts ORDER BY id'),'tasks':self.engine.store.tasks(self.mid)}

    def prove(self,extra):
        self.assertEqual(self.engine.store.query('PRAGMA integrity_check')[0]['integrity_check'],'ok')
        self.assertFalse(self.engine.store.query('PRAGMA foreign_key_check'))
        self.assertEqual(self.git(),self.initial_git);self.assertEqual((self.repo/'.git/index').read_bytes(),self.initial_index)
        duplicate=self.engine.store.query('SELECT task_id,number,count(*) AS n FROM attempts GROUP BY task_id,number HAVING n>1');self.assertFalse(duplicate)
        state={'status':'PASS','timestamp':now(),'ai_native_protocol':'TEST DOUBLE; no real vendor agent outage/liveness claim','operations':self.operations,'mission_id':self.mid,'mission':self.engine.store.mission(self.mid),'tasks':self.engine.store.tasks(self.mid),'attempts':self.engine.store.query('SELECT * FROM attempts'),'events':self.engine.store.query('SELECT * FROM events'),'evidence':self.engine.store.query('SELECT * FROM evidence'),'checkpoints':self.engine.store.query('SELECT * FROM checkpoints'),'native_dispatches':self.engine.store.query('SELECT * FROM native_dispatches'),'native_tool_receipts':self.engine.store.query('SELECT * FROM native_tool_receipts'),'git_sha':self.git(),'index_sha256':hashlib.sha256(self.initial_index).hexdigest(),'physical_replacements':[json.loads(x) for x in self.replace_log.read_text().splitlines()] if self.replace_log.exists() else [],**extra}
        (self.base/'proof.json').write_text(json.dumps(state,indent=2))

    def scheduler(self,first='inventory',fault=None):
        events={key:threading.Event() for key in ('research','inventory')};barrier=threading.Barrier(2,timeout=10)
        observations={};guard=threading.Lock()
        original_finish=self.engine._finish
        def finish(task,future):
            original_finish(task,future)
            if task['key'] in events:events[task['key']].set()
        self.engine._finish=finish
        def executor(task,context):
            key=task['key']
            if key not in events:return execute(task,context)
            p=self.spawn('executor',task=task,context=context,fault=fault if key=='research' else None)
            with guard:observations[key]={'pid':p.pid,'started':time.monotonic()}
            barrier.wait()
            if key!=first:self.assertTrue(events[first].wait(10),'First persisted completion missing')
            self.release(p)
            if fault and key=='research':
                try:stdout,stderr=p.communicate(timeout=.5)
                except subprocess.TimeoutExpired:
                    # Owned real hung executor only. No global process names/signals.
                    p.kill();stdout,stderr=p.communicate(timeout=5)
                self.operations.append({'pid':p.pid,'exit':p.returncode,'actual_fault':fault,'stderr':stderr})
                observations[key]['ended']=time.monotonic()
                raise RuntimeError('Actual isolated executor '+fault+' exit '+str(p.returncode))
            result=self.finish(p);observations[key]['ended']=time.monotonic();return result['result']
        self.engine.executor=executor;self.engine.max_workers=2
        mission=self.engine.create_mission('Audit repository');self.mid=mission['id']
        final=self.engine.run(self.mid)
        self.assertNotEqual(observations['research']['pid'],observations['inventory']['pid'])
        self.assertLess(max(v['started'] for v in observations.values()),min(v['ended'] for v in observations.values()))
        if fault:
            self.assertEqual(self.task('inventory')['status'],'DONE');self.assertEqual(self.task('research')['status'],'FAILED')
            self.assertEqual(self.task('architecture')['status'],'BLOCKED');self.assertEqual(self.task('architecture')['attempt'],0)
            self.assertNotEqual(final['status'],'CLOSED')
            self.assertLess(observations['inventory']['ended'],observations['research']['ended'])
        else:
            self.assertEqual(final['status'],'CLOSED')
            done=[e['task_id'] for e in self.engine.store.query("SELECT * FROM events WHERE type='task_completed' ORDER BY id")]
            self.assertEqual(done[:2],[self.task(first)['id'],self.task('research' if first=='inventory' else 'inventory')['id']])
            self.assertTrue(all(t['attempt']==1 for t in self.engine.store.tasks(self.mid)))
        self.prove({'real_executor_intervals':observations,'fault':fault,'requested_first':first})

    def test_real_executors_finish_inventory_first(self):self.scheduler('inventory')
    def test_real_executors_finish_research_first(self):self.scheduler('research')
    def test_real_executor_exit_isolated_from_independent_work(self):self.scheduler('inventory','exit')
    def test_real_executor_hang_deadline_isolated_from_independent_work(self):self.scheduler('inventory','hang')

    def native_unknown(self,fault):
        self.native();arch=self.claim('dev_architecture');research=self.claim('dev_research')
        host=self.spawn('host',dispatch=arch,fault=fault);self.release(host);self.assertTrue(self.read(host)['host_started'])
        self.engine.native.tool(research,'read_file',{'path':'src/value.py'},'research-inspection')
        self.assertTrue(self.invoke('complete',dispatch=research,response=native_fixture.response())['ok'])
        self.assertEqual(self.task('dev_research')['status'],'DONE')
        self.assertEqual(self.task('dev_code_r0')['attempt'],0)
        if fault=='hang':host.kill()
        host.communicate(timeout=5);self.assertEqual(host.returncode,74 if fault=='exit' else -9)
        self.operations.append({'pid':host.pid,'exit':host.returncode,'fault':fault})
        done=self.task('dev_research');before=self.receipt(arch)
        result=self.invoke('resume',mid=self.mid);self.assertTrue(result['ok'])
        self.assertEqual(self.receipt(arch)['status'],'UNCERTAIN');self.assertEqual(self.receipt(arch)['native_agent_id'],before['native_agent_id'])
        self.assertEqual(self.task('dev_research'),done)
        self.assertFalse(self.invoke('claim',mid=self.mid,tid=self.task('dev_architecture')['id'])['ok'])
        self.assertFalse(self.invoke('claim',mid=self.mid,tid=self.task('dev_code_r0')['id'])['ok'])
        self.assertNotEqual(self.engine.store.mission(self.mid)['status'],'CLOSED')
        self.prove({'fault':fault,'original_handle_preserved':True,'done_independent_preserved':True,'dependent_not_started':True})

    def test_native_worker_exit_keeps_unknown_handle_and_independent_done(self):self.native_unknown('exit')
    def test_native_worker_hang_keeps_unknown_handle_and_independent_done(self):self.native_unknown('hang')

    def test_native_failed_result_blocks_dependent_but_independent_finishes(self):
        self.native();arch=self.claim('dev_architecture');self.engine.native.tool(arch,'read_file',{'path':'src/value.py'},'arch-read')
        denied=self.invoke('complete',dispatch=arch,response=native_fixture.response('blocked'));self.assertTrue(denied['ok']);self.assertFalse(denied['result']['data']['passed'])
        self.assertEqual(self.task('dev_architecture')['status'],'FAILED')
        research=self.claim('dev_research');self.engine.native.tool(research,'read_file',{'path':'src/value.py'},'research-read')
        self.assertTrue(self.invoke('complete',dispatch=research,response=native_fixture.response())['ok'])
        self.invoke('advance',mid=self.mid)
        self.assertEqual(self.task('dev_research')['status'],'DONE');self.assertEqual(self.task('dev_code_r0')['status'],'BLOCKED');self.assertEqual(self.task('dev_code_r0')['attempt'],0)
        self.assertNotEqual(self.engine.store.mission(self.mid)['status'],'CLOSED');self.prove({'independent_after_failure':True})

    def test_concurrent_same_task_claim_has_one_assignment(self):
        self.native();tid=self.task('dev_architecture')['id'];children=[self.spawn('claim',mid=self.mid,tid=tid) for _ in range(4)];self.release(*children);results=[self.finish(p) for p in children]
        self.assertEqual(sum(r['ok'] for r in results),1)
        self.assertEqual(self.task('dev_architecture')['attempt'],1)
        self.assertEqual(len(self.engine.store.query('SELECT * FROM native_dispatches WHERE task_id=?',(tid,))),1)
        self.assertEqual(len(self.engine.store.query('SELECT * FROM watchdog_reservations WHERE task_id=?',(tid,))),1)
        self.prove({'claimants':4,'assignments':1})

    def test_concurrent_conflicting_attach_keeps_one_handle(self):
        self.native();d=self.engine.native.claim(self.mid,self.task('dev_architecture')['id'])['dispatch_id']
        children=[self.spawn('attach',dispatch=d,handle='SIMULATED-TASK5-CONFLICT-'+str(i)) for i in range(2)];self.release(*children);results=[self.finish(p) for p in children]
        self.assertEqual(sum(r['ok'] for r in results),1);saved=self.receipt(d)
        self.assertTrue(self.invoke('attach',dispatch=d,handle=saved['native_agent_id'])['ok'])
        self.assertEqual(self.receipt(d),saved);self.prove({'one_immutable_handle':True})

    def competing_writes(self,same):
        d=self.native(code=True);sha=hashlib.sha256(b'VALUE = 1\n').hexdigest()
        children=[self.spawn('tool',dispatch=d,name='write_file',arguments={'path':'src/value.py','content':'VALUE = '+str(2 if same else 2+i)+'\n','expected_sha256':sha},call_id='same-write' if same else 'competing-write-'+str(i)) for i in range(2)]
        self.release(*children);results=[self.finish(p) for p in children]
        self.assertEqual(sum(r['ok'] for r in results),2 if same else 1)
        physical=[json.loads(x) for x in self.replace_log.read_text().splitlines()];self.assertEqual(len(physical),1)
        receipts=self.engine.store.query("SELECT * FROM native_tool_receipts WHERE dispatch_id=? AND name='write_file'",(d,));self.assertEqual(len(receipts),1 if same else 2)
        if same:self.assertEqual(results[0]['result'],results[1]['result'])
        else:self.assertEqual({r['status'] for r in receipts},{'COMPLETED','DENIED'})
        self.assertIn((self.repo/'src/value.py').read_text(),['VALUE = 2\n','VALUE = 3\n'])
        self.prove({'same_call_id':same,'actual_atomic_replacements':len(physical)})

    def test_concurrent_same_write_receipt_applies_once(self):self.competing_writes(True)
    def test_concurrent_same_file_stale_sha_has_one_winner(self):self.competing_writes(False)

    def test_concurrent_completion_replay_and_conflict_preserve_history(self):
        self.native();d=self.claim('dev_architecture');self.engine.native.tool(d,'read_file',{'path':'src/value.py'},'arch-inspection')
        children=[self.spawn('complete',dispatch=d,response=native_fixture.response()) for _ in range(2)];self.release(*children);results=[self.finish(p) for p in children]
        self.assertTrue(all(r['ok'] for r in results));self.assertEqual(results[0]['result'],results[1]['result']);before=self.preserved()
        conflict=native_fixture.response();conflict['reasoning_summary']='SIMULATED conflicting delivery'
        self.assertFalse(self.invoke('complete',dispatch=d,response=conflict)['ok']);self.assertFalse(self.invoke('tool',dispatch=d,name='read_file',arguments={'path':'src/value.py'},call_id='stale')['ok'])
        self.assertEqual(self.preserved(),before)
        self.assertEqual(len(self.engine.store.query("SELECT * FROM events WHERE task_id=? AND type='task_completed'",(self.task('dev_architecture')['id'],))),1)
        self.prove({'duplicate_completion_applied_once':True,'conflicting_replay_denied':True})

    def test_interrupted_result_delivery_replays_without_rerun(self):
        self.native();d=self.claim('dev_architecture');research=self.claim('dev_research')
        self.engine.native.tool(d,'read_file',{'path':'src/value.py'},'arch-inspection')
        p=self.spawn('complete',dispatch=d,response=native_fixture.response(),interrupt_delivery=True);self.release(p);self.assertTrue(self.read(p)['result_durable']);p.kill();p.communicate(timeout=5);self.assertEqual(p.returncode,-9)
        self.operations.append({'pid':p.pid,'exit':p.returncode,'fault':'result committed but acknowledgement interrupted'})
        done=self.task('dev_architecture');before=self.preserved()
        children=[self.spawn('complete',dispatch=d,response=native_fixture.response()) for _ in range(2)];self.release(*children);results=[self.finish(p) for p in children]
        self.assertTrue(all(r['ok'] for r in results));self.assertEqual(self.preserved(),before)
        self.engine.native.tool(research,'read_file',{'path':'src/value.py'},'research-inspection');self.assertTrue(self.invoke('complete',dispatch=research,response=native_fixture.response())['ok'])
        self.assertEqual(self.task('dev_architecture'),done);self.engine.native.ready(self.mid);self.assertEqual(self.task('dev_code_r0')['status'],'READY')
        self.prove({'real_interrupted_ack_exit':-9,'done_reused':True,'correct_next_dependency':'dev_code_r0'})


    def test_concurrent_distinct_claims_respect_capacity_then_continue(self):
        self.native();keys=('dev_architecture','dev_research')
        children=[self.spawn('claim',mid=self.mid,tid=self.task(key)['id'],max_workers=1) for key in keys]
        self.release(*children);results=[self.finish(p) for p in children]
        self.assertEqual(sum(r['ok'] for r in results),1)
        winner=next(r['result'] for r in results if r['ok']);d=winner['dispatch_id']
        self.engine.native.attach(d,'SIMULATED-TASK5-CAPACITY:'+d,{'test_only':True,'live':False})
        self.engine.native.tool(d,'read_file',{'path':'src/value.py'},'capacity-inspect')
        self.assertTrue(self.invoke('complete',dispatch=d,response=native_fixture.response())['ok'])
        done=self.engine.store.tasks(self.mid)
        loser=next(key for key in keys if self.task(key)['id']!=winner['task_id'])
        next_claim=self.invoke('claim',mid=self.mid,tid=self.task(loser)['id'],max_workers=1)
        self.assertTrue(next_claim['ok']);self.assertEqual(self.task(loser)['attempt'],1)
        old=next(t for t in done if t['id']==winner['task_id'])
        self.assertEqual(next(t for t in self.engine.store.tasks(self.mid) if t['id']==winner['task_id']),old)
        self.prove({'configured_capacity':1,'initial_grants':1,'continues_after_slot_release':True})

    def test_concurrent_different_missions_same_file_have_one_writer(self):
        first=self.native(code=True);first_mid=self.mid
        second=self.native(code=True);second_mid=self.mid
        sha=hashlib.sha256(b'VALUE = 1\n').hexdigest()
        children=[self.spawn('tool',dispatch=d,name='write_file',arguments={'path':'src/value.py','content':'VALUE = '+str(i+2)+'\n','expected_sha256':sha},call_id='cross-mission-write') for i,d in enumerate((first,second))]
        self.release(*children);results=[self.finish(p) for p in children]
        self.assertEqual(sum(r['ok'] for r in results),1)
        physical=[json.loads(x) for x in self.replace_log.read_text().splitlines()];self.assertEqual(len(physical),1)
        loser=(second_mid if results[0]['ok'] else first_mid)
        self.assertEqual(self.engine.store.mission(loser)['status'],'BLOCKED')
        self.assertTrue(all(self.engine.store.mission(mid)['status']!='CLOSED' for mid in (first_mid,second_mid)))
        self.prove({'contending_missions':[first_mid,second_mid],'blocked_mission':loser,'actual_atomic_replacements':1})


if __name__=='__main__':
    if '--worker' in sys.argv:worker()
    else:unittest.main()
