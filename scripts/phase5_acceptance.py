"""Real local-model Phase5 acceptance against isolated clones of this repository.

No test provider or manual source repair. One cached health/capability probe,
one ordinary goal per mission, actual transport receipts and durable gates.
"""
from __future__ import annotations
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT))
from orchestrator.engine import Engine
from orchestrator.local_provider import LocalModelProvider
from orchestrator.agent_runtime import _redact

GOAL=('Add a --compact option to the existing `status` CLI command. '
      'Default status output must remain backward-compatible pretty JSON. '
      'With --compact, emit the same JSON data as one compact JSON line. '
      'The command must remain read-only. Add independent tests for default and compact output.')
POLICY={'writable_paths':['orchestrator/__main__.py','tests/test_cli_status_compact.py'],
        'test_pattern':'test_cli_status_compact.py'}
MODEL='gemma4:12b-it-q4_K_M'

def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.tmp')
    temporary.write_text(json.dumps(_redact(value),ensure_ascii=False,indent=2,default=str)+'\n')
    os.replace(temporary,path)

def git(root,*arguments):
    return subprocess.check_output(['git','-c','core.hooksPath=/dev/null','-C',str(root),*arguments],text=True,timeout=30).strip()

class AuditedLocalProvider(LocalModelProvider):
    """Actual HTTP provider with an audit copy; never synthesizes a response."""
    def __init__(self,directory):
        super().__init__(endpoint='http://127.0.0.1:11434',model=MODEL,strong_model=MODEL,
                         timeout=3600,health_ttl=1800,max_attempts=1,temperature=0)
        self.directory=directory
        self.audit_lock=threading.Lock()
        self.requests=[]
    def _http(self,method,path,body=None):
        with self.audit_lock:
            sequence=len(self.requests)+1
            record={'sequence':sequence,'method':method,'path':path,'request':copy.deepcopy(body),
                    'started_at':datetime.now(timezone.utc).isoformat()}
            self.requests.append(record)
            save(self.directory/f'transport-{sequence:03}.json',record)
        try:
            result=super()._http(method,path,body)
            record['response']=result
            return result
        finally:
            record['ended_at']=datetime.now(timezone.utc).isoformat()
            save(self.directory/f'transport-{sequence:03}.json',record)

def clone(directory,head):
    directory.mkdir(parents=True,exist_ok=False)
    repository=directory/'repository'
    subprocess.run(['git','clone','--no-hardlinks','--no-checkout',str(PROJECT),str(repository)],check=True,capture_output=True,timeout=60)
    git(repository,'checkout','--detach',head)
    assert git(repository,'rev-parse','HEAD')==head
    assert not git(repository,'status','--porcelain')
    assert '--compact' not in (repository/'orchestrator/__main__.py').read_text(), 'Equivalent feature already exists: explicit bounded substitution required'
    return repository

def export(engine,directory,mission_id):
    snapshot=engine.snapshot()
    save(directory/'state-snapshot.json',snapshot)
    routes=[event for event in snapshot['events'] if event['type']=='routing_decision']
    model_results=[event for event in snapshot['events'] if event['type']=='model_result']
    save(directory/'routing-decisions.json',routes)
    save(directory/'model-results.json',model_results)
    save(directory/'watchdog-usage.json',engine.watchdog.report(mission_id))
    broker_diff=__import__('orchestrator.agent_tools',fromlist=['ToolBroker']).ToolBroker(engine.project_root,engine.artifacts_root/mission_id,POLICY)._git_diff()
    (directory/'code-agent.diff').write_text(broker_diff['diff'])
    return snapshot,model_results,broker_diff

def verify_final(engine,directory,mission_id):
    snapshot,results,diff=export(engine,directory,mission_id)
    mission=engine.store.mission(mission_id)
    tasks=[task for task in snapshot['tasks'] if not task.get('superseded')]
    assert mission['status']=='CLOSED', [(t['key'],t['status'],t['error']) for t in tasks]
    assert tasks and all(t['status']=='DONE' for t in tasks)
    assert all(item['data']['metrics']['finish_reason']=='stop' for item in results)
    assert results and all(item['data']['route']['backend']=='local-openai-compatible' and not item['data']['route']['test_only'] for item in results)
    for item in results:
        route,metrics=item['data']['route'],item['data']['metrics']
        assert all(route[key]==metrics[key] for key in ('model','reasoning_effort','max_tokens','temperature'))
        assert route['fallback']['allowed'] is False
    assert diff['diff'] and not diff['truncated']
    changed=git(engine.project_root,'diff','--name-only','HEAD').splitlines()
    untracked=git(engine.project_root,'ls-files','--others','--exclude-standard').splitlines()
    assert set(changed+untracked) <= set(POLICY['writable_paths']),changed+untracked
    for t in tasks:
        data=(t['result'] or {}).get('data',{})
        if t['role'] in {'QA','PRODUCT_ACCEPTANCE'}:
            assert data.get('independent_review_evidence'),t['key']
            assert data['mandatory_tests']['passed'],t['key']
        if t['role']=='SECURITY': assert data['mandatory_security']['passed'],data
    frozen=engine.artifacts_root/mission_id/'source-freeze.json'
    assert frozen.is_file()
    from orchestrator.development import source_snapshot
    assert json.loads(frozen.read_text())==source_snapshot(engine)
    cli_state=directory/'cli-status-state'
    cli=[sys.executable,'-m','orchestrator','--project',str(engine.project_root),'--state-dir',str(cli_state),'status']
    pretty=subprocess.run(cli,cwd=engine.project_root,text=True,capture_output=True,timeout=30,check=True).stdout
    compact=subprocess.run([*cli,'--compact'],cwd=engine.project_root,text=True,capture_output=True,timeout=30,check=True).stdout
    assert json.loads(pretty)==json.loads(compact), 'CLI outputs differ'
    assert len(pretty.strip().splitlines())>1 and len(compact.strip().splitlines())==1
    assert git(engine.project_root,'diff','--name-only','HEAD').splitlines()==changed
    save(directory/'cli-output.json',{'pretty':pretty,'compact':compact,'equal_data':True,'source_unchanged':True})
    report={'status':'LIVE_ACCEPTANCE_PASS','not_live_ai_proof':False,'mission_id':mission_id,
            'candidate_HEAD':git(engine.project_root,'rev-parse','HEAD'),'goal':GOAL,'policy':POLICY,
            'provider':engine.agent_provider.cached_status(),'model_calls':len(results),
            'changed_paths':changed+untracked,'task_statuses':{t['key']:t['status'] for t in tasks},
            'evidence':{'snapshot':'state-snapshot.json','routes':'routing-decisions.json','model_results':'model-results.json',
                        'diff':'code-agent.diff','freeze':str(frozen),'cli':'cli-output.json'},
            'manual_quality_review':'PENDING: exact source diff and independent gate artifacts must be inspected'}
    save(directory/'acceptance-report.json',report)
    return report

def run(provider,directory,head,watchdog=False):
    repository=clone(directory,head)
    engine=Engine(repository,directory/'state',agent_provider=provider,max_workers=2)
    mission=engine.create_development_mission(GOAL,POLICY,max_repairs=2)
    mission_id=mission['id']
    save(directory/'active-operation.json',{'pid':os.getpid(),'mission_id':mission_id,'candidate_HEAD':head,'mode':'real_watchdog' if watchdog else 'real_live'})
    save(directory/'initial-task-graph.json',engine.store.tasks(mission_id))
    checkpoint=PROJECT/'.runtime/phase5-checkpoint.json'
    prior=json.loads(checkpoint.read_text())
    prior.update(active_operation={'pid':os.getpid(),'mission_id':mission_id,'directory':str(directory)},next_action='Finish this same foreground real acceptance; do not duplicate',reason_for_PARK=None)
    save(checkpoint,prior)
    try:
        if watchdog: engine.configure_mission_budget(mission_id,{'model_calls':8})
        result=engine.run(mission_id)
        export(engine,directory,mission_id)
        if watchdog:
            assert result['status']=='PAUSED_LIMIT',result['status']
            before=engine.snapshot()
            done={t['id']:t['attempt'] for t in before['tasks'] if t['status']=='DONE'}
            assert done,'Limit acceptance requires a completed real model task before pause'
            calls=engine.watchdog.report(mission_id)['resources']['model_calls']['accounted']
            assert calls==8,calls
            assert before['checkpoints']
            save(directory/'pause-evidence.json',{'status':result['status'],'mission_id':mission_id,'DONE_attempts':done,
                 'model_calls':calls,'snapshot':before,'usage':engine.watchdog.report(mission_id)})
            sessions_before={t['id']:engine.journal.load(t['id']) for t in before['tasks'] if engine.journal.load(t['id'])}
            engine.configure_mission_budget(mission_id,{'model_calls':100})
            result=engine.run(mission_id)
            after=engine.snapshot()
            assert all(t['attempt']==done[t['id']] for t in after['tasks'] if t['id'] in done)
            for task_id, session in sessions_before.items():
                current=engine.journal.load(task_id)
                assert current['called'][:len(session['called'])]==session['called'], 'Completed tool observations were replaced or repeated'
            save(directory/'resume-evidence.json',{'same_mission_id':mission_id,'DONE_attempts_preserved':True,'completed_tool_observations_preserved':True,
                'status':result['status'],'budget_update':'Engine.configure_mission_budget; only model_calls 8 -> 100',
                'usage':engine.watchdog.report(mission_id)})
        return verify_final(engine,directory,mission_id)
    except BaseException as error:
        export(engine,directory,mission_id)
        save(directory/'failure.json',{'error':type(error).__name__,'reason':str(error),'mission_id':mission_id,
             'status':engine.store.mission(mission_id)['status']})
        raise
    finally: engine.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode',choices=('live','watchdog','both'),default='both')
    parser.add_argument('--output-root',type=Path,default=PROJECT/'.runtime',
                        help='Fresh acceptance parent below .runtime; retains earlier failed runs')
    arguments=parser.parse_args()
    output=arguments.output_root.resolve()
    if not output.is_relative_to((PROJECT/'.runtime').resolve()):
        parser.error('Acceptance output must remain below the project .runtime directory')
    head=git(PROJECT,'rev-parse','HEAD')
    assert git(PROJECT,'branch','--show-current')=='main'
    assert not git(PROJECT,'status','--porcelain','--untracked-files=no'), 'Commit verified candidate before cloning'
    for name in (('phase5-live-acceptance',) if arguments.mode=='live' else ('phase5-limit-acceptance',) if arguments.mode=='watchdog' else ('phase5-live-acceptance','phase5-limit-acceptance')):
        assert not (output/name).exists(), 'Existing acceptance directory: resume its mission, never duplicate it'
    audit=PROJECT/'.runtime/phase5-provider-audit'/('probe-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+str(os.getpid()))
    provider=AuditedLocalProvider(audit)
    health=provider.status()  # The only explicit bounded inventory/health/capability probe.
    proof={'status':health,'metrics':provider.call_metrics(),'candidate_HEAD':head,'audit_directory':str(audit)}
    save(audit/'probe-result.json',proof)
    save(PROJECT/'.runtime/phase5/provider-probe.json',proof)
    assert health['available'] and health['healthy'],health
    if arguments.mode in ('live','both'):
        print(json.dumps(run(provider,output/'phase5-live-acceptance',head)),flush=True)
    if arguments.mode in ('watchdog','both'):
        print(json.dumps(run(provider,output/'phase5-limit-acceptance',head,True)),flush=True)

if __name__=='__main__': main()
