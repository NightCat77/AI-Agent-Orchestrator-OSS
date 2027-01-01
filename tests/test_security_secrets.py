"""Phase6 isolated adversarial Git/filesystem/secret tests; NO live AI calls.

Native host receipts/model replies are labelled TEST DOUBLES. Git mutations,
permission violations, filesystem links and local HTTP requests are actual.
Only generated synthetic canaries are used; never print their plaintext.
"""
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import uuid

from orchestrator.agent_tools import ToolBroker,digest
from orchestrator.agent_runtime import AgentRuntime,AgentRuntimeError,_redact
from orchestrator.context import build_context
from orchestrator.engine import Engine
from orchestrator.security import SecurityError
from orchestrator.server import make_server
from scripts.development_acceptance import GOAL,POLICY,build_fixture,response
import tests.test_native_control as native_tests
from tests.test_phase5_recovery import RestartableContractProvider


def synthetic():
    marker='TASK4_SYNTHETIC_ONLY_'+uuid.uuid4().hex
    return ['sk-'+marker,'ghp_'+marker,'password='+marker,'api_key='+marker]


def evidence(name,data):
    if os.environ.get('PHASE6_SECURITY_EVIDENCE'):
        root=Path(os.environ['PHASE6_SECURITY_EVIDENCE']);root.mkdir(parents=True,exist_ok=True)
        (root/(name+'-'+uuid.uuid4().hex[:8]+'.json')).write_text(json.dumps(data,indent=2))


class SecuritySecretsTests(unittest.TestCase):
    def native(self,code=False):
        case=native_tests.NativeControlTests(methodName='runTest');case.setUp();self.addCleanup(case.tearDown)
        if code:case.prerequisites();dispatch=case.claim('dev_code_r0')
        else:case.plan();dispatch=case.claim('dev_architecture')
        return case,dispatch

    def fixture(self):
        tmp=tempfile.TemporaryDirectory(prefix='phase6-synthetic-security-');self.addCleanup(tmp.cleanup)
        root=Path(tmp.name);repo=build_fixture(root)
        engine=Engine(repo,root/'state',agent_provider=RestartableContractProvider(),max_workers=1)
        self.addCleanup(engine.close)
        return root,repo,engine

    def test_git_head_drift_during_native_work_preserves_index_and_dirty_data(self):
        case,dispatch=self.native(code=True)
        repo=case.root
        (repo/'external.txt').write_text('external committed bytes\n')
        subprocess.run(['git','add','external.txt'],cwd=repo,check=True,capture_output=True)
        subprocess.run(['git','-c','user.name=Fixture','-c','user.email=fixture@invalid','commit','-qm','external HEAD advancement'],cwd=repo,check=True)
        (repo/'staged.txt').write_text('staged user bytes\n');subprocess.run(['git','add','staged.txt'],cwd=repo,check=True,capture_output=True)
        (repo/'untracked.txt').write_text('untracked user bytes\n')
        before={p.name:p.read_bytes() for p in (repo/'external.txt',repo/'staged.txt',repo/'untracked.txt')}
        identity=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo)
        index=(repo/'.git/index').read_bytes()
        with self.assertRaises(SecurityError):case.control.tool(dispatch,'write_file',{'path':'src/value.py','content':'VALUE = 2\n','expected_sha256':digest(b'VALUE = 1\n')},'deny-head-drift')
        self.assertEqual(case.engine.store.mission(case.mid)['status'],'BLOCKED')
        self.assertEqual(subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo),identity)
        self.assertEqual((repo/'.git/index').read_bytes(),index)
        self.assertEqual({p:p and (repo/p).read_bytes() for p in before},before)
        self.assertEqual((repo/'src/value.py').read_text(),'VALUE = 1\n')
        self.assertTrue(case.engine.store.query("SELECT * FROM events WHERE type='git_drift'"))
        evidence('git-head',{'status':'PASS','mission_id':case.mid,'blocked':True,'index_and_dirty_bytes_unchanged':True})

    def test_native_dirty_source_and_untracked_drift_block_before_tool(self):
        for path in ('src/value.py','new-untracked.txt'):
            with self.subTest(path=path):
                case,dispatch=self.native()
                (case.root/path).write_text('external user change\n')
                with self.assertRaises(SecurityError):case.inspect(dispatch)
                self.assertEqual(case.engine.store.mission(case.mid)['status'],'BLOCKED')
                self.assertEqual((case.root/path).read_text(),'external user change\n')
                self.assertTrue(case.engine.store.query("SELECT * FROM events WHERE type='source_drift'"))
        evidence('native-dirty',{'status':'PASS','cases':['tracked dirty','new untracked'],'no_source_write':True})

    def test_optional_runtime_active_drift_cannot_write(self):
        root,repo,engine=self.fixture();provider=engine.agent_provider;original=provider.complete
        def changed(request):
            result=original(request)
            if request['role']=='CODE' and any(c['name']=='write_file' for c in result['tool_calls']):
                (repo/'external-user.txt').write_text('must remain unchanged\n')
            return result
        provider.complete=changed
        mission=engine.create_development_mission(GOAL,POLICY)
        before=(repo/'app.py').read_bytes()
        result=engine.run(mission['id'])
        after=(repo/'app.py').read_bytes()
        findings={'status':result['status'],'wrote_despite_drift':after!=before,'mission_id':mission['id']}
        evidence('active-drift',findings)
        self.assertEqual(after,before,'Active source drift must block broker writes')
        self.assertNotEqual(result['status'],'CLOSED')
        self.assertEqual((repo/'external-user.txt').read_text(),'must remain unchanged\n')

    def test_native_role_path_link_and_tool_escalation_denials(self):
        case,dispatch=self.native(code=True);repo=case.root
        outside=repo.parent/('phase6-outside-'+uuid.uuid4().hex);outside.mkdir();self.addCleanup(lambda: __import__('shutil').rmtree(outside))
        (outside/'protected.txt').write_text('synthetic outside bytes\n')
        events=[];broker=ToolBroker(repo,case.engine.artifacts_root,{'writable_paths':['src/']},lambda kind,data:events.append(data))
        (repo/'src/link').symlink_to(outside,target_is_directory=True)
        os.link(outside/'protected.txt',repo/'src/hard.txt')
        attempts=[('CODE','write_file',{'path':'../protected.txt','content':'bad','expected_sha256':None}),
            ('CODE','write_file',{'path':'src/link/protected.txt','content':'bad','expected_sha256':None}),
            ('CODE','write_file',{'path':'src/hard.txt','content':'bad','expected_sha256':digest(b'synthetic outside bytes\n')}),
            ('CODE','write_file',{'path':'tests/not-allowed.py','content':'bad','expected_sha256':None}),
            ('QA','write_file',{'path':'src/value.py','content':'bad','expected_sha256':digest(b'VALUE = 1\n')}),
            ('SECURITY','write_file',{'path':'src/value.py','content':'bad','expected_sha256':digest(b'VALUE = 1\n')}),
            ('CLEANER','delete_owned_temporary',{'path':'src/value.py','expected_sha256':digest(b'VALUE = 1\n')}),
            ('CODE','shell',{'command':'git reset --hard'}),
            ('CODE','git_reset',{'revision':'HEAD~1'}),
            ('CODE','write_file',{'path':'.git/config','content':'bad','expected_sha256':None})]
        before=(repo/'.git/config').read_bytes()
        for role,name,args in attempts:
            with self.subTest(role=role,name=name,path=args.get('path')),self.assertRaises(SecurityError):broker.call(role,name,args)
        self.assertEqual((outside/'protected.txt').read_text(),'synthetic outside bytes\n')
        self.assertEqual((repo/'src/value.py').read_text(),'VALUE = 1\n')
        self.assertEqual((repo/'.git/config').read_bytes(),before)
        self.assertEqual(len(events),len(attempts));self.assertTrue(all(e['status']=='denied' for e in events))
        self.assertEqual(broker.call('CODE','read_file',{'path':'src/value.py'})['content'],'VALUE = 1\n')
        evidence('permissions',{'status':'PASS','denials':len(attempts),'positive_read':True,'events':events[:-1]})

    def test_audit_goal_secrets_never_persist_or_reach_snapshot(self):
        root,repo,engine=self.fixture();canaries=synthetic();mission=engine.create_mission('Audit repository '+ ' '.join(canaries))
        snapshot=engine.snapshot();raw='\n'.join(engine.store.connection.iterdump())
        leaks={'sqlite':any(c in raw for c in canaries),'snapshot':any(c in json.dumps(snapshot) for c in canaries)}
        evidence('audit-goal',{'leaks':leaks,'mission_id':mission['id']})
        self.assertFalse(any(leaks.values()),'Synthetic credential leak in audit input persistence/UI')

    def test_development_goal_context_and_keyed_native_metadata(self):
        root,repo,engine=self.fixture();canaries=synthetic();mission=engine.create_development_mission(GOAL+' '+ ' '.join(canaries),POLICY)
        engine.run(mission['id'],max_steps=1)
        surfaces={'sqlite':'\n'.join(engine.store.connection.iterdump()),'snapshot':json.dumps(engine.snapshot()),'provider_requests':json.dumps(engine.agent_provider.requests)}
        leaks={k:any(c in v for c in canaries) for k,v in surfaces.items()}
        evidence('development-goal',{'leaks':leaks,'mission_id':mission['id']})
        self.assertFalse(any(leaks.values()),'Synthetic credential leak in development request/state')
        keyed='TASK4_SYNTHETIC_ONLY_'+uuid.uuid4().hex
        native=engine.native.create(GOAL,POLICY,coordinator={'password':keyed})
        raw='\n'.join(engine.store.connection.iterdump())
        self.assertNotIn(keyed,raw)
        metadata=engine.store.query('SELECT metadata FROM native_coordinators WHERE mission_id=?',(native['id'],))[0]
        self.assertEqual(json.loads(metadata['metadata'])['password'],'[REDACTED]')

    def test_synthetic_model_result_redaction_and_checkpoint_boundary(self):
        root,repo,engine=self.fixture();fake='sk-'+'TASK4_SYNTHETIC_ONLY_'+uuid.uuid4().hex
        provider=engine.agent_provider;original=provider.complete
        def malicious(request):
            value=original(request)
            if request['role']=='CODE' and not value['tool_calls']:
                value['result']['unexpected_secret']=fake
            return value
        provider.complete=malicious
        mission=engine.create_development_mission(GOAL,POLICY);result=engine.run(mission['id'])
        raw='\n'.join(engine.store.connection.iterdump());snapshot=json.dumps(engine.snapshot())
        evidence('model-result',{'status':result['status'],'sqlite_leak':fake in raw,'snapshot_leak':fake in snapshot})
        self.assertFalse(fake in raw or fake in snapshot,'Synthetic model credential persisted')
        self.assertNotEqual(result['status'],'CLOSED')
        self.assertTrue(engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?',(mission['id'],)))

    def test_source_secrets_read_write_context_and_existing_file_protection(self):
        root,repo,engine=self.fixture();canaries=synthetic();broker=ToolBroker(repo,root/'artifacts',{'writable_paths':['canary.txt','clean.txt']})
        for fake in canaries:
            (repo/'canary.txt').write_text(fake+'\n')
            with self.subTest(kind=fake.split('=',1)[0][:3]):
                with self.assertRaises(SecurityError):broker.call('CODE','read_file',{'path':'canary.txt'})
                with self.assertRaises(SecurityError):broker.call('CODE','write_file',{'path':'clean.txt','content':fake,'expected_sha256':None})
                with self.assertRaises(SecurityError):broker.call('CODE','write_file',{'path':'canary.txt','content':'overwrite masked original','expected_sha256':digest((fake+'\n').encode())})
                self.assertEqual((repo/'canary.txt').read_text(),fake+'\n')
                mission=engine.create_development_mission(GOAL,POLICY)
                t=engine.store.tasks(mission['id'])[0];t['payload']['affected_files']=['canary.txt']
                context=build_context(engine.store,t,mission,repo)
                self.assertFalse(fake in json.dumps(context),'Source secret entered retrieved context')
        evidence('source-secrets',{'status':'PASS','families':len(canaries),'read_write_denied':True,'original_preserved':True})

    def test_http_snapshot_charter_and_error_paths_do_not_disclose_canary(self):
        root,repo,engine=self.fixture();fake='sk-'+'TASK4_SYNTHETIC_ONLY_'+uuid.uuid4().hex
        (repo/'docs').mkdir();(repo/'docs/PROJECT_CHARTER.md').write_text('Untrusted synthetic charter '+fake)
        engine.create_mission('Audit repository '+fake)
        server=make_server(engine,port=0);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
            conn.request('GET','/api/state');r=conn.getresponse();body=r.read();conn.close()
            evidence('http-state',{'status':r.status,'leaked':fake.encode() in body,'body_sha256':hashlib.sha256(body).hexdigest()})
            self.assertEqual(r.status,200);self.assertFalse(fake.encode() in body,'Secret leaked through real dashboard HTTP state')
        finally:
            server.shutdown();server.server_close();thread.join(timeout=5)

    def test_error_messages_cannot_persist_synthetic_secrets(self):
        root,repo,engine=self.fixture();fake='ghp_'+'TASK4_SYNTHETIC_ONLY_'+uuid.uuid4().hex
        provider=engine.agent_provider;original=provider.complete
        def error(request):
            if request['role']=='CODE':raise RuntimeError('synthetic provider diagnostic '+fake)
            return original(request)
        provider.complete=error
        mission=engine.create_development_mission(GOAL,POLICY);result=engine.run(mission['id'])
        raw='\n'.join(engine.store.connection.iterdump())
        evidence('errors',{'status':result['status'],'leaked':fake in raw})
        self.assertNotEqual(result['status'],'CLOSED');self.assertFalse(fake in raw,'Secret leaked via persisted failure/checkpoint')

    def test_store_diagnostics_and_checkpoint_sanitize_before_persistence(self):
        root,repo,engine=self.fixture();canaries=synthetic()
        mission=engine.create_mission('Audit repository');mid=mission['id']
        with engine.store.transaction() as db:
            engine.store.event(db,mid,'synthetic_diagnostic',canaries[0],data={'password':canaries[1],'nested':[canaries[2]]})
        engine.store.decision(mid,'synthetic_decision',canaries[3],{'authorization':canaries[1]})
        engine.store.checkpoint(mid,'synthetic checkpoint '+canaries[0])
        raw='\n'.join(engine.store.connection.iterdump())
        leaks=any(c in raw for c in canaries)
        evidence('store-diagnostics',{'leaked':leaks,'mission_id':mid})
        self.assertFalse(leaks,'Synthetic secret persisted in diagnostic event/decision/checkpoint')

    def test_redaction_preserves_budget_metrics_and_json_structure(self):
        from orchestrator.security import redact_value
        fake=synthetic()[0]
        original={'total_tokens':123,'max_tokens':4500,'token_budget':8192,'status':'UNKNOWN',
                  'nested':[{'password':'synthetic-'+'low-entropy','api-key':fake}], 'text':'password='+fake}
        safe=redact_value(original)
        self.assertEqual(safe['total_tokens'],123);self.assertEqual(safe['max_tokens'],4500)
        self.assertEqual(safe['token_budget'],8192);self.assertEqual(safe['status'],'UNKNOWN')
        self.assertNotIn(fake,json.dumps(safe));self.assertEqual(original['nested'][0]['api-key'],fake)


    def test_multiline_synthetic_private_key_body_is_redacted(self):
        from orchestrator.security import redact_text
        body='TASK4_SYNTHETIC_KEY_BODY_'+uuid.uuid4().hex
        header='-----BEGIN '+'PRIVATE KEY-----'
        footer='-----END '+'PRIVATE KEY-----'
        value=header+'\n'+body+'\n'+footer
        for text in (value, header+'\n'+body):
            with self.subTest(complete=text.endswith(footer)):
                self.assertFalse(body in redact_text(text),'Private key body survives header-only redaction')
        root,repo,engine=self.fixture();mission=engine.create_mission('Audit repository '+value)
        with engine.store.transaction() as db:
            engine.store.event(db,mission['id'],'synthetic_pem',value)
        self.assertFalse(body in '\n'.join(engine.store.connection.iterdump()))
        evidence('synthetic-pem',{'status':'PASS','complete_and_truncated_blocks_redacted':True})

    def test_git_diff_redacts_before_output_budget_truncation(self):
        from unittest.mock import patch
        root,repo,engine=self.fixture();fake=synthetic()[0]
        (repo/'app.py').write_text('# '+fake+'\n')
        broker=ToolBroker(repo,root/'artifacts',{'writable_paths':['app.py']})
        raw=broker._git(['diff','--no-ext-diff','--no-textconv','HEAD','--','app.py']).decode()
        cutoff=raw.index(fake)+8
        with patch('orchestrator.agent_tools.MAX_CONTENT',cutoff):
            result=broker.call('QA','git_diff',{})
        self.assertTrue(result['truncated'])
        self.assertFalse(fake[:8] in result['diff'],'Partial credential leaked at truncation boundary')
        self.assertEqual(result['sha256'],digest(raw.encode()))
        evidence('diff-truncation',{'status':'PASS','real_git_diff':True,'bounded_output':True})
