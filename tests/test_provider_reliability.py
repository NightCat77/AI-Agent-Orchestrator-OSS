"""Controlled REAL loopback/process faults; model replies are TEST DOUBLES.

No Ollama, Codex, paid service, user network or Secure Tunnel is contacted.
These tests prove transport/recovery policy, NEVER live-AI quality/availability.
"""
from __future__ import annotations
import copy
import datetime
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from orchestrator.agent_runtime import MalformedModelOutput, ProviderRequestError, ProviderTimeout
from orchestrator.adapters import OpenAIAdapter
from orchestrator.engine import Engine
from orchestrator.local_provider import LocalModelProvider
from scripts.development_acceptance import ContractTestProvider, GOAL, POLICY, build_fixture, response

MODEL = 'labelled-protocol-double-NOT-AI'


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    with temporary.open('w') as stream:
        json.dump(value, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def serve(root, port):
    """Separate own process. Real HTTP/TCP; deterministic labelled payloads."""
    root = Path(root)
    contract = ContractTestProvider(defect=False)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *unused):
            pass
        def send_payload(self, value, status=200, extra_length=0):
            raw = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw) + extra_length))
            self.send_header('Connection', 'close')
            if status == 429:
                self.send_header('Retry-After', '1')
            self.end_headers()
            self.close_connection = True
            try:
                self.wfile.write(raw)
                self.wfile.flush()
            except OSError:
                pass
        def do_GET(self):
            self.send_payload({'data': [{'id': MODEL}]})
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            data = json.loads(body['messages'][1]['content'])
            role = data.get('role', 'DIRECT_BOUNDARY')
            tools = data.get('tool_results', [])
            mode = json.loads((root/'mode.json').read_text())
            fault = mode.get('fault', 'healthy')
            applies = (mode.get('target', 'ALL') in {'ALL', role}
                       and len(tools) >= mode.get('after_tools', 0))
            if not applies:
                fault = 'healthy'
            with (root/'requests.jsonl').open('a') as log:
                log.write(json.dumps({'timestamp': stamp(), 'pid': os.getpid(),
                    'role': role, 'tool_results_count': len(tools), 'fault': fault,
                    'model': body['model'], 'provenance': 'TEST_DOUBLE_model_REAL_LOOPBACK_HTTP'})+'\n')
                log.flush()
                os.fsync(log.fileno())
            if fault == 'timeout':
                threading.Event().wait(0.8)  # Bounded deliberate stalled server, not polling.
                self.close_connection = True
                return
            if fault == 'disconnect':
                os._exit(74)  # Actual own endpoint process death during the request.
            if fault == 'rate_limit':
                self.send_payload({'error': 'LABELLED simulated rate limit; not actual quota'}, 429)
                return
            if fault == 'invalid':
                self.send_payload(b'{ invalid LABELLED model JSON')
                return
            if role == 'HEALTH_CHECK':
                nonce = data['instruction'].split(' exactly ')[1].split('.')[0]
                value = response(health_token=nonce)
            elif 'task' in data:
                contract._steps[data['task']['id']] = len(tools)
                value = contract.complete({'role': role, 'task': data['task'], 'tool_results': tools})
            else:
                value = response()
            message = {'content': json.dumps(value)}
            if fault in {'refusal', 'refusal_with_json'}:
                message['refusal'] = 'LABELLED model refusal; not an external AI response'
                if fault == 'refusal':
                    message['content'] = None
            env = {'model': body['model'], 'choices': [{'finish_reason': 'stop', 'message': message}],
                'usage': {'prompt_tokens': 10, 'completion_tokens': 5, 'total_tokens': 15}}
            self.send_payload(env, extra_length=17 if fault == 'short_frame' else 0)

    class Server(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
    server = Server(('127.0.0.1', int(port)), Handler)
    print(json.dumps({'port': server.server_address[1], 'pid': os.getpid(), 'test_only': True}), flush=True)
    server.serve_forever()


class LoopbackProcess:
    def __init__(self, root):
        self.root = root/'endpoint'
        self.root.mkdir()
        self.port = 0
        self.process = None
        self.mode('healthy')
    def mode(self, fault, target='ALL', after_tools=0):
        write_json(self.root/'mode.json', {'fault': fault, 'target': target, 'after_tools': after_tools})
    def start(self):
        self.stderr = (self.root/'server-stderr.log').open('a')
        self.process = subprocess.Popen([sys.executable, '-m', 'tests.test_provider_reliability', '--server', str(self.root), str(self.port)],
            cwd=Path(__file__).resolve().parents[1], stdout=subprocess.PIPE, stderr=self.stderr, text=True)
        ready, _, _ = select.select([self.process.stdout], [], [], 5)
        if not ready:
            self.stop()
            raise AssertionError('Own loopback process did not become ready within 5s')
        info = json.loads(self.process.stdout.readline())
        self.port = info['port']
        self.pid = info['pid']
    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()  # ONLY our test subprocess, never Windows Host/tunnel.
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
            self.process.stdout.close()
            self.stderr.close()
    def provider(self):
        return LocalModelProvider(endpoint='http://127.0.0.1:'+str(self.port), model=MODEL,
                                  timeout=0.3, health_ttl=60, max_attempts=1)
    def requests(self):
        path = self.root/'requests.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class ProviderReliabilityTests(unittest.TestCase):
    def setUp(self):
        evidence = os.environ.get('PHASE6_RELIABILITY_EVIDENCE')
        if evidence:
            root = Path(evidence)/'runs'; root.mkdir(parents=True, exist_ok=True)
            self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName+'-', dir=root))
        else:
            temp = tempfile.TemporaryDirectory(prefix='labelled-network-reliability-')
            self.addCleanup(temp.cleanup)
            self.root = Path(temp.name)
        self.endpoint = LoopbackProcess(self.root)
        self.addCleanup(self.endpoint.stop)
        self.endpoint.start()
    def engine(self, repo, state):
        engine = Engine(repo, state, agent_provider=self.endpoint.provider(), max_workers=1)
        self.addCleanup(engine.close)
        return engine
    def events(self, engine, mission):
        return engine.store.query('SELECT type,data FROM events WHERE mission_id=?', (mission,))
    def writes(self, engine, mission):
        return [json.loads(e['data']) for e in self.events(engine, mission)
                if e['type']=='tool_call' and json.loads(e['data']).get('tool')=='write_file']
    def scenario(self, fault, health=False):
        repo = build_fixture(self.root)
        state = self.root/'state'
        first = self.engine(repo, state)
        mission = first.create_development_mission(GOAL, POLICY)['id']
        self.assertEqual(first.run(mission, max_steps=3)['status'], 'PAUSED')
        done = {t['id']: t['attempt'] for t in first.store.tasks(mission) if t['status']=='DONE'}
        self.assertEqual(len(done), 3)
        checkpoints = first.store.query('SELECT * FROM checkpoints WHERE mission_id=?', (mission,))
        first.close()
        if fault == 'unavailable':
            self.endpoint.stop()
        else:
            self.endpoint.mode(fault, 'HEALTH_CHECK' if health else 'CODE', 0 if health else 2)
        failed_engine = self.engine(repo, state)
        started = time.monotonic()
        failed = failed_engine.run(mission, max_steps=1)
        self.assertIn(failed['status'], {'BLOCKED','PAUSED'})
        self.assertNotEqual(failed['status'], 'CLOSED')
        self.assertLess(time.monotonic()-started, 5)
        failed_tasks = failed_engine.store.tasks(mission)
        self.assertTrue(all(t['attempt']==done[t['id']] for t in failed_tasks if t['id'] in done))
        after_cp = failed_engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?', (mission,))
        self.assertGreaterEqual(len(after_cp), len(checkpoints))
        self.assertTrue({c['id'] for c in checkpoints}.issubset({c['id'] for c in after_cp}))
        before_write = self.writes(failed_engine, mission)
        failed_events = self.events(failed_engine, mission)
        negative = {'status': failed['status'], 'tasks': failed_tasks,
            'attempts': failed_engine.store.query('SELECT * FROM attempts'),
            'checkpoints_count': len(after_cp), 'events': failed_events,
            'writes_completed': before_write, 'endpoint_requests': self.endpoint.requests()}
        write_json(self.root/'negative.json', negative)
        self.assertTrue(any(e['type'] in {'model_failed','model_unavailable'} for e in failed_events))
        if not health and fault != 'unavailable':
            self.assertEqual(len(before_write), 1)
            self.assertEqual(len([r for r in self.endpoint.requests() if r['fault']==fault]),1)
        failed_engine.close()
        self.endpoint.mode('healthy')
        if fault in {'unavailable','disconnect'}:
            if fault=='disconnect':
                self.assertEqual(self.endpoint.process.wait(timeout=3), 74)
                self.endpoint.stop()
            self.endpoint.start()
        resumed = self.engine(repo, state)
        result = resumed.run(mission)
        self.assertEqual(result['id'], mission)
        self.assertEqual(result['status'],'CLOSED', [(t['key'],t['status'],t['error']) for t in resumed.store.tasks(mission)])
        tasks = resumed.store.tasks(mission)
        self.assertTrue(all(t['attempt']==done[t['id']] for t in tasks if t['id'] in done))
        final_writes = self.writes(resumed, mission)
        self.assertEqual(len(final_writes), 2)
        self.assertEqual(len({w['arguments']['path'] for w in final_writes}), 2)
        self.assertTrue(all(w['status']=='completed' for w in final_writes))
        attempts = resumed.store.query('SELECT * FROM attempts')
        if before_write:
            self.assertTrue(any(a['status']=='FAILED' for a in attempts))
            self.assertTrue(resumed.journal.load(next(t for t in tasks if t['key']=='dev_code_r0')['id'])['called'])
        proof = {'provenance':'REAL_LOOPBACK_TRANSPORT_AND_OWN_PROCESS_FAULT; TEST_DOUBLE_MODEL_NOT_EXTERNAL_AI',
            'fault':fault, 'phase':'health_preflight' if health or fault=='unavailable' else 'inference',
            'mission_id':mission,'negative_result':failed['status'],'final_result':result['status'],
            'DONE_before':done,'DONE_after':{t['id']:t['attempt'] for t in tasks if t['id'] in done},
            'checkpoint_count_before':len(checkpoints),'checkpoint_count_after':len(after_cp),
            'writes_before_recovery':len(before_write),'final_write_count':len(final_writes),
            'no_duplicate_writes':True,'requests':self.endpoint.requests(),'attempts':attempts,
            'events':self.events(resumed, mission),'external_AI_calls':0}
        write_json(self.root/'proof.json', proof)
    def test_unavailable_process_recovery(self):
        self.scenario('unavailable')
    def test_timeout_recovery(self):
        self.scenario('timeout')
    def test_disconnect_recovery(self):
        self.scenario('disconnect')
    def test_invalid_response_recovery(self):
        self.scenario('invalid', health=True)
    def test_rate_limit_recovery(self):
        self.scenario('rate_limit')
    def test_model_refusal_recovery(self):
        self.scenario('refusal', health=True)
    def test_retry_exhaustion_never_becomes_pass(self):
        repo = build_fixture(self.root)
        state = self.root/'state'
        engine = self.engine(repo, state)
        mission = engine.create_development_mission(GOAL, POLICY)['id']
        engine.run(mission, max_steps=3)
        done = {t['id']:t['attempt'] for t in engine.store.tasks(mission) if t['status']=='DONE'}
        self.endpoint.mode('rate_limit', 'CODE', after_tools=2)
        result = engine.run(mission)
        self.assertEqual(result['status'], 'FAILED')
        task = next(t for t in engine.store.tasks(mission) if t['key']=='dev_code_r0')
        failures = [r for r in self.endpoint.requests() if r['fault']=='rate_limit']
        self.assertEqual(task['attempt'], task['max_attempts'])
        self.assertEqual(len(failures), task['max_attempts'])
        attempts = engine.store.query('SELECT * FROM attempts WHERE task_id=?',(task['id'],))
        self.assertTrue(all(a['status']=='FAILED' for a in attempts))
        self.assertTrue(engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?',(mission,)))
        self.assertEqual(len(self.writes(engine,mission)),1,'Completed write must not repeat on retry')
        self.endpoint.mode('healthy')
        count = len(self.endpoint.requests())
        again = self.engine(repo,state)
        self.assertEqual(again.run(mission)['status'],'FAILED','Exhaustion cannot reset itself merely because service recovered')
        self.assertEqual(len(self.endpoint.requests()),count)
        self.assertTrue(all(t['attempt']==done[t['id']] for t in again.store.tasks(mission) if t['id'] in done))
        write_json(self.root/'exhaustion-proof.json',{'mode':'LABELLED_HTTP429_REAL_LOOPBACK_NOT_VENDOR_QUOTA',
            'mission_id':mission,'status':'FAILED','attempts':attempts,'bounded_fault_requests':len(failures),
            'DONE_preserved':True,'partial_write_count':1,'silent_retry_after_exhaustion':False})
    def test_error_response_socket_closed(self):
        import http.client
        responses = []
        original = http.client.HTTPConnection
        class TrackingConnection(original):
            def getresponse(self):
                response = super().getresponse()
                responses.append(response)
                return response
        self.endpoint.mode('rate_limit')
        # Tracking only: production HTTPConnection and real TCP remain active.
        with patch('orchestrator.local_provider.http.client.HTTPConnection', TrackingConnection):
            with self.assertRaises(ProviderRequestError):
                self.endpoint.provider()._inference(MODEL,'test-only',{})
        try:
            self.assertEqual(len(responses),1)
            self.assertTrue(responses[0].isclosed(), 'Unread Connection:close error body retained its response socket')
        finally:
            for response in responses:
                response.close()
    def test_fail_closed_envelopes(self):
        provider = self.endpoint.provider()
        self.assertEqual(provider._inference(MODEL,'test-only',{})['result']['status'],'completed')
        for fault, error in [('short_frame',ProviderRequestError),('refusal_with_json',MalformedModelOutput)]:
            with self.subTest(loopback=fault):
                self.endpoint.mode(fault)
                with self.assertRaises(error):
                    provider._inference(MODEL,'test-only',{})
        self.endpoint.mode('healthy')
        self.assertEqual(provider._inference(MODEL,'test-only',{})['result']['status'],'completed')
        good={'status':'completed','model':MODEL,'output':[{'type':'message','content':[{'type':'output_text','text':json.dumps(response())}]}]}
        with patch.dict(os.environ, {'OPENAI_API_KEY':'LABELLED_TEST_ONLY_NOT_CREDENTIAL','ORCHESTRATOR_OPENAI_MODEL':MODEL}, clear=True), patch('orchestrator.adapters.urllib.request.build_opener') as transport:
            def reply(value):
                transport.return_value.open.return_value=io.BytesIO(json.dumps(value).encode())
            reply(good)
            self.assertEqual(OpenAIAdapter().request_json('test-only','test-only')['result']['status'],'completed')
            for failure in ['incomplete','refusal']:
                with self.subTest(mocked_optional_API=failure):
                    bad=copy.deepcopy(good)
                    if failure=='incomplete': bad['status']='incomplete'
                    else: bad['output'][0]['content'].append({'type':'refusal','refusal':'LABELLED refusal'})
                    reply(bad)
                    with self.assertRaises(ValueError):
                        OpenAIAdapter().request_json('test-only','test-only')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--server':
        serve(sys.argv[2],sys.argv[3])
    else:
        unittest.main()