"""Labelled local-HTTP protocol doubles; NEVER live-model acceptance."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from orchestrator.engine import Engine
from orchestrator.local_provider import LocalModelProvider
from scripts.development_acceptance import GOAL, POLICY, build_fixture, response
from tests.test_provider_resume import ProtocolDouble


class PlanProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='labelled-plan-protocol-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = build_fixture(self.root)
        self.state = self.root / 'state'

    def runtime(self, mode='once'):
        transport = ProtocolDouble()
        original = transport.http
        def http(method, path, body=None):
            value = original(method, path, body)
            if method == 'POST':
                data = json.loads(body['messages'][1]['content'])
                if data.get('role') == 'ORCHESTRATOR':
                    final = 'plan' in body['response_format']['json_schema']['schema']['properties']['result']['properties']
                    invalid = response('continue', summary='UNTRUSTED_PLAN_RECEIPT', findings='Not a valid final plan')
                    if mode == 'secret_key':
                        invalid['result']['api_key=' + 'sk-' + 'B' * 32] = 'credential-shaped untrusted key'
                    if mode == 'secret':
                        invalid['reasoning_summary'] += ' api_key=' + 'sk-' + 'A' * 32
                    if not final or mode == 'repeat':
                        value['choices'][0]['message']['content'] = json.dumps(invalid)
                    if mode == 'length':
                        value['choices'][0]['finish_reason'] = 'length'
                    if mode == 'confidence':
                        invalid['confidence'] = True
                        value['choices'][0]['message']['content'] = json.dumps(invalid)
                    if mode == 'calls_with_final':
                        value['choices'][0]['message']['content'] = json.dumps(response(calls=[{'id':'denied','name':'read_file','arguments':{'path':'app.py'}}]))
                    if final and mode in {'rejected_plan', 'unsafe_plan', 'missing_plan', 'final_tools'}:
                        candidate = json.loads(value['choices'][0]['message']['content'])
                        if mode == 'rejected_plan': candidate['result']['status'] = 'rejected'
                        if mode == 'unsafe_plan': candidate['result']['plan'][1]['affected_files'] = ['../outside.py']
                        if mode == 'missing_plan': candidate = response()
                        if mode == 'final_tools': candidate = response('continue', calls=[{'id':'late','name':'read_file','arguments':{'path':'app.py'}}])
                        value['choices'][0]['message']['content'] = json.dumps(candidate)
            return value
        provider = LocalModelProvider(model='protocol-test', health_ttl=1800)
        provider._http = http
        engine = Engine(self.repo, self.state, agent_provider=provider, max_workers=1)
        self.addCleanup(engine.close)
        return engine, transport

    def plan(self, engine, mission_id):
        return next(t for t in engine.store.tasks(mission_id) if t['key'] == 'dev_plan')

    def test_dead_end_is_rejected_then_one_accounted_strict_correction(self):
        engine, transport = self.runtime()
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'], max_steps=1)['status'], 'PAUSED')
        plan = self.plan(engine, mission['id'])
        self.assertEqual(plan['status'], 'DONE', plan['error'])
        self.assertEqual(len(transport.posts), 3)  # One guarded health + two role calls.
        report = engine.watchdog.report(mission['id'])
        self.assertEqual(report['resources']['model_calls']['accounted'], 3)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 45)
        events = engine.store.query('SELECT type,data FROM events')
        self.assertEqual(sum(e['type'] == 'model_correction' for e in events), 1)
        rejected = [json.loads(e['data']) for e in events if e['type'] == 'model_protocol_rejected']
        self.assertEqual(rejected[0]['response']['reasoning_summary'], 'UNTRUSTED_PLAN_RECEIPT')
        self.assertFalse(rejected[0]['accepted'])
        self.assertEqual(plan['result']['data']['rounds'][0]['accepted'], False)
        final_body = transport.posts[-1]
        schema = final_body['response_format']['json_schema']['schema']
        self.assertEqual(schema['properties']['tool_calls']['maxItems'], 0)
        self.assertNotIn('continue', schema['properties']['result']['properties']['status']['enum'])
        self.assertNotIn('UNTRUSTED_PLAN_RECEIPT', json.dumps(final_body))
        self.assertEqual(final_body['reasoning_effort'], 'none')
        self.assertEqual(final_body['temperature'], 0)
        self.assertEqual(final_body['max_tokens'], 4500)

    def test_rejected_receipt_is_redacted_and_never_reflected_into_prompt(self):
        engine, transport = self.runtime('secret')
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=1)
        snapshot = engine.snapshot()
        self.assertNotIn('sk-' + 'A' * 32, json.dumps(snapshot))
        rejected = next(e['data'] for e in snapshot['events'] if e['type'] == 'model_protocol_rejected')
        self.assertIn('[REDACTED]', rejected['response']['reasoning_summary'])
        self.assertNotIn('UNTRUSTED_PLAN_RECEIPT', json.dumps(transport.posts[-1]))

    def test_rejected_receipt_cannot_persist_credential_shaped_dictionary_key(self):
        engine, transport = self.runtime('secret_key')
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=1)
        self.assertNotIn('sk-' + 'B' * 32, json.dumps(engine.snapshot()))
        task = self.plan(engine, mission['id'])
        self.assertNotIn('sk-' + 'B' * 32, json.dumps(engine.journal.load(task['id'])))
        rejected = next(e['data'] for e in engine.snapshot()['events'] if e['type'] == 'model_protocol_rejected')
        self.assertTrue(any('[REDACTED]' in key for key in rejected['response']['result']))

    def test_prior_read_evidence_survives_protocol_correction_without_replay(self):
        engine, transport = self.runtime()
        provider = engine.agent_provider
        original = provider._http
        first = []
        def read_first(method, path, body=None):
            result = original(method, path, body)
            if method == 'POST':
                data = json.loads(body['messages'][1]['content'])
                if data.get('role') == 'ORCHESTRATOR' and not first:
                    first.append(True)
                    result['choices'][0]['message']['content'] = json.dumps(response('continue', calls=[{'id':'prior_read','name':'read_file','arguments':{'path':'app.py'}}]))
            return result
        provider._http = read_first
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=1)
        task = self.plan(engine, mission['id'])
        self.assertEqual(task['status'], 'DONE')
        self.assertEqual(len(transport.posts), 4)
        tools = engine.store.query("SELECT * FROM events WHERE type='tool_call'")
        self.assertEqual(len(tools), 1)
        self.assertEqual(task['result']['data']['tool_results'][0]['id'], 'prior_read')
        last_input = json.loads(transport.posts[-1]['messages'][1]['content'])
        self.assertEqual(last_input['tool_results'][0]['id'], 'prior_read')

    def test_second_dead_end_or_invalid_final_is_not_accepted(self):
        for mode in ('repeat', 'missing_plan', 'final_tools', 'rejected_plan', 'unsafe_plan'):
            with self.subTest(mode=mode):
                engine, transport = self.runtime(mode)
                mission = engine.create_development_mission(GOAL, POLICY)
                self.assertEqual(engine.run(mission['id'], max_steps=1)['status'], 'FAILED')
                self.assertEqual(self.plan(engine, mission['id'])['status'], 'FAILED')
                self.assertEqual(len(transport.posts), 3)
                self.assertEqual(engine.store.query("SELECT * FROM events WHERE type='tool_call'"), [])
                self.assertFalse(any(t['attempt'] for t in engine.store.tasks(mission['id']) if t['role'] == 'CODE'))

    def test_other_error_or_length_never_triggers_correction(self):
        for mode in ('length', 'confidence', 'calls_with_final'):
            with self.subTest(mode=mode):
                engine, transport = self.runtime(mode)
                mission = engine.create_development_mission(GOAL, POLICY)
                self.assertEqual(engine.run(mission['id'], max_steps=1)['status'], 'FAILED')
                self.assertEqual(len(transport.posts), 2)
                self.assertEqual(engine.store.query("SELECT * FROM events WHERE type='model_correction'"), [])

    def test_budget_pause_and_fresh_resume_keep_used_correction_allowance(self):
        engine, transport = self.runtime()
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.configure_mission_budget(mission['id'], {'model_calls': 2})
        self.assertEqual(engine.run(mission['id'])['status'], 'PAUSED_LIMIT')
        task = self.plan(engine, mission['id'])
        saved = engine.journal.load(task['id'])
        self.assertTrue(saved['final_correction_used'])
        self.assertFalse(saved['history'][0]['accepted'])
        self.assertEqual(len(transport.posts), 2)
        resumed, second = self.runtime('repeat')
        resumed.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assertEqual(resumed.run(mission['id'], max_steps=1)['status'], 'FAILED')
        self.assertEqual(len(second.posts), 2)  # Fresh guarded health + final correction, no third role call.
        self.assertEqual(len(resumed.store.query("SELECT * FROM events WHERE type='model_correction'")), 1)
        self.assertEqual(self.plan(resumed, mission['id'])['attempt'], 1)


if __name__ == '__main__':
    unittest.main()
