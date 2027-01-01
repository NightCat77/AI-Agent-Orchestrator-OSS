"""Labelled deterministic protocol fault tests; NEVER live-model acceptance."""
import json
from pathlib import Path
import tempfile
import unittest

from orchestrator.agent_runtime import AgentRuntime, MalformedModelOutput, validate_analysis_result
from orchestrator.agent_tools import ToolBroker
from orchestrator.engine import Engine
from orchestrator.local_provider import LocalModelProvider
from scripts.development_acceptance import GOAL, POLICY, build_fixture, response
from tests.test_provider_resume import ProtocolDouble


class AnalysisProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='labelled-analysis-protocol-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = build_fixture(self.root)
        self.state = self.root / 'state'

    def runtime(self, role='ARCHITECT', mode='once'):
        transport = ProtocolDouble()
        original = transport.http
        def http(method, path, body=None):
            value = original(method, path, body)
            if method == 'POST':
                data = json.loads(body['messages'][1]['content'])
                if data.get('role') == role:
                    schema = body['response_format']['json_schema']['schema']
                    final = 'findings' in schema['properties']['result']['properties']
                    # One actual read precedes the protocol dead end.
                    if data.get('tool_results'):
                        candidate = response('continue', summary='UNTRUSTED_ANALYSIS_RECEIPT', findings='Not a final answer')
                        if final and mode != 'repeat':
                            candidate = response(findings='Observed app.py: preserve addition compatibility and implement pure multiply with independent edge tests; external research unavailable.')
                            # Shared test helper adds a legacy summary field; the
                            # strict final grammar intentionally does not offer it.
                            candidate['result'].pop('summary')
                            if mode == 'empty': candidate['result']['findings'] = ' '
                            if mode == 'missing': candidate['result'].pop('findings')
                            if mode == 'passed': candidate['result']['status'] = 'passed'
                            if mode == 'extra': candidate['result']['unoffered'] = True
                            if mode == 'rejected': candidate['result'] = {'status': 'rejected'}
                            if mode == 'blocked':
                                candidate['result'] = {'status': 'blocked'}
                                candidate['blockers'] = ['Evidence incomplete: test-only negative control']
                            if mode == 'tools':
                                candidate = response('continue', calls=[{'id':'late','name':'read_file','arguments':{'path':'app.py'}}])
                        if not final and mode in {'final_rejected', 'final_blocked'}:
                            candidate['result'] = {'status': mode.removeprefix('final_')}
                            if mode == 'final_blocked': candidate['blockers'] = ['Missing evidence: test-only control']
                        if mode == 'length': value['choices'][0]['finish_reason'] = 'length'
                        value['choices'][0]['message']['content'] = json.dumps(candidate)
            return value
        provider = LocalModelProvider(model='protocol-test', health_ttl=1800, max_attempts=1, temperature=0)
        provider._http = http
        engine = Engine(self.repo, self.state, agent_provider=provider, max_workers=1)
        self.addCleanup(engine.close)
        return engine, transport

    def analysis(self, engine, mission_id, role='ARCHITECT'):
        return next(t for t in engine.store.tasks(mission_id) if t['role'] == role)

    def test_each_read_only_role_gets_one_accounted_finalization_without_read_replay(self):
        for role in ('ARCHITECT', 'RESEARCH'):
            with self.subTest(role=role):
                engine, transport = self.runtime(role)
                mission = engine.create_development_mission(GOAL, POLICY)
                self.assertEqual(engine.run(mission['id'], max_steps=3)['status'], 'PAUSED')
                task = self.analysis(engine, mission['id'], role)
                self.assertEqual(task['status'], 'DONE', task['error'])
                posts = [p for p in transport.posts if json.loads(p['messages'][1]['content']).get('role') == role]
                self.assertEqual(len(posts), 3)
                schema = posts[-1]['response_format']['json_schema']['schema']
                self.assertEqual(schema['properties']['tool_calls']['maxItems'], 0)
                self.assertEqual(schema['properties']['result']['properties']['status']['enum'], ['completed', 'rejected', 'blocked'])
                self.assertNotIn('UNTRUSTED_ANALYSIS_RECEIPT', json.dumps(posts[-1]))
                self.assertEqual(posts[-1]['reasoning_effort'], 'none')
                self.assertEqual(posts[-1]['temperature'], 0)
                self.assertEqual(posts[-1]['max_tokens'], 4500 if role == 'ARCHITECT' else 2048)
                called = task['result']['data']['tool_results']
                self.assertEqual(len(called), 1)
                self.assertEqual(called[0]['name'], 'read_file')
                rejected = [r for r in task['result']['data']['rounds'] if r.get('accepted') is False]
                self.assertEqual(len(rejected), 1)
                events = engine.store.query("SELECT * FROM events WHERE type='model_correction' AND task_id=?", (task['id'],))
                self.assertEqual(len(events), 1)
                usage = engine.watchdog.report(mission['id'])
                self.assertEqual(usage['resources']['model_calls']['accounted'], len(transport.posts))
                self.assertEqual(usage['resources']['total_tokens']['consumed_reported'], 15 * len(transport.posts))
                # Fresh independent state for the second role subcase.
                engine.close()
                self.state = self.root / 'state-research'

    def test_second_dead_end_invalid_final_or_new_tools_never_advance_to_code(self):
        for index, mode in enumerate(('repeat', 'empty', 'missing', 'passed', 'extra', 'tools', 'rejected', 'blocked')):
            with self.subTest(mode=mode):
                self.state = self.root / ('state-negative-' + str(index))
                engine, transport = self.runtime(mode=mode)
                mission = engine.create_development_mission(GOAL, POLICY)
                self.assertEqual(engine.run(mission['id'], max_steps=3)['status'], 'FAILED')
                task = self.analysis(engine, mission['id'])
                self.assertEqual(task['status'], 'FAILED')
                posts = [p for p in transport.posts if json.loads(p['messages'][1]['content']).get('role') == 'ARCHITECT']
                self.assertEqual(len(posts), 3)
                self.assertEqual(len(engine.store.query("SELECT * FROM events WHERE type='tool_call' AND task_id=?", (task['id'],))), 1)
                self.assertFalse(any(t['attempt'] for t in engine.store.tasks(mission['id']) if t['role'] == 'CODE'))

    def test_explicit_rejection_or_block_is_never_corrected_into_success(self):
        for index, mode in enumerate(('final_rejected', 'final_blocked')):
            with self.subTest(mode=mode):
                self.state = self.root / ('state-reject-' + str(index))
                engine, transport = self.runtime(mode=mode)
                mission = engine.create_development_mission(GOAL, POLICY)
                self.assertEqual(engine.run(mission['id'], max_steps=3)['status'], 'FAILED')
                task = self.analysis(engine, mission['id'])
                self.assertFalse(task['result']['data']['passed'])
                self.assertEqual(engine.store.query("SELECT * FROM events WHERE type='model_correction' AND task_id=?", (task['id'],)), [])

    def test_length_failure_is_not_a_correctable_protocol_dead_end(self):
        engine, transport = self.runtime(mode='length')
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'], max_steps=3)['status'], 'FAILED')
        self.assertEqual(engine.store.query("SELECT * FROM events WHERE type='model_correction'"), [])

    def test_budget_pause_fresh_engine_resumes_same_attempt_and_used_allowance(self):
        engine, transport = self.runtime()
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.configure_mission_budget(mission['id'], {'model_calls': 4})
        self.assertEqual(engine.run(mission['id'])['status'], 'PAUSED_LIMIT')
        task = self.analysis(engine, mission['id'])
        plan = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'dev_plan')
        done_attempt = plan['attempt']
        saved = engine.journal.load(task['id'])
        self.assertTrue(saved['final_correction_used'])
        self.assertEqual(len(saved['called']), 1)
        self.assertEqual(len(transport.posts), 4)
        resumed, second = self.runtime(mode='repeat')
        resumed.configure_mission_budget(mission['id'], {'model_calls': 100})
        # max_steps deliberately leaves independent RESEARCH ready: mission is
        # PAUSED, while the resumed ARCHITECT is FAILED and CODE stays blocked.
        self.assertEqual(resumed.run(mission['id'], max_steps=1)['status'], 'PAUSED')
        current = self.analysis(resumed, mission['id'])
        self.assertEqual(current['status'], 'FAILED')
        self.assertFalse(any(t['attempt'] for t in resumed.store.tasks(mission['id']) if t['role'] == 'CODE'))
        self.assertEqual(current['attempt'], task['attempt'])
        self.assertEqual(next(t for t in resumed.store.tasks(mission['id']) if t['id'] == plan['id'])['attempt'], done_attempt)
        self.assertEqual(len(second.posts), 2)  # Fresh health + one final role call.
        self.assertEqual(len(resumed.store.query("SELECT * FROM events WHERE type='model_correction' AND task_id=?", (task['id'],))), 1)
        self.assertEqual(len(resumed.store.query("SELECT * FROM events WHERE type='tool_call' AND task_id=?", (task['id'],))), 1)
        self.assertEqual(resumed.watchdog.report(mission['id'])['resources']['model_calls']['accounted'], 6)

    def test_no_extension_to_writers_reviewers_cleaner_or_task_alias(self):
        for key, role in [('dev_code_r0','CODE'),('dev_qa_r0','QA'),('dev_redteam_r0','PRODUCT_ACCEPTANCE'),('dev_security','SECURITY'),('dev_cleaner','CLEANER'),('architecture','ARCHITECT'),('dev_research','ARCHITECT')]:
            with self.subTest(key=key, role=role):
                transport = ProtocolDouble()
                original = transport.http
                def http(method, path, body=None):
                    value = original(method, path, body)
                    if method == 'POST' and json.loads(body['messages'][1]['content']).get('role') != 'HEALTH_CHECK':
                        value['choices'][0]['message']['content'] = json.dumps(response('continue'))
                    return value
                provider = LocalModelProvider(model='protocol-test', max_attempts=1, health_ttl=1800)
                provider._http = http
                provider.status()
                tools = ToolBroker(self.repo, self.root/'artifacts', POLICY)
                task = {'id':'task-negative', 'key':key, 'role':role, 'attempt':1}
                with self.assertRaises(MalformedModelOutput):
                    AgentRuntime(provider).run(task, {}, tools,
                        final_result_validator=validate_analysis_result,
                        final_result_correction='Trusted negative control',
                        final_result_response_profile='dev_analysis_final')
                self.assertEqual(len(transport.posts), 2)
                self.assertEqual(tools._calls, [])

    def test_completed_analysis_requires_real_bounded_findings_not_only_a_status(self):
        for findings in (None, '', '  ', [], {}, 'x'*8001, ' '*8001+'x'):
            with self.subTest(findings_type=type(findings).__name__), self.assertRaises(MalformedModelOutput):
                validate_analysis_result({'status':'completed', 'findings':findings})
        validate_analysis_result({'status':'completed', 'findings':'Observed source and concrete compatibility criteria.'})
        validate_analysis_result({'status':'rejected'})
        validate_analysis_result({'status':'blocked'})


if __name__ == '__main__':
    unittest.main()
