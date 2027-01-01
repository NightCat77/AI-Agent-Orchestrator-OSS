"""Labelled deterministic HTTP protocol tests; NEVER real-model acceptance."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from orchestrator.agent_tools import ToolBroker
from orchestrator.engine import Engine
from orchestrator.local_provider import LocalModelProvider
from scripts.development_acceptance import ContractTestProvider, GOAL, POLICY, build_fixture, response


class ProtocolDouble:
    """TEST ONLY transport: no socket, model, external endpoint or live claim."""
    def __init__(self, *, invalid_health=False):
        self.roles = ContractTestProvider(defect=False)
        self.posts = []
        self.invalid_health = invalid_health

    def http(self, method, path, body=None):
        if method == 'GET':
            return {'data': [{'id': 'protocol-test'}, {'id': 'strong-protocol-test'}]}
        data = json.loads(body['messages'][1]['content'])
        self.posts.append(body)
        if data.get('role') == 'HEALTH_CHECK':
            token = data['instruction'].split(' exactly ')[1].split('.')[0]
            value = response(health_token='incorrect' if self.invalid_health else token)
        else:
            value = self.roles.complete({'role': data['role'], 'task': data['task'],
                                        'tool_results': data['tool_results']})
        return {'model': body['model'], 'choices': [{'finish_reason': 'stop',
            'message': {'content': json.dumps(value)}}],
            'usage': {'prompt_tokens': 10, 'completion_tokens': 5, 'total_tokens': 15}}

    @property
    def health_calls(self):
        return sum(json.loads(body['messages'][1]['content']).get('role') == 'HEALTH_CHECK'
                   for body in self.posts)


class ProviderResumeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='labelled-provider-resume-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = build_fixture(self.root)
        self.state = self.root / 'state'

    def provider(self, **options):
        transport = ProtocolDouble(invalid_health=options.pop('invalid_health', False))
        provider = LocalModelProvider(model='protocol-test', health_ttl=1800, **options)
        provider._http = transport.http
        return provider, transport

    def engine(self, provider):
        engine = Engine(self.repo, self.state, agent_provider=provider, max_workers=1)
        self.addCleanup(engine.close)
        return engine

    def assert_closed(self, engine, mission_id):
        result = engine.run(mission_id)
        self.assertEqual(result['status'], 'CLOSED',
            [(t['key'], t['status'], t['error']) for t in engine.store.tasks(mission_id)])

    def test_create_and_zero_budget_never_infer_then_same_mission_resumes(self):
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(transport.posts, [])
        self.assertFalse(provider.cached_status()['healthy'])
        engine.configure_mission_budget(mission['id'], {'model_calls': 0})
        self.assertEqual(engine.run(mission['id'])['status'], 'PAUSED_LIMIT')
        self.assertEqual(transport.posts, [])
        self.assertEqual(engine.store.query('SELECT * FROM attempts'), [])
        self.assertTrue(engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?', (mission['id'],)))
        engine.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assert_closed(engine, mission['id'])
        report = engine.watchdog.report(mission['id'])
        self.assertEqual(report['resources']['model_calls']['consumed_reported'], len(transport.posts))
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 15 * len(transport.posts))
        self.assertEqual(transport.health_calls, 1)
        self.assertEqual(engine.store.query("SELECT * FROM problems WHERE status='OPEN'"), [])

    def test_fresh_engine_resumes_without_repeating_done(self):
        provider, first = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'], max_steps=3)['status'], 'PAUSED')
        done = {t['id']: t['attempt'] for t in engine.store.tasks(mission['id']) if t['status'] == 'DONE'}
        self.assertEqual(len(done), 3)
        fresh_provider, second = self.provider()
        resumed = self.engine(fresh_provider)
        self.assert_closed(resumed, mission['id'])
        self.assertEqual(second.health_calls, 1)
        self.assertTrue(all(t['attempt'] == done[t['id']]
            for t in resumed.store.tasks(mission['id']) if t['id'] in done))
        count = resumed.watchdog.report(mission['id'])['resources']['model_calls']['consumed_reported']
        self.assertEqual(count, len(first.posts) + len(second.posts))

    def test_bad_nonce_is_accounted_and_no_role_infers(self):
        provider, transport = self.provider(invalid_health=True)
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'])['status'], 'BLOCKED')
        self.assertEqual(transport.health_calls, 1)
        self.assertEqual(transport.roles.requests, [])
        self.assertFalse(provider.cached_status()['healthy'])
        report = engine.watchdog.report(mission['id'])
        self.assertEqual(report['resources']['model_calls']['consumed_reported'], 1)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 15)

    def test_distinct_models_reserve_separately_and_pause_between_probes(self):
        provider, transport = self.provider(strong_model='strong-protocol-test')
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.configure_mission_budget(mission['id'], {'model_calls': 1})
        self.assertEqual(engine.run(mission['id'])['status'], 'PAUSED_LIMIT')
        self.assertEqual(len(transport.posts), 1)
        self.assertFalse(provider.cached_status()['healthy'])
        self.assertEqual(engine.store.query('SELECT * FROM attempts'), [])
        engine.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assert_closed(engine, mission['id'])
        self.assertEqual(transport.health_calls, 3)
        count = engine.watchdog.report(mission['id'])['resources']['model_calls']['consumed_reported']
        self.assertEqual(count, len(transport.posts))

    def test_expired_health_between_tool_and_next_call_is_guarded(self):
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        original = ToolBroker._read_file
        expired = []
        def expire_once(broker, path):
            result = original(broker, path)
            if not expired:
                expired.append(True)
                provider._health_until = 0
            return result
        with patch.object(ToolBroker, '_read_file', expire_once):
            self.assert_closed(engine, mission['id'])
        self.assertEqual(transport.health_calls, 2)
        self.assertEqual(engine.watchdog.report(mission['id'])['resources']['model_calls']['consumed_reported'], len(transport.posts))

    def test_closed_and_external_drift_do_not_probe(self):
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=3)
        fresh, new_transport = self.provider()
        resumed = self.engine(fresh)
        (self.repo / 'README.md').write_text('External modification\n')
        self.assertEqual(resumed.run(mission['id'])['status'], 'BLOCKED')
        self.assertEqual(new_transport.posts, [])
        self.assertEqual(resumed.run(mission['id'], accept_git_change=True)['status'], 'CLOSED')
        calls = len(new_transport.posts)
        fresh._health_until = 0
        self.assert_closed(resumed, mission['id'])
        self.assertEqual(len(new_transport.posts), calls)

    def test_expiry_pause_preserves_completed_tool_and_same_attempt(self):
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=3)
        used = engine.watchdog.report(mission['id'])['resources']['model_calls']['accounted']
        engine.configure_mission_budget(mission['id'], {'model_calls': used + 1})
        original = ToolBroker._read_file
        def expire(broker, path):
            result = original(broker, path)
            provider._health_until = 0
            return result
        with patch.object(ToolBroker, '_read_file', expire):
            self.assertEqual(engine.run(mission['id'])['status'], 'PAUSED_LIMIT')
        task = next(t for t in engine.store.tasks(mission['id']) if t['status'] == 'PAUSED_LIMIT')
        self.assertEqual(task['key'], 'dev_code_r0')
        self.assertEqual(task['attempt'], 1)
        self.assertEqual(len(engine.journal.load(task['id'])['called']), 1)
        self.assertEqual(transport.health_calls, 1, 'Pause must precede health POST')
        engine.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assert_closed(engine, mission['id'])
        self.assertEqual(next(t for t in engine.store.tasks(mission['id']) if t['id'] == task['id'])['attempt'], 1)
        reads = [r for r in transport.roles.requests if r['role'] == 'CODE']
        self.assertEqual(len(reads), 6, 'Completed read is not rerun when refreshing health')
        self.assertEqual(transport.health_calls, 2)

    def test_failed_health_transport_preserves_unknown_usage_reservation(self):
        from orchestrator.agent_runtime import ProviderTimeout
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        provider._thread_metrics.metrics = {'usage': {'total_tokens': 999}}
        def timeout(method, path, body=None):
            if method == 'GET':
                return transport.http(method, path, body)
            raise ProviderTimeout('Labelled protocol timeout; no network')
        provider._http = timeout
        self.assertEqual(engine.run(mission['id'])['status'], 'BLOCKED')
        report = engine.watchdog.report(mission['id'])
        self.assertEqual(report['resources']['model_calls']['accounted'], 1)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 0)
        self.assertEqual(report['resources']['total_tokens']['usage_status'], 'UNKNOWN')
        self.assertGreater(report['resources']['total_tokens']['reserved_unknown'], 0)

    def test_persisted_final_response_finishes_without_health_or_new_call(self):
        class SafePointCutoff(BaseException):
            pass
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        original = engine.journal.save
        def cut_after_final(task, state):
            original(task, state)
            response = state.get('pending_response')
            if response and not response['tool_calls']:
                raise SafePointCutoff()
        with patch.object(engine.journal, 'save', cut_after_final):
            with self.assertRaises(SafePointCutoff):
                engine.run(mission['id'], max_steps=1)
        fresh, new_transport = self.provider()
        resumed = self.engine(fresh)
        resumed.configure_mission_budget(mission['id'], {'model_calls': 0})
        result = resumed.run(mission['id'], max_steps=1)
        plan = next(t for t in resumed.store.tasks(mission['id']) if t['key'] == 'dev_plan')
        self.assertEqual(plan['status'], 'DONE')
        self.assertEqual(new_transport.posts, [])
        self.assertEqual(result['status'], 'PAUSED')
        self.assertEqual([a['status'] for a in resumed.store.query('SELECT * FROM attempts WHERE task_id=? ORDER BY number', (plan['id'],))], ['INTERRUPTED', 'DONE'])

    def test_large_structured_inventory_reaches_scoped_packer_without_flattening(self):
        for number in range(140):
            (self.repo / ('extra_' + str(number) + '.py')).write_text('# nonsensitive inventory entry\n')
        provider, transport = self.provider()
        engine = self.engine(provider)
        original = transport.roles.complete
        def plan_inventory_first(request):
            if request['role'] == 'ORCHESTRATOR' and not request.get('tool_results'):
                return response('continue', calls=[{'id': 'inventory_protocol_test', 'name': 'list_files', 'arguments': {}}])
            return original(request)
        transport.roles.complete = plan_inventory_first
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'], max_steps=1)['status'], 'PAUSED')
        plan = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'dev_plan')
        self.assertEqual(plan['status'], 'DONE', plan['error'])
        final_request = json.loads(transport.posts[-1]['messages'][1]['content'])
        observed = final_request['tool_results'][0]['result']
        self.assertLessEqual(len(observed['files']), 12)
        self.assertGreater(observed['omitted_for_prompt'], 100)
        self.assertTrue(observed['full_inventory_in_durable_tool_evidence'])
        durable = engine.journal.load(plan['id'])['called'][0]['result']
        self.assertGreater(len(durable['files']), 140)
        self.assertNotIn('summary', durable)
        self.assertEqual(final_request['goal'], GOAL)
        self.assertEqual(final_request['operator_scope']['writable_paths'], POLICY['writable_paths'])

    def test_irreducible_full_source_is_not_silently_flattened(self):
        path = self.repo / 'app.py'
        content = '\"\"\"' + 'x' * 13000 + '\"\"\"\n' + path.read_text()
        path.write_text(content)
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        self.assertEqual(engine.run(mission['id'])['status'], 'FAILED')
        architecture = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'dev_architecture')
        self.assertIn('latest complete observation', architecture['error'])
        observed = engine.journal.load(architecture['id'])['called'][0]['result']
        self.assertEqual(observed['content'], content)
        self.assertNotIn('truncated', observed)
        self.assertEqual(sum(r['role'] == 'ARCHITECT' for r in transport.roles.requests), 1)
        self.assertEqual(sum(r['role'] == 'CODE' for r in transport.roles.requests), 0)

    def test_pending_repair_is_reconciled_before_health_pause(self):
        import orchestrator.development as development
        provider, transport = self.provider()
        transport.roles.reject_redteam = True
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        # Labelled safe-point fault: persisted review rejection precedes repair scheduling.
        with patch.object(development, 'schedule_repair', return_value=False):
            engine.run(mission['id'], max_steps=7)
        review = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'dev_review_r0')
        self.assertEqual(review['status'], 'FAILED')
        fresh, fresh_transport = self.provider()
        resumed = self.engine(fresh)
        resumed.configure_mission_budget(mission['id'], {'model_calls': 0})
        self.assertEqual(resumed.run(mission['id'])['status'], 'PAUSED_LIMIT')
        paused = [t for t in resumed.store.tasks(mission['id']) if t['status'] == 'PAUSED_LIMIT']
        self.assertEqual([t['key'] for t in paused], ['dev_code_r1'])
        self.assertEqual(fresh_transport.posts, [])
        resumed.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assert_closed(resumed, mission['id'])

    def test_waiting_model_with_unfinished_dependencies_is_not_health_candidate(self):
        from orchestrator.provider_preflight import resume_provider
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        with engine.store.transaction() as db:
            db.execute("UPDATE tasks SET status='FAILED',attempt=1 WHERE key='dev_plan'")
        engine.configure_mission_budget(mission['id'], {'model_calls': 0})
        status, pending = resume_provider(engine, mission)
        self.assertFalse(pending)
        self.assertEqual(transport.posts, [])
        self.assertFalse(any(t['status'] == 'PAUSED_LIMIT' for t in engine.store.tasks(mission['id'])))

    def test_expiry_at_task_entry_does_not_bypass_guarded_refresh(self):
        import orchestrator.development as development
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        original = development.execute
        expired = []
        def execute(current, task, mission_row, context):
            if not expired:
                expired.append(True)
                provider._health_until = 0
            return original(current, task, mission_row, context)
        with patch.object(development, 'execute', execute):
            self.assert_closed(engine, mission['id'])
        self.assertEqual(transport.health_calls, 2)

    def test_interrupted_attempt_visible_before_preflight_budget_pause(self):
        provider, transport = self.provider()
        engine = self.engine(provider)
        mission = engine.create_development_mission(GOAL, POLICY)
        engine.run(mission['id'], max_steps=3)
        task = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'dev_code_r0')
        engine._start(task)  # Persist an in-flight attempt, no provider call.
        fresh, fresh_transport = self.provider()
        resumed = self.engine(fresh)
        resumed.configure_mission_budget(mission['id'], {'model_calls': 0})
        self.assertEqual(resumed.run(mission['id'])['status'], 'PAUSED_LIMIT')
        attempts = resumed.store.query('SELECT * FROM attempts WHERE task_id=?', (task['id'],))
        self.assertEqual([a['status'] for a in attempts], ['INTERRUPTED'])
        self.assertEqual(fresh_transport.posts, [])
        resumed.configure_mission_budget(mission['id'], {'model_calls': 100})
        self.assert_closed(resumed, mission['id'])
        attempts = resumed.store.query('SELECT * FROM attempts WHERE task_id=? ORDER BY number', (task['id'],))
        self.assertEqual([a['status'] for a in attempts], ['INTERRUPTED', 'DONE'])


class OptionalApiHealthTests(unittest.TestCase):
    """Labelled adapter double, no paid API/credentials/network used."""
    def test_each_model_health_is_reserved_and_actual_metrics_captured_on_failure(self):
        from orchestrator.agent_runtime import OpenAIProvider
        routes, accounted = [], []
        class AdapterDouble:
            def request_json(self, system, user, *, route):
                token = user.split('health_token=')[1]
                self.metrics = {'model': route['model'], 'usage': {'input_tokens': 13, 'output_tokens': 4, 'total_tokens': 17}}
                return response(health_token=token if route['model'] == 'protocol-api' else 'wrong')
        with patch.dict('os.environ', {'OPENAI_API_KEY': 'labelled-test-placeholder',
                'ORCHESTRATOR_OPENAI_MODEL': 'protocol-api', 'ORCHESTRATOR_OPENAI_STRONG_MODEL': 'strong-api'}, clear=True):
            provider = OpenAIProvider(AdapterDouble())
            def before(route):
                routes.append(route)
                return len(routes)
            status = provider.budgeted_probe(before, lambda ticket, metrics: accounted.append((ticket, metrics)))
            self.assertFalse(status['healthy'])
            self.assertEqual([r['model'] for r in routes], ['protocol-api', 'strong-api'])
            self.assertEqual([x[0] for x in accounted], [1, 2])
            self.assertEqual([x[1]['usage']['total_tokens'] for x in accounted], [17, 17])

    def test_transport_failure_invalidates_prior_api_health(self):
        from orchestrator.agent_runtime import OpenAIProvider, ProviderRequestError
        from orchestrator.adapters import AdapterUnavailable
        class AdapterDouble:
            def request_json(self, *arguments, **options):
                raise AdapterUnavailable('Labelled transport fault')
        with patch.dict('os.environ', {'OPENAI_API_KEY': 'labelled-test-placeholder', 'ORCHESTRATOR_OPENAI_MODEL': 'protocol-api'}, clear=True):
            provider = OpenAIProvider(AdapterDouble())
            provider._healthy = True
            with self.assertRaises(ProviderRequestError):
                provider.complete({'system': 'test', 'input': {}})
            self.assertFalse(provider.status()['healthy'])
            self.assertFalse(provider.status()['available'])

    def test_role_failure_captures_reported_usage_and_clears_stale_metrics(self):
        from orchestrator.agent_runtime import OpenAIProvider, MalformedModelOutput
        class AdapterDouble:
            def request_json(self, *arguments, **options):
                self.metrics = {'usage': {'input_tokens': 9, 'output_tokens': 3, 'total_tokens': 12}}
                raise ValueError('Labelled invalid final JSON')
        with patch.dict('os.environ', {'OPENAI_API_KEY': 'labelled-test-placeholder', 'ORCHESTRATOR_OPENAI_MODEL': 'protocol-api'}, clear=True):
            provider = OpenAIProvider(AdapterDouble())
            provider._healthy = True
            provider._thread_metrics.metrics = {'usage': {'total_tokens': 999}}
            with self.assertRaises(MalformedModelOutput):
                provider.complete({'system': 'test', 'input': {}})
            self.assertEqual(provider.call_metrics()['usage']['total_tokens'], 12)


if __name__ == '__main__':
    unittest.main()
