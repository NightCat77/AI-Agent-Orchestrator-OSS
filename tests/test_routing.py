"""Routing policy tests use declared fake status only; no live-model proof."""
import copy
import json
import unittest

from orchestrator.routing import POLICY_VERSION, RoutingError, select_route


def checked_status(**updates):
    value = {'backend': 'local-openai-compatible', 'configured': True,
             'available': True, 'healthy': True, 'status': 'Connected',
             'model': 'test-normal', 'strong_model': 'test-strong',
             'capabilities': {'structured_json': True, 'reasoning_efforts': ['none'],
                              'max_output_tokens': 8192}}
    value.update(updates)
    return value


def decide(status=None, **updates):
    args = dict(role='RESEARCH', stage='RESEARCH', complexity='simple', risk='low')
    args.update(updates)
    return select_route(checked_status() if status is None else status, **args)


def rejected(round_number=0):
    return {'task_id': 'task_review', 'status': 'REJECTED', 'persisted': True,
            'repair_round': round_number, 'evidence_ids': ['event_failure', '.runtime/review.json']}


class RoutingTests(unittest.TestCase):
    def test_simple_route_is_deterministic_and_preserves_inputs(self):
        status = checked_status()
        original = copy.deepcopy(status)
        route = decide(status)
        self.assertEqual(route, decide(status))
        self.assertEqual(status, original)
        self.assertEqual(route['policy_version'], POLICY_VERSION)
        self.assertEqual(route['backend'], 'local-openai-compatible')
        self.assertEqual(route['model'], 'test-normal')
        self.assertEqual(route['profile'], 'standard')
        self.assertEqual(route['max_tokens'], 2048)
        self.assertEqual(route['reasoning_effort'], 'none')
        self.assertEqual(route['temperature'], 0)
        self.assertEqual(route['inputs']['role'], 'RESEARCH')
        self.assertEqual(route['inputs']['risk'], 'low')
        self.assertFalse(route['fallback']['allowed'])
        self.assertIn('simple', route['reason'])
        self.assertEqual(json.loads(json.dumps(route, allow_nan=False)), route)

    def test_code_has_adequate_write_budget_without_automatic_strong_model(self):
        route = decide(role='CODE', stage='IMPLEMENTATION')
        self.assertEqual(route['model'], 'test-normal')
        self.assertEqual(route['max_tokens'], 4096)
        self.assertEqual(route['profile'], 'standard')

    def test_protected_roles_cannot_receive_standard_profile_even_for_simple_goal(self):
        for role in ('ORCHESTRATOR', 'ARCHITECT', 'SECURITY', 'PRODUCT_ACCEPTANCE'):
            with self.subTest(role=role):
                route = decide(role=role)
                self.assertEqual(route['model'], 'test-strong')
                self.assertEqual(route['profile'], 'assurance')
                self.assertEqual(route['max_tokens'], 4500)
                self.assertIn('protected role ' + role, route['reason'])

    def test_complexity_and_high_risk_independently_select_stronger_route(self):
        control = decide(role='CODE')
        self.assertEqual(control['model'], 'test-normal')
        for inputs in ({'complexity': 'complex'}, {'risk': 'high'}, {'risk': 'critical'}):
            with self.subTest(inputs=inputs):
                route = decide(role='CODE', **inputs)
                self.assertEqual(route['model'], 'test-strong')
                self.assertEqual(route['max_tokens'], 4500)
                self.assertEqual(route['inputs']['complexity'], inputs.get('complexity', 'simple'))
                self.assertEqual(route['inputs']['risk'], inputs.get('risk', 'low'))

    def test_lifecycle_stage_protects_final_qa(self):
        standard = decide(role='QA', stage='QA')
        final = decide(role='QA', stage='FINAL_QA')
        self.assertEqual(standard['model'], 'test-normal')
        self.assertEqual(final['model'], 'test-strong')
        self.assertIn('protected stage final_qa', final['reason'])
        for stage in ('SECURITY', 'PRODUCT-ACCEPTANCE', 'architecture', 'RED TEAM'):
            self.assertEqual(decide(stage=stage)['profile'], 'assurance')

    def test_unprobed_configured_or_unavailable_provider_never_routes(self):
        self.assertEqual(decide()['model'], 'test-normal')  # positive control
        cases = ({'configured': False}, {'configured': 1}, {'available': False},
                 {'available': 1}, {'healthy': False}, {'healthy': 1},
                 {'status': 'Configured (not probed)'}, {'status': 'Unavailable'},
                 {'status': []})
        for update in cases:
            with self.subTest(update=update):
                with self.assertRaises(RoutingError) as caught:
                    decide(checked_status(**update))
                self.assertEqual(caught.exception.code, 'unavailable')
        missing = checked_status()
        del missing['configured']
        with self.assertRaises(RoutingError):
            decide(missing)

    def test_connected_status_is_accepted_without_an_optional_healthy_alias(self):
        status = checked_status()
        del status['healthy']
        self.assertEqual(decide(status)['model'], 'test-normal')
        status['status'] = 'Configured (not probed)'
        with self.assertRaises(RoutingError):
            decide(status)

    def test_no_silent_fallback_from_unhealthy_strong_model(self):
        normal = {'available': True, 'healthy': True}
        strong = {'available': False, 'healthy': False}
        status = checked_status(models={'test-normal': normal, 'test-strong': strong})
        self.assertEqual(decide(status)['model'], 'test-normal')
        with self.assertRaises(RoutingError) as caught:
            decide(status, role='SECURITY')
        self.assertEqual(caught.exception.code, 'unavailable')
        self.assertIn('fallback is disabled', str(caught.exception))
        # A callable paid backend advertised alongside the failed primary is
        # irrelevant: the policy never quietly selects another provider.
        status['alternatives'] = [checked_status(backend='openai-responses')]
        with self.assertRaises(RoutingError):
            decide(status, role='SECURITY')

    def test_same_model_assurance_is_explicit_and_not_a_weakened_profile(self):
        status = checked_status(model='gemma4:12b-it-q4_K_M', strong_model='gemma4:12b-it-q4_K_M')
        status['capabilities']['reasoning_efforts'] = ['none', 'low']
        route = decide(status, role='SECURITY')
        self.assertEqual(route['model'], status['model'])
        self.assertEqual(route['profile'], 'assurance')
        self.assertEqual(route['max_tokens'], 4500)
        self.assertEqual(route['reasoning_effort'], 'none')
        self.assertTrue(any('No distinct stronger model' in item for item in route['limitations']))
        self.assertIn('self-verification loops', route['reason'])
        self.assertFalse(route['fallback']['allowed'])

    def test_missing_strong_configuration_reports_same_model_limitation(self):
        route = decide(checked_status(strong_model=None), role='ARCHITECT')
        self.assertEqual(route['model'], 'test-normal')
        self.assertTrue(any('No distinct stronger model' in item for item in route['limitations']))

    def test_repair_requires_prior_persisted_rejection_before_escalation(self):
        baseline = decide(role='CODE')
        self.assertEqual(baseline['profile'], 'standard')
        with self.assertRaises(RoutingError) as caught:
            decide(role='CODE', repair_round=1)
        self.assertEqual(caught.exception.code, 'repair_evidence_missing')
        evidence = rejected()
        evidence['reviewer_text'] = 'not copied into routing evidence'
        route = decide(role='CODE', repair_round=1, failure_evidence=[evidence])
        self.assertEqual(route['model'], 'test-strong')
        self.assertEqual(route['profile'], 'assurance')
        self.assertEqual(route['inputs']['repair_round'], 1)
        self.assertEqual(route['inputs']['failure_evidence'][0]['task_id'], evidence['task_id'])
        self.assertEqual(route['inputs']['failure_evidence'][0]['evidence_ids'],
                         sorted(evidence['evidence_ids']))
        self.assertNotIn('reviewer_text', json.dumps(route))

    def test_model_claims_done_current_round_or_empty_proof_cannot_authorize_repair(self):
        self.assertEqual(decide(repair_round=1, failure_evidence=[rejected()])['profile'], 'assurance')
        bad_updates = ({'persisted': False}, {'persisted': 1}, {'status': 'DONE'},
                       {'status': ['FAILED']}, {'repair_round': 1}, {'repair_round': -1},
                       {'repair_round': False}, {'evidence_ids': []}, {'evidence_ids': ['']},
                       {'evidence_ids': ['model said failure']}, {'task_id': ''})
        for update in bad_updates:
            record = rejected()
            record.update(update)
            with self.subTest(update=update), self.assertRaises(RoutingError):
                decide(role='CODE', repair_round=1, failure_evidence=[record])
        with self.assertRaises(RoutingError):
            decide(role='SECURITY', repair_round=1)  # protected role is no bypass

    def test_failure_input_order_does_not_change_decision(self):
        one, two = rejected(), rejected()
        two['task_id'] = 'task_other_reviewer'
        forward = decide(repair_round=1, failure_evidence=[one, two])
        backward = decide(repair_round=1, failure_evidence=[two, one])
        self.assertEqual(forward, backward)
        forward['inputs']['failure_evidence'][0]['evidence_ids'].append('mutated')
        self.assertNotIn('mutated', one['evidence_ids'])
        self.assertNotIn('mutated', two['evidence_ids'])

    def test_declared_requested_capability_is_required(self):
        status = checked_status()
        self.assertEqual(decide(status)['model'], 'test-normal')
        for capability in ('vision', 'tool_proposals'):
            with self.subTest(capability=capability), self.assertRaises(RoutingError):
                decide(status, capability=capability)
        status['capabilities']['tool_proposals'] = True
        self.assertEqual(decide(status, capability='tool_proposals')['inputs']['capability'], 'tool_proposals')
        status['capabilities']['structured_json'] = False
        with self.assertRaises(RoutingError):
            decide(status, capability='tool_proposals')

    def test_missing_capabilities_and_insufficient_budget_fail_without_downgrade(self):
        for capabilities in (None, {}, {'structured_json': True},
                {'structured_json': True, 'reasoning_efforts': []},
                {'structured_json': True, 'reasoning_efforts': ['automatic'], 'max_output_tokens': 8192},
                {'structured_json': True, 'reasoning_efforts': ['none'], 'max_output_tokens': True}):
            with self.subTest(capabilities=capabilities), self.assertRaises(RoutingError):
                decide(checked_status(capabilities=capabilities))
        status = checked_status()
        status['capabilities']['max_output_tokens'] = 4096
        self.assertEqual(decide(status, role='CODE')['max_tokens'], 4096)
        with self.assertRaises(RoutingError):
            decide(status, role='SECURITY')

    def test_local_mode_does_not_select_known_pathological_low_reasoning(self):
        status = checked_status()
        status['capabilities']['reasoning_efforts'] = ['low']
        with self.assertRaises(RoutingError):
            decide(status, role='ARCHITECT')
        status['capabilities']['reasoning_efforts'] = ['none', 'low']
        self.assertEqual(decide(status, role='ARCHITECT')['reasoning_effort'], 'none')

    def test_nonlocal_reasoning_uses_supported_cost_order_and_assurance(self):
        status = checked_status(backend='openai-responses')
        status['capabilities']['reasoning_efforts'] = ['high', 'none', 'medium']
        self.assertEqual(decide(status)['reasoning_effort'], 'none')
        self.assertEqual(decide(status, role='PRODUCT_ACCEPTANCE')['reasoning_effort'], 'high')
        status['capabilities']['reasoning_efforts'] = ['low']
        self.assertEqual(decide(status)['reasoning_effort'], 'low')

    def test_model_specific_capability_limits_cannot_inherit_away_a_known_limit(self):
        status = checked_status(models={
            'test-normal': {'available': True, 'healthy': True},
            'test-strong': {'available': True, 'healthy': True, 'capabilities': {
                'structured_json': True, 'reasoning_efforts': ['none'], 'max_output_tokens': 4000}}})
        self.assertEqual(decide(status)['profile'], 'standard')
        with self.assertRaises(RoutingError):
            decide(status, role='SECURITY')

    def test_invalid_classifications_and_inputs_fail_closed(self):
        for inputs in ({'role': 'ADMIN'}, {'role': []}, {'complexity': []}, {'risk': []},
                {'complexity': 'auto'}, {'risk': 'safe'}, {'repair_round': True},
                {'repair_round': -1}, {'repair_round': 33}, {'stage': ''},
                {'stage': 'QA\nSECURITY'}, {'capability': ''}, {'failure_evidence': {}}):
            with self.subTest(inputs=inputs), self.assertRaises(RoutingError):
                decide(**inputs)
        with self.assertRaises(RoutingError):
            decide(checked_status(model=''))

    def test_route_does_not_copy_sensitive_provider_metadata(self):
        status = checked_status(endpoint='http://user:password@localhost',
                                credentials='secret-provider-setting', remaining_quota='invented')
        encoded = json.dumps(decide(status))
        for secret in ('password', 'secret-provider-setting', 'invented', 'remaining_quota', 'endpoint'):
            self.assertNotIn(secret, encoded)

    def test_builder_and_test_backends_cannot_be_used_as_live_routes(self):
        self.assertFalse(decide()['test_only'])
        for backend in ('codex-subagents', 'chatgpt-browser', 'contract-test-provider'):
            with self.subTest(backend=backend), self.assertRaises(RoutingError):
                decide(checked_status(backend=backend))
        route = decide(checked_status(backend='contract-test-provider', test_only=True, live=False))
        self.assertTrue(route['test_only'])
        self.assertEqual(route['backend'], 'contract-test-provider')
        with self.assertRaises(RoutingError):
            decide(checked_status(backend='contract-test-provider', test_only=1))
        with self.assertRaises(RoutingError):
            decide(checked_status(backend='contract-test-provider', test_only=True, live=True))
        with self.assertRaises(RoutingError):
            decide(checked_status(backend='contract-test-provider', test_only=True))

    def test_nonlocal_limited_reasoning_is_explicit_for_assurance(self):
        status = checked_status(backend='openai-responses')
        status['capabilities']['reasoning_efforts'] = ['low']
        route = decide(status, role='SECURITY')
        self.assertEqual(route['profile'], 'assurance')
        self.assertEqual(route['model'], 'test-strong')
        self.assertTrue(any('No medium/high reasoning mode' in item for item in route['limitations']))


if __name__ == '__main__':
    unittest.main()
