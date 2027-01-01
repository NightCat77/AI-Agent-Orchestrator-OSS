"""Isolated protocol regressions; these fixtures are never live acceptance proof."""
import json
import os
import socket
import threading
import time
import unittest
from unittest.mock import patch

from orchestrator.agent_runtime import (AgentRuntime, AgentRuntimeError,
    MalformedModelOutput, ProviderRequestError, ProviderTimeout, ProviderUnavailable, default_provider,
    CONTRACT, validate_response)
from orchestrator.local_provider import LocalModelProvider, _json


def response(**changes):
    value = {'reasoning_summary': 'Checked', 'proposed_actions': [], 'tool_calls': [],
             'result': {'status': 'completed'}, 'evidence': [], 'confidence': 0.9, 'blockers': []}
    value.update(changes)
    return value


def envelope(value, model='local-test'):
    return {'model': model, 'choices': [{'finish_reason': 'stop',
            'message': {'content': json.dumps(value)}}]}


class LocalProviderTests(unittest.TestCase):
    def provider(self, **kw):
        return LocalModelProvider(model='local-test', **kw)

    def healthy_http(self, method, path, body=None):
        if path == '/v1/models':
            return {'data': [{'id': 'local-test'}, {'id': 'strong-test'}]}
        data = json.loads(body['messages'][1]['content'])
        if data.get('role') == 'HEALTH_CHECK':
            token = data['instruction'].split(' exactly ')[1].split('.')[0]
            return envelope(response(result={'status': 'completed', 'health_token': token}), body['model'])
        return envelope(response(), body['model'])

    def test_loopback_only(self):
        for url in ('http://localhost:8080', 'http://127.0.0.2:8080', 'http://0.0.0.0',
                    'http://192.168.1.1', 'https://127.0.0.1', 'http://127.0.0.1@evil.test',
                    'http://127.0.0.1/?secret=x', 'http://127.0.0.1/#fragment',
                    'http://127.0.0.1/other', 'http://127.0.0.1:99999',
                    'http://127.0.0.1:0', 'http://user:password@127.0.0.1', 'http://127.0.0.1:\n8080'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.provider(endpoint=url)
        for url in ('http://127.0.0.1:8080/v1', 'http://[::1]:8080'):
            self.provider(endpoint=url)

    def test_configuration_bounds(self):
        for name in ('timeout', 'health_ttl'):
            for value in (True, float('nan'), float('inf'), '180', -1):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    self.provider(**{name: value})
        for options in ({'max_attempts': True}, {'max_attempts': 3},
                        {'max_response_bytes': 300000}, {'max_tokens': True}, {'max_tokens': 40000}):
            with self.assertRaises(ValueError):
                self.provider(**options)

    def test_time_environment_defaults_and_cpu_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            provider = self.provider()
            self.assertEqual((provider.timeout, provider.health_ttl), (180, 60))
        with patch.dict(os.environ, {'LOCAL_MODEL_TIMEOUT': '1800',
                                   'LOCAL_MODEL_HEALTH_TTL': '900'}, clear=True):
            provider = self.provider()
            self.assertEqual((provider.timeout, provider.health_ttl), (1800, 900))
            status = provider.configuration_status()
            self.assertEqual(status['timeout_seconds'], 1800)
            self.assertEqual(status['health_ttl_seconds'], 900)
            self.assertFalse(status['available'])

    def test_default_temperature_honors_backend_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            provider = self.provider()
            status = provider.configuration_status()
            self.assertIsNone(status['temperature'])
            self.assertEqual(status['temperature_source'], 'backend-default')
            with patch.object(provider, '_http', side_effect=self.healthy_http) as transport:
                provider.complete({'system': 'contract', 'input': {}})
                for call in transport.call_args_list:
                    if call.args[0] == 'POST':
                        if json.loads(call.args[2]['messages'][1]['content']).get('role') == 'HEALTH_CHECK':
                            self.assertEqual(call.args[2]['temperature'], 0)
                            self.assertEqual(call.args[2]['reasoning_effort'], 'none')
                            self.assertLessEqual(call.args[2]['max_tokens'], 512)
                        else:
                            self.assertNotIn('temperature', call.args[2])

    def test_explicit_temperature_bounds_and_forwarding(self):
        for value in (0, 0.6, 1, 2):
            with self.subTest(value=value):
                provider = self.provider(temperature=value)
                status = provider.configuration_status()
                self.assertEqual(status['temperature'], value)
                self.assertEqual(status['temperature_source'], 'requested')
                with patch.object(provider, '_http', side_effect=self.healthy_http) as transport:
                    provider.complete({'system': 'contract', 'input': {}})
                    for call in transport.call_args_list:
                        if call.args[0] == 'POST':
                            expected = 0 if json.loads(call.args[2]['messages'][1]['content']).get('role') == 'HEALTH_CHECK' else value
                            self.assertEqual(call.args[2]['temperature'], expected)
        for value in (True, False, -0.01, 2.01, float('nan'), float('inf'), '1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.provider(temperature=value)

    def test_temperature_environment_and_explicit_override(self):
        with patch.dict(os.environ, {'LOCAL_MODEL_TEMPERATURE': '0.6'}, clear=True):
            self.assertEqual(self.provider().temperature, 0.6)
            self.assertEqual(self.provider(temperature=1).temperature, 1)
            provider = self.provider(temperature=None)
            self.assertIsNone(provider.temperature)
            with patch.object(provider, '_http', side_effect=self.healthy_http) as transport:
                provider.complete({'system': 'contract', 'input': {}})
                self.assertNotIn('temperature', transport.call_args.args[2])
        with patch.dict(os.environ, {'LOCAL_MODEL_TEMPERATURE': 'invalid'}, clear=True):
            self.assertEqual(self.provider(temperature=0).temperature, 0)
            self.assertIsNone(self.provider(temperature=None).temperature)

    def test_invalid_temperature_environment_fails_closed(self):
        for value in ('', 'true', 'false', 'NaN', 'inf', '-inf', '-0.01', '2.01', 'invalid'):
            with self.subTest(value=value):
                with patch.dict(os.environ, {'LOCAL_MODEL_TEMPERATURE': value, 'LOCAL_MODEL': 'local-test',
                        'OPENAI_API_KEY': 'configured', 'ORCHESTRATOR_OPENAI_MODEL': 'cloud'}, clear=True):
                    with self.assertRaises(ValueError):
                        self.provider()
                    with patch('orchestrator.agent_runtime.OpenAIProvider') as cloud:
                        self.assertFalse(default_provider().status()['available'])
                        cloud.assert_not_called()

    def test_explicit_time_arguments_override_environment(self):
        with patch.dict(os.environ, {'LOCAL_MODEL_TIMEOUT': 'invalid',
                                   'LOCAL_MODEL_HEALTH_TTL': 'invalid'}, clear=True):
            provider = self.provider(timeout=0.25, health_ttl=0)
            self.assertEqual((provider.timeout, provider.health_ttl), (0.25, 0))
        with patch.dict(os.environ, {'LOCAL_MODEL_TIMEOUT': '1800',
                                   'LOCAL_MODEL_HEALTH_TTL': '900'}, clear=True):
            for name in ('timeout', 'health_ttl'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.provider(**{name: None})

    def test_time_environment_fails_closed_for_invalid_values(self):
        for name, invalid in (
                ('LOCAL_MODEL_TIMEOUT', ('', 'true', 'NaN', 'inf', '-1', '0', '3600.01')),
                ('LOCAL_MODEL_HEALTH_TTL', ('', 'false', 'NaN', '-inf', '-1', '1800.01'))):
            for value in invalid:
                with self.subTest(name=name, value=value):
                    with patch.dict(os.environ, {name: value}, clear=True):
                        with self.assertRaises(ValueError):
                            self.provider()
                        with patch('orchestrator.agent_runtime.OpenAIProvider') as cloud:
                            with patch.dict(os.environ, {'LOCAL_MODEL': 'local-test',
                                    'OPENAI_API_KEY': 'configured', 'ORCHESTRATOR_OPENAI_MODEL': 'cloud'}):
                                self.assertFalse(default_provider().status()['available'])
                            cloud.assert_not_called()

    def test_extended_time_bounds_remain_finite_and_bounded(self):
        self.provider(timeout=3600, health_ttl=1800)
        with patch.dict(os.environ, {'LOCAL_MODEL_TIMEOUT': '3600',
                                   'LOCAL_MODEL_HEALTH_TTL': '0'}, clear=True):
            provider = self.provider()
            self.assertEqual((provider.timeout, provider.health_ttl), (3600, 0))
        for options in ({'timeout': 3600.01}, {'timeout': 0}, {'health_ttl': 1800.01}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.provider(**options)

    def test_local_priority_and_invalid_configuration_never_fall_back_to_cloud(self):
        for endpoint in ('http://127.0.0.1:8080', 'http://192.168.1.2:8080'):
            with patch.dict(os.environ, {'LOCAL_MODEL': 'local-test', 'LOCAL_MODEL_ENDPOINT': endpoint,
                    'OPENAI_API_KEY': 'configured', 'ORCHESTRATOR_OPENAI_MODEL': 'cloud'}, clear=True):
                with patch('orchestrator.agent_runtime.OpenAIProvider') as cloud:
                    provider = default_provider()
                    cloud.assert_not_called()
                    if endpoint.startswith('http://192'):
                        self.assertFalse(provider.status()['available'])
                    else:
                        self.assertIsInstance(provider, LocalModelProvider)

    def test_configuration_status_does_not_probe_or_claim_connected(self):
        provider = self.provider()
        with patch.object(provider, '_http', side_effect=AssertionError('must not probe')):
            status = provider.configuration_status()
            self.assertEqual(status['status'], 'Configured (not probed)')
            self.assertFalse(status['available'])
            self.assertEqual(status['model'], 'local-test')

    def test_health_requires_inventory_and_real_inference(self):
        provider = self.provider()
        with patch.object(provider, '_http', side_effect=self.healthy_http) as transport:
            self.assertEqual(provider.status()['status'], 'Connected')
            self.assertEqual(transport.call_count, 2)
            self.assertTrue(provider.status()['available'])
            self.assertEqual(transport.call_count, 2)

    def test_process_or_inventory_alone_is_not_connected(self):
        for completion in (envelope(response()), envelope(response(), 'wrong-model')):
            provider = self.provider()
            with patch.object(provider, '_http', side_effect=[{'data': [{'id': 'local-test'}]}, completion]):
                self.assertFalse(provider.status()['available'])
        provider = self.provider()
        with patch.object(provider, '_http', return_value={'data': [{'id': 'other'}]}) as transport:
            self.assertFalse(provider.status()['available'])
            self.assertEqual(transport.call_count, 1)

    def test_profiles_and_full_context_forwarded(self):
        provider = self.provider(strong_model='strong-test', max_tokens=2048)
        data = {'role': 'CODE', 'goal': 'feature', 'task_instruction': 'implement',
                'project_memory': {'path': 'src.py'}, 'dependency_results': {'architect': 'plan'},
                'allowed_tools': [{'name': 'read_file'}], 'tool_results': []}
        with patch.object(provider, '_http', side_effect=self.healthy_http) as transport:
            result = provider.complete({'system': 'CODE contract', 'input': data, 'complexity': 'complex'})
            self.assertEqual(result['result']['status'], 'completed')
            body = transport.call_args.args[2]
            self.assertEqual(body['model'], 'strong-test')
            self.assertEqual(json.loads(body['messages'][1]['content']), data)
            self.assertEqual(body['messages'][0]['content'], 'CODE contract')
            self.assertEqual(body['response_format']['type'], 'json_schema')
            self.assertEqual(body['max_tokens'], 2048)
            self.assertTrue(provider.status()['available'])

    def test_windows_findings_profile_is_bounded_direct_and_deterministic(self):
        provider = self.provider(strong_model='strong-test', max_tokens=8192, temperature=0.9)

        final = {'selected_signal_ids': ['os:identity', 'memory:snapshot', 'disk:1:capacity', 'processes:coverage', 'services:coverage']}

        def http(method, path, body=None):
            if path == '/v1/models':
                return {'data': [{'id': 'local-test'}, {'id': 'strong-test'}]}
            data = json.loads(body['messages'][1]['content'])
            if data.get('role') == 'HEALTH_CHECK':
                token = data['instruction'].split(' exactly ')[1].split('.')[0]
                return envelope(response(result={'status': 'completed', 'health_token': token}), body['model'])
            value = envelope(final, body['model'])
            value['usage'] = {'prompt_tokens': 1500, 'completion_tokens': 420, 'total_tokens': 1920}
            return value

        with patch.object(provider, '_http', side_effect=http) as transport:
            result = provider.complete({
                'system': 'windows findings contract',
                'input': {'inventory': {'evidence_id': 'evidence:1'}},
                'complexity': 'complex',
                'response_profile': 'windows_findings',
            })
            self.assertEqual(result, final)
            body = transport.call_args.args[2]
            self.assertEqual(body['model'], 'strong-test')
            self.assertEqual(body['max_tokens'], 4500)
            self.assertEqual(body['temperature'], 0)
            self.assertEqual(body['reasoning_effort'], 'none')
            schema = body['response_format']['json_schema']['schema']
            self.assertEqual(set(schema['properties']), {'selected_signal_ids'})
            self.assertEqual(schema['properties']['selected_signal_ids']['minItems'], 5)
            self.assertEqual(schema['properties']['selected_signal_ids']['maxItems'], 5)
            self.assertEqual(schema['properties']['selected_signal_ids']['items']['type'], 'string')
            self.assertEqual(provider.metrics['finish_reason'], 'stop')
            self.assertEqual(provider.metrics['usage']['completion_tokens'], 420)
            self.assertEqual(provider.last_envelope['usage']['completion_tokens'], 420)


    def test_windows_findings_rejection_never_retries(self):
        provider = self.provider(max_tokens=8192, max_attempts=2)
        with patch.object(provider, 'status', return_value={'available': True}), \
                patch.object(provider, '_http', return_value=envelope({'findings': []})) as transport:
            with self.assertRaises(MalformedModelOutput):
                provider.complete({
                    'system': 'windows findings contract', 'input': {},
                    'response_profile': 'windows_findings',
                })
            self.assertEqual(transport.call_count, 1)
            body = transport.call_args.args[2]
            self.assertEqual(body['reasoning_effort'], 'none')
            self.assertEqual(body['max_tokens'], 4500)
            self.assertEqual(body['temperature'], 0)

    def test_rejected_completion_retains_finish_reason_and_usage(self):
        provider = self.provider(max_tokens=8192)
        failed = envelope({"findings": []})
        failed["choices"][0]["finish_reason"] = "length"
        failed["usage"] = {"prompt_tokens": 3362, "completion_tokens": 1800, "total_tokens": 5162}
        with patch.object(provider, "_http", return_value=failed):
            with self.assertRaises(MalformedModelOutput):
                provider._inference("local-test", "contract", {}, max_tokens=1800, attempts=1)
        self.assertEqual(provider.metrics["finish_reason"], "length")
        self.assertEqual(provider.metrics["usage"]["prompt_tokens"], 3362)
        self.assertEqual(provider.metrics["usage"]["completion_tokens"], 1800)
        self.assertEqual(provider.last_envelope["choices"][0]["finish_reason"], "length")

    def test_malformed_recovery_is_bounded_and_does_not_echo_output(self):
        provider = self.provider()
        bad = {'model': 'local-test', 'choices': [{'finish_reason': 'stop',
                'message': {'content': 'malicious invalid response'}}]}
        with patch.object(provider, '_http', side_effect=[bad, envelope(response())]) as transport:
            self.assertEqual(provider._inference('local-test', 'contract', {})['result']['status'], 'completed')
            self.assertNotIn('malicious', json.dumps(transport.call_args.args[2]))
            self.assertEqual(transport.call_count, 2)
        with patch.object(provider, '_http', return_value=bad) as transport:
            with self.assertRaises(MalformedModelOutput):
                provider._inference('local-test', 'contract', {})
            self.assertEqual(transport.call_count, 2)

    def _check_semantic_correction(self, invalid, corrected):
        provider = self.provider()
        self.assertEqual(provider.max_attempts, 2)
        with self.assertRaises(MalformedModelOutput):
            validate_response(invalid)
        with patch.object(provider, '_http', side_effect=[envelope(invalid), envelope(corrected)]) as transport:
            accepted = provider._inference('local-test', CONTRACT, {'allowed_tools': ['read_file']})
            self.assertEqual(accepted, corrected)
            self.assertEqual(transport.call_count, 2)
            retry = transport.call_args.args[2]
            correction = retry['messages'][-1]['content']
            self.assertIn("non-empty tool_calls => result.status must be 'continue'", correction)
            self.assertIn("empty tool_calls => result.status must not be 'continue'", correction)
            self.assertIn('final statuses completed/passed/rejected/blocked must have tool_calls=[]', correction)
            self.assertNotIn('UNTRUSTED_INVALID_OUTPUT_MARKER', json.dumps(retry))
            self.assertEqual(json.loads(retry['messages'][1]['content']), {'allowed_tools': ['read_file']})
            self.assertIn("If tool_calls is non-empty, result.status MUST be exactly 'continue'", retry['messages'][0]['content'])
            self.assertIn("If tool_calls is empty, result.status MUST NOT be 'continue'", retry['messages'][0]['content'])

    def test_final_status_with_tools_requires_one_semantic_correction(self):
        calls = [{'id': 'read-1', 'name': 'read_file', 'arguments': {'path': 'app.py'}}]
        self._check_semantic_correction(
            response(reasoning_summary='UNTRUSTED_INVALID_OUTPUT_MARKER', tool_calls=calls),
            response(tool_calls=calls, result={'status': 'continue'}))

    def test_continue_without_tools_requires_one_semantic_correction(self):
        self._check_semantic_correction(
            response(reasoning_summary='UNTRUSTED_INVALID_OUTPUT_MARKER', result={'status': 'continue'}),
            response())

    def test_timeout_retry_and_invalidation(self):
        provider = self.provider()
        with patch.object(provider, '_http', side_effect=self.healthy_http):
            self.assertTrue(provider.status()['available'])
        with patch.object(provider, '_http', side_effect=ProviderTimeout('timed out')) as transport:
            with self.assertRaises(ProviderTimeout):
                provider.complete({'system': 'contract', 'input': {}})
            self.assertEqual(transport.call_count, 2)
            self.assertEqual(provider._health_until, 0)
        with patch.object(provider, '_http', side_effect=[ProviderRequestError('failure'), envelope(response())]):
            self.assertEqual(provider._inference('local-test', 'contract', {})['result']['status'], 'completed')

    def test_invalid_oversized_and_truncated_rejected(self):
        invalid = [response(confidence=True), response(extra='not allowed'),
                   response(reasoning_summary='x' * 6001),
                   response(result={'status': 'blocked'}),
                   response(tool_calls=[{'id': '1', 'name': 'read_file', 'arguments': []}], result={'status': 'continue'})]
        for value in invalid:
            provider = self.provider(max_attempts=1)
            with patch.object(provider, '_http', return_value=envelope(value)), self.assertRaises(MalformedModelOutput):
                provider._inference('local-test', 'contract', {})
        provider = self.provider(max_attempts=1)
        truncated = envelope(response())
        truncated['choices'][0]['finish_reason'] = 'length'
        with patch.object(provider, '_http', return_value=truncated), self.assertRaises(MalformedModelOutput):
            provider._inference('local-test', 'contract', {})
        huge = envelope(response(reasoning_summary='x' * (128 * 1024 + 1)))
        with patch.object(provider, '_http', return_value=huge), self.assertRaises(MalformedModelOutput):
            provider._inference('local-test', 'contract', {})

    def test_duplicate_and_nonfinite_json_rejected(self):
        for text in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.assertRaises(ValueError):
                _json(text)

    def test_transport_no_redirect_no_proxy_and_redacted_failure(self):
        provider = self.provider(max_attempts=1)
        with patch.dict(os.environ, {'HTTP_PROXY': 'http://evil.test', 'ALL_PROXY': 'http://evil.test'}):
            with patch('orchestrator.local_provider.http.client.HTTPConnection') as connection:
                connection.return_value.getresponse.return_value.status = 302
                with self.assertRaises(ProviderRequestError):
                    provider._http('GET', '/v1/models')
                connection.assert_called_once_with('127.0.0.1', 8080, timeout=180)
                self.assertEqual(connection.return_value.request.call_count, 1)
        with patch('orchestrator.local_provider.http.client.HTTPConnection') as connection:
            connection.return_value.request.side_effect = OSError('secret-key private payload')
            with self.assertRaises(ProviderRequestError) as error:
                provider._http('GET', '/v1/models')
            self.assertNotIn('secret-key', str(error.exception))
            connection.return_value.close.assert_called_once()

    def test_transport_response_size_bound(self):
        provider = self.provider(max_response_bytes=1024)
        with patch('orchestrator.local_provider.http.client.HTTPConnection') as connection:
            reply = connection.return_value.getresponse.return_value
            reply.status = 200
            reply.getheader.return_value = '1025'
            with self.assertRaises(MalformedModelOutput):
                provider._http('GET', '/v1/models')
            reply.read1.assert_not_called()
            reply.getheader.return_value = None
            reply.read1.return_value = b'x' * 1025
            with self.assertRaises(MalformedModelOutput):
                provider._http('GET', '/v1/models')

    def test_closed_connection_socket_keeps_total_deadline(self):
        provider = self.provider()
        with patch('orchestrator.local_provider.http.client.HTTPConnection') as connection:
            conn = connection.return_value
            conn.sock = None
            reply = conn.getresponse.return_value
            reply.status = 200
            reply.getheader.return_value = None
            reply.read1.side_effect = [b'{"data":[]}', b'']
            self.assertEqual(provider._http('GET', '/v1/models'), {'data': []})
            reply.fp.raw._sock.settimeout.assert_called()
            conn.request.side_effect = socket.timeout()
            with self.assertRaises(ProviderTimeout):
                provider._http('GET', '/v1/models')

    def test_total_deadline_cuts_off_real_trickled_headers(self):
        stop = threading.Event()
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        def serve():
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.recv(8192)
                    for byte in b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{"data":[]}':
                        if stop.wait(0.02):
                            break
                        peer.sendall(bytes([byte]))
            except OSError:
                pass
        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        provider = self.provider(endpoint='http://127.0.0.1:' + str(port), timeout=0.2, max_attempts=1)
        started = time.monotonic()
        try:
            with self.assertRaises(ProviderTimeout):
                provider._http('GET', '/v1/models')
            self.assertLess(time.monotonic() - started, 0.7)
        finally:
            stop.set()
            listener.close()
            worker.join(2)

    def test_tool_permissions_still_owned_by_runtime(self):
        provider = self.provider()
        class Tools:
            def schemas(self, role):
                return [{'name': 'read_file'}]
            def call(self, *args):
                raise AssertionError('Unauthorized call must never execute')
        unauthorized = response(tool_calls=[{'id': '1', 'name': 'write_file', 'arguments': {'path': '../secret'}}],
                                result={'status': 'continue'})
        def http(method, path, body=None):
            if path == '/v1/models' or json.loads(body['messages'][1]['content']).get('role') == 'HEALTH_CHECK':
                return self.healthy_http(method, path, body)
            return envelope(unauthorized)
        with patch.object(provider, '_http', side_effect=http), self.assertRaises(AgentRuntimeError):
            AgentRuntime(provider).run({'id': '1', 'key': 'qa', 'role': 'QA'}, {}, Tools())

    def test_model_mismatch_fails_closed_without_retry(self):
        provider = self.provider()
        with patch.object(provider, '_http', return_value=envelope(response(), 'other')) as transport:
            with self.assertRaises(ProviderUnavailable):
                provider._inference('local-test', 'contract', {})
            self.assertEqual(transport.call_count, 1)


class DynamicSchemaCompatibilityTests(unittest.TestCase):
    def test_dynamic_objects_explicitly_match_existing_contract(self):
        from orchestrator.local_provider import RESPONSE_SCHEMA
        props = RESPONSE_SCHEMA['properties']
        self.assertIs(props['result']['additionalProperties'], True)
        self.assertIs(props['evidence']['items']['additionalProperties'], True)
        self.assertIs(props['tool_calls']['items']['properties']['arguments']['additionalProperties'], True)
        self.assertIs(RESPONSE_SCHEMA['additionalProperties'], False)
        self.assertIs(props['tool_calls']['items']['additionalProperties'], False)
