"""Safe rejection metadata from mocked HTTP; never live-model proof."""
import copy
import json
import unittest
from unittest.mock import patch
from orchestrator.agent_runtime import AgentRuntime, MalformedModelOutput
from orchestrator.local_provider import LocalModelProvider, LocalModelRejection, _safe_rejection_diagnostic
from tests.test_local_provider import response, envelope


class ProviderRejectionDiagnosticsTests(unittest.TestCase):
    def provider(self):
        return LocalModelProvider(model='local-test')
    def reject(self, value, finish='stop', content=None, usage=None):
        env=envelope(value)
        env['choices'][0]['finish_reason']=finish
        if content is not None:env['choices'][0]['message']['content']=content
        if usage is not None:env['usage']=usage
        provider=self.provider()
        with patch.object(provider,'_http',return_value=env) as transport:
            with self.assertRaises(LocalModelRejection) as caught:
                provider._inference('local-test','contract',{})
            self.assertEqual(transport.call_count,2)
            return caught.exception,[copy.deepcopy(call.args[2]) for call in transport.call_args_list]
    def calls(self):
        return [{'id':'UNTRUSTED_DIAGNOSTIC_MARKER','name':'UNTRUSTED_DIAGNOSTIC_MARKER',
                 'arguments':{'path':'UNTRUSTED_DIAGNOSTIC_MARKER'}}]
    def test_final_status_with_calls_records_safe_two_attempt_diagnostics(self):
        error,calls=self.reject(response(tool_calls=self.calls()))
        self.assertEqual([d['provider_attempt'] for d in error.provider_rejections],[1,2])
        for d in error.provider_rejections:
            self.assertEqual(d['result_status'],'completed')
            self.assertEqual(d['tool_calls_count'],1)
            self.assertTrue(d['tool_calls_nonempty'])
            self.assertEqual(d['status_tool_invariant'],'calls_with_noncontinue_status')
        self.assertIn('Tool calls require continue',str(error))
    def test_continue_without_calls_records_direction(self):
        error,_=self.reject(response(result={'status':'continue'}))
        for d in error.provider_rejections:
            self.assertEqual(d['tool_calls_count'],0)
            self.assertEqual(d['result_status'],'continue')
            self.assertEqual(d['status_tool_invariant'],'continue_without_calls')
    def test_finish_reason_length_is_recorded_without_content(self):
        error,_=self.reject(response(reasoning_summary='UNTRUSTED_DIAGNOSTIC_MARKER'),finish='length')
        self.assertEqual(error.provider_rejections[0]['finish_reason'],'length')
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(error.provider_rejections))
        self.assertIn('incomplete',str(error))
    def test_malformed_json_records_no_raw_content(self):
        error,_=self.reject(response(),content='UNTRUSTED_DIAGNOSTIC_MARKER not JSON')
        for d in error.provider_rejections:
            self.assertIsNone(d['result_status'])
            self.assertIsNone(d['tool_calls_count'])
            self.assertEqual(d['status_tool_invariant'],'unavailable')
            self.assertGreater(d['content_bytes'],0)
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(error.provider_rejections))
    def test_diagnostics_do_not_echo_untrusted_marker(self):
        bad=response(tool_calls=self.calls(),reasoning_summary='UNTRUSTED_DIAGNOSTIC_MARKER',
                     proposed_actions=['UNTRUSTED_DIAGNOSTIC_MARKER'],evidence=[{'raw':'UNTRUSTED_DIAGNOSTIC_MARKER'}],
                     result={'status':'completed','findings':'UNTRUSTED_DIAGNOSTIC_MARKER'},blockers=['UNTRUSTED_DIAGNOSTIC_MARKER'])
        error,calls=self.reject(bad)
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(error.provider_rejections))
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(calls[1]))
        self.assertNotIn('provider_rejections',json.dumps(calls[1]))
    def test_usage_is_numeric_only(self):
        for value in [0,1557,2147483647,'1557',{},float('inf'),float('nan'),-1,True,2147483648]:
            with self.subTest(value=value):
                d=_safe_rejection_diagnostic(1,MalformedModelOutput('Trusted validation error'),
                    {'usage':{'completion_tokens':value,'prompt_tokens':value}})
                expected=value if type(value) is int and 0<=value<=2147483647 else None
                self.assertEqual(d['completion_tokens'],expected)
                self.assertEqual(d['prompt_tokens'],expected)
    def test_existing_provider_correction_remains_exactly_bounded(self):
        error,calls=self.reject(response(tool_calls=self.calls()))
        self.assertEqual(len(calls),2)
        expected="Previous output violated the specialist contract. Return one complete JSON object matching the schema. Critical invariant: non-empty tool_calls => result.status must be 'continue'; empty tool_calls => result.status must not be 'continue'; final statuses completed/passed/rejected/blocked must have tool_calls=[]. No markdown or extra keys."
        self.assertEqual(calls[1]['messages'][-1]['content'],expected)
        self.assertEqual(self.provider().max_attempts,2)
    def test_valid_completion_has_no_rejection_diagnostics(self):
        provider=self.provider()
        with patch.object(provider,'_http',return_value=envelope(response())) as transport:
            result=provider._inference('local-test','contract',{})
        self.assertEqual(transport.call_count,1)
        self.assertNotIn('provider_rejections',result)
        self.assertNotIn('provider_rejections',provider.metrics)
    def test_invalid_tool_shape_never_records_arguments_or_names(self):
        bad=response(result={'status':'continue'},tool_calls=[{'id':'UNTRUSTED_DIAGNOSTIC_MARKER',
                    'name':'UNTRUSTED_DIAGNOSTIC_MARKER','arguments':[]}])
        error,_=self.reject(bad)
        self.assertIn('invalid shape',error.provider_rejections[0]['validation_error'])
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(error.provider_rejections))
    def test_arbitrary_finish_status_are_classified_not_recorded(self):
        bad=response(result={'status':'UNTRUSTED_DIAGNOSTIC_MARKER'})
        error,_=self.reject(bad,finish={'raw':'UNTRUSTED_DIAGNOSTIC_MARKER'})
        d=error.provider_rejections[0]
        self.assertEqual(d['finish_reason'],'other')
        self.assertIsNone(d['result_status'])
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(d))
    def test_runtime_failure_event_contains_safe_metadata_only(self):
        provider=self.provider();provider._health_until=float('inf')
        events=[]
        class Tools:
            def schemas(self,role):return []
            def call(self,*args):raise AssertionError('No broker call permitted')
        with patch.object(provider,'_http',return_value=envelope(response(tool_calls=self.calls()))) as http:
            with self.assertRaises(MalformedModelOutput) as caught:
                AgentRuntime(provider).run({'id':'task','key':'dev_plan','role':'ORCHESTRATOR'},
                    {'event':lambda kind,message,data:events.append({'type':kind,'message':message,'data':data})},Tools())
        failed=next(e for e in events if e['type']=='model_failed')
        self.assertEqual(len(failed['data']['provider_rejections']),2)
        self.assertFalse(failed['data']['retryable'])
        self.assertEqual(failed['data']['round'],1)
        self.assertEqual(failed['message'],str(caught.exception))
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(events))
        self.assertNotIn('provider_rejections',json.dumps(http.call_args.args[2]))
    def test_generic_provider_untrusted_diagnostic_attribute_is_ignored(self):
        class Provider:
            def status(self):return {'available':True,'model':'test-only'}
            def complete(self,request):
                error=MalformedModelOutput('Trusted generic error')
                error.provider_rejections=[{'raw':'UNTRUSTED_DIAGNOSTIC_MARKER'}]
                raise error
        class Tools:
            def schemas(self,role):return []
        events=[]
        with self.assertRaises(MalformedModelOutput):
            AgentRuntime(Provider()).run({'id':'task','key':'dev_plan','role':'ORCHESTRATOR'},
                {'event':lambda kind,message,data:events.append(data)},Tools())
        self.assertNotIn('UNTRUSTED_DIAGNOSTIC_MARKER',json.dumps(events))
        self.assertNotIn('provider_rejections',events[-1])
