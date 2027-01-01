"""Model contract validation with explicit test providers, not live inference proof."""
import json
import math
import unittest
from orchestrator.agent_runtime import (AgentRuntime, MalformedModelOutput, OfflineProvider,
    ProviderUnavailable, ProviderTimeout, AgentRuntimeError, ROLE_CONTRACTS, validate_response)
from scripts.development_acceptance import response

class RuntimeContractTests(unittest.TestCase):
    def test_distinct_role_contracts(self):
        self.assertEqual(len(set(ROLE_CONTRACTS.values())), 8)
        self.assertIn('Never edit production', ROLE_CONTRACTS['QA'])
        self.assertIn('write tools', ROLE_CONTRACTS['CODE'])
    def test_malformed_contract_rejected(self):
        cases=[{}, response(confidence=2)]
        cases[-1]['confidence']=float('nan')
        for value in cases:
            with self.assertRaises(MalformedModelOutput): validate_response(value)
        for change in ({'confidence':True},{'tool_calls':[{'id':'x','name':'shell','arguments':{}}]}, {'result':{'status':'blocked'},'blockers':[]}):
            value=response();value.update(change)
            with self.assertRaises(MalformedModelOutput):validate_response(value)
    def test_offline_is_not_simulated(self):
        with self.assertRaises(ProviderUnavailable):
            AgentRuntime(OfflineProvider()).run({'role':'CODE'},{},None)
    def test_timeout_is_retryable(self):
        class Provider:
            def status(self):return {'status':'Available','backend':'test-only','available':True}
            def complete(self,request):raise TimeoutError()
        class Tools:
            def schemas(self,role):return []
        with self.assertRaises(ProviderTimeout) as error:
            AgentRuntime(Provider()).run({'id':'x','key':'code','role':'CODE'},{},Tools())
        self.assertTrue(error.exception.retryable)
    def test_model_cannot_invent_role_tools(self):
        class Provider:
            def status(self):return {'status':'Available','available':True,'backend':'test-only'}
            def complete(self,request):return response('continue', calls=[{'id':'x','name':'write_file','arguments':{}}])
        class Tools:
            def schemas(self,role):return [{'name':'read_file'}]
            def call(self,*args):raise AssertionError('must not execute')
        with self.assertRaises(AgentRuntimeError):AgentRuntime(Provider()).run({'id':'x','key':'qa','role':'QA'},{},Tools())
