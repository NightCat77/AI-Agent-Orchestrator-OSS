"""Trusted correction grammar regressions; mocked responses are not live proof."""
import copy
import json
import unittest
from unittest.mock import Mock, patch
from orchestrator.agent_runtime import AgentRuntime, MalformedModelOutput, OpenAIProvider, ProviderUnavailable
from orchestrator.local_provider import LocalModelProvider, RESPONSE_SCHEMA, DEV_PLAN_FINAL_RESPONSE_SCHEMA
from orchestrator.development import PLAN_FINAL_CORRECTION, validate_plan_contract, validate_plan, execute
from orchestrator.engine import Engine
from orchestrator.security import SecurityError
from tests.test_local_provider import response, envelope
from tests import test_local_provider as local_tests
from tests.test_plan_contract_recovery import ScriptedProvider, valid_plan
from tests import test_plan_contract_recovery as plan_tests


class ResponseProfileTests(unittest.TestCase):
    setUp = plan_tests.PlanContractRecoveryTests.setUp

    def run_responses(self, responses):
        self.provider = ScriptedProvider(responses)
        return AgentRuntime(self.provider).run(self.task,
            {'event': lambda kind,message,data: self.events.append((kind,data))}, self.tools,
            final_result_validator=lambda final: validate_plan_contract(final.get('plan')),
            final_result_correction=PLAN_FINAL_CORRECTION,
            final_result_response_profile='dev_plan_final')

    def test_correction_round_requests_dev_plan_final_profile(self):
        self.run_responses([response(), response(result={'status':'completed','plan':valid_plan()})])
        first, second = self.provider.requests
        self.assertNotIn('response_profile', first)
        self.assertEqual(second['response_profile'], 'dev_plan_final')
        self.assertNotIn('response_profile', second['input'])
        self.assertEqual(second['input']['semantic_correction'], PLAN_FINAL_CORRECTION)
        requested = [d['request'] for k,d in self.events if k=='model_requested']
        self.assertNotIn('response_profile', requested[0])
        self.assertEqual(requested[1]['response_profile'], 'dev_plan_final')

    def test_normal_dev_plan_rounds_use_default_profile(self):
        calls = response(result={'status':'continue'},tool_calls=[
            {'id':'read1','name':'read_file','arguments':{'path':'app.py'}}])
        self.run_responses([calls,response(result={'status':'completed','plan':valid_plan()})])
        self.assertTrue(all('response_profile' not in r for r in self.provider.requests))
        self.assertEqual(len(self.tools._calls),1)

    def test_strict_profile_requires_plan(self):
        schema=DEV_PLAN_FINAL_RESPONSE_SCHEMA; result=schema['properties']['result']
        self.assertEqual(result['required'],['status','plan'])
        self.assertTrue(result['additionalProperties'])
        self.assertEqual(result['properties']['status']['enum'],['completed','passed','rejected','blocked'])
        plan=result['properties']['plan']; self.assertEqual((plan['minItems'],plan['maxItems']),(3,16))
        item=plan['items'];self.assertFalse(item['additionalProperties'])
        self.assertEqual(set(item['required']),{'role','instruction','affected_files'})
        self.assertEqual(set(item['properties']),set(item['required']))
        self.assertEqual(set(item['properties']['role']['enum']),
            {'ARCHITECT','RESEARCH','CODE','QA','PRODUCT_ACCEPTANCE','SECURITY','CLEANER'})
        self.assertEqual(item['properties']['instruction'],{'type':'string','minLength':3,'maxLength':3000})
        self.assertEqual(item['properties']['affected_files'],{'type':'array','maxItems':12,'items':{'type':'string'}})
        self.assertEqual(schema['properties']['tool_calls']['maxItems'],0)
        for key in schema['properties']:
            if key not in {'result','tool_calls'}:self.assertEqual(schema['properties'][key],RESPONSE_SCHEMA['properties'][key])

    def test_base_schema_not_mutated(self):
        self.assertEqual(RESPONSE_SCHEMA['properties']['result']['required'],['status'])
        self.assertTrue(RESPONSE_SCHEMA['properties']['result']['additionalProperties'])
        self.assertEqual(RESPONSE_SCHEMA['properties']['tool_calls']['maxItems'],16)
        self.assertTrue(RESPONSE_SCHEMA['properties']['tool_calls']['items']['properties']['arguments']['additionalProperties'])
        self.assertIsNot(RESPONSE_SCHEMA['properties']['result'], DEV_PLAN_FINAL_RESPONSE_SCHEMA['properties']['result'])
        provider=LocalModelProvider(model='local-test')
        def healthy(method,path,body=None):
            return local_tests.LocalProviderTests.healthy_http(self,method,path,body)
        with patch.object(provider,'_http',side_effect=healthy) as transport:
            for role in ['CODE','QA']:
                provider.complete({'system':'contract','input':{'role':role,'response_profile':'UNTRUSTED'}})
            for call in transport.call_args_list:
                if call.args[0]=='POST':
                    body=call.args[2]
                    if json.loads(body['messages'][1]['content']).get('role') == 'HEALTH_CHECK':
                        self.assertEqual(body['response_format']['json_schema']['schema']['properties']['result']['required'], ['status','health_token'])
                    else:
                        self.assertEqual(body['response_format']['json_schema']['schema'], RESPONSE_SCHEMA)
                    self.assertNotIn('response_profile',call.args[2])
        self.assertEqual(RESPONSE_SCHEMA['properties']['result']['required'],['status'])
        self.assertEqual(RESPONSE_SCHEMA['properties']['tool_calls']['maxItems'],16)
        # A role/input string cannot select the server-controlled profile.

    def test_strict_profile_forwarded_on_both_provider_attempts(self):
        provider=LocalModelProvider(model='local-test');provider._health_until=float('inf')
        values=[envelope(response(result={'status':'continue'})),
                envelope(response(result={'status':'completed','plan':valid_plan()}))]
        with patch.object(provider,'_http',side_effect=values) as transport:
            value=provider.complete({'system':'contract','input':{},'response_profile':'dev_plan_final'})
            bodies=[copy.deepcopy(c.args[2]) for c in transport.call_args_list]
        self.assertEqual(len(bodies),2)
        self.assertEqual(value['result']['plan'],valid_plan())
        for body in bodies:self.assertEqual(body['response_format']['json_schema']['schema'],DEV_PLAN_FINAL_RESPONSE_SCHEMA)
        self.assertEqual(bodies[0]['response_format'],bodies[1]['response_format'])
        self.assertEqual(provider.max_attempts,2)

    def test_unknown_profile_fails_closed(self):
        provider=LocalModelProvider(model='local-test')
        with patch.object(provider,'_http') as transport:
            for profile in ['unknown','',False,{},[]]:
                with self.subTest(profile=profile),self.assertRaises(ProviderUnavailable) as caught:
                    provider.complete({'response_profile':profile})
                self.assertFalse(caught.exception.retryable)
            transport.assert_not_called()

    def test_unsupported_provider_does_not_silently_ignore_profile(self):
        adapter=Mock(); provider=OpenAIProvider(adapter)
        with patch.object(provider,'status',return_value={'available':True}):
            with self.assertRaises(ProviderUnavailable) as caught:
                provider.complete({'system':'contract','input':{},'response_profile':'dev_plan_final'})
        self.assertFalse(caught.exception.retryable);adapter.request_json.assert_not_called()

    def test_corrected_plan_passes_existing_validator(self):
        provider=ScriptedProvider([response(),response(result={'status':'completed','plan':valid_plan()})])
        engine=Engine(self.root,self.root.parent/'state',agent_provider=provider)
        try:
            mission=engine.create_development_mission('Implement multiplication',policy={'writable_paths':['app.py']})
            task=next(t for t in engine.store.tasks(mission['id']) if t['key']=='dev_plan');task['attempt']=1
            result=execute(engine,task,mission,{})
            self.assertEqual(result['data']['plan'],valid_plan())
            self.assertEqual(provider.requests[1]['response_profile'],'dev_plan_final')
            self.assertNotIn('response_profile',provider.requests[0])
        finally:engine.close()

    def test_mandatory_role_defense_remains(self):
        plan=valid_plan();plan[-1]['role']='RESEARCH'
        with self.assertRaises(MalformedModelOutput):validate_plan_contract(plan)
        with self.assertRaisesRegex(MalformedModelOutput,'after bounded correction'):
            self.run_responses([response(),response(result={'status':'completed','plan':plan})])
        self.assertEqual(len(self.provider.requests),2)

    def test_unsafe_path_defense_remains(self):
        plan=valid_plan();plan[0]['affected_files']=['../outside.py']
        result=self.run_responses([response(),response(result={'status':'completed','plan':plan})])
        with self.assertRaises(SecurityError):validate_plan(result['data']['plan'],self.root)
        self.assertEqual(result['data']['plan'][0]['affected_files'],['../outside.py'])
        self.assertEqual(len(self.provider.requests),2)

    def test_post_correction_tool_call_defense_remains(self):
        tools=response(result={'status':'continue'},tool_calls=[{'id':'read','name':'read_file','arguments':{'path':'app.py'}}])
        with self.assertRaisesRegex(MalformedModelOutput,'without tool calls'):
            self.run_responses([response(),tools])
        self.assertEqual(len(self.tools._calls),0)
        self.assertEqual(len(self.provider.requests),2)
