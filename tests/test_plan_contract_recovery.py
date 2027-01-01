"""Bounded final-plan recovery; scripted responses are not live AI proof."""
import copy
import tempfile
import unittest
from pathlib import Path
from orchestrator.agent_runtime import AgentRuntime, MalformedModelOutput
from orchestrator.agent_tools import ToolBroker
from orchestrator.development import PLAN_FINAL_CORRECTION, validate_plan_contract, validate_plan, execute
from orchestrator.engine import Engine
from orchestrator.security import SecurityError
from scripts.development_acceptance import response


def valid_plan():
    return [{'role': role, 'instruction': 'Inspect and complete assigned work',
             'affected_files': ['app.py']} for role in ['ARCHITECT', 'CODE', 'QA']]


class ScriptedProvider:
    def __init__(self, responses):
        self.responses = responses
        self.requests = []
    def status(self):
        return {'available': True, 'configured': True, 'healthy': True, 'status': 'Available',
                'backend': 'test-only', 'model': 'scripted', 'strong_model': 'scripted',
                'test_only': True, 'live': False,
                'capabilities': {'structured_json': True, 'reasoning_efforts': ['none'], 'max_output_tokens': 4500}}
    def complete(self, request):
        self.requests.append(copy.deepcopy(request))
        if len(self.requests) > len(self.responses):
            raise AssertionError('Unexpected extra model recovery round')
        return copy.deepcopy(self.responses[len(self.requests)-1])


class PlanContractRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)/'source'
        self.root.mkdir()
        (self.root/'app.py').write_text('def add(a,b): return a+b\n')
        self.tools = ToolBroker(self.root, Path(self.temp.name)/'artifacts', {'writable_paths': ['app.py']})
        self.task = {'id': 'task', 'key': 'dev_plan', 'role': 'ORCHESTRATOR', 'attempt': 1}
        self.events = []
    def run_responses(self, responses, hook=True):
        self.provider = ScriptedProvider(responses)
        kwargs = {'final_result_validator': lambda final: validate_plan_contract(final.get('plan')),
                  'final_result_correction': PLAN_FINAL_CORRECTION} if hook else {}
        return AgentRuntime(self.provider).run(self.task,
            {'event': lambda kind,message,data: self.events.append((kind,data))}, self.tools, **kwargs)
    def test_missing_plan_corrects_once_and_succeeds(self):
        result = self.run_responses([response(), response(plan=valid_plan())])
        self.assertEqual(result['data']['plan'], valid_plan())
        self.assertEqual([r['input']['attempt'] for r in self.provider.requests], [1,1])
        self.assertEqual(len([e for e in self.events if e[0]=='model_correction']),1)
        self.assertEqual(self.provider.requests[1]['input']['semantic_correction'], PLAN_FINAL_CORRECTION)
    def test_correction_does_not_echo_invalid_final(self):
        invalid = response(summary='UNTRUSTED_FINAL_MARKER', findings='UNTRUSTED_FINAL_MARKER')
        self.run_responses([invalid, response(plan=valid_plan())])
        self.assertNotIn('UNTRUSTED_FINAL_MARKER', str(self.provider.requests[1]))
    def test_prior_tool_results_preserved_without_reexecution(self):
        reads = response('continue', calls=[{'id':'read1','name':'read_file','arguments':{'path':'app.py'}}])
        result = self.run_responses([reads, response(), response(plan=valid_plan())])
        self.assertEqual(len(self.tools._calls),1)
        self.assertEqual(self.provider.requests[1]['input']['tool_results'], self.provider.requests[2]['input']['tool_results'])
        self.assertEqual(len(result['data']['tool_evidence']),1)
        self.assertEqual(result['data']['tool_results'][0]['id'],'read1')
        self.assertEqual(result['tools'],['read_file'])
    def test_repeated_invalid_plan_fails_after_one_correction(self):
        with self.assertRaisesRegex(MalformedModelOutput,'after bounded correction'):
            self.run_responses([response(),response()])
        self.assertEqual(len(self.provider.requests),2)
        self.assertEqual(len([e for e in self.events if e[0]=='model_correction']),1)
    def test_tool_calls_after_final_correction_are_rejected_before_broker(self):
        tools = response('continue',calls=[{'id':'newread','name':'read_file','arguments':{'path':'app.py'}}])
        with self.assertRaisesRegex(MalformedModelOutput,'without tool calls'):
            self.run_responses([response(),tools])
        self.assertEqual(len(self.tools._calls),0)
        self.assertEqual(len(self.provider.requests),2)
    def test_valid_plan_first_time_unchanged(self):
        result=self.run_responses([response(plan=valid_plan())])
        self.assertEqual(result['data']['rounds'][0]['round'],1)
        self.assertEqual(len(self.provider.requests),1)
        self.assertNotIn('semantic_correction',self.provider.requests[0]['input'])
        self.assertFalse(any(k=='model_correction' for k,d in self.events))
    def test_invalid_roles_and_missing_mandatory_qa_correct_once(self):
        for role in ['INVALID', 'RESEARCH', [], None]:
            with self.subTest(role=role):
                plan=valid_plan();plan[-1]['role']=role
                with self.assertRaises(MalformedModelOutput):validate_plan_contract(plan)
                result=self.run_responses([response(plan=plan),response(plan=valid_plan())])
                self.assertEqual(len(self.provider.requests),2)
                self.assertEqual(result['data']['plan'],valid_plan())
    def test_unsafe_affected_path_remains_fail_closed_without_correction(self):
        plan=valid_plan();plan[0]['affected_files']=['../outside.py']
        result=self.run_responses([response(plan=plan)])
        with self.assertRaises(SecurityError):validate_plan(result['data']['plan'],self.root)
        self.assertEqual(len(self.provider.requests),1)
        self.assertNotIn('semantic_correction',self.provider.requests[0]['input'])
    def test_non_dev_plan_has_no_new_required_plan(self):
        self.task.update(key='architecture',role='ARCHITECT')
        result=self.run_responses([response()],hook=False)
        self.assertTrue(result['data']['passed'])
        self.assertEqual(len(self.provider.requests),1)
    def test_canonical_contract_bounds_and_exact_keys(self):
        mutations=[None,[], valid_plan()*6]
        for field,value in [('instruction','ab'),('instruction','x'*3001),('affected_files',[1]),('affected_files',['app.py']*13)]:
            plan=valid_plan();plan[0][field]=value;mutations.append(plan)
        plan=valid_plan();plan[0]['extra']=True;mutations.append(plan)
        for plan in mutations:
            with self.subTest(plan=plan),self.assertRaises(MalformedModelOutput):validate_plan_contract(plan)
    def test_development_execute_installs_hook_and_keeps_path_gate(self):
        for unsafe in [False,True]:
            with self.subTest(unsafe=unsafe):
                plan=valid_plan()
                if unsafe:plan[0]['affected_files']=['../outside.py']
                provider=ScriptedProvider([response(),response(plan=plan)])
                engine=Engine(self.root,Path(self.temp.name)/('state-'+str(unsafe)),agent_provider=provider)
                try:
                    mission=engine.create_development_mission('Implement multiplication',policy={'writable_paths':['app.py']})
                    task=next(t for t in engine.store.tasks(mission['id']) if t['key']=='dev_plan')
                    task['attempt']=1
                    if unsafe:
                        with self.assertRaises(SecurityError):execute(engine,task,mission,{})
                    else:
                        result=execute(engine,task,mission,{})
                        self.assertEqual(result['data']['plan'],plan)
                    self.assertEqual(len(provider.requests),2)
                    self.assertTrue(provider.requests[1]['input']['semantic_correction'].startswith(PLAN_FINAL_CORRECTION))
                    self.assertIn('operator_scope.writable_paths',provider.requests[1]['input']['semantic_correction'])
                finally:engine.close()
