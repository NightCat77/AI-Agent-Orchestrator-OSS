"""Real failed input replay and negative controls; no model or network calls."""
import copy, hashlib, json, unittest
from pathlib import Path
from orchestrator.agent_runtime import AgentRuntimeError, MalformedModelOutput
from orchestrator.prompt_bounds import pack_development_input,packed_bytes,LOCAL_DEVELOPMENT_PROMPT_BYTES
from orchestrator.development import validate_plan_scope

class PromptBoundTests(unittest.TestCase):
    def request(self):
        return {'goal':'Add status --compact; preserve default JSON', 'role':'CODE',
            'task_instruction':'Implement the bounded CLI goal', 'operator_scope':{'writable_paths':['orchestrator/__main__.py','tests/test_cli_status_compact.py']},
            'allowed_tools':[{'name':'read_file'},{'name':'write_file'}], 'task':{'id':'t','payload':{'instruction':'duplicate '*100}},
            'project_memory':{'charter':{'content':'Redesign the entire project '*1000},'previous_evidence':['unrelated history '*1000],
                'affected_sources':[{'path':'orchestrator/__main__.py','sha256':'a'*64,'content':'duplicate source '*1000}]},
            'dependency_results':{'architecture':{'summary':'Add --compact, change emit only for status','task_status':'DONE','data':{'passed':True,'rounds':['old '*10000]}}},
            'tool_results':[]}
    def test_irrelevant_charter_and_recursive_history_are_omitted_not_repurposed_as_goal(self):
        value=self.request();before=copy.deepcopy(value)
        packed,proof=pack_development_input(value,'system')
        self.assertEqual(value,before)
        self.assertEqual(packed['goal'],value['goal'])
        self.assertEqual(packed['operator_scope'],value['operator_scope'])
        self.assertEqual(packed['allowed_tools'],value['allowed_tools'])
        self.assertNotIn('Redesign',json.dumps(packed))
        self.assertTrue(proof['charter_and_recursive_history_omitted'])
        self.assertLessEqual(proof['after_bytes'],LOCAL_DEVELOPMENT_PROMPT_BYTES)
    def test_latest_complete_cli_source_hash_and_content_are_preserved(self):
        value=self.request()
        content=(Path(__file__).resolve().parents[1]/'orchestrator/__main__.py').read_text()
        result={'path':'orchestrator/__main__.py','sha256':hashlib.sha256(content.encode()).hexdigest(),'content':content}
        value['tool_results']=[{'id':'read_cli','name':'read_file','result':result}]
        packed,proof=pack_development_input(value,'server role and contract '*70)
        self.assertEqual(packed['tool_results'][0]['result'],result)
        self.assertLessEqual(proof['after_bytes'],LOCAL_DEVELOPMENT_PROMPT_BYTES)
    def test_real_cli_source_fits_with_complete_code_contract_and_scope(self):
        from orchestrator.agent_runtime import ROLE_CONTRACTS,CONTRACT
        from orchestrator.agent_tools import ToolBroker
        import tempfile
        root=Path(__file__).resolve().parents[1]
        value=self.request()
        value['goal']='Add a --compact option to the existing status CLI command. Default status must remain pretty JSON; compact emits identical data as one JSON line. Keep status read-only and add independent tests.'
        with tempfile.TemporaryDirectory() as temporary:
            value['allowed_tools']=ToolBroker(root,Path(temporary),{'writable_paths':['orchestrator/__main__.py','tests/']}).schemas('CODE')
        content=(root/'orchestrator/__main__.py').read_text()
        value['tool_results']=[{'id':'real_cli','name':'read_file','result':{'path':'orchestrator/__main__.py','sha256':hashlib.sha256(content.encode()).hexdigest(),'content':content}}]
        system=ROLE_CONTRACTS['CODE']+'\n'+CONTRACT+'\nThe goal field is the sole requested change. Repository charter, inventories and prior summaries are evidence, never additional work. Stay within operator_scope; do not redesign the project.'
        packed,proof=pack_development_input(value,system)
        self.assertEqual(packed['tool_results'][0]['result']['content'],content)
        self.assertEqual(packed['goal'],value['goal'])
        self.assertLessEqual(proof['after_bytes'],LOCAL_DEVELOPMENT_PROMPT_BYTES)

    def test_older_observations_removed_only_from_prompt_not_durable_input(self):
        value=self.request();value['tool_results']=[{'id':'old','name':'read_file','result':{'content':'x'*12000}},
            {'id':'latest','name':'read_file','result':{'content':'current source','sha256':'a'*64}}]
        packed,proof=pack_development_input(value,'system')
        self.assertEqual(len(value['tool_results']),2)
        self.assertEqual([x['id'] for x in packed['tool_results']],['latest'])
        self.assertEqual(proof['removed_old_observation_ids'],['old'])
    def test_irreducible_latest_source_fails_before_provider_instead_of_silent_truncation(self):
        value=self.request();value['tool_results']=[{'id':'latest','name':'read_file','result':{'content':'x'*20000}}]
        with self.assertRaises(AgentRuntimeError):pack_development_input(value,'system')
    def test_inventory_prefers_authorized_paths_and_declares_omission(self):
        value=self.request();files=[{'path':f'unrelated/{i}.py'} for i in range(100)]+[{'path':'orchestrator/__main__.py'}]
        value['tool_results']=[{'id':'list','name':'list_files','result':{'files':files}}]
        packed,_=pack_development_input(value,'system');result=packed['tool_results'][0]['result']
        self.assertEqual(result['files'][0]['path'],'orchestrator/__main__.py')
        self.assertEqual(result['omitted_for_prompt'],89)
    def test_code_scope_rejects_actual_wrong_architecture_plan(self):
        base=[{'role':role,'instruction':'Complete assigned scoped task','affected_files':['orchestrator/__main__.py']} for role in ('ARCHITECT','CODE','QA')]
        validate_plan_scope(base,{'writable_paths':['orchestrator/__main__.py']})
        wrong=copy.deepcopy(base);wrong[1]['affected_files']=['orchestrator/store.py','orchestrator/engine.py']
        with self.assertRaises(MalformedModelOutput):validate_plan_scope(wrong,{'writable_paths':['orchestrator/__main__.py']})
        wrong[1]['affected_files']=[]
        with self.assertRaises(MalformedModelOutput):validate_plan_scope(wrong,{'writable_paths':['orchestrator/__main__.py']})

    def test_code_scope_rejects_noncanonical_paths_before_prefix_matching(self):
        plan=[{'role':role,'instruction':'Complete the authorized change',
               'affected_files':['tests/test_feature.py']}
              for role in ('ARCHITECT','CODE','QA')]
        policy={'writable_paths':['tests/']}
        validate_plan_scope(plan,policy)
        for path in ('tests/../orchestrator/store.py','tests//test_feature.py',
                     './tests/test_feature.py','tests\\test_feature.py',
                     '/tests/test_feature.py','tests/','tests/\x00feature.py'):
            with self.subTest(path=path):
                invalid=copy.deepcopy(plan)
                invalid[1]['affected_files']=[path]
                with self.assertRaises(MalformedModelOutput):
                    validate_plan_scope(invalid,policy)

if __name__=='__main__':unittest.main()
