"""Provider contract tests use explicit stub responses; these are NOT live API proof."""
import copy
from unittest.mock import patch
from orchestrator.engine import Engine
from orchestrator.planner import plan
from tests.helpers import RepositoryCase

PLAN = {'summary': 'Write a small helper', 'filename': 'helper.py', 'specification': 'A function that adds two numbers', 'steps': []}

class ModelContractTests(RepositoryCase):
    def test_optional_artifact_pipeline_and_independent_acceptance(self):
        replies = [copy.deepcopy(PLAN), {'content': 'def add(a, b):\n    return a + b\n', 'summary': 'Addition helper'}, {'passed': True, 'reasons': ['Contains the requested pure function']}]
        with patch('orchestrator.adapters.OpenAIAdapter.request_json', side_effect=replies) as provider:
            engine = Engine(self.repo, self.state, planner_backend='openai')
            self.addCleanup(engine.close)
            mission = engine.create_mission('Write a Python helper adding two numbers')
            result = engine.run(mission['id'])
            self.assertEqual(result['status'], 'CLOSED', engine.store.tasks(mission['id']))
            self.assertEqual(provider.call_count, 3)
            output = self.state / 'artifacts' / mission['id'] / 'helper.py'
            self.assertTrue(output.is_file())
            self.assertIn('return a + b', output.read_text())
            self.assertTrue(any(e['type'] == 'model_plan_result' for e in engine.snapshot()['events']))

    def test_model_cannot_request_shell_cycle_or_traversal(self):
        invalid = []
        traversal = copy.deepcopy(PLAN); traversal['filename'] = '../outside.py'; invalid.append(traversal)
        shell = copy.deepcopy(PLAN); shell['steps'] = [{'key': 'step_bad', 'operation': 'shell', 'dependencies': [], 'instruction': 'execute command'}]; invalid.append(shell)
        cycle = copy.deepcopy(PLAN); cycle['steps'] = [{'key': 'step_loop', 'operation': 'research', 'dependencies': ['step_loop'], 'instruction': 'inspect'}]; invalid.append(cycle)
        for response in invalid:
            with self.subTest(response=response), patch('orchestrator.adapters.OpenAIAdapter.request_json', return_value=response):
                graph = plan('Produce a helper', backend='openai')
                self.assertEqual(graph[0]['status'], 'BLOCKED')

    def test_model_rejection_prevents_freeze(self):
        replies = [copy.deepcopy(PLAN), {'content': 'def add(a, b):\n    return a - b\n', 'summary': 'Wrong helper'}, {'passed': False, 'reasons': ['Incorrect operation']}]
        with patch('orchestrator.adapters.OpenAIAdapter.request_json', side_effect=replies):
            engine = Engine(self.repo, self.state, planner_backend='openai')
            self.addCleanup(engine.close)
            mission = engine.create_mission('Write an addition helper')
            self.assertEqual(engine.run(mission['id'])['status'], 'FAILED')
            freeze = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'freeze')
            self.assertEqual(freeze['attempt'], 0)

    def test_specialist_instruction_produces_separate_evidence_and_informs_generation(self):
        proposal = copy.deepcopy(PLAN)
        proposal['steps'] = [{'key': 'step_design', 'operation': 'architecture', 'dependencies': ['inventory'], 'instruction': 'Choose a pure function interface'}]
        replies = [proposal, {'summary': 'Use a pure function', 'findings': ['Two arguments and one numeric result']}, {'content': 'def add(a, b):\n    return a + b\n', 'summary': 'Helper'}, {'passed': True, 'reasons': ['Matches the interface']}]
        with patch('orchestrator.adapters.OpenAIAdapter.request_json', side_effect=replies) as provider:
            engine = Engine(self.repo, self.state, planner_backend='openai')
            self.addCleanup(engine.close)
            mission = engine.create_mission('Write an addition helper')
            self.assertEqual(engine.run(mission['id'])['status'], 'CLOSED', engine.store.tasks(mission['id']))
            artifacts = self.state / 'artifacts' / mission['id']
            self.assertTrue((artifacts / 'step_design.json').exists())
            self.assertTrue((artifacts / 'architecture.json').exists())
            self.assertIn('Two arguments', provider.call_args_list[2].args[1])
