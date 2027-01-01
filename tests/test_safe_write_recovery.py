"""Targeted SAFE WRITE regressions with scripted responses and the real broker."""
import copy
import tempfile
import unittest
from pathlib import Path
from orchestrator.agent_runtime import AgentRuntime, MalformedModelOutput, AgentRuntimeError
from orchestrator.agent_tools import ToolBroker, PERMISSIONS, digest
from orchestrator.security import SecurityError
from scripts.development_acceptance import response


class SafeWriteRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'source'
        self.root.mkdir()
        (self.root / 'tests').mkdir()
        self.before = {'app.py': 'def add(a, b): return a + b\n', 'tests/test_app.py': '# original tests\n'}
        for path, content in self.before.items():
            (self.root / path).write_text(content)
        self.policy = {'writable_paths': ['app.py', 'tests/']}
        self.tools = ToolBroker(self.root, Path(self.temp.name) / 'artifacts', self.policy)
        self.context = {'project_memory': {'affected_sources': [
            {'path': path, 'sha256': digest(content.encode())} for path, content in self.before.items()]}}
        self.requests = []

    def write(self, path, sha, call_id='write'):
        return {'id': call_id, 'name': 'write_file', 'arguments': {
            'path': path, 'content': '# changed\n', 'expected_sha256': sha}}

    def run_responses(self, responses, before_request=None, role='CODE'):
        owner = self
        class Provider:
            def __init__(self):
                self.response_index = 0
            def status(self):
                return {'available': True, 'status': 'Available', 'backend': 'test-only', 'model': 'scripted'}
            def complete(self, request):
                owner.requests.append(copy.deepcopy(request))
                if before_request:
                    before_request(self.response_index + 1, request)
                if self.response_index >= len(responses):
                    raise AssertionError('Test provider exhausted configured responses')
                selected = responses[self.response_index]
                self.response_index += 1
                return selected
        return AgentRuntime(Provider()).run({'id': 'task', 'key': 'code', 'role': role}, self.context, self.tools)

    def test_existing_null_batch_corrects_before_any_write(self):
        bad = response('continue', calls=[self.write(p, None, p) for p in self.before])
        good = response('continue', calls=[self.write(p, digest(c.encode()), p) for p,c in self.before.items()])
        def inspect(number, request):
            if number == 2:
                self.assertEqual(self.tools._calls, [])
                for path, content in self.before.items():
                    self.assertEqual((self.root/path).read_text(), content)
                correction = request['input']['semantic_correction']
                for content in self.before.values():
                    self.assertIn(digest(content.encode()), correction)
        result = self.run_responses([bad, good, response()], inspect)
        self.assertEqual(result['tools'], ['write_file', 'write_file'])
        self.assertEqual(len(self.requests), 3)
        for path in self.before:
            self.assertEqual((self.root/path).read_text(), '# changed\n')

    def test_wrong_nonnull_sha_remains_security_error(self):
        with self.assertRaisesRegex(SecurityError, 'expected_sha256 mismatch'):
            self.run_responses([response('continue', calls=[self.write('app.py', '0'*64)])])
        self.assertEqual(len(self.requests), 1)
        self.assertNotIn('semantic_correction', self.requests[0]['input'])
        self.assertEqual((self.root/'app.py').read_text(), self.before['app.py'])

    def test_new_allowed_file_null_remains_allowed(self):
        result = self.run_responses([response('continue', calls=[self.write('tests/new.py', None)]), response()])
        self.assertEqual((self.root/'tests/new.py').read_text(), '# changed\n')
        self.assertEqual(result['tools'], ['write_file'])
        self.assertNotIn('semantic_correction', self.requests[1]['input'])

    def test_correction_does_not_echo_untrusted_proposal(self):
        bad = response('continue', calls=[self.write('app.py', None)])
        bad['reasoning_summary'] = 'UNTRUSTED_PROPOSAL_MARKER'
        bad['tool_calls'][0]['arguments']['content'] = 'UNTRUSTED_PROPOSAL_MARKER'
        self.run_responses([bad, response()])
        self.assertNotIn('UNTRUSTED_PROPOSAL_MARKER', str(self.requests[1]))
        self.assertEqual(self.tools._calls, [])

    def test_permissions_and_write_allowlist_unchanged(self):
        original = copy.deepcopy(PERMISSIONS)
        with self.assertRaisesRegex(SecurityError, 'writable_paths'):
            self.run_responses([response('continue', calls=[self.write('outside.py', None)])])
        self.assertEqual(self.tools.policy, self.policy)
        self.assertEqual(PERMISSIONS, original)
        with self.assertRaisesRegex(AgentRuntimeError, 'role permissions'):
            self.run_responses([response('continue', calls=[self.write('app.py', None)])], role='QA')
        self.assertEqual(len(self.requests), 2)
        self.assertFalse((self.root/'outside.py').exists())

    def test_repeat_null_fails_after_one_correction(self):
        bad = response('continue', calls=[self.write('app.py', None)])
        with self.assertRaisesRegex(MalformedModelOutput, 'after bounded correction'):
            self.run_responses([bad, bad])
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.tools._calls, [])
        self.assertEqual((self.root/'app.py').read_text(), self.before['app.py'])
