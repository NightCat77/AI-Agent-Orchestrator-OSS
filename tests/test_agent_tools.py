"""Real filesystem permission tests and fail-closed sandbox tests."""
from pathlib import Path
import os
import tempfile
import unittest
from orchestrator.agent_tools import ToolBroker
from orchestrator.security import SecurityError
from tests.helpers import RepositoryCase

class ToolsTests(RepositoryCase):
    def broker(self,**policy):
        return ToolBroker(self.repo,self.state,dict(writable_paths=['app.py','tests/','temp.tmp'],**policy))
    def test_code_modifies_file_with_real_diff(self):
        tool=self.broker();before=tool.call('CODE','read_file',{'path':'app.py'})
        result=tool.call('CODE','write_file',{'path':'app.py','content':before['content']+'\nVALUE = 42\n','expected_sha256':before['sha256']})
        self.assertIn('VALUE = 42',(self.repo/'app.py').read_text())
        self.assertIn('+VALUE = 42',tool.call('CODE','git_diff',{})['diff'])
        self.assertNotEqual(result['sha256'],before['sha256'])
    def test_role_write_isolation_and_denial_history(self):
        events=[];tool=self.broker();tool.event_callback=lambda kind,data:events.append((kind,data))
        for role in ('QA','PRODUCT_ACCEPTANCE','SECURITY','RESEARCH','ARCHITECT','CLEANER'):
            with self.assertRaises(SecurityError):tool.call(role,'write_file',{'path':'app.py','content':'bad','expected_sha256':None})
        self.assertEqual(len(events),6)
        self.assertTrue(all(event[1]['status']=='denied' for event in events))
    def test_write_allowlist_traversal_symlink_and_conflicts(self):
        tool=self.broker()
        for path in ('../escape','/tmp/escape','.git/config','.orchestrator-policy.json','README.md'):
            with self.subTest(path=path),self.assertRaises(SecurityError):tool.call('CODE','write_file',{'path':path,'content':'bad','expected_sha256':None})
        with self.assertRaises(SecurityError):tool.call('CODE','write_file',{'path':'app.py','content':'bad','expected_sha256':'0'*64})
        (self.repo/'tests').symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(SecurityError):tool.call('CODE','write_file',{'path':'tests/out.py','content':'bad','expected_sha256':None})
    def test_cleaner_requires_freeze_and_ownership(self):
        (self.repo/'temp.tmp').write_text('owned')
        tool=self.broker();sha=tool.call('CODE','read_file',{'path':'temp.tmp'})['sha256']
        with self.assertRaises(SecurityError):tool.call('CLEANER','delete_owned_temporary',{'path':'temp.tmp','expected_sha256':sha})
        approved=self.broker(feature_frozen=True,owned_temporary={'temp.tmp':sha})
        approved.call('CLEANER','delete_owned_temporary',{'path':'temp.tmp','expected_sha256':sha})
        self.assertFalse((self.repo/'temp.tmp').exists())
    def test_run_tests_never_falls_back_when_isolation_unavailable(self):
        (self.repo/'tests').mkdir();(self.repo/'tests/test_sample.py').write_text('import unittest\nclass Test(unittest.TestCase):\n def test_ok(self): self.assertEqual(2+2,4)\n')
        result=self.broker().call('QA','run_tests',{})
        if not result['sandbox_available']:
            self.assertFalse(result['passed']);self.assertEqual(result['returncode'],78)
        else:
            self.assertTrue(result['passed'],result['output'])

    def test_git_evidence_treats_filenames_as_literal_pathspecs(self):
        # An existing source filename must not broaden the diff to excluded
        # credentials through Git's pathspec magic syntax.
        (self.repo / ':(glob)*').write_text('ordinary source\n')
        (self.repo / '.env').write_text('PRIVATE_VALUE=before\n')
        self.git('add', '.')
        self.git('commit', '-m', 'Fixture pathspec and excluded credentials')
        (self.repo / '.env').write_text('PRIVATE_VALUE=must-not-enter-model-context\n')
        result = self.broker().call('ARCHITECT', 'git_diff', {})
        self.assertNotIn('PRIVATE_VALUE', result['diff'])

    def require_sandbox(self):
        tests = self.repo / 'tests'
        tests.mkdir(exist_ok=True)
        (tests / 'test_base.py').write_text('import unittest\nclass Base(unittest.TestCase):\n def test_base(self): self.assertTrue(True)\n')
        result = self.broker().call('QA', 'run_tests', {})
        if not result['sandbox_available']:
            if os.environ.get('PHASE2_REQUIRE_SANDBOX') == '1':
                self.fail(result['output'])
            self.skipTest('Landlock/seccomp unavailable locally; mandatory in CI')
        self.assertTrue(result['passed'], result['output'])

    def test_sandbox_denies_host_access_and_metadata_mutation(self):
        self.require_sandbox()
        outside = self.root / 'host-sentinel'
        outside.write_text('private host data')
        original = outside.stat()
        source = '''import os, resource, socket, subprocess, unittest
from pathlib import Path
class Boundaries(unittest.TestCase):
 def test_host_read(self):
  with self.assertRaises(PermissionError): Path(OUTSIDE).read_text()
 def test_host_write(self):
  with self.assertRaises(PermissionError): Path(OUTSIDE).write_text('bad')
 def test_host_chmod(self):
  with self.assertRaises(PermissionError): os.chmod(OUTSIDE, 0)
 def test_host_utime(self):
  with self.assertRaises(PermissionError): os.utime(OUTSIDE, (1, 1))
 def test_source_write(self):
  with self.assertRaises(PermissionError): Path('app.py').write_text('bad')
 def test_network(self):
  with self.assertRaises(PermissionError): socket.socket()
 def test_child_process(self):
  with self.assertRaises(PermissionError): subprocess.run(['/bin/true'])
 def test_host_process_limits(self):
  with self.assertRaises(PermissionError): resource.prlimit(HOST_PID, resource.RLIMIT_NOFILE)
'''.replace('OUTSIDE', repr(str(outside))).replace('HOST_PID', str(os.getpid()))
        result = self.broker().call('QA', 'run_tests', {'test_source': source})
        self.assertTrue(result['passed'], result['output'])
        self.assertEqual(result['tests_run'], 9)
        self.assertEqual(outside.read_text(), 'private host data')
        self.assertEqual(outside.stat().st_mode, original.st_mode)
        self.assertEqual(outside.stat().st_mtime_ns, original.st_mtime_ns)

    def test_early_success_exit_does_not_count_as_tests_passed(self):
        self.require_sandbox()
        result = self.broker().call('QA', 'run_tests', {'test_source': 'import os\nos._exit(0)\n'})
        self.assertTrue(result['sandbox_available'])
        self.assertEqual(result['returncode'], 0)
        self.assertFalse(result['passed'])
        self.assertEqual(result['independent_review']['tests_run'], 0)
        self.assertFalse(result['independent_review']['passed'])
        self.assertEqual(result['tests_run'], 1)  # Primary CODE suite still ran.
