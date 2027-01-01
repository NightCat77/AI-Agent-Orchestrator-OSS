"""Launcher construction tests; never start Ollama or inference."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from scripts.start_local_ollama import build_ollama_env, resolve_ollama_binary, launch_ollama


class LocalOllamaLauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.binary = self.home / '.local/opt/ollama/bin/ollama'
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text('test-only fake executable; never run')
        self.binary.chmod(0o700)
        self.home_patch = patch('scripts.start_local_ollama.Path.home', return_value=self.home)
        self.home_patch.start()
        self.addCleanup(self.home_patch.stop)

    def test_exact_child_settings_without_parent_mutation(self):
        base = {'PATH': '/test', 'OLLAMA_HOST': '0.0.0.0', 'LLAMA_ARG_CACHE_RAM': '8192'}
        saved = dict(base)
        child = build_ollama_env(base)
        expected = {'OLLAMA_HOST': '127.0.0.1:11434', 'OLLAMA_NO_CLOUD': '1',
                    'CUDA_VISIBLE_DEVICES': '-1', 'OLLAMA_NUM_PARALLEL': '1',
                    'OLLAMA_CONTEXT_LENGTH': '8192', 'OLLAMA_MAX_LOADED_MODELS': '1',
                    'LLAMA_ARG_CACHE_RAM': '0', 'LLAMA_ARG_CTX_CHECKPOINTS': '0'}
        for key, value in expected.items():
            self.assertEqual(child[key], value)
        self.assertEqual(base, saved)
        self.assertIsNot(child, base)
        self.assertEqual(child['PATH'], '/test')

    def test_exact_binary_resolution(self):
        self.assertEqual(resolve_ollama_binary(), self.binary)

    def test_exec_only_exact_argv_and_global_environment_unchanged(self):
        before = dict(os.environ)
        fake_exec = Mock()
        launch_ollama(execve=fake_exec)
        fake_exec.assert_called_once()
        binary, argv, child = fake_exec.call_args.args
        self.assertEqual(binary, str(self.binary))
        self.assertEqual(argv, [str(self.binary), 'serve'])
        self.assertEqual(child, build_ollama_env(before))
        self.assertEqual(dict(os.environ), before)
        self.assertEqual(fake_exec.call_args.kwargs, {})

    def test_missing_binary_fails_before_exec(self):
        self.binary.unlink()
        fake_exec = Mock()
        with self.assertRaisesRegex(RuntimeError, 'executable Ollama file'):
            launch_ollama(execve=fake_exec)
        fake_exec.assert_not_called()

    def test_directory_binary_fails_before_exec(self):
        self.binary.unlink()
        self.binary.mkdir()
        fake_exec = Mock()
        with self.assertRaisesRegex(RuntimeError, 'executable Ollama file'):
            launch_ollama(execve=fake_exec)
        fake_exec.assert_not_called()

    def test_nonexecutable_binary_fails_before_exec(self):
        fake_exec = Mock()
        with patch('scripts.start_local_ollama.os.access', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'executable Ollama file'):
                launch_ollama(execve=fake_exec)
        fake_exec.assert_not_called()
