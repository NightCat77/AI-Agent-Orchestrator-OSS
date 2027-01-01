"""PC readiness reports real blockers without leaking credentials or invoking models."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock


spec = importlib.util.spec_from_file_location('pc_smoke', Path(__file__).parents[1] / 'scripts' / 'pc_smoke.py')
pc_smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc_smoke)


class PcReadinessTests(unittest.TestCase):
    def report(self, temporary, *, sandbox=True, port_error=None):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.bind.side_effect = port_error
        with patch.object(pc_smoke, '__file__', str(Path(temporary) / 'scripts' / 'pc_smoke.py')), \
             patch.object(pc_smoke.platform, 'machine', return_value='x86_64'), \
             patch.object(pc_smoke.socket, 'socket', return_value=connection), \
             patch('orchestrator.agent_tools.ToolBroker.call', return_value={
                 'passed': sandbox, 'sandbox_available': sandbox,
                 'output': 'Linux isolation unavailable' if not sandbox else 'trusted test passed'}), \
             patch('orchestrator.agent_runtime.OpenAIProvider.complete', side_effect=AssertionError('No inference permitted')):
            return pc_smoke.checks(8765)

    def test_health_without_model_is_ready_for_dashboard_and_reports_sandbox(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict('os.environ', {}, clear=True):
            report = self.report(temporary)
            self.assertEqual(report['model']['status'], 'Offline')
            self.assertEqual(report['windows_host'], 'Offline; no authenticated host implementation')
            self.assertEqual(report['development_sandbox']['status'], 'Ready')
            self.assertEqual(report['dashboard_port']['status'], 'Available')
            self.assertTrue((Path(temporary) / '.runtime').is_dir())
            self.assertEqual(list((Path(temporary) / '.runtime').iterdir()), [])

    def test_missing_isolation_and_occupied_port_are_not_hidden(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = self.report(temporary, sandbox=False, port_error=OSError('in use'))
            self.assertEqual(report['development_sandbox']['status'], 'Unavailable')
            self.assertIn('Linux isolation unavailable', report['development_sandbox']['reason'])
            self.assertIn('Unavailable', report['dashboard_port']['status'])

    def test_configured_key_is_never_returned_and_connectivity_is_not_claimed(self):
        secret = 'test-private-value-never-print'
        with tempfile.TemporaryDirectory() as temporary, patch.dict('os.environ', {
            'OPENAI_API_KEY': secret, 'ORCHESTRATOR_OPENAI_MODEL': 'configured-model'}):
            report = self.report(temporary)
            self.assertNotIn(secret, json.dumps(report))
            self.assertEqual(report['model']['status'], 'Configured (not probed)')

    def test_native_windows_and_arm_do_not_get_unsafe_fallback(self):
        with patch.object(pc_smoke.sys, 'platform', 'win32'):
            with self.assertRaisesRegex(RuntimeError, 'WSL2'):
                pc_smoke.checks(8765)
        with patch.object(pc_smoke.platform, 'machine', return_value='aarch64'):
            with self.assertRaisesRegex(RuntimeError, 'unsupported'):
                pc_smoke.checks(8765)


if __name__ == '__main__':
    unittest.main()
