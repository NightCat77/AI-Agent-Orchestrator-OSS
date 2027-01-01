"""Trusted PC setup checks. No credentials are printed or network requests made."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def checks(port: int, *, model_probe=False) -> dict:
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        raise RuntimeError('Run inside WSL2 Linux x86_64; native Windows and ARM are unsupported')
    import fcntl
    from orchestrator.agent_runtime import default_provider
    from orchestrator.agent_tools import ToolBroker
    if sys.version_info < (3, 11) or not hasattr(os, 'O_NOFOLLOW'):
        raise RuntimeError('Python >=3.11 and POSIX O_NOFOLLOW are required')
    root = Path(__file__).resolve().parents[1]
    runtime = root / '.runtime'
    runtime.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryFile(dir=runtime) as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        handle.write(b'health probe')
    with socket.socket() as connection:
        try:
            connection.bind(('127.0.0.1', port))
            occupied = False
        except OSError:
            occupied = True
    with tempfile.TemporaryDirectory(prefix='orchestrator-health-') as temporary:
        project = Path(temporary) / 'fixture'
        tests = project / 'tests'
        tests.mkdir(parents=True)
        (tests / 'test_health.py').write_text('import unittest\nclass Health(unittest.TestCase):\n    def test_health(self):\n        self.assertEqual(2 + 2, 4)\n')
        broker = ToolBroker(project, Path(temporary) / 'artifacts', {'writable_paths': []})
        sandbox = broker.call('QA', 'run_tests', {})
    provider = default_provider()
    model_status = (provider.configuration_status() if not model_probe and hasattr(provider, 'configuration_status')
                    else provider.status())
    return {
        'python': sys.version.split()[0], 'venv': sys.prefix != sys.base_prefix,
        'platform': 'Linux x86_64 / Windows requires WSL2',
        'git': 'Available' if shutil.which('git') else 'Unavailable (install Git inside WSL)',
        'runtime_state': 'Writable; POSIX lock acquired',
        'dashboard_port': {'port': port, 'status': 'Unavailable to bind (check existing server/permissions)' if occupied else 'Available'},
        'model': model_status,
        'local_model_provider': 'Implemented; explicit --model-probe verifies configured local inference',
        'windows_host': 'Offline; no authenticated host implementation',
        'development_sandbox': {'status': 'Ready' if sandbox.get('passed') else 'Unavailable',
                                'reason': sandbox.get('reason') or sandbox.get('output', '')[-1000:]},
        'note': 'Explicit configured model health probe requested.' if model_probe else 'No model inference requested; use --model-probe for actual local connectivity.',
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--health', action='store_true')
    parser.add_argument('--model-probe', action='store_true', help='Verify the configured provider with its real health check')
    parser.add_argument('--port', type=int, default=8765)
    arguments = parser.parse_args()
    if not 1024 <= arguments.port <= 65535:
        parser.error('port must be between 1024 and 65535')
    report = checks(arguments.port, model_probe=arguments.model_probe)
    if not arguments.health:
        from orchestrator.__main__ import self_test
        report['smoke'] = self_test()['result']
    print(json.dumps(report, indent=2))
    # Missing model/host is expected. Sandbox absence is reported as a development
    # blocker while the real audit/dashboard smoke remains independently usable.
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
