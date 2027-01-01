"""Adversarial boundary tests use actual filesystem operations and scanner output."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from orchestrator.security import (
    SecurityError, deny_shell, inventory, read_source, safe_path,
    scan_repository, validate_operation,
)
from tests.helpers import RepositoryCase


class FilesystemBoundaryTests(RepositoryCase):
    def test_source_read_and_content_hash_are_real(self):
        import hashlib
        content = read_source(self.repo, 'README.md')
        self.assertIn(b'Test project', content)
        listing = inventory(self.repo)
        entry = next(row for row in listing['files'] if row['path'] == 'README.md')
        self.assertEqual(entry['sha256'], hashlib.sha256(content).hexdigest())
        self.assertNotIn('.git', {Path(row['path']).parts[0] for row in listing['files']})

    def test_traversal_absolute_and_windows_style_paths_rejected(self):
        for candidate in ('../outside', '../../etc/passwd', str(self.root / 'outside'),
                          'a/../../outside', r'..\outside', 'bad\x00name'):
            with self.subTest(candidate=candidate), self.assertRaises((SecurityError, ValueError)):
                safe_path(self.repo, candidate)

    def test_symlink_file_and_directory_cannot_be_read(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'private.txt').write_text('must remain outside repository')
        (self.repo / 'escape').symlink_to(outside, target_is_directory=True)
        (self.repo / 'link.txt').symlink_to(outside / 'private.txt')
        for candidate in ('escape/private.txt', 'link.txt'):
            with self.subTest(candidate=candidate), self.assertRaises(SecurityError):
                read_source(self.repo, candidate)
        listing = inventory(self.repo)
        self.assertFalse(any(row['path'].startswith('escape/') for row in listing['files']))
        self.assertNotIn('link.txt', {row['path'] for row in listing['files']})

    def test_credentials_and_runtime_databases_are_not_read(self):
        for name in ('.env', '.env.production', 'credentials.json', 'private.pem', 'state.sqlite3'):
            (self.repo / name).write_text('sensitive material')
            with self.subTest(name=name), self.assertRaises(SecurityError):
                read_source(self.repo, name)
        listed = {row['path'] for row in inventory(self.repo)['files']}
        self.assertEqual(listed, {'README.md', 'app.py'})

    def test_unauthorized_operations_and_commands_never_execute(self):
        sentinel = self.root / 'compromised'
        for command in (f'touch {sentinel}', ['touch', str(sentinel)], 'echo safe; id'):
            with self.subTest(command=command), self.assertRaises(SecurityError):
                deny_shell(command)
        for operation in ('shell', 'exec', 'delete_any_file', '__import__', 'report; id'):
            with self.subTest(operation=operation), self.assertRaises(SecurityError):
                validate_operation(operation)
        self.assertFalse(sentinel.exists())

    def test_scanner_fails_closed_and_never_emits_secret_value(self):
        fake_secret = 'sk-' + 'z' * 40
        (self.repo / 'leak.txt').write_text('credential=' + fake_secret)
        result = scan_repository(self.repo)
        self.assertFalse(result['passed'])
        self.assertTrue(any(row['kind'] == 'credential-pattern' for row in result['findings']))
        self.assertNotIn(fake_secret, json.dumps(result))

    def test_scanner_detects_unsafe_shell_and_invalid_source(self):
        (self.repo / 'danger.py').write_text('import subprocess\nsubprocess.run("id", shell=True)\n')
        (self.repo / 'broken.py').write_text('def broken(:\n')
        result = scan_repository(self.repo)
        self.assertFalse(result['passed'])
        kinds = {row['kind'] for row in result['findings']}
        self.assertIn('unsafe-execution', kinds)
        self.assertIn('invalid-python', kinds)

    def test_scan_budget_exhaustion_cannot_pass_gate(self):
        with patch('orchestrator.security.MAX_FILES', 1):
            result = scan_repository(self.repo)
        self.assertFalse(result['passed'])
        self.assertFalse(result['coverage_complete'])
