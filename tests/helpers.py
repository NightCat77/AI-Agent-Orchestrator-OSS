"""Isolated repositories used by behavioral tests; no network or live credentials."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class RepositoryCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="orchestrator-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repository"
        self.repo.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Orchestrator Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.repo / "README.md").write_text("# Test project\n\nA small auditable project.\n")
        (self.repo / "app.py").write_text("def add(left, right):\n    return left + right\n")
        self.git("add", ".")
        self.git("commit", "-m", "Initial test fixture")
        self.state = self.root / "state"
        self.state.mkdir()

    def git(self, *args):
        environment = dict(os.environ)
        environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
        completed = subprocess.run(
            ["git", "-C", str(self.repo), *args], capture_output=True,
            text=True, check=True, env=environment, timeout=15,
        )
        return completed.stdout.strip()
