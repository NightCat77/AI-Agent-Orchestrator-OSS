"""Labelled deterministic launcher regressions, not live tunnel or reboot proof."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "scripts/bootstrap_autonomous_control.sh"
DAEMON = ROOT / "scripts/tunnel_daemon.sh"


class TunnelAutostartTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aao-startup-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = self.base / "home"
        self.startup = self.base / "Windows Startup"
        self.startup.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.marker = self.base / "forbidden-call"
        self._prepare_home()
        self._exe("powershell.exe", "#!/bin/sh\nprintf '%s\\n' 'C:\\Mock\\Startup'\n")
        self._exe("wslpath", "#!/bin/sh\nprintf '%s\\n' '" + str(self.startup) + "'\n")
        for name in ("git", "tunnel-client", "kill", "sudo"):
            self._exe(name, "#!/bin/sh\ntouch '" + str(self.marker) + "'\nexit 91\n")
        self.env = dict(os.environ, HOME=str(self.home), WSL_DISTRO_NAME="Ubuntu",
                        PATH=str(self.bin) + ":/usr/bin:/bin")
        self.env.pop("CONTROL_PLANE_API_KEY", None)

    def _prepare_home(self):
        repo = self.home / "AI-Agent-Orchestrator"
        (repo / ".git").mkdir(parents=True)
        (repo / "scripts").mkdir()
        daemon = repo / "scripts/tunnel_daemon.sh"
        daemon.write_text("#!/bin/sh\nexit 99\n")
        daemon.chmod(0o755)
        # Sourcing credentials during startup-only would fail this regression.
        config = self.home / ".config/ai-agent-orchestrator/tunnel.env"
        config.parent.mkdir(parents=True)
        config.write_text("touch '" + str(self.marker) + "'\nexit 92\n")

    def _exe(self, name, content):
        p = self.bin / name
        p.write_text(content)
        p.chmod(0o755)

    def _run(self, script, *params):
        return subprocess.run(["/bin/bash", str(script), *params], env=self.env,
                              capture_output=True, text=True, timeout=5)

    def test_startup_only_emits_safe_native_arguments_without_side_effects(self):
        result = self._run(BOOTSTRAP, "--startup-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS:STARTUP_WRAPPER_INSTALLED", result.stdout)
        data = (self.startup / "AI-Agent-Orchestrator-Tunnel.cmd").read_bytes()
        expected = ('@echo off\r\nstart "" /min "%SystemRoot%\\System32\\wsl.exe" '
                    '-d Ubuntu --exec /bin/bash ' + str(self.home) +
                    '/AI-Agent-Orchestrator/scripts/tunnel_daemon.sh --startup\r\nexit /b 0\r\n')
        self.assertEqual(data, expected.encode())
        self.assertNotIn(b'-d "Ubuntu"', data)
        self.assertNotIn(b"bash -lc", data)
        self.assertFalse(self.marker.exists(), "Must not fetch/reset Git, read keys, kill or launch a tunnel")
        self.assertEqual(list(self.startup.glob("*.tmp")), [])
        self.assertFalse((self.home / ".local/state").exists())

    def test_unsafe_distribution_never_replaces_existing_entry(self):
        path = self.startup / "AI-Agent-Orchestrator-Tunnel.cmd"
        for distro in ('Ubuntu Name', 'Ubuntu"', 'Ubuntu&calc', '', 'Ubuntu\r\nexit'):
            with self.subTest(distro=distro):
                path.write_bytes(b"preserved")
                self.env["WSL_DISTRO_NAME"] = distro
                result = self._run(BOOTSTRAP, "--startup-only")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("WSL_DISTRO_NAME_UNSUPPORTED", result.stderr)
                self.assertEqual(path.read_bytes(), b"preserved")
                self.assertFalse(self.marker.exists())

    def test_unsafe_repository_path_fails_without_changes(self):
        self.home = self.base / "unsafe home"
        self._prepare_home()
        self.env["HOME"] = str(self.home)
        result = self._run(BOOTSTRAP, "--startup-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("STARTUP_REPO_PATH_UNSUPPORTED", result.stderr)
        self.assertEqual(list(self.startup.iterdir()), [])
        self.assertFalse(self.marker.exists())

    def test_extra_bootstrap_arguments_do_not_enter_full_bootstrap(self):
        result = self._run(BOOTSTRAP, "--startup-only", "unexpected")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("UNSUPPORTED_ARGUMENTS", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(list(self.startup.iterdir()), [])

    def test_startup_lock_preserves_existing_tunnel(self):
        state = self.home / ".local/state/AI-Agent-Orchestrator"
        state.mkdir(parents=True)
        with (state / "secure-tunnel.lock").open("w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self._run(DAEMON, "--startup")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = state / "startup-wrapper.log"
        self.assertIn("startup entry reached daemon pid=", log.read_text())
        self.assertIn("existing daemon holds lock; no duplicate tunnel started", log.read_text())
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.marker.exists())
        self.assertFalse((state / "tunnel-daemon.log").exists())

    def test_startup_missing_credentials_records_failure_without_key_or_client(self):
        (self.home / ".config/ai-agent-orchestrator/tunnel.env").unlink()
        result = self._run(DAEMON, "--startup")
        self.assertEqual(result.returncode, 2)
        text = (self.home / ".local/state/AI-Agent-Orchestrator/startup-wrapper.log").read_text()
        self.assertIn("startup entry reached daemon", text)
        self.assertIn("Missing ", text)
        self.assertFalse(self.marker.exists())
        self.assertFalse((self.home / ".local/state/AI-Agent-Orchestrator/tunnel-daemon.log").exists())

    def test_daemon_rejects_unknown_arguments_before_changes(self):
        result = self._run(DAEMON, "--startup", "unknown")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unsupported tunnel daemon arguments", result.stderr)
        self.assertFalse((self.home / ".local/state").exists())
        self.assertFalse(self.marker.exists())

    def test_shell_syntax(self):
        for script in (BOOTSTRAP, DAEMON):
            result = subprocess.run(["/bin/bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
