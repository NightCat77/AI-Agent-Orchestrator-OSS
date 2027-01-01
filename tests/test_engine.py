"""End-to-end DAG, lifecycle, concurrency and real restart regression coverage."""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from unittest.mock import patch

from orchestrator.engine import Engine
from orchestrator.executors import execute
from tests.helpers import RepositoryCase


class EngineTests(RepositoryCase):
    def engine(self, **kwargs):
        engine = Engine(self.repo, self.state, **kwargs)
        self.addCleanup(engine.store.close)
        return engine

    def test_real_mission_passes_all_distinct_lifecycle_gates(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository and create an evidence-backed report')
        result = engine.run(mission['id'])
        self.assertEqual(result['status'], 'CLOSED', engine.store.tasks(mission['id']))
        self.assertTrue(result['clean'])
        tasks = engine.store.tasks(mission['id'])
        self.assertEqual({task['status'] for task in tasks}, {'DONE'})
        self.assertEqual(len(tasks), 10)
        roles = {task['role'] for task in tasks}
        self.assertTrue({'ARCHITECT', 'RESEARCH', 'CODE', 'QA', 'PRODUCT_ACCEPTANCE', 'SECURITY', 'CLEANER', 'DATA'} <= roles)
        for task in tasks:
            self.assertEqual(task['attempt'], 1)
            self.assertTrue(task['result']['summary'])
        evidence = engine.store.query('SELECT * FROM evidence WHERE mission_id=?', (mission['id'],))
        self.assertGreaterEqual(len(evidence), len(tasks))
        checkpoints = engine.store.query('SELECT * FROM checkpoints WHERE mission_id=?', (mission['id'],))
        self.assertGreater(len(checkpoints), 3)
        stages = {task['stage'] for task in tasks}
        self.assertTrue({'QA', 'PRODUCT_ACCEPTANCE', 'FEATURE_FREEZE', 'CLEANER', 'SECURITY_FINAL_REVIEW', 'FINAL_QA'} <= stages)
        artifacts = list(self.state.rglob('report.md'))
        self.assertEqual(len(artifacts), 1)
        self.assertIn('README.md', artifacts[0].read_text())

    def test_closed_mission_resume_never_reexecutes_done(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        engine.run(mission['id'])
        before = engine.store.tasks(mission['id'])
        attempts_before = engine.store.query('SELECT * FROM attempts ORDER BY id')
        evidence_before = engine.store.query('SELECT * FROM evidence ORDER BY id')
        restarted = self.engine()
        self.assertEqual(restarted.run(mission['id'])['status'], 'CLOSED')
        self.assertEqual(restarted.store.tasks(mission['id']), before)
        self.assertEqual(restarted.store.query('SELECT * FROM attempts ORDER BY id'), attempts_before)
        self.assertEqual(restarted.store.query('SELECT * FROM evidence ORDER BY id'), evidence_before)

    def test_independent_tasks_actually_overlap(self):
        barrier = threading.Barrier(2, timeout=5)
        intervals = {}
        lock = threading.Lock()
        def concurrent_executor(task, context):
            if task['key'] in {'research', 'inventory'}:
                started = time.monotonic()
                barrier.wait()
                result = execute(task, context)
                ended = time.monotonic()
                with lock:
                    intervals[task['key']] = (started, ended)
                return result
            return execute(task, context)
        engine = self.engine(max_workers=2, executor=concurrent_executor)
        mission = engine.create_mission('Audit repository')
        self.assertEqual(engine.run(mission['id'])['status'], 'CLOSED')
        self.assertEqual(len(intervals), 2)
        first, second = intervals.values()
        self.assertLess(max(first[0], second[0]), min(first[1], second[1]))
        tasks = {row['key']: row for row in engine.store.tasks(mission['id'])}
        attempts = {row['task_id']: row for row in engine.store.query('SELECT * FROM attempts')}
        self.assertGreaterEqual(attempts[tasks['architecture']['id']]['started_at'],
                                max(attempts[tasks[key]['id']]['ended_at'] for key in ('research', 'inventory')))

    def test_retryable_failure_is_retried_once_and_recorded(self):
        class TransientFailure(RuntimeError):
            retryable = True
        failures = []
        def fail_once(task, context):
            if task['key'] == 'research' and not failures:
                failures.append(task['id'])
                raise TransientFailure('Temporary unavailable input')
            return execute(task, context)
        engine = self.engine(executor=fail_once)
        mission = engine.create_mission('Audit repository')
        self.assertEqual(engine.run(mission['id'])['status'], 'CLOSED')
        research = next(row for row in engine.store.tasks(mission['id']) if row['key'] == 'research')
        self.assertEqual(research['attempt'], 2)
        attempts = engine.store.query('SELECT status FROM attempts WHERE task_id=? ORDER BY number', (research['id'],))
        self.assertEqual(len(attempts), 2)
        self.assertNotEqual(attempts[0]['status'], 'DONE')
        self.assertEqual(attempts[1]['status'], 'DONE')

    def test_permanent_failure_blocks_dependents_without_running_them(self):
        def fail_research(task, context):
            if task['key'] == 'research':
                raise ValueError('Unrecoverable research failure')
            return execute(task, context)
        engine = self.engine(executor=fail_research)
        mission = engine.create_mission('Audit repository')
        self.assertNotEqual(engine.run(mission['id'])['status'], 'CLOSED')
        rows = {row['key']: row for row in engine.store.tasks(mission['id'])}
        self.assertEqual(rows['research']['status'], 'FAILED')
        self.assertEqual(rows['research']['attempt'], 1)
        self.assertEqual(rows['architecture']['status'], 'BLOCKED')
        self.assertEqual(rows['architecture']['attempt'], 0)
        self.assertEqual(rows['final_qa']['attempt'], 0)

    def test_retry_budget_is_bounded(self):
        class TransientFailure(RuntimeError):
            retryable = True
        def always_fail(task, context):
            if task['key'] == 'research':
                raise TransientFailure('Temporary failure that persists')
            return execute(task, context)
        engine = self.engine(executor=always_fail)
        mission = engine.create_mission('Audit repository')
        self.assertNotEqual(engine.run(mission['id'])['status'], 'CLOSED')
        row = next(row for row in engine.store.tasks(mission['id']) if row['key'] == 'research')
        self.assertEqual(row['attempt'], row['max_attempts'])
        self.assertEqual(row['status'], 'FAILED')

    def test_unauthorized_persisted_operation_fails_without_execution(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        with engine.store.transaction() as db:
            db.execute("UPDATE tasks SET operation='shell',payload=? WHERE mission_id=? AND key='research'",
                       (json.dumps({'command': 'touch ' + str(self.root / 'compromised')}), mission['id']))
        self.assertNotEqual(engine.run(mission['id'])['status'], 'CLOSED')
        self.assertFalse((self.root / 'compromised').exists())
        self.assertEqual(next(row for row in engine.store.tasks(mission['id']) if row['key'] == 'research')['status'], 'FAILED')

    def test_security_gate_rejects_actual_unsafe_source(self):
        (self.repo / 'unsafe.py').write_text('import os\nos.system("echo unsafe")\n')
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        result = engine.run(mission['id'])
        self.assertNotEqual(result['status'], 'CLOSED')
        rows = {row['key']: row for row in engine.store.tasks(mission['id'])}
        self.assertEqual(rows['security']['status'], 'FAILED')
        self.assertEqual(rows['final_qa']['attempt'], 0)
        self.assertEqual(rows['final_qa']['status'], 'BLOCKED')

    def test_explicit_pause_persists_and_resume_skips_completed_work(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        result = engine.run(mission['id'], max_steps=2)
        self.assertEqual(result['status'], 'PAUSED')
        completed = [row for row in engine.store.tasks(mission['id']) if row['status'] == 'DONE']
        self.assertEqual(len(completed), 2)
        restarted = self.engine()
        self.assertEqual(restarted.run(mission['id'])['status'], 'CLOSED')
        after = {row['id']: row for row in restarted.store.tasks(mission['id'])}
        for row in completed:
            self.assertEqual(row, after[row['id']])

    def test_git_drift_blocks_resume_until_explicitly_accepted(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        engine.run(mission['id'], max_steps=2)
        (self.repo / 'new.md').write_text('A new revision\n')
        self.git('add', '.')
        self.git('commit', '-m', 'Change Git revision')
        result = engine.run(mission['id'])
        self.assertEqual(result['status'], 'BLOCKED')
        # Accepting Git drift does not waive source integrity or rerun DONE work.
        self.assertEqual(engine.run(mission['id'], accept_git_change=True)['status'], 'FAILED')
        qa = next(t for t in engine.store.tasks(mission['id']) if t['key'] == 'qa')
        self.assertEqual(qa['status'], 'FAILED')
        fresh = engine.create_mission('Audit repository')
        self.assertEqual(engine.run(fresh['id'])['status'], 'CLOSED')

    def test_killed_process_restart_recovers_inflight_and_preserves_done(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        script = self.root / 'crash_worker.py'
        script.write_text('''import sys, time
from orchestrator.engine import Engine
from orchestrator.executors import execute

def delayed(task, context):
    if task['key'] == 'architecture':
        time.sleep(30)
    return execute(task, context)

engine = Engine(sys.argv[1], sys.argv[2], executor=delayed)
engine.run(sys.argv[3])
''')
        env = dict(os.environ)
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1])
        child = subprocess.Popen([sys.executable, str(script), str(self.repo), str(self.state), mission['id']],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.addCleanup(lambda: child.kill() if child.poll() is None else None)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            rows = engine.store.tasks(mission['id'])
            if any(row['key'] == 'architecture' and row['status'] == 'RUNNING' for row in rows):
                break
            if child.poll() is not None:
                self.fail('Worker exited before crash point: ' + str(child.communicate()))
            time.sleep(.025)
        else:
            child.kill()
            self.fail('Timed out waiting for persisted RUNNING architecture: ' + str(child.communicate()))
        completed = {row['id']: row for row in rows if row['status'] == 'DONE'}
        self.assertEqual(len(completed), 2)
        child.kill()
        child.communicate(timeout=5)
        self.assertNotEqual(child.returncode, 0)
        restarted = self.engine()
        self.assertEqual(restarted.run(mission['id'])['status'], 'CLOSED')
        after = {row['id']: row for row in restarted.store.tasks(mission['id'])}
        for task_id, row in completed.items():
            self.assertEqual(after[task_id], row)
        architecture = next(row for row in after.values() if row['key'] == 'architecture')
        self.assertEqual(architecture['attempt'], 2)
        attempts = restarted.store.query('SELECT * FROM attempts WHERE task_id=? ORDER BY number', (architecture['id'],))
        self.assertEqual(len(attempts), 2)
        self.assertIsNotNone(attempts[0]['ended_at'])
        self.assertEqual(attempts[1]['status'], 'DONE')
        before_second_resume = restarted.store.query('SELECT * FROM attempts ORDER BY id')
        self.assertEqual(restarted.run(mission['id'])['status'], 'CLOSED')
        self.assertEqual(restarted.store.query('SELECT * FROM attempts ORDER BY id'), before_second_resume)

    def test_stale_running_is_not_displayed_as_live_activity(self):
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        with engine.store.transaction() as db:
            db.execute("UPDATE tasks SET status='RUNNING' WHERE mission_id=? AND key='research'", (mission['id'],))
            db.execute("UPDATE missions SET status='RUNNING' WHERE id=?", (mission['id'],))
        snapshot = engine.snapshot()
        task = next(t for t in snapshot['tasks'] if t['key'] == 'research')
        self.assertEqual(task['status'], 'WAITING')
        self.assertTrue(task['recovery_required'])
        self.assertEqual(snapshot['missions'][0]['status'], 'PAUSED')
        self.assertFalse(any(a['status'] == 'RUNNING' for a in snapshot['agents']))

    def test_cleaner_removes_only_hash_proven_owned_transient(self):
        import hashlib
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        engine.run(mission['id'], max_steps=4)
        artifacts = self.state / 'artifacts' / mission['id']
        transient = artifacts / '.owned-transient-test'
        transient.write_text('discardable owned intermediate')
        path = artifacts / 'manifest.json'
        manifest = json.loads(path.read_text())
        manifest['owned_transient_files'] = [{'path': transient.name, 'sha256': hashlib.sha256(transient.read_bytes()).hexdigest()}]
        path.write_text(json.dumps(manifest))
        self.assertEqual(engine.run(mission['id'])['status'], 'CLOSED')
        self.assertFalse(transient.exists())
        cleanup = json.loads((artifacts / 'cleanup.json').read_text())
        self.assertEqual(cleanup['deleted'], ['.owned-transient-test'])

    def test_cleaner_preserves_unproven_source_and_prevents_closure(self):
        (self.repo / 'unknown.bak').write_text('possibly needed source backup')
        engine = self.engine()
        mission = engine.create_mission('Audit repository')
        self.assertEqual(engine.run(mission['id'])['status'], 'BLOCKED')
        self.assertTrue((self.repo / 'unknown.bak').exists())
        self.assertFalse(engine.store.mission(mission['id'])['clean'])
