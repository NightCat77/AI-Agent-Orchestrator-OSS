"""TASK6: real isolated processes, controlled UTC clock and labelled provider doubles.

No external AI or subscription quota probe. Virtual duration is not an overnight
endurance claim. Pipe barriers have hard deadlines; only owned children are killed.
"""
from __future__ import annotations
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from orchestrator.engine import Engine
from orchestrator.store import Store, now
from orchestrator.watchdog import LimitPause, LimitWatchdog
from scripts.development_acceptance import GOAL, POLICY, build_fixture
from tests.test_phase5_recovery import RestartableContractProvider

PROJECT = Path(__file__).resolve().parents[1]
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def emit(value):
    print(json.dumps(value), flush=True)


def append(path, value):
    fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps(value) + '\n').encode())
    finally:
        os.close(fd)


class ObservedProvider(RestartableContractProvider):
    """Explicit TEST DOUBLE; actual runtime calls and reported fake tokens logged."""
    def __init__(self, log, clock=None):
        super().__init__()
        self.log, self.clock = log, clock

    def complete(self, request):
        result = super().complete(request)
        append(self.log, {'pid': os.getpid(), 'task': request['task']['id'],
                          'route': request['route'], 'metrics': self.metrics})
        if self.clock is not None:
            self.clock[0] += timedelta(minutes=10)
        return result


@contextmanager
def observe_writes(path):
    original = os.replace
    def replace(src, dst, *a, **kw):
        result = original(src, dst, *a, **kw)
        append(path, {'pid': os.getpid(), 'dst': str(dst)})
        return result
    with patch('os.replace', replace):
        yield


def worker():
    spec = json.loads(sys.stdin.readline())
    action = spec['action']
    if action == 'run':
        engine = Engine(Path(spec['repo']), Path(spec['state']), max_workers=1,
                        agent_provider=ObservedProvider(spec['calls']))
        emit({'ready': True, 'pid': os.getpid()})
        assert sys.stdin.readline().strip() == 'GO'
        with observe_writes(spec['writes']):
            result = engine.run(spec['mid'])
        emit({'status': result['status'], 'pid': os.getpid(), 'mission_id': result['id']})
        if spec.get('hold_paused'):
            assert result['status'] == 'PAUSED_LIMIT'
            signal.pause()
            raise AssertionError('Paused child unexpectedly returned')
        engine.close()
        return
    store = Store(spec['db'])
    watchdog = LimitWatchdog(store)
    task = next(t for t in store.tasks(spec['mid']) if t['id'] == spec['tid'])
    emit({'ready': True, 'pid': os.getpid()})
    assert sys.stdin.readline().strip() == 'GO'
    try:
        if action == 'lock_clock':
            # Observe an actual SQLite write-lock rejection, then block on a pipe.
            # The fixed clock jumps while the writer holds the database lock.
            original = store.connection
            class Connection:
                def __getattr__(self, name):
                    return getattr(original, name)
                def execute(self, sql, *a):
                    if sql == 'BEGIN IMMEDIATE':
                        original.execute('PRAGMA busy_timeout=0')
                        try:
                            return original.execute(sql, *a)
                        except sqlite3.OperationalError as exc:
                            assert 'locked' in str(exc)
                            emit({'sqlite_lock_blocked': True, 'pid': os.getpid()})
                            assert sys.stdin.readline().strip() == 'UNLOCK'
                            original.execute('PRAGMA busy_timeout=30000')
                            return original.execute(sql, *a)
                    return original.execute(sql, *a)
            store.connection = Connection()
            with patch('orchestrator.watchdog.now', lambda: Path(spec['clock']).read_text()):
                result = watchdog.before(task, {'max_tokens': 10}, 10)
        elif action == 'before':
            result = watchdog.before(task, {'max_tokens': 10}, 10)
        elif action == 'after':
            result = watchdog.after(spec['reservation'], {'prompt_tokens': 10, 'completion_tokens': 5})
        else:
            raise ValueError(action)
        emit({'ok': True, 'result': result, 'pid': os.getpid()})
    except LimitPause as exc:
        emit({'ok': False, 'error_type': 'LimitPause', 'pause': exc.data, 'pid': os.getpid()})
    finally:
        store.close()


class MissionLimitTests(unittest.TestCase):
    def setUp(self):
        evidence = os.environ.get('PHASE6_LIMIT_EVIDENCE')
        if evidence:
            self.base = Path(evidence) / (self._testMethodName + '-' + uuid.uuid4().hex[:8])
            self.base.mkdir(parents=True)
        else:
            tmp = tempfile.TemporaryDirectory(prefix='mission-limits-')
            self.addCleanup(tmp.cleanup)
            self.base = Path(tmp.name)
        self.processes, self.operations = [], []
        self.addCleanup(self.cleanup)
        self.calls = self.base / 'provider-calls.jsonl'
        self.writes = self.base / 'physical-writes.jsonl'

    def cleanup(self):
        for p in self.processes:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)
            for f in (p.stdin, p.stdout, p.stderr):
                if f:
                    f.close()

    def entries(self, path):
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def read(self, p):
        with selectors.DefaultSelector() as s:
            s.register(p.stdout, selectors.EVENT_READ)
            self.assertTrue(s.select(15), 'Child pipe barrier deadline exceeded')
        line = p.stdout.readline()
        self.assertTrue(line, 'Child exited before barrier')
        return json.loads(line)

    def spawn(self, action, **extra):
        spec = {'action': action, 'mid': self.mid, 'calls': str(self.calls),
                'writes': str(self.writes), **extra}
        p = subprocess.Popen([sys.executable, '-m', 'tests.test_mission_limits', '--worker'],
            cwd=PROJECT, env=dict(os.environ, PYTHONPATH=str(PROJECT)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(p)
        p.stdin.write(json.dumps(spec) + '\n'); p.stdin.flush()
        ready = self.read(p)
        self.assertEqual(ready['pid'], p.pid)
        self.operations.append({'pid': p.pid, 'spec': spec, 'ready': ready})
        return p

    def send(self, p, message='GO'):
        p.stdin.write(message + '\n'); p.stdin.flush()

    def finish(self, p):
        stdout, stderr = p.communicate(timeout=35)
        self.assertEqual(p.returncode, 0, stderr)
        result = json.loads(stdout.strip().splitlines()[-1])
        self.operations.append({'pid': p.pid, 'exit': p.returncode, 'result': result})
        return result

    def fixture(self, clock=None):
        self.repo = build_fixture(self.base)
        self.state = self.base / 'state'
        engine = Engine(self.repo, self.state, max_workers=1,
                        agent_provider=ObservedProvider(self.calls, clock))
        self.addCleanup(engine.close)
        mission = engine.create_development_mission(GOAL, POLICY)
        self.mid = mission['id']
        self.initial_git = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.repo, text=True).strip()
        self.index_hash = hashlib.sha256((self.repo / '.git/index').read_bytes()).hexdigest()
        return engine

    def simple(self):
        self.db = self.base / 'state.sqlite'
        store = Store(self.db); self.addCleanup(store.close)
        self.mid = 'mission_limits'
        with store.transaction() as db:
            db.execute('INSERT INTO missions(id,goal,status,stage,created_at,updated_at) VALUES(?,?,?,?,?,?)',
                       (self.mid, 'LABELLED budget fault injection', 'RUNNING', 'PLAN', now(), now()))
            for i in range(8):
                db.execute('INSERT INTO tasks(id,mission_id,key,role,operation,title,payload,status,stage,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                    ('task_' + str(i), self.mid, 'task_' + str(i), 'PLAN', 'agent', 'budget test', '{}', 'READY', 'PLAN', now(), now()))
        watchdog = LimitWatchdog(store)
        return store, watchdog, store.tasks(self.mid)

    def retained(self, store):
        return {table: store.query('SELECT * FROM ' + table + ' ORDER BY rowid')
                for table in ('tasks', 'attempts', 'events', 'evidence', 'checkpoints',
                              'watchdog_policy', 'watchdog_reservations', 'watchdog_pauses')}

    def done(self, store):
        return {t['id']: t for t in store.tasks(self.mid) if t['status'] == 'DONE'}

    def assert_done(self, before, store):
        after = self.done(store)
        for tid, task in before.items():
            self.assertEqual(after[tid], task)

    def prove(self, store, **extra):
        self.assertEqual(store.query('PRAGMA integrity_check')[0]['integrity_check'], 'ok')
        self.assertFalse(store.query('PRAGMA foreign_key_check'))
        report = LimitWatchdog(store).report(self.mid)
        self.assertEqual(report['external_subscription_quota'], 'UNKNOWN')
        self.assertEqual(report['resources']['model_calls']['accounted'], len(report['reservations']))
        proof = {'status': 'PASS', 'test': self._testMethodName, 'mission_id': self.mid,
            'provider': 'TEST DOUBLE; NO live model; token counts synthetic',
            'clock': 'controlled UTC for virtual-time scenarios; not endurance proof',
            'operations': self.operations, 'tables': self.retained(store), 'report': report,
            'mission': store.mission(self.mid), 'provider_calls': self.entries(self.calls),
            'physical_writes': self.entries(self.writes), **extra}
        if hasattr(self, 'repo'):
            self.assertEqual(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.repo, text=True).strip(), self.initial_git)
            self.assertEqual(hashlib.sha256((self.repo / '.git/index').read_bytes()).hexdigest(), self.index_hash)
            proof.update(repo=str(self.repo), git_sha=self.initial_git, index_sha256=self.index_hash)
        proof['database'] = str(store.path)
        (self.base / 'proof.json').write_text(json.dumps(proof, indent=2))

    def test_long_mission_multiple_checkpoints_and_replenishments(self):
        clock = [START]
        with patch('orchestrator.watchdog.now', lambda: clock[0].isoformat()):
            engine = self.fixture(clock)
            pauses, previous_done, snapshots = [], {}, []
            with observe_writes(self.writes):
                for budget in (3, 6, 9, 12):
                    engine.configure_mission_budget(self.mid, {'model_calls': budget, 'wall_seconds': 86400})
                    self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
                    self.assert_done(previous_done, engine.store)
                    previous_done = self.done(engine.store)
                    before = self.retained(engine.store)
                    pauses.append({'budget': budget, 'done': previous_done,
                                   'calls': len(self.entries(self.calls)), 'report': engine.watchdog.report(self.mid)})
                    self.assertEqual(len(self.entries(self.calls)), budget)
                    # Resume without replenishment: no call, write or new attempt.
                    self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
                    self.assertEqual(len(self.entries(self.calls)), budget)
                    self.assertEqual(len(engine.watchdog.report(self.mid)['reservations']), budget)
                    self.assertEqual(engine.store.query('SELECT id,number FROM attempts ORDER BY rowid'),
                                     [{'id': r['id'], 'number': r['number']} for r in before['attempts']])
                    self.assert_done(previous_done, engine.store)
                    for table in ('events', 'evidence', 'checkpoints'):
                        self.assertEqual(self.retained(engine.store)[table][:len(before[table])], before[table])
                    snapshots.append(before)
                engine.configure_mission_budget(self.mid, {'model_calls': 80})
                self.assertEqual(engine.run(self.mid)['status'], 'CLOSED')
            self.assert_done(previous_done, engine.store)
            report = engine.watchdog.report(self.mid)
            calls = len(self.entries(self.calls))
            self.assertEqual(report['resources']['total_tokens']['accounted'], calls * 18)
            self.assertGreaterEqual((clock[0] - START).total_seconds(), 7200)
            self.assertGreaterEqual(len(engine.store.query('SELECT * FROM checkpoints')), 8)
            self.assertEqual(len(self.entries(self.writes)), 2)
            self.prove(engine.store, pauses=pauses, virtual_elapsed_seconds=(clock[0]-START).total_seconds(),
                       checkpoint_count=len(engine.store.query('SELECT * FROM checkpoints')))

    def test_paused_controller_killed_then_new_process_same_mission(self):
        engine = self.fixture()
        engine.configure_mission_budget(self.mid, {'model_calls': 3})
        p = self.spawn('run', repo=str(self.repo), state=str(self.state), hold_paused=True)
        self.send(p); paused = self.read(p)
        self.assertEqual(paused['status'], 'PAUSED_LIMIT')
        done = self.done(engine.store); self.assertTrue(done)
        before = self.retained(engine.store); calls = len(self.entries(self.calls))
        self.assertEqual(calls, 3)
        p.kill(); stdout, stderr = p.communicate(timeout=5)
        self.assertEqual(p.returncode, -signal.SIGKILL)
        self.operations.append({'pid': p.pid, 'exit': p.returncode, 'stage': 'durable PAUSED_LIMIT', 'stderr': stderr})
        self.assertEqual(self.retained(engine.store), before)
        retry = self.spawn('run', repo=str(self.repo), state=str(self.state))
        self.send(retry); result = self.finish(retry)
        self.assertEqual(result['status'], 'PAUSED_LIMIT'); self.assertEqual(result['mission_id'], self.mid)
        self.assertEqual(len(self.entries(self.calls)), calls)
        self.assertEqual(len(engine.watchdog.report(self.mid)['reservations']), calls)
        self.assert_done(done, engine.store)
        self.assertEqual(engine.store.query('SELECT id,number FROM attempts ORDER BY rowid'),
                         [{'id': r['id'], 'number': r['number']} for r in before['attempts']])
        engine.configure_mission_budget(self.mid, {'model_calls': 80})
        resumed = self.spawn('run', repo=str(self.repo), state=str(self.state))
        self.send(resumed); final = self.finish(resumed)
        self.assertEqual(final['status'], 'CLOSED'); self.assertEqual(final['mission_id'], self.mid)
        self.assert_done(done, engine.store)
        for table in ('events', 'evidence', 'checkpoints'):
            self.assertEqual(self.retained(engine.store)[table][:len(before[table])], before[table])
        self.assertEqual(len(self.entries(self.writes)), 2)
        self.prove(engine.store, paused_snapshot=before, done_before=done, killed_pid=p.pid)

    def test_each_reported_token_limit_blocks_next_call_and_preserves_receipt(self):
        store, watchdog, tasks = self.simple()
        results = []
        for resource, budget in (('input_tokens', 15), ('output_tokens', 10), ('total_tokens', 30)):
            # Switch the active resource policy; cumulative prior usage is retained.
            mid = self.mid
            watchdog.configure(mid, {r: None for r in ('input_tokens', 'output_tokens', 'total_tokens')})
            accounted = watchdog.report(mid)['resources'][resource]['accounted']
            watchdog.configure(mid, {resource: accounted + budget})
            first = watchdog.before(tasks[0], {'max_tokens': 10}, 10)
            watchdog.after(first, {'prompt_tokens': 10, 'completion_tokens': 5})
            before = store.query('SELECT * FROM watchdog_reservations')
            with self.assertRaises(LimitPause) as raised:
                watchdog.before(tasks[1], {'max_tokens': 10}, 10)
            self.assertEqual(raised.exception.data['resource'], resource)
            self.assertFalse(raised.exception.data['provider_call_started'])
            self.assertEqual(store.query('SELECT * FROM watchdog_reservations'), before)
            watchdog.configure(mid, {resource: accounted + budget + 30})
            second = watchdog.before(tasks[1], {'max_tokens': 10}, 10)
            watchdog.after(second, {'prompt_tokens': 10, 'completion_tokens': 5})
            self.assertEqual(store.query('SELECT * FROM watchdog_reservations')[:len(before)], before)
            results.append(raised.exception.data)
        self.prove(store, token_pauses=results)

    def test_engine_time_limit_pauses_at_deadline_then_resumes_same_mission(self):
        clock = [START]
        with patch('orchestrator.watchdog.now', lambda: clock[0].isoformat()):
            engine = self.fixture(clock)
            engine.configure_mission_budget(self.mid, {'wall_seconds': 1200})
            with observe_writes(self.writes):
                self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
                done = self.done(engine.store)
                self.assertTrue(done)
                self.assertEqual(len(self.entries(self.calls)), 2)
                error = json.loads(next(t for t in engine.store.tasks(self.mid)
                                        if t['status'] == 'PAUSED_LIMIT')['error'])
                self.assertEqual(error['resource'], 'wall_seconds')
                self.assertEqual(error['consumed'], 1200)
                self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
                self.assertEqual(len(self.entries(self.calls)), 2)
                engine.configure_mission_budget(self.mid, {'wall_seconds': 86400})
                self.assertEqual(engine.run(self.mid)['status'], 'CLOSED')
            self.assert_done(done, engine.store)
            self.assertEqual(len(self.entries(self.writes)), 2)
            self.prove(engine.store, engine_wall_pause=error, done_before=done)

    def test_engine_output_token_limit_pauses_before_call_and_resumes(self):
        engine = self.fixture()
        # Every fake-provider call reports 7 output tokens; route ceiling is 4500.
        # Two calls exactly fit the pre-call policy; the third cannot be admitted.
        engine.configure_mission_budget(self.mid, {'output_tokens': 4507})
        with observe_writes(self.writes):
            self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
            done = self.done(engine.store)
            self.assertTrue(done)
            self.assertEqual(len(self.entries(self.calls)), 2)
            error = json.loads(next(t for t in engine.store.tasks(self.mid)
                                    if t['status'] == 'PAUSED_LIMIT')['error'])
            self.assertEqual(error['resource'], 'output_tokens')
            self.assertEqual(error['consumed'], 14)
            self.assertEqual(engine.run(self.mid)['status'], 'PAUSED_LIMIT')
            self.assertEqual(len(self.entries(self.calls)), 2)
            engine.configure_mission_budget(self.mid, {'output_tokens': 100000})
            self.assertEqual(engine.run(self.mid)['status'], 'CLOSED')
        self.assert_done(done, engine.store)
        self.assertEqual(len(self.entries(self.writes)), 2)
        self.prove(engine.store, engine_token_pause=error, done_before=done)

    def test_zero_wall_budget_at_start_refuses_first_call(self):
        store, watchdog, tasks = self.simple()
        with patch('orchestrator.watchdog.now', lambda: START.isoformat()):
            watchdog.configure(self.mid, {'wall_seconds': 0})
            with self.assertRaises(LimitPause) as raised:
                watchdog.before(tasks[0], {'max_tokens': 10}, 10)
            self.assertEqual(raised.exception.data['consumed'], 0)
            self.assertFalse(store.query('SELECT * FROM watchdog_reservations'))
            watchdog.configure(self.mid, {'wall_seconds': 1})
            reservation = watchdog.before(tasks[0], {'max_tokens': 10}, 10)
            watchdog.after(reservation, {})
            self.prove(store, zero_deadline_pause=raised.exception.data)

    def test_wall_deadline_equality_and_reserve_refuse_dispatch(self):
        store, watchdog, tasks = self.simple()
        clock = [START]
        with patch('orchestrator.watchdog.now', lambda: clock[0].isoformat()):
            watchdog.configure(self.mid, {'wall_seconds': 60}, {'wall_seconds': 10})
            clock[0] += timedelta(seconds=49)
            first = watchdog.before(tasks[0], {'max_tokens': 10}, 10)
            watchdog.after(first, {'prompt_tokens': 1, 'completion_tokens': 1})
            clock[0] += timedelta(seconds=1)
            with self.assertRaises(LimitPause) as raised:
                watchdog.before(tasks[1], {'max_tokens': 10}, 10)
            self.assertEqual(raised.exception.data['resource'], 'wall_seconds')
            self.assertEqual(raised.exception.data['consumed'], 50)
            watchdog.configure(self.mid, {'wall_seconds': 61})
            second = watchdog.before(tasks[1], {'max_tokens': 10}, 10)
            watchdog.after(second, {})
            watchdog.configure(self.mid, {'wall_seconds': 0}, {'wall_seconds': 0})
            with self.assertRaises(LimitPause):
                watchdog.before(tasks[2], {'max_tokens': 10}, 10)
            self.prove(store, exact_deadline_pause=raised.exception.data)

    def test_wall_deadline_rechecked_after_actual_sqlite_lock(self):
        store, watchdog, tasks = self.simple()
        clock = self.base / 'clock.txt'; clock.write_text(START.isoformat())
        with patch('orchestrator.watchdog.now', lambda: clock.read_text()):
            watchdog.configure(self.mid, {'wall_seconds': 60})
        p = self.spawn('lock_clock', db=str(self.db), tid=tasks[0]['id'], clock=str(clock))
        with store.transaction():
            self.send(p)
            blocked = self.read(p)
            self.assertTrue(blocked['sqlite_lock_blocked'])
            clock.write_text((START + timedelta(seconds=61)).isoformat())
        self.send(p, 'UNLOCK'); result = self.finish(p)
        self.assertFalse(result['ok']); self.assertEqual(result['error_type'], 'LimitPause')
        self.assertEqual(result['pause']['consumed'], 61)
        self.assertFalse(store.query('SELECT * FROM watchdog_reservations'))
        self.prove(store, sqlite_lock_observed=blocked, deadline_result=result)

    def test_concurrent_process_reservations_and_duplicate_accounting(self):
        store, watchdog, tasks = self.simple()
        all_results = []
        for resource, cap in (('model_calls', 2), ('input_tokens', 20), ('output_tokens', 20), ('total_tokens', 40)):
            # Cumulative budget: account only two new reservations per wave.
            report = watchdog.report(self.mid)
            watchdog.configure(self.mid, {r: None for r in ('model_calls','input_tokens','output_tokens','total_tokens')})
            watchdog.configure(self.mid, {resource: report['resources'][resource]['accounted'] + cap + 1},
                               {r: (1 if r == resource else None) for r in ('model_calls','input_tokens','output_tokens','total_tokens')})
            before = len(report['reservations'])
            workers = [self.spawn('before', db=str(self.db), tid=t['id']) for t in tasks[:5]]
            for p in workers: self.send(p)
            results = [self.finish(p) for p in workers]
            winners = [r['result'] for r in results if r['ok']]
            self.assertEqual(len(winners), 2)
            self.assertTrue(all(r['error_type'] == 'LimitPause' for r in results if not r['ok']))
            report = watchdog.report(self.mid)
            self.assertEqual(len(report['reservations']), before + 2)
            self.assertEqual(report['resources'][resource]['overrun'], 0)
            self.assertEqual(report['resources'][resource]['remaining_after_reservations'], 1)
            self.assertEqual(report['resources'][resource]['reserve'], 1)
            self.assertEqual(report['resources']['total_tokens']['usage_status'], 'UNKNOWN')
            # Concurrent replay of the same receipt cannot release/charge twice.
            accounting = [self.spawn('after', db=str(self.db), tid=tasks[0]['id'], reservation=winners[0]) for _ in range(3)]
            for p in accounting: self.send(p)
            for p in accounting: self.assertTrue(self.finish(p)['ok'])
            events = store.query("SELECT data FROM events WHERE type='model_budget_accounted'")
            self.assertEqual(sum(json.loads(e['data'])['reservation_id'] == winners[0] for e in events), 1)
            watchdog.after(winners[1], {'prompt_tokens': 10, 'completion_tokens': 5})
            all_results.append({'resource': resource, 'results': results, 'report': watchdog.report(self.mid)})
        self.assertEqual(len(store.query("SELECT * FROM events WHERE type='model_budget_accounted'")), 8)
        self.prove(store, waves=all_results)


if __name__ == '__main__':
    if '--worker' in sys.argv:
        worker()
    else:
        unittest.main()
