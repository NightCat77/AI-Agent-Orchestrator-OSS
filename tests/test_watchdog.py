"""Deterministic accounting/fault tests; these are not live-model acceptance."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import unittest

from orchestrator.store import Store, now
from orchestrator.watchdog import LimitPause, LimitWatchdog


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='watchdog-test-')
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'state.sqlite'
        self.store = Store(self.path)
        self.addCleanup(self.store.close)
        self.watchdog = LimitWatchdog(self.store)
        timestamp = now()
        with self.store.transaction() as db:
            db.execute('''INSERT INTO missions(id,goal,status,stage,created_at,updated_at)
                VALUES(?,?,?,?,?,?)''', ('mission_test', 'Labelled deterministic budget test', 'RUNNING', 'PLAN', timestamp, timestamp))
            for number in range(16):
                db.execute('''INSERT INTO tasks(id,mission_id,key,role,operation,title,payload,status,stage,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)''', ('task_' + str(number), 'mission_test', 'task_' + str(number),
                    'PLAN', 'agent', 'Test task', '{}', 'READY', 'PLAN', timestamp, timestamp))
        self.tasks = self.store.tasks('mission_test')

    def resources(self):
        return self.watchdog.report('mission_test')['resources']

    def test_unconfigured_resources_are_unlimited_and_external_quota_unknown(self):
        call = self.watchdog.before(self.tasks[0], {'max_tokens': 4500}, 100)
        report = self.watchdog.after(call, {'usage': {'prompt_tokens': 80, 'completion_tokens': 45, 'total_tokens': 125}})
        self.assertEqual(report['external_subscription_quota'], 'UNKNOWN')
        for item in report['resources'].values():
            self.assertIsNone(item['budget'])
            self.assertIsNone(item['remaining_known'])
        self.assertEqual(report['resources']['model_calls']['consumed_reported'], 1)
        self.assertEqual(report['resources']['total_tokens']['consumed_reported'], 125)
        self.assertEqual(report['resources']['total_tokens']['reserved_unknown'], 0)

    def test_call_pause_is_durable_and_budget_increase_preserves_usage(self):
        self.watchdog.configure('mission_test', {'model_calls': 1})
        first = self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 30)
        self.watchdog.after(first, {'prompt_tokens': 25, 'completion_tokens': 7})
        with self.assertRaises(LimitPause) as raised:
            self.watchdog.before(self.tasks[1], {'max_tokens': 100}, 30)
        pause = raised.exception.data
        self.assertEqual(pause['resource'], 'model_calls')
        self.assertEqual(pause['budget'], 1)
        self.assertEqual(pause['consumed'], 1)
        self.assertEqual(pause['remaining_known'], 0)
        self.assertFalse(pause['provider_call_started'])
        self.assertEqual(pause['mission_id'], 'mission_test')
        self.assertEqual(pause['task_id'], 'task_1')
        self.assertIn('same mission', pause['resume_condition'])
        datetime.fromisoformat(pause['timestamp'])
        stored = self.store.query('SELECT * FROM watchdog_pauses')
        self.assertEqual(json.loads(stored[0]['data']), pause)
        self.assertEqual(len(self.watchdog.report('mission_test')['reservations']), 1)
        self.watchdog.configure('mission_test', {'model_calls': 2})
        second = self.watchdog.before(self.tasks[1], {'max_tokens': 100}, 30)
        self.assertNotEqual(first, second)
        resources = self.resources()
        self.assertEqual(resources['model_calls']['consumed_reported'], 2)
        self.assertEqual(resources['total_tokens']['consumed_reported'], 32)
        self.assertEqual(resources['total_tokens']['reserved_unknown'], 130)

    def test_reserve_and_each_token_budget_prevent_dispatch(self):
        for resource, ceiling, reserve, required in (
                ('input_tokens', 30, 5, 30),
                ('output_tokens', 100, 1, 100),
                ('total_tokens', 135, 10, 130)):
            with self.subTest(resource=resource):
                self.watchdog.configure('mission_test', {name: None for name in ('input_tokens', 'output_tokens', 'total_tokens')})
                self.watchdog.configure('mission_test', {resource: ceiling}, {resource: reserve})
                with self.assertRaises(LimitPause) as raised:
                    self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 30)
                item = raised.exception.data['resources'][0]
                self.assertEqual(item['resource'], resource)
                self.assertEqual(item['required'], required)
                self.assertEqual(item['reserve'], reserve)
                self.assertEqual(item['consumed_reported'], 0)
                self.assertEqual(item['reserved_unknown'], 0)
        self.assertEqual(self.resources()['model_calls']['consumed_reported'], 0)

    def test_parallel_connections_cannot_oversubscribe_one_call(self):
        self.watchdog.configure('mission_test', {'model_calls': 1})
        second_store = Store(self.path)
        self.addCleanup(second_store.close)
        watchdogs = (self.watchdog, LimitWatchdog(second_store))
        start = threading.Barrier(8)
        def reserve(number):
            start.wait(timeout=5)
            try:
                return watchdogs[number % 2].before(self.tasks[number], {'max_tokens': 100}, 10)
            except LimitPause:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(reserve, range(8)))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.resources()['model_calls']['accounted'], 1)
        self.assertEqual(len(self.store.query('SELECT * FROM watchdog_pauses')), 7)

    def test_unknown_or_interrupted_usage_retains_estimates_across_restart(self):
        self.watchdog.configure('mission_test', {'total_tokens': 200})
        unfinished = self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 20)
        other_store = Store(self.path)
        self.addCleanup(other_store.close)
        resumed = LimitWatchdog(other_store)
        report = resumed.report('mission_test')
        self.assertEqual(report['reservations'][0]['id'], unfinished)
        self.assertEqual(report['reservations'][0]['status'], 'RESERVED')
        self.assertIsNone(report['reservations'][0]['completed_at'])
        total = report['resources']['total_tokens']
        self.assertEqual(total['consumed_reported'], 0)
        self.assertEqual(total['reserved_unknown'], 120)
        self.assertEqual(total['usage_status'], 'UNKNOWN')
        self.assertIsNone(total['remaining_known'])
        self.assertEqual(total['remaining_after_reservations'], 80)
        with self.assertRaises(LimitPause):
            resumed.before(self.tasks[1], {'max_tokens': 100}, 20)
        resumed.after(unfinished, None)
        self.assertEqual(resumed.report('mission_test')['resources']['total_tokens']['reserved_unknown'], 120)
        self.assertEqual(resumed.report('mission_test')['reservations'][0]['status'], 'USAGE_UNKNOWN')

    def test_partial_reports_do_not_convert_unreported_usage_to_zero(self):
        reservation = self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 20)
        report = self.watchdog.after(reservation, {'completion_tokens': 9})
        self.assertEqual(report['resources']['output_tokens']['consumed_reported'], 9)
        self.assertEqual(report['resources']['input_tokens']['reserved_unknown'], 20)
        self.assertEqual(report['resources']['input_tokens']['usage_status'], 'UNKNOWN')
        self.assertEqual(report['resources']['total_tokens']['reserved_unknown'], 120)
        self.assertNotIn('total_tokens', report['reservations'][0]['reported'])

    def test_actual_failed_output_usage_counts_and_after_is_idempotent(self):
        self.watchdog.configure('mission_test', {'output_tokens': 100})
        reservation = self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 20)
        usage = {'usage': {'prompt_tokens': 17, 'completion_tokens': 100, 'total_tokens': 117},
                 'finish_reason': 'length', 'api_key': 'DO_NOT_PERSIST_TEST_SENTINEL'}
        first = self.watchdog.after(reservation, usage)
        second = self.watchdog.after(reservation, {'prompt_tokens': 0, 'completion_tokens': 0, 'total_tokens': 0})
        self.assertEqual(first['reservations'], second['reservations'])
        self.assertEqual(second['resources']['output_tokens']['consumed_reported'], 100)
        self.assertEqual(second['resources']['model_calls']['consumed_reported'], 1)
        events = self.store.query('SELECT * FROM events')
        self.assertEqual(sum(event['type'] == 'model_budget_accounted' for event in events), 1)
        self.assertNotIn('DO_NOT_PERSIST_TEST_SENTINEL', json.dumps(events))
        with self.assertRaises(LimitPause):
            self.watchdog.before(self.tasks[1], {'max_tokens': 1})

    def test_reported_usage_over_reservation_is_honest_and_blocks_next_call(self):
        self.watchdog.configure('mission_test', {'output_tokens': 100})
        reservation = self.watchdog.before(self.tasks[0], {'max_tokens': 50}, 10)
        report = self.watchdog.after(reservation, {'prompt_tokens': 25, 'completion_tokens': 120, 'total_tokens': 145})
        output = report['resources']['output_tokens']
        self.assertEqual(output['consumed_reported'], 120)
        self.assertEqual(output['remaining_known'], 0)
        self.assertEqual(output['overrun'], 20)
        with self.assertRaises(LimitPause):
            self.watchdog.before(self.tasks[1], {'max_tokens': 1})

    def test_only_reported_sides_can_derive_total_and_zero_is_known(self):
        reservation = self.watchdog.before(self.tasks[0], {'max_tokens': 50}, 10)
        report = self.watchdog.after(reservation, {'input_tokens': 0, 'output_tokens': 0})
        total = report['resources']['total_tokens']
        self.assertEqual(total['consumed_reported'], 0)
        self.assertEqual(total['reserved_unknown'], 0)
        self.assertEqual(total['usage_status'], 'KNOWN')
        self.assertEqual(report['reservations'][0]['report_sources']['total_tokens'],
                         'derived_sum_of_provider_reported_input_and_output')

    def test_wall_clock_budget_is_elapsed_time_not_invented_tokens(self):
        self.watchdog.configure('mission_test', {'wall_seconds': 30}, {'wall_seconds': 3})
        old_time = (datetime.now(timezone.utc) - timedelta(seconds=40)).isoformat()
        with self.store.transaction() as db:
            db.execute('UPDATE watchdog_policy SET started_at=? WHERE mission_id=?', (old_time, 'mission_test'))
        with self.assertRaises(LimitPause) as raised:
            self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 20)
        pause = raised.exception.data
        self.assertEqual(pause['resource'], 'wall_seconds')
        self.assertGreaterEqual(pause['consumed'], 40)
        self.assertEqual(self.resources()['model_calls']['consumed_reported'], 0)

    def test_policy_validation_and_merge_never_reset_usage(self):
        self.watchdog.configure('mission_test', {'model_calls': 4, 'output_tokens': 200}, {'output_tokens': 10})
        call = self.watchdog.before(self.tasks[0], {'max_tokens': 50})
        self.watchdog.after(call, {'prompt_tokens': 1, 'completion_tokens': 1})
        for bad in (True, -1, float('nan'), float('inf'), '5', 1.5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.watchdog.configure('mission_test', {'model_calls': bad})
        for bad in ({'subscription_tokens': 5}, [], None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.watchdog.configure('mission_test', bad)
        with self.assertRaises(ValueError):
            self.watchdog.configure('mission_test', {}, {'model_calls': True})
        self.watchdog.configure('mission_test', {'model_calls': 5})
        self.assertEqual(self.resources()['output_tokens']['budget'], 200)
        self.assertEqual(self.resources()['output_tokens']['reserve'], 10)
        self.assertEqual(self.resources()['model_calls']['consumed_reported'], 1)
        self.watchdog.configure('mission_test', {'output_tokens': None}, {'output_tokens': None})
        self.assertIsNone(self.resources()['output_tokens']['budget'])
        self.assertEqual(self.resources()['output_tokens']['reserve'], 0)
        self.assertEqual(self.resources()['output_tokens']['consumed_reported'], 1)

    def test_safety_reserve_exact_boundary_and_budget_removal_are_explicit(self):
        self.watchdog.configure('mission_test', {'model_calls': 2}, {'model_calls': 1})
        first = self.watchdog.before(self.tasks[0], {'max_tokens': 10})
        with self.assertRaises(LimitPause):
            self.watchdog.before(self.tasks[1], {'max_tokens': 10})
        self.assertEqual(self.resources()['model_calls']['accounted'], 1)
        self.watchdog.configure('mission_test', {}, {'model_calls': 0})
        second = self.watchdog.before(self.tasks[1], {'max_tokens': 10})
        self.assertNotEqual(first, second)
        self.watchdog.configure('mission_test', {'model_calls': None})
        self.watchdog.before(self.tasks[2], {'max_tokens': 10})
        self.assertEqual(self.resources()['model_calls']['accounted'], 3)
        self.assertIsNone(self.resources()['model_calls']['budget'])
        policy_events = self.store.query("SELECT data FROM events WHERE type='limit_policy_configured' ORDER BY id")
        self.assertNotIn('model_calls', json.loads(policy_events[-1]['data'])['budgets'])

    def test_call_and_report_validation_fail_closed_without_refunding(self):
        for bad in (True, -1, float('nan'), float('inf'), '5', 1.5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.watchdog.before(self.tasks[0], {'max_tokens': bad}, 0)
        with self.assertRaises(ValueError):
            self.watchdog.before(self.tasks[0], {'max_tokens': 5}, True)
        with self.assertRaises(ValueError):
            self.watchdog.before({'id': 'task_0', 'mission_id': 'different'}, {'max_tokens': 5})
        with self.assertRaises(ValueError):
            self.watchdog.before(self.tasks[0], {})
        self.assertEqual(self.resources()['model_calls']['accounted'], 0)
        call = self.watchdog.before(self.tasks[0], {'max_tokens': 100}, 20)
        invalid = ({'prompt_tokens': True}, {'completion_tokens': -1},
                   {'prompt_tokens': 3, 'input_tokens': 4},
                   {'input_tokens': 3, 'output_tokens': 4, 'total_tokens': 2},
                   {'usage': []})
        for metrics in invalid:
            with self.subTest(metrics=metrics), self.assertRaises(ValueError):
                self.watchdog.after(call, metrics)
        self.assertEqual(self.resources()['total_tokens']['reserved_unknown'], 120)
        self.assertEqual(self.resources()['model_calls']['consumed_reported'], 1)
        with self.assertRaises(KeyError):
            self.watchdog.after('nonexistent', {})
        with self.assertRaises(KeyError):
            self.watchdog.configure('nonexistent', {})
        with self.assertRaises(KeyError):
            self.watchdog.report('nonexistent')


if __name__ == '__main__':
    unittest.main()
