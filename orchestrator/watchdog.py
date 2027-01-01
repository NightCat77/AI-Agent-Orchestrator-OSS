"""Persistent, atomic model-call budgets; unknown usage never becomes free credit.

This is accounting for explicit mission budgets, not a subscription-quota API.
Provider estimates reserve capacity before a call; only reported token counts
become actual usage. Unreported/unfinished reservations remain charged as
estimates and are visible as unknown rather than invented token consumption.
"""
from __future__ import annotations

from datetime import datetime
import json
import math
import numbers

from .store import dump, now, uid


RESOURCES = ('model_calls', 'input_tokens', 'output_tokens', 'total_tokens', 'wall_seconds')
TOKEN_RESOURCES = ('input_tokens', 'output_tokens', 'total_tokens')


class LimitPause(RuntimeError):
    """A recoverable pre-call limit, with a durable operator-facing decision."""

    def __init__(self, data):
        self.data = data
        super().__init__(data['reason'])


def _number(value, name, *, integer=False):
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        raise ValueError(name + ' must be a nonnegative finite number')
    if value < 0 or not math.isfinite(value):
        raise ValueError(name + ' must be a nonnegative finite number')
    if integer and int(value) != value:
        raise ValueError(name + ' must be an integer')
    return int(value) if integer else value


def _limits(value, name):
    if not isinstance(value, dict) or set(value) - set(RESOURCES):
        raise ValueError(name + ' must contain only supported resource names')
    return {key: None if item is None else _number(item, name + '.' + key,
            integer=key != 'wall_seconds') for key, item in value.items()}


class LimitWatchdog:
    def __init__(self, store):
        self.store = store
        with store.transaction() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS watchdog_policy(
                mission_id TEXT PRIMARY KEY REFERENCES missions(id),
                budgets TEXT NOT NULL, reserves TEXT NOT NULL,
                started_at TEXT NOT NULL, updated_at TEXT NOT NULL)''')
            db.execute('''CREATE TABLE IF NOT EXISTS watchdog_reservations(
                id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id),
                task_id TEXT NOT NULL REFERENCES tasks(id), created_at TEXT NOT NULL,
                completed_at TEXT, status TEXT NOT NULL, required TEXT NOT NULL,
                reported TEXT NOT NULL, report_sources TEXT NOT NULL)''')
            db.execute('''CREATE TABLE IF NOT EXISTS watchdog_pauses(
                id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id),
                task_id TEXT NOT NULL REFERENCES tasks(id), created_at TEXT NOT NULL,
                data TEXT NOT NULL)''')
            db.execute('CREATE INDEX IF NOT EXISTS watchdog_mission ON watchdog_reservations(mission_id)')

    def configure(self, mission_id, budgets, reserves=None):
        """Merge explicit operator updates without resetting any usage/history.

        Omitted keys retain their policy. Explicit None removes a budget (or
        resets a reserve to zero). Budget removal is an operator action, never
        an automatic fallback after a pause.
        """
        budgets = _limits(budgets, 'budgets')
        reserves = _limits(reserves if reserves is not None else {}, 'reserves')
        timestamp = now()
        with self.store.transaction() as db:
            if db.execute('SELECT id FROM missions WHERE id=?', (mission_id,)).fetchone() is None:
                raise KeyError('Unknown mission: ' + str(mission_id))
            row = db.execute('SELECT * FROM watchdog_policy WHERE mission_id=?', (mission_id,)).fetchone()
            old_budgets = json.loads(row['budgets']) if row else {}
            old_reserves = json.loads(row['reserves']) if row else {}
            for target, updates in ((old_budgets, budgets), (old_reserves, reserves)):
                for name, value in updates.items():
                    if value is None:
                        target.pop(name, None)
                    else:
                        target[name] = value
            db.execute('''INSERT INTO watchdog_policy VALUES(?,?,?,?,?)
                ON CONFLICT(mission_id) DO UPDATE SET budgets=excluded.budgets,
                reserves=excluded.reserves, updated_at=excluded.updated_at''',
                (mission_id, dump(old_budgets), dump(old_reserves), row['started_at'] if row else timestamp, timestamp))
            self.store.event(db, mission_id, 'limit_policy_configured',
                'Operator configured explicit mission budgets; usage retained', data={
                    'budgets': old_budgets, 'reserves': old_reserves,
                    'external_subscription_quota': 'UNKNOWN', 'timestamp': timestamp})
        return self.report(mission_id)

    def _report(self, db, mission_id, timestamp):
        policy = db.execute('SELECT * FROM watchdog_policy WHERE mission_id=?', (mission_id,)).fetchone()
        budgets = json.loads(policy['budgets']) if policy else {}
        reserves = json.loads(policy['reserves']) if policy else {}
        reservations = []
        reported = dict.fromkeys(RESOURCES, 0)
        reserved = dict.fromkeys(RESOURCES, 0)
        unknown_count = dict.fromkeys(RESOURCES, 0)
        for row in db.execute('SELECT * FROM watchdog_reservations WHERE mission_id=? ORDER BY rowid', (mission_id,)):
            item = dict(row)
            for key in ('required', 'reported', 'report_sources'):
                item[key] = json.loads(item[key])
            reservations.append(item)
            reported['model_calls'] += 1
            for resource in TOKEN_RESOURCES:
                if resource in item['reported']:
                    reported[resource] += item['reported'][resource]
                else:
                    reserved[resource] += item['required'][resource]
                    unknown_count[resource] += 1
        if policy:
            started = datetime.fromisoformat(policy['started_at'])
            current = datetime.fromisoformat(timestamp)
            reported['wall_seconds'] = max(0.0, (current - started).total_seconds())
        resources = {}
        for resource in RESOURCES:
            accounted = reported[resource] + reserved[resource]
            budget = budgets.get(resource)
            balance = None if budget is None else max(0, budget - accounted)
            resources[resource] = {
                'budget': budget, 'consumed_reported': reported[resource],
                'reserved_unknown': reserved[resource], 'unknown_reservations': unknown_count[resource],
                'accounted': accounted,
                'remaining_known': None if unknown_count[resource] else balance,
                'remaining_after_reservations': balance,
                'overrun': 0 if budget is None else max(0, accounted - budget),
                'reserve': reserves.get(resource, 0),
                'usage_status': 'UNKNOWN' if unknown_count[resource] else 'KNOWN',
                'consumption_basis': 'atomic_call_reservations_charged_once' if resource == 'model_calls'
                    else 'elapsed_utc_wall_seconds' if resource == 'wall_seconds'
                    else 'reported_tokens_plus_conservative_unknown_reservations',
            }
        return {'mission_id': mission_id, 'timestamp': timestamp,
                'started_at': policy['started_at'] if policy else None,
                'budgets': budgets, 'reserves': reserves,
                'resources': resources, 'reservations': reservations,
                'external_subscription_quota': 'UNKNOWN'}

    def report(self, mission_id):
        with self.store.transaction() as db:
            if db.execute('SELECT id FROM missions WHERE id=?', (mission_id,)).fetchone() is None:
                raise KeyError('Unknown mission: ' + str(mission_id))
            return self._report(db, mission_id, now())

    def before(self, task, route, estimated_input_tokens=0):
        """Reserve atomically before dispatch; a rejected call consumes nothing."""
        if not isinstance(task, dict) or not task.get('id') or not task.get('mission_id'):
            raise ValueError('A persisted task id and mission_id are required')
        if not isinstance(route, dict) or 'max_tokens' not in route:
            raise ValueError('A route with an explicit max_tokens budget is required')
        output = _number(route['max_tokens'], 'route.max_tokens', integer=True)
        input_estimate = _number(estimated_input_tokens, 'estimated_input_tokens', integer=True)
        required = {'model_calls': 1, 'input_tokens': input_estimate,
                    'output_tokens': output, 'total_tokens': input_estimate + output,
                    'wall_seconds': 0}
        pause = None
        reservation_id = uid('model_reservation')
        with self.store.transaction() as db:
            # Sample after acquiring the write lock: a concurrent writer may
            # have held it until after this mission's wall-time deadline.
            timestamp = now()
            persisted = db.execute('SELECT mission_id FROM tasks WHERE id=?', (task['id'],)).fetchone()
            if persisted is None or persisted['mission_id'] != task['mission_id']:
                raise ValueError('Task identity does not match its persisted mission')
            if db.execute('SELECT mission_id FROM watchdog_policy WHERE mission_id=?', (task['mission_id'],)).fetchone() is None:
                db.execute('INSERT INTO watchdog_policy VALUES(?,?,?,?,?)',
                    (task['mission_id'], '{}', '{}', timestamp, timestamp))
            report = self._report(db, task['mission_id'], timestamp)
            failures = []
            for resource, item in report['resources'].items():
                demand = required[resource] + item['reserve']
                consumed_with_reserve = item['accounted'] + demand
                # Calls/tokens can exactly fill their allocation. A wall-time
                # deadline with no time left cannot admit another action.
                exhausted = (consumed_with_reserve >= item['budget'] if resource == 'wall_seconds'
                             else consumed_with_reserve > item['budget']) if item['budget'] is not None else False
                if exhausted:
                    failures.append({'resource': resource, **item, 'required': required[resource],
                        'required_basis': 'estimated_input_plus_output_ceiling' if resource == 'total_tokens'
                            else 'estimated_input_tokens' if resource == 'input_tokens'
                            else 'route_max_tokens' if resource == 'output_tokens'
                            else 'elapsed_wall_time' if resource == 'wall_seconds' else 'one_model_call'})
            if failures:
                pause = {'mission_id': task['mission_id'], 'task_id': task['id'],
                    'timestamp': timestamp, 'resources': failures,
                    'resource': failures[0]['resource'], 'budget': failures[0]['budget'],
                    'consumed': failures[0]['accounted'], 'remaining_known': failures[0]['remaining_known'],
                    'reserve': failures[0]['reserve'], 'reason': 'Configured mission budget would be exceeded before model dispatch',
                    'resume_condition': 'Operator increases the affected explicit mission budget or reserve policy; resume the same mission',
                    'external_subscription_quota': 'UNKNOWN', 'provider_call_started': False}
                db.execute('INSERT INTO watchdog_pauses VALUES(?,?,?,?,?)',
                    (uid('limit_pause'), task['mission_id'], task['id'], timestamp, dump(pause)))
                self.store.event(db, task['mission_id'], 'limit_pause', pause['reason'], task_id=task['id'], data=pause)
            else:
                db.execute('INSERT INTO watchdog_reservations VALUES(?,?,?,?,?,?,?,?,?)',
                    (reservation_id, task['mission_id'], task['id'], timestamp, None, 'RESERVED', dump(required), '{}', '{}'))
                self.store.event(db, task['mission_id'], 'model_budget_reserved',
                    'Atomic pre-call reservation; input token quantity is an estimate', task_id=task['id'], data={
                        'reservation_id': reservation_id, 'required': required,
                        'input_tokens_basis': 'estimate', 'output_tokens_basis': 'route_max_tokens',
                        'external_subscription_quota': 'UNKNOWN'})
        # Raise after committing the durable rejection event and pause evidence.
        if pause:
            raise LimitPause(pause)
        return reservation_id

    def after(self, reservation_id, metrics=None):
        """Finalize once, including failed-output usage. Missing counts stay unknown.

        `metrics` may be a provider metrics dict with `usage`, or usage itself.
        Repeated completion is idempotent: the first finalization is immutable.
        """
        if metrics is not None and not isinstance(metrics, dict):
            raise ValueError('Provider metrics must be a dictionary or None')
        usage = (metrics.get('usage', metrics) if metrics is not None else {})
        if usage is None:
            usage = {}
        if not isinstance(usage, dict):
            raise ValueError('Provider usage must be a dictionary')
        aliases = {'input_tokens': ('input_tokens', 'prompt_tokens'),
                   'output_tokens': ('output_tokens', 'completion_tokens'),
                   'total_tokens': ('total_tokens',)}
        reported, sources = {}, {}
        for resource, names in aliases.items():
            values = [(name, _number(usage[name], name, integer=True))
                      for name in names if name in usage and usage[name] is not None]
            if values:
                if len({value for _, value in values}) != 1:
                    raise ValueError('Conflicting provider usage aliases for ' + resource)
                reported[resource] = values[0][1]
                sources[resource] = 'provider_reported:' + values[0][0]
        if 'total_tokens' not in reported and {'input_tokens', 'output_tokens'} <= set(reported):
            reported['total_tokens'] = reported['input_tokens'] + reported['output_tokens']
            sources['total_tokens'] = 'derived_sum_of_provider_reported_input_and_output'
        if {'input_tokens', 'output_tokens', 'total_tokens'} <= set(reported):
            if reported['total_tokens'] < reported['input_tokens'] + reported['output_tokens']:
                raise ValueError('Provider total tokens cannot be below reported input plus output')
        timestamp = now()
        with self.store.transaction() as db:
            row = db.execute('SELECT * FROM watchdog_reservations WHERE id=?', (reservation_id,)).fetchone()
            if row is None:
                raise KeyError('Unknown reservation: ' + str(reservation_id))
            if row['completed_at'] is None:
                status = 'REPORTED' if len(reported) == 3 else 'USAGE_UNKNOWN'
                db.execute('UPDATE watchdog_reservations SET completed_at=?,status=?,reported=?,report_sources=? WHERE id=?',
                    (timestamp, status, dump(reported), dump(sources), reservation_id))
                self.store.event(db, row['mission_id'], 'model_budget_accounted',
                    'Provider usage recorded; missing token usage retains conservative reservation',
                    task_id=row['task_id'], data={'reservation_id': reservation_id,
                        'reported': reported, 'report_sources': sources, 'status': status,
                        'external_subscription_quota': 'UNKNOWN'})
            return self._report(db, row['mission_id'], timestamp)
