"""Session-driven native specialists with durable server-owned lifecycle gates.

This module never starts a model, reads authentication, or calls a Codex API. The
current Codex session claims work, launches its native host tool, records the real
handle, and reports its final response. Handles are receipts, not liveness proof.
"""
from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import os

from . import development
from .agent_runtime import (CONTRACT, ROLE_CONTRACTS, MalformedModelOutput,
                            _redact, validate_analysis_result, validate_response)
from .agent_tools import ToolBroker
from .context import build_context
from .engine import ExecutionError, GateRejected, git_identity, safe_error
from .security import EXCLUDED_DIRS, SecurityError, inventory
from .store import dump, now, uid
from .watchdog import LimitPause, TOKEN_RESOURCES

UNKNOWN = 'UNKNOWN'
MODE = 'codex_native'
SERVER_OPERATIONS = {'dev_review', 'dev_freeze'}
TERMINAL = {'COMPLETED', 'REJECTED', 'PAUSED_LIMIT'}


def _hash(value):
    return hashlib.sha256(dump(value).encode()).hexdigest()


def _bounded(value, maximum=32768):
    if not isinstance(value, dict):
        raise ValueError('Native metadata must be an object')
    try:
        encoded = json.dumps(value, allow_nan=False)
    except (ValueError, TypeError):
        raise ValueError('Native metadata must be finite JSON') from None
    if len(encoded.encode()) > maximum:
        raise ValueError('Native metadata exceeds its bounded size')
    return _redact(copy.deepcopy(value))


def _usage_metadata(metadata):
    usage = metadata.get('usage')
    if usage is None or usage == UNKNOWN:
        return None
    if not isinstance(usage, dict):
        raise ValueError('Host-reported native usage must be an object or UNKNOWN')
    for key in ('input_tokens', 'prompt_tokens', 'output_tokens', 'completion_tokens', 'total_tokens'):
        if key in usage and usage[key] is not None:
            if type(usage[key]) is not int or usage[key] < 0:
                raise ValueError('Host-reported token quantities must be nonnegative integers')
    for left, right in (('input_tokens', 'prompt_tokens'), ('output_tokens', 'completion_tokens')):
        if usage.get(left) is not None and usage.get(right) is not None and usage[left] != usage[right]:
            raise ValueError('Host-reported token aliases conflict')
    input_tokens = next((usage[key] for key in ('input_tokens', 'prompt_tokens')
                         if usage.get(key) is not None), None)
    output_tokens = next((usage[key] for key in ('output_tokens', 'completion_tokens')
                          if usage.get(key) is not None), None)
    if input_tokens is not None and output_tokens is not None and usage.get('total_tokens') is not None:
        if usage['total_tokens'] < input_tokens + output_tokens:
            raise ValueError('Host-reported token total is below input plus output')
    return {'usage': usage}


class _SessionIdentity:
    """Creation metadata only; never an inference provider or automatic backend."""
    def status(self):
        return {'backend': MODE, 'configured': True, 'available': True,
                'status': 'Session controlled', 'model': UNKNOWN,
                'execution': 'current Codex session must dispatch native tools',
                'automatic_model_execution': False, 'creation_metadata_only': True,
                'observed_native_availability': UNKNOWN}

    cached_status = status


class NativeControl:
    def __init__(self, engine):
        self.engine, self.store = engine, engine.store
        with self.store.transaction() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS native_coordinators(
                mission_id TEXT PRIMARY KEY REFERENCES missions(id),
                metadata TEXT NOT NULL, created_at TEXT NOT NULL)''')
            db.execute('''CREATE TABLE IF NOT EXISTS native_dispatches(
                dispatch_id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id),
                task_id TEXT NOT NULL REFERENCES tasks(id), attempt INTEGER NOT NULL,
                task_key TEXT NOT NULL, role TEXT NOT NULL, stage TEXT NOT NULL,
                status TEXT NOT NULL, native_agent_id TEXT, reservation_id TEXT,
                route TEXT NOT NULL, context TEXT NOT NULL, source_before TEXT NOT NULL,
                metadata TEXT NOT NULL, created_at TEXT NOT NULL, attached_at TEXT,
                completed_at TEXT, completion_hash TEXT, result TEXT,
                UNIQUE(task_id,attempt))''')
            db.execute('''CREATE TABLE IF NOT EXISTS native_tool_receipts(
                id TEXT PRIMARY KEY, dispatch_id TEXT NOT NULL REFERENCES native_dispatches(dispatch_id),
                call_id TEXT NOT NULL, name TEXT NOT NULL, arguments_hash TEXT NOT NULL,
                safe_arguments TEXT NOT NULL, status TEXT NOT NULL, result TEXT, error TEXT,
                created_at TEXT NOT NULL, completed_at TEXT,
                UNIQUE(dispatch_id,call_id))''')
            db.execute('CREATE INDEX IF NOT EXISTS native_mission ON native_dispatches(mission_id)')

    def _mission(self, mission_id):
        mission = self.store.mission(mission_id)
        if mission['mode'] != MODE:
            raise ValueError('Explicit native control requires a codex_native mission')
        return mission

    def _task(self, task_id, mission_id=None):
        for task in self.store.tasks(mission_id):
            if task['id'] == task_id:
                return task
        raise KeyError('Unknown native task: ' + str(task_id))

    def _dispatch(self, dispatch_id):
        rows = self.store.query('SELECT * FROM native_dispatches WHERE dispatch_id=?', (dispatch_id,))
        if not rows:
            raise KeyError('Unknown native dispatch: ' + str(dispatch_id))
        row = rows[0]
        for key in ('route', 'context', 'source_before', 'metadata', 'result'):
            row[key] = json.loads(row[key]) if row[key] is not None else None
        return row

    def _active_dispatch(self, dispatch_id, *, completing=False):
        row = self._dispatch(dispatch_id)
        self._mission(row['mission_id'])
        task = self._task(row['task_id'], row['mission_id'])
        states = {'ATTACHED', 'UNCERTAIN'} | ({'COMPLETING'} if completing else set())
        if (row['status'] not in states or not row['native_agent_id']
                or task['status'] != 'RUNNING' or task['attempt'] != row['attempt']
                or task['superseded']):
            raise ExecutionError('Stale, unattached or completed native dispatch cannot mutate task evidence')
        return row, task

    def _block(self, mission_id, kind, reason, data=None):
        with self.store.transaction() as db:
            db.execute("UPDATE missions SET status='BLOCKED',stop_requested=1,updated_at=? WHERE id=?",
                       (now(), mission_id))
            self.store.event(db, mission_id, kind, reason, data=data)
        self.store.checkpoint(mission_id, reason, **git_identity(self.engine.project_root))

    def _freeze_snapshot(self, mission_id):
        task = next(t for t in self.store.tasks(mission_id) if t['key'] == 'dev_freeze')
        if task['status'] != 'DONE':
            return None
        proof = next((item for item in (task['result'] or {}).get('evidence', [])
                      if item.get('kind') == 'source_freeze'), None)
        path = development.freeze_path(self.engine, mission_id)
        try:
            raw = path.read_bytes()
            snapshot = json.loads(raw)
        except (OSError, ValueError):
            raise SecurityError('Persisted feature freeze is missing or unreadable') from None
        if (not proof or hashlib.sha256(raw).hexdigest() != proof.get('sha256')
                or not isinstance(snapshot, dict)):
            raise SecurityError('Persisted feature freeze evidence changed')
        return snapshot

    def _sources(self):
        """Do not mistake omitted source or symlink directories for unchanged code."""
        listing = inventory(self.engine.project_root, exclude=[str(self.engine.state_dir)])
        if listing['omitted']:
            raise SecurityError('Native source inventory is incomplete; resolve omitted files')
        if any((self.engine.project_root / item['path']).stat().st_nlink != 1 for item in listing['files']):
            raise SecurityError('Native source hardlinks are outside authorized source coverage')
        for directory, dirs, _ in os.walk(self.engine.project_root, followlinks=False):
            keep = []
            for name in dirs:
                path = self.engine.project_root.__class__(directory) / name
                if name in EXCLUDED_DIRS:
                    continue
                if path.is_symlink():
                    raise SecurityError('Native source directory symlink is outside guarded source coverage')
                if path.resolve().is_relative_to(self.engine.state_dir):
                    continue
                keep.append(name)
            dirs[:] = keep
        return {item['path']: item['sha256'] for item in listing['files']}

    def _guard(self, mission_id):
        mission = self._mission(mission_id)
        try:
            self._sources()
        except SecurityError as exc:
            self._block(mission_id, 'native_source_coverage', str(exc))
            raise
        identity = git_identity(self.engine.project_root)
        if any(mission[key] != identity[key] for key in identity):
            self._block(mission_id, 'git_drift', 'Git identity changed; resume requires explicit acceptance',
                        {'saved': {key: mission[key] for key in identity}, 'current': identity})
            raise SecurityError('Git identity changed; explicit resume acceptance required')
        if not self.engine.journal.reconcile_sources(mission):
            self._block(mission_id, 'native_source_blocked', 'External source drift blocks native execution')
            raise SecurityError('External source drift requires explicit operator acceptance')
        try:
            frozen = self._freeze_snapshot(mission_id)
        except SecurityError as exc:
            self._block(mission_id, 'native_freeze_changed', str(exc))
            raise
        if frozen is not None and frozen != self._sources():
            self._block(mission_id, 'native_freeze_changed', 'Accepted frozen source changed')
            raise SecurityError('Accepted frozen source changed')
        return mission

    def create(self, goal, policy=None, coordinator=None, max_repairs=2):
        metadata = _bounded(coordinator or {})
        with self.engine._runner_lock(blocking=True):
            self._sources()
            facade = copy.copy(self.engine)
            facade.agent_provider = _SessionIdentity()
            mission = development.create(facade, goal, policy, max_repairs)
            with self.store.transaction() as db:
                db.execute('UPDATE missions SET mode=? WHERE id=?', (MODE, mission['id']))
                db.execute('INSERT INTO native_coordinators VALUES(?,?,?)',
                           (mission['id'], dump(metadata), now()))
                self.store.event(db, mission['id'], 'native_session_registered',
                    'Current Codex session owns native dispatch; Python owns lifecycle and policy',
                    data={'coordinator': metadata, 'automatic_model_execution': False,
                          'model': metadata.get('model', UNKNOWN),
                          'reasoning_effort': metadata.get('reasoning_effort', UNKNOWN),
                          'usage': UNKNOWN, 'external_subscription_quota': UNKNOWN})
            self.store.checkpoint(mission['id'], 'Native session control registered',
                                  **git_identity(self.engine.project_root))
            return self.store.mission(mission['id'])

    def _context(self, task, mission):
        context = build_context(self.store, task, mission, self.engine.project_root, budget=10000)
        context['operator_scope'] = json.loads(mission['policy'])
        retry = self._review_retry_feedback(task)
        if retry:
            context['review_retry_feedback'] = retry
        feedback = set(task['payload'].get('feedback_task_ids', []))
        feedback_tasks = [old for old in self.store.tasks(mission['id']) if old['id'] in feedback]
        context['repair_feedback_omitted'] = max(0, len(feedback_tasks) - 2)
        context['repair_feedback'] = [{'task_id': old['id'], 'role': old['role'],
            'status': old['status'], 'result': old['result'],
            'evidence_ids': [r['id'] for r in self.store.query('SELECT id FROM evidence WHERE task_id=?', (old['id'],))]}
            for old in feedback_tasks[:2]]
        for item in context['repair_feedback']:
            raw = item['result'] or {}
            tool_failures = [observed for observed in raw.get('data', {}).get('tool_results', [])
                             if observed.get('name') == 'run_tests' and observed.get('result', {}).get('passed') is False]
            outputs = '\n'.join(observed['result'].get('output', '') for observed in tool_failures)
            item['result'] = {'summary': str(raw.get('summary', ''))[:500],
                'findings': str(raw.get('data', {}).get('findings', ''))[:1500],
                'failed_test_output': outputs[-4000:] or raw.get('data', {}).get('mandatory_tests', {}).get('output', '')[-4000:],
                'failed_test_receipts': [{'call_id': observed.get('id'),
                    'independent_tests_sha256': observed['result'].get('independent_tests_sha256')}
                    for observed in tool_failures[:2]],
                'mandatory_tests': {k: v for k, v in raw.get('data', {}).get('mandatory_tests', {}).items()
                                    if k in {'passed', 'tests_run', 'sandbox_available'}}}
        packet = {'task_id': task['id'], 'task_key': task['key'], 'role': task['role'],
                'stage': task['stage'], 'instruction': task['payload']['instruction'],
                'affected_files': task['payload'].get('affected_files', []),
                'repair_round': task['payload'].get('repair_round', 0),
                'context': context, 'role_contract': ROLE_CONTRACTS[task['role']] + '\n' + CONTRACT,
                'allowed_tools': self._broker(task).schemas(task['role'])}
        if len(dump(packet).encode()) > 32000:
            raise ExecutionError('Native dispatch context exceeds the explicit 32000-byte aggregate bound')
        return packet

    def ready(self, mission_id):
        with self.engine._runner_lock(blocking=True):
            mission = self._guard(mission_id)
            if mission['status'] in {'CLOSED', 'BLOCKED', 'PAUSED_LIMIT'} or mission['stop_requested']:
                return []
            tasks = self.engine._dependency_updates(mission_id)
            return [self._context(task, mission) for task in tasks
                    if not task['superseded'] and task['status'] in {'READY', 'REVIEW'}
                    and task['operation'] not in SERVER_OPERATIONS]

    def _route(self, task, mission):
        coordinator = json.loads(self.store.query('SELECT metadata FROM native_coordinators WHERE mission_id=?',
                                                (mission['id'],))[0]['metadata'])
        text = (mission['goal'] + ' ' + ' '.join(task['payload'].get('affected_files', []))).casefold()
        risk = 'high' if any(word in text for word in ('security', 'credential', 'permission', 'authentication', 'database migration')) else 'low'
        complexity = 'complex' if len(mission['goal']) > 800 or risk == 'high' else 'simple'
        repair_round = task['payload'].get('repair_round', 0)
        failures = []
        if repair_round:
            for old in self.store.tasks(mission['id']):
                relevant = (old['id'] in task['payload'].get('feedback_task_ids', []) or (
                    old['role'] in {'QA', 'PRODUCT_ACCEPTANCE'} and old['superseded']
                    and old['payload'].get('repair_round', 0) < repair_round))
                if relevant and old['status'] == 'FAILED' and old['result'] is not None:
                    evidence = self.store.query('SELECT id FROM evidence WHERE task_id=?', (old['id'],))
                    if evidence:
                        failures.append({'task_id': old['id'], 'status': 'FAILED', 'persisted': True,
                                         'repair_round': old['payload'].get('repair_round', 0),
                                         'evidence_ids': [row['id'] for row in evidence]})
            if not failures:
                raise ExecutionError('Native repair requires actual persisted earlier reviewer rejection evidence')
        retry = self._review_retry_feedback(task)
        if retry:
            failures.append({key: retry[key] for key in ('decision_id', 'task_id', 'attempt',
                'dispatch_id', 'failed_call_id', 'failed_receipt_id', 'prior_result_sha256')})
        protected = task['role'] in {'ORCHESTRATOR', 'ARCHITECT', 'PRODUCT_ACCEPTANCE', 'SECURITY'} or task['stage'] == 'FINAL_QA'
        assurance = protected or complexity == 'complex' or bool(repair_round)
        efficient = not assurance and task['role'] in {'RESEARCH', 'CLEANER'}
        desired_model = 'gpt-6-luna' if efficient else 'gpt-6.1-sol'
        desired_effort = 'high' if assurance else 'medium'
        capability = coordinator.get('host_capabilities', {})
        if not isinstance(capability, dict):
            capability = {}
        models = capability.get('models', {})
        supported = models.get(desired_model, {}) if isinstance(models, dict) else {}
        supported = supported if isinstance(supported, dict) else {}
        can_select = (capability.get('model_overrides') is True
                      and capability.get('reasoning_effort_overrides') is True
                      and desired_effort in supported.get('reasoning_efforts', []))
        return {'policy_version': 'native-session-routing-v1', 'backend': MODE,
                'profile': 'assurance' if assurance else 'efficient' if efficient else 'standard',
                'requested_model': desired_model if can_select else UNKNOWN,
                'requested_reasoning_effort': desired_effort if can_select else UNKNOWN,
                'model': desired_model if can_select else UNKNOWN,
                'reasoning_effort': desired_effort if can_select else UNKNOWN,
                'max_tokens': 4500 if assurance else 4096 if task['role'] == 'CODE' else 2048,
                'max_tokens_basis': 'conservative accounting estimate; native output bound is UNKNOWN',
                'reason': 'Persisted final-review rejection requires fresh assurance review' if retry else 'Protected role/stage, risk or persisted repair' if assurance else 'Simple local research/cleanup' if efficient else 'Ordinary scoped implementation/review',
                'inputs': {'role': task['role'], 'stage': task['stage'], 'risk': risk,
                           'complexity': complexity, 'repair_round': repair_round,
                           'failure_evidence': failures, 'requested_capability': 'native_session_tools',
                           'host_capabilities': capability,
                           'observed_native_availability': UNKNOWN},
                'fallback': {'allowed': False, 'selected': False,
                             'reason': 'No external provider or substitute native worker is authorized'},
                'limitations': [] if can_select else ['Host model/effort override capabilities unavailable; inherit current host defaults without claiming a selection'],
                'external_subscription_quota': UNKNOWN, 'native_token_upper_bound': UNKNOWN}

    def _review_retry_feedback(self, task):
        decision_id = task['payload'].get('review_retry_decision_id')
        if not decision_id:
            return None
        rows = self.store.query("SELECT data FROM decisions WHERE id=? AND mission_id=? AND kind='native_review_retry'",
                                (decision_id, task['mission_id']))
        if not rows:
            raise ExecutionError('Persisted final-review retry decision is missing')
        saved = json.loads(rows[0]['data'])
        return dict({key: saved[key] for key in ('reason', 'task_id', 'attempt', 'dispatch_id',
                    'failed_call_id', 'failed_receipt_id', 'prior_result_sha256',
                    'independent_tests_sha256', 'failed_test_output')},
                    decision_id=decision_id, reason_is_proof=False,
                    instruction='Review the prior failure and independently correct the review harness if justified. '
                                'Never rewrite old evidence or change frozen source. All new tests must pass.')

    def retry_review(self, mission_id, task_id, reason, failed_call_id):
        """Trusted local decision to recheck a rejected final review, never repair code."""
        if (not isinstance(reason, str) or not reason.strip() or len(reason.encode()) > 2000
                or any(ord(char) < 32 and char not in '\n\t' for char in reason)
                or _redact(reason) != reason):
            raise ValueError('Review retry requires a bounded nonsecret local reason')
        if (not isinstance(failed_call_id, str) or not 1 <= len(failed_call_id) <= 100
                or any(ord(char) < 32 for char in failed_call_id)
                or failed_call_id.startswith('server:')):
            raise ValueError('Review retry requires the failed independent test call id')
        with self.engine._runner_lock(blocking=True):
            mission = self._guard(mission_id)
            task = self._task(task_id, mission_id)
            if (task['key'] != 'dev_final_qa' or task['stage'] != 'FINAL_QA'
                    or task['role'] != 'QA' or task['operation'] != 'agent_development'
                    or task['status'] != 'FAILED' or task['superseded']):
                raise ExecutionError('Only a terminal failed native dev_final_qa review may be retried')
            if (mission['status'] in {'CLOSED', 'BLOCKED', 'PAUSED_LIMIT'} or mission['stop_requested']
                    or not 0 < task['attempt'] < task['max_attempts']):
                raise ExecutionError('Final-review retry is stopped or has exhausted its attempt bound')
            active = self.store.query("SELECT dispatch_id FROM native_dispatches WHERE mission_id=? AND status IN ('PREPARING','CLAIMED','ATTACHED','COMPLETING','UNCERTAIN')", (mission_id,))
            if active:
                raise ExecutionError('Final-review retry requires no active native dispatch')
            records = self.store.query('SELECT dispatch_id FROM native_dispatches WHERE task_id=? AND attempt=?', (task_id, task['attempt']))
            row = self._dispatch(records[0]['dispatch_id']) if len(records) == 1 else None
            attempts = self.store.query('SELECT * FROM attempts WHERE task_id=? AND number=?', (task_id, task['attempt']))
            if (not row or row['status'] != 'REJECTED' or not row['native_agent_id']
                    or not row['reservation_id'] or not row['completion_hash']
                    or not row['result'] or row['result'] != task['result']
                    or len(attempts) != 1 or attempts[0]['status'] != 'FAILED'
                    or json.loads(attempts[0]['result'] or 'null') != row['result']):
                raise ExecutionError('Final-review retry requires the actual rejected current attempt')
            frozen = self._freeze_snapshot(mission_id)
            data = row['result'].get('data', {})
            receipts = self.store.query("SELECT * FROM native_tool_receipts WHERE dispatch_id=? AND name='run_tests' AND status='COMPLETED'", (row['dispatch_id'],))
            failed = next((r for r in receipts if r['call_id'] == failed_call_id), None)
            mandatory = next((r for r in receipts if r['call_id'] == 'server:mandatory-tests'), None)
            failure = json.loads(failed['result'] or 'null') if failed else None
            tests = json.loads(mandatory['result'] or 'null') if mandatory else None
            if (not isinstance(failure, dict) or failure.get('passed') is not False
                    or not failure.get('independent_tests_sha256')
                    or (failure.get('independent_review') or {}).get('passed') is not False
                    or failure.get('source_hashes') != frozen
                    or not isinstance(tests, dict) or tests.get('passed') is not True
                    or tests.get('source_hashes') != frozen or data.get('mandatory_tests') != tests):
                raise ExecutionError('Final-review retry requires a failed independent receipt and passed mandatory tests')
            current_round = mission['repair_round']
            required = {'dev_plan', 'dev_architecture', 'dev_research', 'dev_freeze', 'dev_cleaner', 'dev_security'} | {
                f'{prefix}_r{current_round}' for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review')}
            upstream = [t for t in self.store.tasks(mission_id) if not t['superseded'] and t['id'] != task_id]
            if (frozen is None or row['source_before'] != frozen or frozen != self._sources()
                    or data.get('passed') is not False or data.get('freeze_unchanged') is not True
                    or data.get('lifecycle_verified') is not True or not mission['clean']
                    or not required <= {t['key'] for t in upstream if t['status'] == 'DONE'}
                    or any(t['status'] != 'DONE' for t in upstream)):
                raise ExecutionError('Final-review retry requires unchanged frozen source and passed upstream lifecycle')
            decision_id = uid('decision')
            saved = {'reason': reason.strip(), 'reason_is_proof': False, 'task_id': task_id,
                'attempt': task['attempt'], 'next_attempt': task['attempt'] + 1,
                'dispatch_id': row['dispatch_id'], 'failed_call_id': failed_call_id,
                'failed_receipt_id': failed['id'], 'failed_receipt_sha256': _hash(failed),
                'prior_result_sha256': _hash(row['result']),
                'prior_attempt_sha256': _hash(attempts[0]), 'source_hashes': frozen,
                'source_hashes_sha256': _hash(frozen),
                'independent_tests_sha256': failure['independent_tests_sha256'],
                'failed_test_output': str(failure.get('output', ''))[-4000:]}
            payload = dict(task['payload'], review_retry_decision_id=decision_id)
            with self.store.transaction() as db:
                db.execute('INSERT INTO decisions VALUES(?,?,?,?,?,?)', (decision_id, mission_id, now(),
                    'native_review_retry', 'Trusted local decision authorizes one fresh final review; prior failure remains failed', dump(saved)))
                db.execute("UPDATE tasks SET status='READY',payload=?,updated_at=? WHERE id=?", (dump(payload), now(), task_id))
                db.execute("UPDATE missions SET status='READY',updated_at=? WHERE id=?", (now(), mission_id))
                self.store.event(db, mission_id, 'native_review_retry_authorized',
                    'Fresh bounded review authorized; fresh claim and budget grant required before host launch',
                    task_id=task_id, data=dict(saved, decision_id=decision_id))
            self.store.checkpoint(mission_id, 'Explicit bounded final-review retry authorized', **git_identity(self.engine.project_root))
            return self._task(task_id, mission_id)

    def claim(self, mission_id, task_id):
        with self.engine._runner_lock(blocking=True):
            mission = self._guard(mission_id)
            if mission['status'] in {'CLOSED', 'BLOCKED', 'PAUSED_LIMIT'} or mission['stop_requested']:
                raise ExecutionError('Native mission must be explicitly resumed before another claim')
            tasks = self.engine._dependency_updates(mission_id)
            task = next((row for row in tasks if row['id'] == task_id), None)
            if task is None:
                raise KeyError('Task does not belong to this mission')
            if task['superseded'] or task['status'] not in {'READY', 'REVIEW'} or task['operation'] in SERVER_OPERATIONS:
                raise ExecutionError('Task is not eligible for native dispatch')
            active = self.store.query("SELECT dispatch_id FROM native_dispatches WHERE mission_id=? AND status IN ('PREPARING','CLAIMED','ATTACHED','COMPLETING','UNCERTAIN')", (mission_id,))
            if len(active) >= self.engine.max_workers:
                raise ExecutionError('Native mission concurrency limit reached')
            route, context = self._route(task, mission), self._context(task, mission)
            task = self.engine._start(task)
            dispatch_id = uid('native_dispatch')
            with self.store.transaction() as db:
                # PAUSED_LIMIT retries reuse the original Engine attempt identity.
                old = db.execute('SELECT dispatch_id,status FROM native_dispatches WHERE task_id=? AND attempt=?', (task_id, task['attempt'])).fetchone()
                if old:
                    if old['status'] != 'PAUSED_LIMIT':
                        raise ExecutionError('Native attempt already has a dispatch receipt')
                    dispatch_id = old['dispatch_id']
                    db.execute("UPDATE native_dispatches SET status='PREPARING',completed_at=NULL,route=?,context=?,source_before=? WHERE dispatch_id=?",
                               (dump(route), dump(context), dump(self._sources()), dispatch_id))
                else:
                    db.execute('''INSERT INTO native_dispatches(dispatch_id,mission_id,task_id,attempt,task_key,role,stage,status,route,context,source_before,metadata,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                    (dispatch_id, mission_id, task_id, task['attempt'], task['key'], task['role'], task['stage'],
                     'PREPARING', dump(route), dump(context), dump(self._sources()), '{}', now()))
            try:
                report = self.engine.watchdog.report(mission_id)
                token_budgets = [key for key in TOKEN_RESOURCES if key in report['budgets']]
                if token_budgets:
                    data = {'mission_id': mission_id, 'task_id': task_id, 'timestamp': now(),
                        'resource': token_budgets[0], 'resources': token_budgets,
                        'reason': 'Native token usage and enforceable upper bounds are UNKNOWN; configured token budget cannot authorize dispatch',
                        'provider_call_started': False, 'external_subscription_quota': UNKNOWN,
                        'resume_condition': 'Operator explicitly changes unsupported token budget policy; resume the same mission'}
                    with self.store.transaction() as db:
                        self.store.event(db, mission_id, 'native_token_limit_unknown', data['reason'], task_id=task_id, data=data)
                    raise LimitPause(data)
                reservation = self.engine.watchdog.before(task, route,
                    estimated_input_tokens=max(1, (len(dump(context)) + 3) // 4))
            except LimitPause as exc:
                future = concurrent.futures.Future()
                future.set_exception(exc)
                self.engine._finish(task, future)
                with self.store.transaction() as db:
                    db.execute("UPDATE native_dispatches SET status='PAUSED_LIMIT',completed_at=? WHERE dispatch_id=?", (now(), dispatch_id))
                raise
            with self.store.transaction() as db:
                db.execute("UPDATE native_dispatches SET status='CLAIMED',reservation_id=? WHERE dispatch_id=?", (reservation, dispatch_id))
                self.store.event(db, mission_id, 'native_claimed', 'Budget reserved before native host dispatch',
                    task_id=task_id, target=task['role'], data={'dispatch_id': dispatch_id, 'route': route,
                    'reservation_id': reservation, 'native_agent_id': UNKNOWN, 'host_liveness': UNKNOWN})
            self.store.checkpoint(mission_id, 'Native dispatch claimed before host launch', **git_identity(self.engine.project_root))
            return self._dispatch(dispatch_id)

    def attach(self, dispatch_id, native_agent_id, metadata=None):
        if (not isinstance(native_agent_id, str) or not 1 <= len(native_agent_id) <= 256
                or any(ord(char) < 32 for char in native_agent_id)
                or _redact(native_agent_id) != native_agent_id or native_agent_id == UNKNOWN):
            raise ValueError('A real bounded native host handle is required')
        metadata = _bounded(metadata or {})
        _usage_metadata(metadata)
        with self.engine._runner_lock(blocking=True):
            row = self._dispatch(dispatch_id)
            task = self._task(row['task_id'], row['mission_id'])
            if (row['status'] not in {'CLAIMED', 'ATTACHED', 'UNCERTAIN'} or task['status'] != 'RUNNING'
                    or task['attempt'] != row['attempt'] or task['superseded'] or not row['reservation_id']):
                raise ExecutionError('Native dispatch is not attachable')
            if row['native_agent_id']:
                if row['native_agent_id'] != native_agent_id:
                    raise ExecutionError('Native host identity is immutable; cannot substitute another worker')
                return row
            duplicate = self.store.query('SELECT dispatch_id FROM native_dispatches WHERE native_agent_id=?', (native_agent_id,))
            if duplicate:
                raise ExecutionError('Native host handle already belongs to another dispatch')
            for key in ('requested_model', 'requested_reasoning_effort'):
                if row['route'][key] != UNKNOWN and metadata.get(key) != row['route'][key]:
                    raise ValueError('Actual host launch request must match persisted ' + key)
            with self.store.transaction() as db:
                db.execute("UPDATE native_dispatches SET native_agent_id=?,metadata=?,status='ATTACHED',attached_at=? WHERE dispatch_id=?",
                           (native_agent_id, dump(metadata), now(), dispatch_id))
                self.store.event(db, row['mission_id'], 'native_attached', 'Actual native host handle recorded; liveness remains UNKNOWN',
                    task_id=row['task_id'], target=row['role'], data={'dispatch_id': dispatch_id,
                    'native_agent_id': native_agent_id, 'metadata': metadata, 'host_liveness': UNKNOWN})
            return self._dispatch(dispatch_id)

    def _broker(self, task, dispatch_id=None):
        mission = self._mission(task['mission_id'])
        policy = json.loads(mission['policy'])
        policy['feature_frozen'] = self._freeze_snapshot(mission['id']) is not None
        policy['owned_temporary'] = {}  # Worker metadata never establishes ownership.
        if task['role'] == 'CODE':
            policy['writable_paths'] = task['payload'].get('affected_files', [])
        def event(kind, data):
            with self.store.transaction() as db:
                self.store.event(db, mission['id'], kind, data.get('tool', kind),
                    task_id=task['id'], source=task['role'], target='Tool',
                    data=_redact(dict(data, dispatch_id=dispatch_id)))
        return ToolBroker(self.engine.project_root, self.engine.artifacts_root / mission['id'], policy, event_callback=event)

    def tool(self, dispatch_id, name, arguments, call_id=None):
        with self.engine._runner_lock(blocking=True):
            return self._tool(dispatch_id, name, arguments, call_id)

    def _tool(self, dispatch_id, name, arguments, call_id=None, *, server=False):
        row, task = self._active_dispatch(dispatch_id, completing=server)
        self._guard(row['mission_id'])
        if not isinstance(name, str) or not isinstance(arguments, dict):
            raise ValueError('Native tool requires a name and argument object')
        if name == 'write_file' and _redact(arguments) != arguments:
            raise SecurityError('Credential-shaped write cannot be persisted or transformed')
        if len(dump(arguments).encode()) > 300 * 1024:
            raise ValueError('Native tool arguments exceed bounded size')
        call_id = call_id or uid('call')
        if (not isinstance(call_id, str) or not 1 <= len(call_id) <= 100
                or any(ord(char) < 32 for char in call_id) or (call_id.startswith('server:') and not server)):
            raise ValueError('Invalid or reserved native tool call id')
        fingerprint = _hash({'name': name, 'arguments': arguments})
        records = self.store.query('SELECT * FROM native_tool_receipts WHERE dispatch_id=? AND call_id=?', (dispatch_id, call_id))
        broker = self._broker(task, dispatch_id)
        if records:
            receipt = records[0]
            if receipt['arguments_hash'] != fingerprint or receipt['name'] != name:
                raise SecurityError('Native tool call id reused with different arguments')
            if receipt['status'] == 'COMPLETED':
                return json.loads(receipt['result'])
            if receipt['status'] in {'DENIED', 'FAILED'}:
                raise SecurityError('Previous native tool attempt failed: ' + (receipt['error'] or UNKNOWN))
            if name == 'delete_owned_temporary':
                raise SecurityError('Interrupted deletion requires operator reconciliation')
        else:
            count = self.store.query('SELECT count(*) AS n FROM native_tool_receipts WHERE dispatch_id=?', (dispatch_id,))[0]['n']
            if count >= 64:
                raise ExecutionError('Native dispatch exhausted bounded tool-call allowance')
            receipt = {'id': uid('native_tool')}
            with self.store.transaction() as db:
                db.execute('''INSERT INTO native_tool_receipts(id,dispatch_id,call_id,name,arguments_hash,safe_arguments,status,created_at)
                    VALUES(?,?,?,?,?,?,?,?)''', (receipt['id'], dispatch_id, call_id, name, fingerprint,
                    dump(broker._safe_arguments(arguments)), 'PENDING', now()))
        call = {'id': call_id, 'name': name, 'arguments': arguments}
        old_state = self.engine.journal.load(task['id']) or {}
        if name == 'write_file':
            self.engine.journal.save(task, {'native_dispatch_id': dispatch_id, 'pending_tool': call})
        before = self._sources()
        try:
            result = self.engine.journal.reconcile_tool(task, call, broker) if records else None
            if result is None:
                result = broker.call(task['role'], name, arguments)
            result = _redact(result)
            if name in {'write_file', 'delete_owned_temporary'}:
                expected = dict(before)
                if name == 'write_file':
                    expected[arguments['path']] = result['sha256']
                else:
                    expected.pop(arguments['path'], None)
                if expected != self._sources():
                    self._block(task['mission_id'], 'native_write_drift', 'Source changed outside the authorized broker write')
                    raise SecurityError('Unrelated source drift during broker write; guard was not advanced')
                self.engine.journal.capture_sources(task['mission_id'], expected)
            with self.store.transaction() as db:
                db.execute("UPDATE native_tool_receipts SET status='COMPLETED',result=?,completed_at=? WHERE id=?",
                           (dump(result), now(), receipt['id']))
            if name == 'write_file':
                self.engine.journal.save(task, {'native_dispatch_id': dispatch_id, 'pending_tool': None})
            return result
        except Exception as exc:
            with self.store.transaction() as db:
                db.execute('UPDATE native_tool_receipts SET status=?,error=?,completed_at=? WHERE id=?',
                           ('DENIED' if isinstance(exc, SecurityError) else 'FAILED', safe_error(exc), now(), receipt['id']))
            if name == 'write_file' and self._sources() == before:
                self.engine.journal.save(task, old_state)
            raise

    def _observations(self, dispatch_id):
        return [{'id': receipt['call_id'], 'name': receipt['name'], 'result': json.loads(receipt['result'])}
                for receipt in self.store.query("SELECT * FROM native_tool_receipts WHERE dispatch_id=? AND status='COMPLETED' ORDER BY rowid", (dispatch_id,))]

    def complete(self, dispatch_id, result, metadata=None):
        response = validate_response(_redact(copy.deepcopy(result)))
        if response['tool_calls'] or response['result']['status'] == 'continue':
            raise MalformedModelOutput('Native completion requires a final result with no proposed tools')
        metadata = _bounded(metadata or {})
        _usage_metadata(metadata)
        fingerprint = _hash({'result': response, 'metadata': metadata})
        with self.engine._runner_lock(blocking=True):
            row = self._dispatch(dispatch_id)
            task = self._task(row['task_id'], row['mission_id'])
            if row['completion_hash']:
                if row['completion_hash'] != fingerprint:
                    raise ExecutionError('Native completion receipt is immutable; conflicting duplicate rejected')
                if row['status'] in TERMINAL and row['result'] is not None:
                    return row['result']
                if task['attempt'] == row['attempt'] and task['status'] in {'DONE', 'FAILED'} and task['result'] is not None:
                    if row['status'] not in TERMINAL:
                        self._finalize_receipt(row, task['result'], task['status'])
                    return task['result']
            row, task = self._active_dispatch(dispatch_id, completing=True)
            mission = self._guard(row['mission_id'])
            if task['key'] == 'dev_plan' and response['result']['status'] in {'completed', 'passed'} and not response['blockers']:
                development.validate_plan(response['result'].get('plan'), self.engine.project_root)
                development.validate_plan_scope(response['result'].get('plan'), json.loads(mission['policy']))
            elif task['role'] in {'ARCHITECT', 'RESEARCH'}:
                validate_analysis_result(response['result'])
            with self.store.transaction() as db:
                db.execute("UPDATE native_dispatches SET status='COMPLETING',completion_hash=? WHERE dispatch_id=?", (fingerprint, dispatch_id))
            observations = self._observations(dispatch_id)
            status = response['result']['status']
            data = dict(response['result'], passed=status in {'passed', 'completed'} and not response['blockers'],
                        backend=MODE, model=row['metadata'].get('effective_model') or UNKNOWN,
                        reasoning_effort=row['metadata'].get('effective_reasoning_effort') or UNKNOWN,
                        native_agent_id=row['native_agent_id'], dispatch_id=dispatch_id,
                        structured_response=response, tool_results=observations,
                        usage=metadata.get('usage', row['metadata'].get('usage', UNKNOWN)))
            final = {'summary': response['reasoning_summary'] or task['role'] + ': ' + status,
                     'data': data, 'evidence': list(response['evidence']),
                     'tools': [item['name'] for item in observations]}
            final['evidence'].append({'kind': 'native_host_receipt', 'dispatch_id': dispatch_id,
                'native_agent_id': row['native_agent_id'], 'host_liveness': UNKNOWN,
                'metadata': row['metadata'], 'completion_metadata': metadata,
                'provenance': 'session_reported_native_handle; not independent acceptance'})
            try:
                inspected = any(item['name'] in {'read_file', 'git_diff'} for item in observations)
                if task['role'] in {'ARCHITECT', 'RESEARCH', 'QA', 'PRODUCT_ACCEPTANCE', 'SECURITY'}:
                    data['source_inspected'] = inspected
                    data['passed'] = data['passed'] and inspected
                if any(item['name'] in {'run_tests', 'security_scan'} and item['result'].get('passed') is False for item in observations):
                    data['passed'] = False
                if task['role'] in {'QA', 'PRODUCT_ACCEPTANCE'}:
                    tests = self._tool(dispatch_id, 'run_tests', {}, 'server:mandatory-tests', server=True)
                    current = self._sources()
                    independent = [item['result'] for item in observations if item['name'] == 'run_tests'
                        and item['result'].get('independent_tests_sha256')
                        and item['result'].get('source_hashes') == current
                        and item['result'].get('passed') is True
                        and (item['result'].get('independent_review') or {}).get('passed') is True
                        and (item['result'].get('independent_review') or {}).get('tests_run', 0) > 0]
                    data['independent_review_evidence'] = independent
                    data['mandatory_tests'] = tests
                    data['passed'] = data['passed'] and bool(independent) and tests.get('passed') is True
                    final['evidence'].append({'kind': 'mandatory_test_result', 'result': tests})
                if task['role'] == 'SECURITY':
                    scan = self._tool(dispatch_id, 'security_scan', {}, 'server:mandatory-security', server=True)
                    data['mandatory_security'] = scan
                    data['passed'] = data['passed'] and scan.get('passed') is True
                    final['evidence'].append({'kind': 'mandatory_security_scan', 'result': scan})
                if task['role'] == 'CLEANER':
                    cleanup = self._tool(dispatch_id, 'cleanup_candidates', {}, 'server:mandatory-cleanup', server=True)
                    data['clean'] = data['passed'] and not cleanup.get('review', cleanup.get('candidates', []))
                    data['passed'] = data['passed'] and data['clean'] and cleanup.get('feature_frozen') is True
                    final['evidence'].append({'kind': 'mandatory_cleanup', 'result': cleanup})
                if task['role'] == 'CODE':
                    diff = self._tool(dispatch_id, 'git_diff', {}, 'server:code-diff', server=True)
                    current = self._sources()
                    changed = {path for path in set(row['source_before']) | set(current)
                               if row['source_before'].get(path) != current.get(path)}
                    writes = [item['result'] for item in observations if item['name'] == 'write_file'
                              and item['result'].get('before_sha256') != item['result'].get('sha256')]
                    final_writes = {item['path']: item['sha256'] for item in writes}
                    scope = task['payload'].get('affected_files', [])
                    scoped = bool(changed) and all(any(path.startswith(prefix) if prefix.endswith('/') else path == prefix
                                                       for prefix in scope) for path in changed)
                    receipt_matches = changed <= set(final_writes) and all(current.get(path) == final_writes[path] for path in changed)
                    data['git_diff'], data['changed_by_this_attempt'] = diff, sorted(changed)
                    data['passed'] = data['passed'] and bool(diff.get('diff')) and scoped and receipt_matches and bool(writes)
                    final['evidence'].append({'kind': 'code_diff', 'result': diff, 'scoped_change': scoped,
                                              'broker_receipts_match': receipt_matches})
                frozen = self._freeze_snapshot(mission['id'])
                if frozen is not None:
                    data['freeze_unchanged'] = frozen == self._sources()
                    data['passed'] = data['passed'] and data['freeze_unchanged']
                if task['stage'] == 'FINAL_QA':
                    current_round = self.store.mission(mission['id'])['repair_round']
                    required = {'dev_plan', 'dev_architecture', 'dev_research', 'dev_freeze', 'dev_cleaner', 'dev_security'} | {
                        f'{prefix}_r{current_round}' for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review')}
                    done = {t['key'] for t in self.store.tasks(mission['id']) if t['status'] == 'DONE' and not t['superseded']}
                    data['lifecycle_verified'] = required <= done and bool(self.store.mission(mission['id'])['clean']) and frozen is not None
                    data['passed'] = data['passed'] and data['lifecycle_verified']
                data['tool_audit'] = self.store.query('SELECT call_id,name,status,safe_arguments FROM native_tool_receipts WHERE dispatch_id=?', (dispatch_id,))
                future = concurrent.futures.Future()
                if data['passed']:
                    future.set_result(final)
                else:
                    future.set_exception(GateRejected(final))
                self.engine._finish(task, future)
            except Exception as exc:
                if self._task(task['id'], mission['id'])['status'] == 'RUNNING':
                    data['passed'], data['gate_error'] = False, safe_error(exc)
                    final['evidence'].append({'kind': 'native_gate_failure', 'error': safe_error(exc)})
                    future = concurrent.futures.Future()
                    future.set_exception(GateRejected(final))
                    self.engine._finish(task, future)
                else:
                    raise
            completed = self._task(task['id'], mission['id'])
            self._finalize_receipt(self._dispatch(dispatch_id), completed['result'], completed['status'], metadata)
            return completed['result']

    def _finalize_receipt(self, row, result, task_status, metadata=None):
        metrics = _usage_metadata(metadata or {})
        if metrics is None and result:
            metrics = _usage_metadata({'usage': result.get('data', {}).get('usage')})
        if row['reservation_id']:
            self.engine.watchdog.after(row['reservation_id'], metrics)
        with self.store.transaction() as db:
            db.execute('UPDATE native_dispatches SET status=?,result=?,completed_at=COALESCE(completed_at,?) WHERE dispatch_id=?',
                       ('COMPLETED' if task_status == 'DONE' else 'REJECTED', dump(result), now(), row['dispatch_id']))
            task = self._task(row['task_id'], row['mission_id'])
            retry = self._review_retry_feedback(task)
            if task_status == 'DONE' and retry and row['attempt'] > retry['attempt']:
                db.execute("UPDATE problems SET status='RESOLVED' WHERE mission_id=? AND task_id=? AND status='OPEN'",
                           (row['mission_id'], row['task_id']))
                self.store.event(db, row['mission_id'], 'native_review_retry_passed',
                    'Fresh final-review attempt passed; prior failed attempts and receipts retained',
                    task_id=row['task_id'], data={'decision_id': retry['decision_id'],
                        'prior_attempt': retry['attempt'], 'successful_attempt': row['attempt']})
            self.store.event(db, row['mission_id'], 'native_result_recorded', 'Native result recorded with server-owned gate evidence',
                task_id=row['task_id'], source=row['role'], data={'dispatch_id': row['dispatch_id'],
                'native_agent_id': row['native_agent_id'], 'task_status': task_status,
                'token_usage': metrics['usage'] if metrics else UNKNOWN})

    def advance(self, mission_id):
        with self.engine._runner_lock(blocking=True):
            mission = self._guard(mission_id)
            if mission['status'] == 'CLOSED':
                return mission
            development.recover_repairs(self.engine, mission_id)
            for _ in range(len(self.store.tasks(mission_id)) + 1):
                tasks = self.engine._dependency_updates(mission_id)
                eligible = [task for task in tasks if not task['superseded'] and task['status'] in {'READY', 'REVIEW'}
                            and task['operation'] in SERVER_OPERATIONS]
                if not eligible or mission['stop_requested']:
                    break
                for task in eligible:
                    task = self.engine._start(task)
                    future = concurrent.futures.Future()
                    try:
                        result = development.execute(self.engine, task, self.store.mission(mission_id), {})
                        if result.get('data', {}).get('passed') is False:
                            raise GateRejected(result)
                        future.set_result(result)
                    except Exception as exc:
                        future.set_exception(exc)
                    self.engine._finish(task, future)
            for _ in range(len(self.store.tasks(mission_id)) + 1):
                before = [(task['id'], task['status']) for task in self.store.tasks(mission_id)]
                after = [(task['id'], task['status']) for task in self.engine._dependency_updates(mission_id)]
                if before == after:
                    break
            tasks = [task for task in self.store.tasks(mission_id) if not task['superseded']]
            mission = self.store.mission(mission_id)
            required = {'dev_plan', 'dev_architecture', 'dev_research', 'dev_freeze', 'dev_cleaner', 'dev_security', 'dev_final_qa'} | {
                f'{prefix}_r{mission["repair_round"]}' for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review')}
            done = {task['key'] for task in tasks if task['status'] == 'DONE'}
            all_done = bool(tasks) and all(task['status'] == 'DONE' for task in tasks)
            status = 'CLOSED' if all_done and required <= done and mission['clean'] else (
                'PAUSED_LIMIT' if any(task['status'] == 'PAUSED_LIMIT' for task in tasks) else
                'RUNNING' if any(task['status'] == 'RUNNING' for task in tasks) else
                'FAILED' if any(task['status'] == 'FAILED' for task in tasks) else
                'BLOCKED' if any(task['status'] == 'BLOCKED' for task in tasks) or all_done else
                'PAUSED' if mission['stop_requested'] else 'READY')
            with self.store.transaction() as db:
                db.execute("UPDATE missions SET status=?,stage=CASE WHEN ?='CLOSED' THEN 'CLOSED' ELSE stage END,updated_at=? WHERE id=?",
                           (status, status, now(), mission_id))
                self.store.event(db, mission_id, 'native_advanced', 'Deterministic native lifecycle advanced',
                                 data={'status': status, 'tasks_done': len(done), 'tasks_total': len(tasks), 'clean': bool(mission['clean'])})
            self.store.checkpoint(mission_id, 'Native lifecycle advanced: ' + status, **git_identity(self.engine.project_root))
            return self.store.mission(mission_id)

    def resume(self, mission_id, accept_git_change=False):
        if not isinstance(accept_git_change, bool):
            raise ValueError('accept_git_change must be boolean')
        with self.engine._runner_lock(blocking=True):
            mission = self._mission(mission_id)
            if mission['status'] == 'CLOSED':
                return mission
            # Reconcile persisted receipts before source/Git guards can return.
            # No host is relaunched and no source action is authorized here.
            uncertain, blocked_claims = [], []
            for task in self.store.tasks(mission_id):
                rows = self.store.query('SELECT dispatch_id FROM native_dispatches WHERE task_id=? AND attempt=?', (task['id'], task['attempt']))
                if task['status'] == 'PAUSED_LIMIT' and rows:
                    row = self._dispatch(rows[0]['dispatch_id'])
                    if not row['reservation_id'] and not row['native_agent_id']:
                        with self.store.transaction() as db:
                            db.execute("UPDATE native_dispatches SET status='PAUSED_LIMIT' WHERE dispatch_id=?", (row['dispatch_id'],))
                if task['status'] in {'DONE', 'FAILED'} and task['result'] is not None and rows:
                    row = self._dispatch(rows[0]['dispatch_id'])
                    if row['status'] not in TERMINAL:
                        self._finalize_receipt(row, task['result'], task['status'])
                elif task['status'] == 'RUNNING':
                    if task['operation'] in SERVER_OPERATIONS:
                        retry = task['attempt'] < task['max_attempts']
                        status = ('REVIEW' if task['operation'] == 'dev_review' else 'READY') if retry else 'FAILED'
                        with self.store.transaction() as db:
                            db.execute("UPDATE attempts SET status='INTERRUPTED',ended_at=?,error=? WHERE task_id=? AND number=?",
                                (now(), 'Interrupted deterministic server gate; no native host was dispatched', task['id'], task['attempt']))
                            db.execute('UPDATE tasks SET status=?,error=?,updated_at=? WHERE id=?',
                                (status, 'Interrupted deterministic server gate recovered', now(), task['id']))
                            self.store.event(db, mission_id, 'native_server_gate_recovered', 'Interrupted deterministic gate recovered without native relaunch',
                                             task_id=task['id'], data={'status': status})
                        continue
                    if rows:
                        row = self._dispatch(rows[0]['dispatch_id'])
                        if not row['reservation_id']:
                            reserved = self.store.query('SELECT id FROM watchdog_reservations WHERE task_id=? AND created_at>=? ORDER BY created_at',
                                                        (task['id'], row['created_at']))
                            if len(reserved) == 1:
                                with self.store.transaction() as db:
                                    db.execute('UPDATE native_dispatches SET reservation_id=? WHERE dispatch_id=?', (reserved[0]['id'], row['dispatch_id']))
                                    self.store.event(db, mission_id, 'native_reservation_reconciled', 'Existing pre-dispatch budget reservation linked after interrupted receipt write',
                                        task_id=task['id'], data={'dispatch_id': row['dispatch_id'], 'reservation_id': reserved[0]['id'],
                                                                 'host_liveness': UNKNOWN})
                                row['reservation_id'] = reserved[0]['id']
                        if not row['reservation_id']:
                            blocked_claims.append(task['id'])
                    else:
                        blocked_claims.append(task['id'])
                    uncertain.append(task['id'])
                    if rows:
                        with self.store.transaction() as db:
                            changed = db.execute("UPDATE native_dispatches SET status='UNCERTAIN' WHERE dispatch_id=? AND status!='UNCERTAIN'", (rows[0]['dispatch_id'],)).rowcount
                            if changed:
                                self.store.event(db, mission_id, 'native_dispatch_uncertain',
                                    'Coordinator resumed; original native worker outcome requires reconciliation',
                                    task_id=task['id'], data={'dispatch_id': row['dispatch_id'],
                                        'native_agent_id': row['native_agent_id'], 'host_liveness': UNKNOWN})
            identity = git_identity(self.engine.project_root)
            try:
                self._sources()
            except SecurityError as exc:
                self._block(mission_id, 'native_source_coverage', str(exc))
                return self.store.mission(mission_id)
            drift = any(mission[key] != identity[key] for key in identity)
            if drift and not accept_git_change:
                self._block(mission_id, 'git_drift', 'Git identity changed; explicit acceptance required', {'current': identity})
                return self.store.mission(mission_id)
            if not self.engine.journal.reconcile_sources(mission, accept=accept_git_change):
                self._block(mission_id, 'native_source_blocked', 'External source drift blocks native resume')
                return self.store.mission(mission_id)
            if drift or accept_git_change:
                self.store.decision(mission_id, 'accept_git_change', 'Operator explicitly accepted source/Git drift; DONE tasks remain immutable',
                                    {'previous': {key: mission[key] for key in identity}, 'current': identity})
                with self.store.transaction() as db:
                    db.execute('UPDATE missions SET git_sha=?,git_branch=? WHERE id=?', (identity['git_sha'], identity['git_branch'], mission_id))
            try:
                frozen = self._freeze_snapshot(mission_id)
                if frozen is not None and frozen != self._sources():
                    raise SecurityError('Frozen source changed; operator acceptance cannot bypass final freeze')
            except SecurityError as exc:
                self._block(mission_id, 'native_freeze_changed', str(exc))
                return self.store.mission(mission_id)
            development.recover_repairs(self.engine, mission_id)
            with self.store.transaction() as db:
                db.execute("UPDATE tasks SET status='READY',error=NULL WHERE mission_id=? AND status='PAUSED_LIMIT'", (mission_id,))
                db.execute('UPDATE missions SET stop_requested=?,status=?,updated_at=? WHERE id=?',
                           (int(bool(blocked_claims)), 'BLOCKED' if blocked_claims else 'RUNNING' if uncertain else 'READY', now(), mission_id))
                self.store.event(db, mission_id, 'native_resumed', 'Same native mission resumed; uncertain native workers are never relaunched automatically',
                    data={'uncertain_task_ids': uncertain, 'unreconciled_claim_task_ids': blocked_claims,
                          'reason': 'Interrupted preparation without a durable budget grant requires operator reconciliation' if blocked_claims else None,
                          'host_liveness': UNKNOWN, 'done_preserved': True})
            self.store.checkpoint(mission_id, 'Native same-mission resume; reconcile actual host handles/results', **identity)
            return self.store.mission(mission_id)

    def snapshot(self, mission_id=None):
        if mission_id is not None:
            self._mission(mission_id)
        clause, args = (' WHERE mission_id=?', (mission_id,)) if mission_id else ('', ())
        coordinators = []
        for row in self.store.query('SELECT * FROM native_coordinators' + clause + ' ORDER BY created_at', args):
            metadata = json.loads(row['metadata'])
            coordinators.append(dict(metadata, mission_id=row['mission_id'], created_at=row['created_at'],
                model=metadata.get('model') or UNKNOWN, reasoning_effort=metadata.get('reasoning_effort') or UNKNOWN,
                usage=UNKNOWN, host_liveness=UNKNOWN))
        dispatches = []
        for saved in self.store.query('SELECT dispatch_id FROM native_dispatches' + clause + ' ORDER BY rowid', args):
            row = self._dispatch(saved['dispatch_id'])
            row.pop('source_before')
            row.pop('context')
            row.update(model=row['metadata'].get('effective_model') or UNKNOWN,
                reasoning_effort=row['metadata'].get('effective_reasoning_effort') or UNKNOWN,
                profile=row['route']['profile'], usage=(row['result'] or {}).get('data', {}).get('usage', UNKNOWN),
                host_liveness=UNKNOWN, token_usage_status=UNKNOWN,
                tool_receipts=[dict(item, safe_arguments=json.loads(item['safe_arguments']))
                    for item in self.store.query('SELECT call_id,name,status,safe_arguments,error FROM native_tool_receipts WHERE dispatch_id=? ORDER BY rowid', (row['dispatch_id'],))])
            if isinstance(row['usage'], dict) and all(row['usage'].get(key) is not None for key in TOKEN_RESOURCES):
                row['token_usage_status'] = 'KNOWN'
            dispatches.append(row)
        return {'coordinators': coordinators, 'dispatches': dispatches,
                'native_dispatch_count': sum(bool(row['native_agent_id']) for row in dispatches),
                'internal_call_reservations': sum(bool(row['reservation_id']) for row in dispatches),
                'capabilities': {'session_driven': True, 'automatic_native_launch': False,
                    'external_codex_api': False, 'native_host_liveness': UNKNOWN,
                    'external_subscription_quota': UNKNOWN, 'token_usage': UNKNOWN,
                    'token_budget_support': 'fails closed without enforceable native token upper bounds'}}
