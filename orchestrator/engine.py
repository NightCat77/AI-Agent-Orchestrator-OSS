"""Durable bounded-parallel task scheduler with independently executed lifecycle gates."""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path

from .planner import plan
from .store import Store, dump, now, uid


class ExecutionError(RuntimeError):
    retryable = False


class GateRejected(ExecutionError):
    def __init__(self, result):
        self.result = result
        super().__init__('Gate rejected result: ' + result['summary'])


class RetryableExecutionError(ExecutionError):
    retryable = True


class RunnerBusyError(ExecutionError):
    pass


class GitDriftError(ExecutionError):
    pass


def git_identity(root):
    def read(*args):
        try:
            proc = subprocess.run(['git', '-C', str(root), *args], capture_output=True,
                                  text=True, timeout=10, check=False)
            return proc.stdout.strip() if proc.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    return {'git_sha': read('rev-parse', 'HEAD'), 'git_branch': read('branch', '--show-current')}


def safe_error(error):
    from .security import redact_text
    text = redact_text(str(error))[:1500]
    text = re.sub(r'(?i)(?:sk-[A-Za-z0-9_-]{10,}|(?:password|token|api[_-]?key|secret)\s*[=:]\s*\S+)', '[REDACTED]', text)
    return f'{type(error).__name__}: {text}'


class Engine:
    def __init__(self, project_root: Path, state_dir: Path | None = None, max_workers=4, executor=None, planner_backend=None, agent_provider=None, windows_adapter=None):
        self.project_root = Path(project_root).resolve()
        if not self.project_root.is_dir():
            raise ValueError('project_root must be an existing directory')
        self.state_dir = Path(state_dir or self.project_root / '.runtime').resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.artifacts_root = self.state_dir / 'artifacts'
        self.artifacts_root.mkdir(exist_ok=True, mode=0o700)
        if not isinstance(max_workers, int) or isinstance(max_workers, bool) or not 1 <= max_workers <= 16:
            raise ValueError('max_workers must be an integer from 1 to 16')
        self.max_workers = max_workers
        self.executor = executor
        from .agent_runtime import default_provider
        # Keep one provider per engine: shared health cache, separate role requests.
        self.agent_provider = agent_provider if agent_provider is not None else default_provider()
        from .adapters import WindowsAdapter
        self.windows_adapter = windows_adapter if windows_adapter is not None else WindowsAdapter()
        self.planner_backend = planner_backend or os.environ.get('ORCHESTRATOR_PLANNER', 'local')
        self.store = Store(self.state_dir / 'state.sqlite3')
        from .watchdog import LimitWatchdog
        from .recovery import RuntimeJournal
        self.watchdog = LimitWatchdog(self.store)
        self.journal = RuntimeJournal(self)
        from .native_control import NativeControl
        self.native = NativeControl(self)
        self._register()

    def _register(self):
        try:
            from .executors import AGENTS
        except ImportError:
            AGENTS = []
        with self.store.transaction() as db:
            for agent in AGENTS:
                role = agent.get('role', agent.get('id', agent.get('name')))
                db.execute('INSERT OR REPLACE INTO agents VALUES(?,?)', (role, dump(agent)))
            identity = str(self.project_root)
            existing = db.execute("SELECT value FROM metadata WHERE key='project_root'").fetchone()
            if existing and existing[0] != identity:
                raise ValueError('State directory belongs to a different project root')
            db.execute("INSERT OR REPLACE INTO metadata VALUES('project_root',?)", (identity,))
            for integration in [
                {'id': 'local_repository', 'name': 'Local repository', 'status': 'Connected', 'backend': 'Python standard library; confined filesystem reads', 'path': identity},
                {'id': 'sqlite', 'name': 'Persistent state', 'status': 'Connected', 'backend': 'SQLite WAL'},
                {'id': 'windows', 'name': 'Windows host', 'status': 'Offline', 'backend': 'Unconfigured local host adapter'},
                {'id': 'android', 'name': 'Android host', 'status': 'Offline', 'backend': 'Unconfigured ADB/Shizuku adapter'},
                {'id': 'chatgpt_browser', 'name': 'ChatGPT browser bridge', 'status': 'Unavailable', 'backend': 'No authenticated browser bridge'},
                {'id': 'openai', 'name': 'OpenAI API', 'status': 'Not configured', 'backend': 'Optional explicit API adapter; no scheduler LLM execution'},
            ]:
                db.execute('INSERT OR REPLACE INTO integrations VALUES(?,?)', (integration['id'], dump(integration)))
            from .adapters import integrations
            for integration in integrations(self.windows_adapter):
                db.execute('INSERT OR REPLACE INTO integrations VALUES(?,?)', (integration['id'], dump(integration)))

    def create_development_mission(self, goal, policy=None, max_repairs=2):
        from .development import create
        return create(self, goal, policy, max_repairs)

    def configure_mission_budget(self, mission_id, budgets, reserves=None):
        self.store.mission(mission_id)
        self.watchdog.configure(mission_id, budgets, reserves)
        report = self.watchdog.report(mission_id)
        self.store.decision(mission_id, 'mission_budget', 'Operator updated explicit mission resource budgets; usage preserved', report)
        self.store.checkpoint(mission_id, 'Operator budget update persisted', **git_identity(self.project_root))
        return report

    def create_mission(self, goal, mode='audit'):
        if mode == 'development':
            return self.create_development_mission(goal)
        if mode != 'audit':
            raise ValueError('Unknown mission mode')
        from .security import redact_text
        if isinstance(goal, str):
            goal = redact_text(goal)
        specs = plan(goal, backend=self.planner_backend)
        mission_mode = getattr(specs, 'mode', 'audit')
        planning_metadata = getattr(specs, 'metadata', None)
        mission_id = uid('mission')
        ids = {spec['key']: uid('task') for spec in specs}
        identity = git_identity(self.project_root)
        timestamp = now()
        blocked = any(spec['status'] == 'BLOCKED' for spec in specs)
        with self.store.transaction() as db:
            db.execute('INSERT INTO missions(id,goal,status,stage,created_at,updated_at,git_sha,git_branch,mode) VALUES(?,?,?,?,?,?,?,?,?)',
                       (mission_id, goal.strip(), 'BLOCKED' if blocked else 'READY', 'PLAN', timestamp, timestamp, identity['git_sha'], identity['git_branch'], mission_mode))
            self.store.event(db, mission_id, 'mission_created', 'User mission received', source='User', target='ORCHESTRATOR', data={'goal': goal.strip()})
            self.store.event(db, mission_id, 'stage_changed', 'MISSION → PLAN', data={'stage': 'PLAN'})
            for spec in specs:
                task_id = ids[spec['key']]
                db.execute('INSERT INTO tasks(id,mission_id,key,role,operation,title,payload,status,stage,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                           (task_id, mission_id, spec['key'], spec['role'], spec['operation'], spec['title'], dump(spec['payload']), spec['status'], spec['stage'], spec['max_attempts'], timestamp, timestamp))
                if spec['status'] == 'BLOCKED':
                    db.execute('UPDATE tasks SET error=? WHERE id=?', (spec['payload']['reason'], task_id))
                    db.execute('INSERT INTO problems VALUES(?,?,?,?,?,?)', (uid('problem'), mission_id, task_id, timestamp, 'OPEN', spec['payload']['reason']))
            for spec in specs:
                for dependency in spec['dependencies']:
                    db.execute('INSERT INTO dependencies VALUES(?,?)', (ids[spec['key']], ids[dependency]))
            planning_description = (
                'Deterministic Windows read-only plan with seven authenticated Host tools, independent OS verification and local-model report.'
                if mission_mode == 'windows_readonly' else
                'Validated model proposal with server-owned lifecycle gates.'
                if planning_metadata else
                'Deterministic local repository audit plan; role executors are bounded functions, not autonomous LLM sessions.'
            )
            db.execute('INSERT INTO decisions VALUES(?,?,?,?,?,?)', (uid('decision'), mission_id, timestamp, 'planning',
                planning_description, dump(planning_metadata or {'backend': 'windows-readonly' if mission_mode == 'windows_readonly' else 'local-deterministic', 'task_count': len(specs), 'max_workers': self.max_workers})))
            if planning_metadata:
                self.store.event(db, mission_id, 'model_plan_result', planning_metadata['summary'], source='CHATGPT_BRIDGE', target='ORCHESTRATOR', data=planning_metadata)
            self.store.event(db, mission_id, 'plan_created', f'Persisted {len(specs)} dependency-aware tasks', data={'task_count': len(specs)})
        (self.artifacts_root / mission_id).mkdir(mode=0o700, exist_ok=True)
        self.store.checkpoint(mission_id, 'Mission and task graph persisted', **identity)
        return self.store.mission(mission_id)

    @contextmanager
    def _runner_lock(self, blocking=False):
        try:
            import fcntl
        except ImportError as exc:
            raise ExecutionError('This scheduler requires POSIX flock; Windows runner is unavailable') from exc
        lock_path = self.state_dir / 'runner.lock'
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError as exc:
                raise RunnerBusyError('Another process is running this project. Stop it or wait before resuming.') from exc
            yield
        finally:
            os.close(fd)

    def stop(self, mission_id):
        self.store.mission(mission_id)
        with self.store.transaction() as db:
            db.execute('UPDATE missions SET stop_requested=1,updated_at=? WHERE id=?', (now(), mission_id))
            self.store.event(db, mission_id, 'stop_requested', 'Cooperative stop requested; running bounded operations will finish', source='User', target='ORCHESTRATOR')
        return self.store.mission(mission_id)

    def _recover(self, mission_id):
        with self.store.transaction() as db:
            running = db.execute("SELECT * FROM tasks WHERE mission_id=? AND status='RUNNING'", (mission_id,)).fetchall()
            for row in running:
                retry = row['attempt'] < row['max_attempts']
                status = 'READY' if retry else 'FAILED'
                db.execute("UPDATE attempts SET status='INTERRUPTED',ended_at=?,error=? WHERE task_id=? AND status='RUNNING'", (now(), 'Previous runner terminated before recording a result', row['id']))
                db.execute('UPDATE tasks SET status=?,error=?,updated_at=? WHERE id=?', (status, 'Interrupted attempt recovered under exclusive runner lock', now(), row['id']))
                self.store.event(db, mission_id, 'task_recovered', f'Interrupted task recovered as {status}', task_id=row['id'], target=row['role'])

    def _dependency_updates(self, mission_id):
        tasks = self.store.tasks(mission_id)
        by_id = {task['id']: task for task in tasks}
        with self.store.transaction() as db:
            for task in tasks:
                if task.get('superseded') or task['status'] not in ('WAITING', 'READY', 'REVIEW'):
                    continue
                dependencies = [by_id[item] for item in task['dependencies']]
                if task['operation'] == 'dev_review':
                    missing = [t for t in dependencies if t['status'] == 'BLOCKED'
                               or (t['status'] in ('DONE', 'FAILED') and t['result'] is None)]
                    if missing:
                        description = 'Independent review not executed because dependencies did not produce review results: ' + ', '.join(t['key'] for t in missing)
                        causes = [{'key': t['key'], 'status': t['status'], 'error': t['error']} for t in missing]
                        db.execute("UPDATE tasks SET status='BLOCKED',error=?,updated_at=? WHERE id=?", (description, now(), task['id']))
                        self.store.event(db, mission_id, 'task_blocked', description, task_id=task['id'], target=task['role'], data={'dependencies': causes})
                        db.execute('INSERT INTO problems VALUES(?,?,?,?,?,?)', (uid('problem'), mission_id, task['id'], now(), 'OPEN', description))
                    elif dependencies and all(t['status'] in ('DONE', 'FAILED') and t['result'] is not None for t in dependencies) and task['status'] == 'WAITING':
                        db.execute("UPDATE tasks SET status='REVIEW',updated_at=? WHERE id=?", (now(), task['id']))
                    continue
                failed = [item for item in dependencies if item['status'] in ('FAILED', 'BLOCKED')]
                if failed:
                    description = 'Blocked by dependency: ' + ', '.join(item['key'] for item in failed)
                    db.execute("UPDATE tasks SET status='BLOCKED',error=?,updated_at=? WHERE id=?", (description, now(), task['id']))
                    self.store.event(db, mission_id, 'task_blocked', description, task_id=task['id'], target=task['role'])
                    db.execute('INSERT INTO problems VALUES(?,?,?,?,?,?)', (uid('problem'), mission_id, task['id'], now(), 'OPEN', description))
                elif all(item['status'] == 'DONE' for item in dependencies) and task['status'] == 'WAITING':
                    status = 'REVIEW' if task['role'] in ('QA', 'PRODUCT_ACCEPTANCE', 'SECURITY') else 'READY'
                    db.execute('UPDATE tasks SET status=?,error=NULL,updated_at=? WHERE id=?', (status, now(), task['id']))
                    self.store.event(db, mission_id, 'task_ready', f'Dependencies verified; {status}', task_id=task['id'], target=task['role'])
        return self.store.tasks(mission_id)

    def _start(self, task):
        with self.store.transaction() as db:
            current = db.execute('SELECT status,attempt FROM tasks WHERE id=?', (task['id'],)).fetchone()
            if current['status'] not in ('READY', 'REVIEW'):
                raise ExecutionError('Task cannot start from ' + current['status'])
            last = db.execute('SELECT status FROM attempts WHERE task_id=? AND number=?', (task['id'], current['attempt'])).fetchone()
            resuming_limit = bool(last and last['status'] == 'PAUSED_LIMIT')
            attempt = current['attempt'] if resuming_limit else current['attempt'] + 1
            db.execute("UPDATE tasks SET status='RUNNING',attempt=?,error=NULL,updated_at=? WHERE id=?", (attempt, now(), task['id']))
            if resuming_limit:
                db.execute("UPDATE attempts SET status='RUNNING',ended_at=NULL,error=NULL WHERE task_id=? AND number=?", (task['id'], attempt))
            else:
                db.execute('INSERT INTO attempts(id,task_id,number,status,started_at) VALUES(?,?,?,?,?)', (uid('attempt'), task['id'], attempt, 'RUNNING', now()))
            previous = db.execute('SELECT stage FROM missions WHERE id=?', (task['mission_id'],)).fetchone()[0]
            db.execute("UPDATE missions SET status='RUNNING',stage=?,updated_at=? WHERE id=?", (task['stage'], now(), task['mission_id']))
            if previous != task['stage']:
                self.store.event(db, task['mission_id'], 'stage_changed', previous + ' → ' + task['stage'], data={'stage': task['stage']})
            self.store.event(db, task['mission_id'], 'task_started', task['title'], task_id=task['id'], target=task['role'], data={'attempt': attempt, 'operation': task['operation']})
        task = dict(task, status='RUNNING', attempt=attempt)
        self.store.checkpoint(task['mission_id'], 'Started ' + task['key'], **git_identity(self.project_root))
        return task

    def _execute(self, task, mission):
        dependency_results = {}
        for dep in self.store.tasks(mission['id']):
            if dep['id'] in task['dependencies']:
                dependency_results[dep['id']] = dep['result']
                dependency_results[dep['key']] = dep['result']
        context = {'project_root': str(self.project_root), 'state_dir': str(self.state_dir),
                   'artifacts_dir': str(self.artifacts_root / mission['id']),
                   'dependency_results': dependency_results, 'goal': mission['goal'], 'mission_id': mission['id']}
        if mission.get('mode') == 'development':
            from .development import execute
            result = execute(self, task, mission, context)
        elif mission.get('mode') == 'windows_readonly':
            from .windows_mission import execute
            result = execute(self, task, mission, context)
        else:
            execute = self.executor
            if execute is None:
                from .executors import execute
            result = execute(task, context)
        if not isinstance(result, dict) or not isinstance(result.get('summary'), str):
            raise ExecutionError('Executor must return a result object with a summary')
        evidence = result.get('evidence', [])
        if not isinstance(evidence, list) or not evidence or not all(isinstance(item, dict) for item in evidence):
            raise ExecutionError('Executor result requires a non-empty evidence list')
        result.setdefault('tools', ['executor:' + task['operation']])
        # Serialize before committing to ensure malformed adapter output fails atomically.
        dump(result)
        if result.get('passed') is False or result.get('data', {}).get('passed') is False:
            raise GateRejected(result)
        return result

    def _finish(self, task, future):
        try:
            result = future.result()
            failure = None
        except Exception as exc:
            result, failure = getattr(exc, 'result', None), exc
        from .watchdog import LimitPause
        from .security import redact_value
        result = redact_value(result)
        if isinstance(failure, LimitPause):
            with self.store.transaction() as db:
                db.execute("UPDATE tasks SET status='PAUSED_LIMIT',error=?,updated_at=? WHERE id=?", (dump(failure.data), now(), task['id']))
                db.execute("UPDATE attempts SET status='PAUSED_LIMIT',ended_at=?,error=? WHERE task_id=? AND number=?", (now(), dump(failure.data), task['id'], task['attempt']))
                db.execute("UPDATE missions SET status='PAUSED_LIMIT',stop_requested=1,updated_at=? WHERE id=?", (now(), task['mission_id']))
                self.store.event(db, task['mission_id'], 'limit_paused', 'Mission paused before another model call', task_id=task['id'], data=failure.data)
                db.execute('INSERT INTO evidence VALUES(?,?,?,?,?)', (uid('evidence'), task['mission_id'], task['id'], now(), dump({'kind': 'limit_pause', **failure.data})))
            self.store.checkpoint(task['mission_id'], 'PAUSED_LIMIT: budget replenishment required', **git_identity(self.project_root))
            return
        with self.store.transaction() as db:
            if failure is not None:
                retry = bool(getattr(failure, 'retryable', False)) and task['attempt'] < task['max_attempts']
                status = 'READY' if retry else 'FAILED'
                error = safe_error(failure)
                db.execute('UPDATE tasks SET status=?,error=?,updated_at=? WHERE id=?', (status, error, now(), task['id']))
                db.execute("UPDATE attempts SET status='FAILED',ended_at=?,error=? WHERE task_id=? AND number=?", (now(), error, task['id'], task['attempt']))
                self.store.event(db, task['mission_id'], 'task_retry' if retry else 'task_failed', error, task_id=task['id'], source=task['role'], target='ORCHESTRATOR', data={'attempt': task['attempt'], 'retryable': retry})
                if result is not None:
                    db.execute('UPDATE tasks SET result=? WHERE id=?', (dump(result), task['id']))
                    db.execute('UPDATE attempts SET result=? WHERE task_id=? AND number=?', (dump(result), task['id'], task['attempt']))
                    for item in result.get('evidence', []):
                        db.execute('INSERT INTO evidence VALUES(?,?,?,?,?)', (uid('evidence'), task['mission_id'], task['id'], now(), dump(item)))
                    self.store.event(db, task['mission_id'], 'review_rejected', result['summary'], task_id=task['id'], source=task['role'], target='ORCHESTRATOR', data={'attempt': task['attempt'], 'repair_round': task['payload'].get('repair_round', 0)})
                if not retry:
                    db.execute('INSERT INTO problems VALUES(?,?,?,?,?,?)', (uid('problem'), task['mission_id'], task['id'], now(), 'OPEN', error))
            else:
                if task['key'] == 'dev_plan':
                    from .development import apply_plan
                    apply_plan(db, self, task, result)
                db.execute("UPDATE tasks SET status='DONE',result=?,error=NULL,updated_at=? WHERE id=?", (dump(result), now(), task['id']))
                db.execute("UPDATE attempts SET status='DONE',ended_at=? WHERE task_id=? AND number=?", (now(), task['id'], task['attempt']))
                db.execute('UPDATE attempts SET result=? WHERE task_id=? AND number=?', (dump(result), task['id'], task['attempt']))
                for item in result.get('evidence', []):
                    db.execute('INSERT INTO evidence VALUES(?,?,?,?,?)', (uid('evidence'), task['mission_id'], task['id'], now(), dump(item)))
                for tool in result.get('tools', []):
                    self.store.event(db, task['mission_id'], 'tool_result', str(tool), task_id=task['id'], source=task['role'], target='Tool')
                self.store.event(db, task['mission_id'], 'task_completed', result['summary'], task_id=task['id'], source=task['role'], target='ORCHESTRATOR')
                if task['operation'] == 'dev_review':
                    db.execute("UPDATE problems SET status='RESOLVED' WHERE mission_id=? AND task_id IN (SELECT id FROM tasks WHERE mission_id=? AND superseded=1)", (task['mission_id'], task['mission_id']))
                if task['operation'] == 'clean' or task['key'] == 'dev_cleaner':
                    db.execute('UPDATE missions SET clean=? WHERE id=?', (int(result.get('data', {}).get('clean', False)), task['mission_id']))
                if task['operation'] == 'windows_acceptance' and result.get('data', {}).get('passed') is True:
                    db.execute('UPDATE missions SET clean=1 WHERE id=?', (task['mission_id'],))
                if task['operation'] in ('generate_report', 'generate_artifact', 'windows_report'):
                    db.execute('UPDATE missions SET report=? WHERE id=?', (dump(result.get('data', {})), task['mission_id']))
        if task['operation'] == 'dev_review' and result and failure is not None:
            from .development import schedule_repair
            schedule_repair(self, task, result)
        self.store.checkpoint(task['mission_id'], ('Completed ' if failure is None else 'Failed attempt: ') + task['key'], **git_identity(self.project_root))

    def run(self, mission_id, accept_git_change=False, max_steps=None):
        if max_steps is not None and (not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps < 0):
            raise ValueError('max_steps must be a non-negative integer')
        if self.store.mission(mission_id).get("mode") == "codex_native":
            raise ExecutionError("Native development is session-driven: use native ready/claim/attach/tool/complete/advance; Python cannot launch Codex")
        with self._runner_lock():
            mission = self.store.mission(mission_id)
            if mission['status'] == 'CLOSED':
                return mission
            # The exclusive runner proves the previous controller is gone.
            # Record interrupted history even if Git/source checks block resume;
            # this metadata-only recovery does not authorize another action.
            self._recover(mission_id)
            identity = git_identity(self.project_root)
            drift = any(mission[key] != identity[key] for key in ('git_sha', 'git_branch'))
            if drift and not accept_git_change:
                with self.store.transaction() as db:
                    db.execute("UPDATE missions SET status='BLOCKED',updated_at=? WHERE id=?", (now(), mission_id))
                    self.store.event(db, mission_id, 'git_drift', 'Git identity changed; explicit acceptance is required before resume', data={'saved': {k: mission[k] for k in identity}, 'current': identity})
                self.store.checkpoint(mission_id, 'Blocked on Git drift', **identity)
                return self.store.mission(mission_id)
            if drift:
                self.store.decision(mission_id, 'accept_git_change', 'Operator explicitly accepted Git identity change; completed tasks will not rerun', {'previous': {k: mission[k] for k in identity}, 'current': identity})
                with self.store.transaction() as db:
                    db.execute('UPDATE missions SET git_sha=?,git_branch=? WHERE id=?', (identity['git_sha'], identity['git_branch'], mission_id))
            if mission.get('mode') == 'development':
                from .development import provider_status, provider_available, recover_repairs
                if not self.journal.reconcile_sources(mission, accept=accept_git_change):
                    with self.store.transaction() as db:
                        db.execute("UPDATE missions SET status='BLOCKED',updated_at=? WHERE id=?", (now(), mission_id))
                    self.store.checkpoint(mission_id, 'Blocked on external source/worktree drift', **identity)
                    return self.store.mission(mission_id)
                recover_repairs(self, mission_id)
                from .provider_preflight import resume_provider
                status, model_work_pending = resume_provider(self, mission)
                if status is None:  # Health preflight paused before an HTTP call.
                    return self.store.mission(mission_id)
                if model_work_pending and not provider_available(status):
                    with self.store.transaction() as db:
                        db.execute("UPDATE missions SET status='BLOCKED',updated_at=? WHERE id=?", (now(), mission_id))
                        self.store.event(db, mission_id, 'model_unavailable', status.get('reason') or 'Model backend offline', data=status)
                    return self.store.mission(mission_id)
                with self.store.transaction() as db:
                    if provider_available(status):
                        # Resolve only the original PLAN startup issue; retain its history.
                        db.execute("UPDATE problems SET status='RESOLVED' WHERE mission_id=? AND task_id IN (SELECT id FROM tasks WHERE mission_id=? AND key='dev_plan' AND attempt=0 AND status='BLOCKED')", (mission_id, mission_id))
                        db.execute("UPDATE tasks SET status='READY',error=NULL WHERE mission_id=? AND key='dev_plan' AND attempt=0 AND status='BLOCKED'", (mission_id,))
            with self.store.transaction() as db:
                db.execute("UPDATE tasks SET status='READY',error=NULL WHERE mission_id=? AND status='PAUSED_LIMIT'", (mission_id,))
            self._recover(mission_id)
            if mission.get('mode') == 'development':
                recover_repairs(self, mission_id)
            with self.store.transaction() as db:
                db.execute("UPDATE missions SET stop_requested=0,status='RUNNING',updated_at=? WHERE id=?", (now(), mission_id))
                self.store.event(db, mission_id, 'mission_resumed', 'Exclusive runner acquired; only unfinished tasks are eligible', data={'max_workers': self.max_workers})
            launched = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix='agent') as pool:
                active = {}
                while True:
                    tasks = self._dependency_updates(mission_id)
                    stopping = bool(self.store.mission(mission_id)['stop_requested'])
                    capacity = self.max_workers - len(active)
                    budget = max_steps is None or launched < max_steps
                    if not stopping and budget:
                        eligible = [task for task in tasks if not task.get('superseded') and task['status'] in ('READY', 'REVIEW')]
                        for task in eligible[:capacity]:
                            if max_steps is not None and launched >= max_steps:
                                break
                            task = self._start(task)
                            active[pool.submit(self._execute, task, mission)] = task
                            launched += 1
                    if not active:
                        break
                    done, _ = concurrent.futures.wait(active, timeout=0.2, return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in done:
                        self._finish(active.pop(future), future)
            # Propagate blocked dependencies through arbitrarily deep graphs.
            for _ in range(len(self.store.tasks(mission_id)) + 1):
                before = [(t['id'], t['status']) for t in self.store.tasks(mission_id)]
                after = [(t['id'], t['status']) for t in self._dependency_updates(mission_id)]
                if before == after:
                    break
            tasks = self.store.tasks(mission_id)
            required = {'research', 'inventory', 'architecture', 'report', 'qa', 'acceptance', 'freeze', 'clean', 'security', 'final_qa'}
            if mission.get('mode') == 'development':
                current_round = self.store.mission(mission_id)['repair_round']
                required = {'dev_plan', 'dev_architecture', 'dev_research', 'dev_freeze', 'dev_cleaner', 'dev_security', 'dev_final_qa'} | {f'{prefix}_r{current_round}' for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review')}
                tasks = [t for t in tasks if not t.get('superseded')]
            elif mission.get('mode') == 'windows_readonly':
                required = {
                    'windows_system_info', 'windows_os_version', 'windows_disk_summary',
                    'windows_list_processes', 'windows_services_query',
                    'windows_startup_items_query', 'windows_installed_apps_query',
                    'windows_verify_os', 'windows_report', 'windows_acceptance',
                }
            all_done = bool(tasks) and all(t['status'] == 'DONE' for t in tasks)
            full_gates = required.issubset({t['key'] for t in tasks if t['status'] == 'DONE'})
            mission_clean = self.store.mission(mission_id)['clean']
            status = 'CLOSED' if all_done and full_gates and mission_clean else (
                'PAUSED_LIMIT' if any(t['status'] == 'PAUSED_LIMIT' for t in tasks) else
                'PAUSED' if (max_steps is not None or stopping) and any(t['status'] in ('READY', 'REVIEW') for t in tasks) else
                'FAILED' if any(t['status'] == 'FAILED' for t in tasks) else
                'BLOCKED' if any(t['status'] == 'BLOCKED' for t in tasks) or all_done else 'PAUSED')
            with self.store.transaction() as db:
                if status == 'CLOSED':
                    db.execute("UPDATE missions SET status='CLOSED',stage='CLOSED',updated_at=? WHERE id=?", (now(), mission_id))
                else:
                    db.execute('UPDATE missions SET status=?,updated_at=? WHERE id=?', (status, now(), mission_id))
                self.store.event(db, mission_id, 'mission_' + status.lower(), 'Mission ' + status.lower() + '; all lifecycle gates required for closure', data={'tasks_done': sum(t['status'] == 'DONE' for t in tasks), 'tasks_total': len(tasks), 'clean': bool(mission_clean)})
            self.store.checkpoint(mission_id, 'Runner stopped: ' + status, **git_identity(self.project_root))
            return self.store.mission(mission_id)

    def _runner_active(self):
        """A persisted RUNNING state alone is not proof of a live worker."""
        import fcntl
        path = self.state_dir / 'runner.lock'
        if not path.exists():
            return False
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                return False
            except BlockingIOError:
                return True
        finally:
            os.close(fd)

    def snapshot(self):
        missions = self.store.query('SELECT * FROM missions ORDER BY created_at DESC')
        tasks = self.store.tasks()
        active = self._runner_active()
        native_missions = {m["id"] for m in missions if m.get("mode") == "codex_native"}
        if not active:
            for row in tasks + missions:
                row_mission = row.get("mission_id", row.get("id"))
                if row['status'] == 'RUNNING' and row_mission not in native_missions:
                    row['persisted_status'] = 'RUNNING'
                    row['status'] = 'WAITING' if 'operation' in row else 'PAUSED'
                    row['recovery_required'] = True
        events = self.store.query('SELECT * FROM events ORDER BY id DESC LIMIT 1000')
        for event in events:
            event['data'] = json.loads(event['data'])
        agents = []
        for row in self.store.query('SELECT * FROM agents ORDER BY rowid'):
            agent = json.loads(row['data'])
            role = row['role']
            owned = [task for task in tasks if task['role'] == role]
            running = [task for task in owned if task['status'] == 'RUNNING']
            agent.setdefault('id', role)
            agent['role'] = role
            base_status = agent.get('status', 'Idle')
            if role == 'CHATGPT_BRIDGE':
                from .adapters import OpenAIAdapter
                base_status = OpenAIAdapter().status()['status']
            elif role == 'WINDOWS':
                windows_status = self.windows_adapter.status()
                base_status = windows_status['status']
                agent['backend'] = windows_status.get('backend', agent.get('backend'))
                agent['capabilities'] = windows_status.get('capabilities', [])
                agent['limitations'] = windows_status.get('limitations', [])
            if role == 'CODE' and any(task['operation'] == 'generate_artifact' for task in owned):
                agent['backend'] = 'local report generator + explicitly configured OpenAI artifact adapter'
            agent['status'] = 'RUNNING' if running else ('BLOCKED' if any(t['status'] == 'BLOCKED' for t in owned) and base_status.lower() not in ('offline', 'unavailable', 'not configured') else base_status)
            agent['current_task'] = running[0] if running else None
            agent['history'] = [event for event in events if event['source'] == role or event['target'] == role][:100]
            agent['tasks'] = [task['id'] for task in owned]
            agent['task_count'] = len(owned)
            agent['inputs'] = {'goal': 'mission text', 'payload': 'validated operation parameters', 'dependency_results': 'completed prerequisite evidence'}
            if role == 'ORCHESTRATOR' and self.planner_backend == 'openai':
                agent['backend'] = 'validated OpenAI planner + local persistent scheduler'
            if any(t['operation'] == 'generate_artifact' for t in owned):
                agent['backend'] = 'OpenAI Responses artifact generator + local report writer'
            elif any(t['payload'].get('evidence_filename') for t in owned):
                agent['backend'] = 'local source reader + OpenAI metadata analysis'
            if role == 'CHATGPT_BRIDGE':
                from .adapters import OpenAIAdapter
                agent['status'] = OpenAIAdapter().status()['status']
            agents.append(agent)
        result = {'missions': missions, 'tasks': tasks, 'agents': agents, 'events': events,
                  'project': {'root': str(self.project_root), **git_identity(self.project_root)},
                  'runtime': {'backend': 'local-deterministic', 'max_workers': self.max_workers, 'runner': 'bounded-thread-pool', 'runner_active': active, 'planner_backend': self.planner_backend, 'arbitrary_goal_support': False, 'windows_readonly_goal_support': True, 'configured_artifact_generation': self.planner_backend == 'openai'}}
        for table, field in [('evidence', 'data'), ('checkpoints', 'snapshot'), ('decisions', 'data')]:
            rows = self.store.query(f'SELECT * FROM {table} ORDER BY created_at DESC')
            for row in rows:
                row[field] = json.loads(row[field])
            result[table] = rows
        result['integrations'] = [json.loads(row['data']) for row in self.store.query('SELECT * FROM integrations')]
        result['problems'] = self.store.query('SELECT * FROM problems ORDER BY created_at DESC')
        result['attempts'] = self.store.query('SELECT * FROM attempts ORDER BY started_at DESC')
        from .development import provider_status
        from .agent_runtime import ROLE_CONTRACTS
        from .agent_tools import PERMISSIONS
        model_status = provider_status(self, probe=False)
        result['runtime']['model_provider'] = model_status
        result['integrations'].append(dict(model_status, id='agent_model', name='AI specialist provider'))
        result['integrations'].append({'id': 'web_research', 'name': 'Web research', 'status': 'Unavailable', 'backend': 'No configured search provider', 'capabilities': []})
        development_missions = {m['id'] for m in missions if m.get('mode') == 'development'}
        for agent in agents:
            if agent['role'] in ROLE_CONTRACTS:
                agent['system_prompt'] = ROLE_CONTRACTS[agent['role']]
                agent['allowed_tools'] = sorted(PERMISSIONS[agent['role']])
                if any(t['mission_id'] in development_missions and t['role'] == agent['role'] for t in tasks):
                    agent['model_backend'] = model_status.get('backend')
                    agent['model'] = model_status.get('model')
                    if not model_status.get('available', False):
                        agent['status'] = 'Offline'
        result['native_control'] = self.native.snapshot()
        result['watchdogs'] = [self.watchdog.report(m['id']) for m in missions]
        result['runtime']['native_integration'] = {
            'boundary': 'Codex session -> local control CLI -> native collaboration tools',
            'python_launches_codex': False, 'subscription_allowance': 'UNKNOWN'}
        result['charter'] = self._read_charter()
        from .security import redact_value
        return redact_value(result)

    def _read_charter(self):
        path = self.project_root / 'docs' / 'PROJECT_CHARTER.md'
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(self.project_root):
                return {'status': 'Unavailable'}
            with path.open('rb') as source:
                content = source.read(50000).decode('utf-8', errors='replace')
            return {'status': 'Available', 'path': 'docs/PROJECT_CHARTER.md', 'content': content}
        except OSError:
            return {'status': 'Not configured'}

    def close(self):
        self.store.close()
