"""Development lifecycle layered on the original durable scheduler.

Models propose work and use role-scoped tools. The server owns gates and repair
budgets; rejected reviews and first code attempts remain immutable history.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from .store import dump, now, uid
from .security import inventory, safe_path


def task(key, role, instruction, stage, dependencies=(), operation='agent_development', **payload):
    return {'key': key, 'role': role, 'operation': operation, 'title': instruction,
            'stage': stage, 'dependencies': list(dependencies),
            'payload': dict(instruction=instruction, **payload),
            'status': 'WAITING' if dependencies else 'READY', 'max_attempts': 2}


def round_tasks(number, code_dependencies=('dev_architecture', 'dev_research'), feedback=()):
    suffix = '_r' + str(number)
    return [
        task('dev_code' + suffix, 'CODE', 'Implement the requested feature and tests within the write policy; preserve compatibility. Address all recorded reviewer feedback.', 'IMPLEMENTATION', code_dependencies, repair_round=number, feedback_task_ids=list(feedback)),
        task('dev_qa' + suffix, 'QA', 'Independently test the implementation, including compatibility and edge cases. Never fix production code. Run actual tests and reject failures.', 'QA', ['dev_code' + suffix], repair_round=number),
        task('dev_redteam' + suffix, 'PRODUCT_ACCEPTANCE', 'Try to falsify acceptance of the feature. Design adversarial edge tests independently. Reject missing requirements; do not modify production code.', 'PRODUCT_ACCEPTANCE', ['dev_code' + suffix], repair_round=number),
        task('dev_review' + suffix, 'ORCHESTRATOR', 'Aggregate independent QA and Red Team evidence; schedule bounded repair if rejected.', 'PRODUCT_ACCEPTANCE', ['dev_qa' + suffix, 'dev_redteam' + suffix], operation='dev_review', repair_round=number),
    ]


def specs():
    return [
        task('dev_plan', 'ORCHESTRATOR', 'Interpret the user development goal, identify affected files, compatibility requirements and acceptance criteria. Delegate to the specialist team.', 'PLAN'),
        task('dev_architecture', 'ARCHITECT', 'Inspect relevant source and plan the smallest compatible implementation, interfaces and test cases.', 'IMPLEMENTATION', ['dev_plan']),
        task('dev_research', 'RESEARCH', 'Inspect local project guidance and technical evidence for the goal. Cite local sources; web search is unavailable.', 'IMPLEMENTATION', ['dev_plan']),
        *round_tasks(0),
        task('dev_freeze', 'ORCHESTRATOR', 'Freeze the accepted source snapshot before cleanup and final security.', 'FEATURE_FREEZE', ['dev_review_r0'], operation='dev_freeze'),
        task('dev_cleaner', 'CLEANER', 'Inspect cleanup candidates after feature freeze. Delete only mission-owned temporary files with exact proof; otherwise preserve and report blockers.', 'CLEANER', ['dev_freeze']),
        task('dev_security', 'SECURITY', 'Review actual source changes for unsafe behavior and privilege escalation; run scans, reject findings and never silently fix code.', 'SECURITY_FINAL_REVIEW', ['dev_cleaner']),
        task('dev_final_qa', 'QA', 'Re-run final tests, verify frozen source and all gates. No unverified claims of completion.', 'FINAL_QA', ['dev_security']),
    ]


def source_snapshot(engine):
    listing = inventory(engine.project_root, exclude=[str(engine.state_dir)])
    if any(row['reason'] == 'scan budget exceeded' for row in listing['omitted']):
        raise ValueError('Project exceeds development snapshot budget')
    return {row['path']: row['sha256'] for row in listing['files']}


def provider_status(engine, *, probe=True):
    from .agent_runtime import AgentRuntime
    provider = AgentRuntime(provider=engine.agent_provider).provider
    return (getattr(provider, 'probe', provider.status)() if probe else getattr(provider, 'cached_status', provider.status)())


def provider_available(status):
    return status.get('available', False) and str(status.get('status', 'Offline')).lower() not in {'offline', 'unavailable', 'not configured', 'blocked'}


def create(engine, goal, policy=None, max_repairs=2):
    from .engine import git_identity
    if not isinstance(goal, str) or not 3 <= len(goal.strip()) <= 4000:
        raise ValueError('Development goal must contain 3–4000 characters')
    from .agent_runtime import _redact
    goal = _redact(goal)
    if not isinstance(max_repairs, int) or isinstance(max_repairs, bool) or not 0 <= max_repairs <= 3:
        raise ValueError('max_repairs must be 0–3')
    if policy is None:
        config = engine.project_root / '.orchestrator-policy.json'
        if config.exists():
            path = safe_path(engine.project_root, config.name, must_exist=True)
            if path.stat().st_size > 16000:
                raise ValueError('Operator policy exceeds budget')
            policy = json.loads(path.read_text())
        else:
            policy = {'writable_paths': ['src/', 'tests/']}
    if not isinstance(policy, dict) or set(policy) - {'writable_paths', 'test_pattern'}:
        raise ValueError('Operator policy supports writable_paths and bounded test_pattern; no model-defined commands or privileges')
    from .agent_tools import validate_test_pattern
    validate_test_pattern(policy.get('test_pattern', 'test*.py'))
    paths = policy.get('writable_paths', [])
    if not isinstance(paths, list) or not paths or len(paths) > 32 or any(not isinstance(p, str) or not p for p in paths):
        raise ValueError('A bounded write allowlist is required')
    for path in paths:
        safe_path(engine.project_root, path)
    # Persist first: startup inference must obey the eventual mission budget.
    status = provider_status(engine, probe=False)
    graph = specs()
    blocked = not provider_available(status)
    if blocked:
        graph[0]['status'] = 'BLOCKED'
    mission_id, timestamp = uid('mission'), now()
    ids = {s['key']: uid('task') for s in graph}
    identity = git_identity(engine.project_root)
    baseline = source_snapshot(engine)
    with engine.store.transaction() as db:
        db.execute('INSERT INTO missions(id,goal,status,stage,created_at,updated_at,git_sha,git_branch,mode,policy,max_repairs,baseline) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                   (mission_id, goal.strip(), 'BLOCKED' if blocked else 'READY', 'PLAN', timestamp, timestamp, identity['git_sha'], identity['git_branch'], 'development', dump(policy), max_repairs, dump(baseline)))
        for s in graph:
            db.execute('INSERT INTO tasks(id,mission_id,key,role,operation,title,payload,status,stage,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                       (ids[s['key']], mission_id, s['key'], s['role'], s['operation'], s['title'], dump(s['payload']), s['status'], s['stage'], s['max_attempts'], timestamp, timestamp))
        for s in graph:
            for dependency in s['dependencies']:
                db.execute('INSERT INTO dependencies VALUES(?,?)', (ids[s['key']], ids[dependency]))
        engine.store.event(db, mission_id, 'mission_created', 'Development goal received', source='User', target='ORCHESTRATOR', data={'goal': goal.strip(), 'mode': 'development', 'provider': status})
        engine.store.event(db, mission_id, 'plan_created', 'Persisted development delegation graph and server-owned lifecycle gates', data={'task_count': len(graph), 'policy': policy, 'max_repairs': max_repairs})
        if blocked:
            reason = status.get('reason') or 'No configured live model provider is callable from this application'
            db.execute('UPDATE tasks SET error=? WHERE id=?', (reason, ids['dev_plan']))
            pending = status.get('configured') and status.get('status') == 'Configured (not probed)'
            if not pending:
                db.execute('INSERT INTO problems VALUES(?,?,?,?,?,?)', (uid('problem'), mission_id, ids['dev_plan'], timestamp, 'OPEN', reason))
            engine.store.event(db, mission_id, 'provider_preflight_required' if pending else 'model_unavailable', reason, target='ORCHESTRATOR', data=status)
    (engine.artifacts_root / mission_id).mkdir(mode=0o700, exist_ok=True)
    engine.journal.capture_sources(mission_id, baseline)
    engine.store.checkpoint(mission_id, 'Development graph, source baseline and tool policy persisted', **identity)
    return engine.store.mission(mission_id)


def emit(engine, task, kind, message, data):
    with engine.store.transaction() as db:
        engine.store.event(db, task['mission_id'], kind, message, task_id=task['id'], source=task['role'],
                           target='Tool' if kind.startswith('tool_') else 'ORCHESTRATOR', data=data)


def freeze_path(engine, mission_id):
    return engine.artifacts_root / mission_id / 'source-freeze.json'


def execute(engine, task_row, mission, context):
    operation = task_row['operation']
    if operation == 'dev_review':
        reviews = [t for t in engine.store.tasks(mission['id']) if t['id'] in task_row['dependencies']]
        if (not reviews or len(reviews) != len(task_row['dependencies'])
                or any(t['status'] not in ('DONE', 'FAILED') or t['result'] is None for t in reviews)):
            from .engine import ExecutionError
            raise ExecutionError('Independent review aggregation requires actual reviewer results; upstream failure is not review rejection')
        passed = all(t['status'] == 'DONE' and t['result'].get('data', {}).get('passed') is True for t in reviews)
        repairable = all(t.get('result') is not None and (t['result'].get('data', {}).get('mandatory_tests', {}).get('sandbox_available') is not False) for t in reviews)
        feedback = [{'task_id': t['id'], 'role': t['role'], 'status': t['status'], 'result': t['result'], 'error': t['error']} for t in reviews]
        return {'summary': 'Independent reviews passed' if passed else 'Independent review rejected this implementation',
                'data': {'passed': passed, 'repairable': repairable, 'feedback': feedback},
                'evidence': [{'kind': 'review_aggregation', 'reviews': feedback}], 'tools': ['persisted_review_evidence']}
    if operation == 'dev_freeze':
        snapshot = source_snapshot(engine)
        path = freeze_path(engine, mission['id'])
        path.write_text(dump(snapshot))
        return {'summary': 'Accepted development source frozen', 'data': {'passed': True, 'files': len(snapshot)},
                'evidence': [{'kind': 'source_freeze', 'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}]}
    from .agent_runtime import AgentRuntime, validate_analysis_result
    from .agent_tools import ToolBroker
    from .context import build_context
    policy = json.loads(mission['policy'])
    policy['feature_frozen'] = freeze_path(engine, mission['id']).exists()
    policy['owned_temporary'] = {}  # No source file ownership can be invented by a model.
    events = []
    def tool_event(kind, data):
        events.append({'kind': kind, 'data': data})
        emit(engine, task_row, kind, data.get('name', data.get('tool', kind)), data)
    def before_action():
        # A provider call may outlive the source/Git state checked at run entry.
        # Recheck before broker actions; never reset/stash/accept external changes.
        from .engine import git_identity
        from .security import SecurityError
        identity = git_identity(engine.project_root)
        drift = any(mission[key] != identity[key] for key in identity)
        if drift or not engine.journal.reconcile_sources(mission):
            with engine.store.transaction() as db:
                db.execute("UPDATE missions SET status='BLOCKED',stop_requested=1,updated_at=? WHERE id=?", (now(), mission['id']))
                engine.store.event(db, mission['id'], 'development_guard_denied',
                    'Git/source drift during specialist work; broker action blocked', task_id=task_row['id'],
                    data={'git_drift': drift, 'current_git': identity, 'source_action_started': False})
            engine.store.checkpoint(mission['id'], 'Blocked active specialist action on Git/source drift', **identity)
            raise SecurityError('Git/source drift requires explicit operator reconciliation')
    broker = ToolBroker(engine.project_root, engine.artifacts_root / mission['id'], policy,
                        event_callback=tool_event, before_action=before_action)
    memory = build_context(engine.store, task_row, mission, engine.project_root)
    context.update(memory)
    context['operator_scope'] = {'writable_paths': policy['writable_paths'], 'test_pattern': policy.get('test_pattern', 'test*.py')}
    context.update(event=lambda kind, message, data: emit(engine, task_row, kind, message, data))
    feedback_ids = task_row['payload'].get('feedback_task_ids', [])
    context['repair_feedback'] = [{'task_id': t['id'], 'summary': (t['result'] or {}).get('summary'), 'findings': (t['result'] or {}).get('data', {}).get('findings'), 'tests': '\n'.join(item['result'].get('output', '') for item in (t['result'] or {}).get('data', {}).get('tool_results', []) if item.get('name') == 'run_tests')[-6000:] or (t['result'] or {}).get('data', {}).get('mandatory_tests', {}).get('output', '')[-3000:]} for t in engine.store.tasks(mission['id']) if t['id'] in feedback_ids]
    failure_evidence = []
    for old in engine.store.tasks(mission['id']):
        if (old['id'] in feedback_ids or (task_row['payload'].get('repair_round', 0) > 0 and old['role'] in {'QA', 'PRODUCT_ACCEPTANCE'} and old.get('superseded'))) and old['status'] == 'FAILED' and old['result']:
            evidence_ids = [r['id'] for r in engine.store.query('SELECT id FROM evidence WHERE task_id=?', (old['id'],))]
            failure_evidence.append({'task_id': old['id'], 'status': 'FAILED', 'persisted': True,
                'evidence_ids': evidence_ids, 'repair_round': old['payload'].get('repair_round', 0)})
    # Assessment is server-owned, based on goal/path risk and persisted repair evidence.
    text = (mission['goal'] + ' ' + ' '.join(task_row['payload'].get('affected_files', []))).casefold()
    risk = 'high' if any(word in text for word in ('security', 'credential', 'permission', 'authentication', 'database migration')) else 'low'
    complexity = 'complex' if len(mission['goal']) > 800 or risk == 'high' else 'simple'
    context.update(routing={'complexity': complexity, 'risk': risk,
        'repair_round': task_row['payload'].get('repair_round', 0), 'failure_evidence': failure_evidence,
        'capability': 'structured_json'}, watchdog=engine.watchdog,
        load_session=lambda: engine.journal.load(task_row['id']),
        save_session=lambda state: engine.journal.save(task_row, state),
        reconcile_tool=lambda call, tool_broker: engine.journal.reconcile_tool(task_row, call, tool_broker),
        capture_sources=lambda: engine.journal.capture_sources(mission['id']))
    final_options = {}
    if task_row['key'] == 'dev_plan':
        final_options = {
            'final_result_validator': lambda final: (validate_plan(final.get('plan'), engine.project_root), validate_plan_scope(final.get('plan'), policy)),
            'final_result_correction': PLAN_FINAL_CORRECTION + ' CODE affected_files must be nonempty and entirely within operator_scope.writable_paths. Delegate only this exact mission goal.',
            'final_result_response_profile': 'dev_plan_final',
        }
    elif (task_row['key'], task_row['role']) in {
            ('dev_architecture', 'ARCHITECT'), ('dev_research', 'RESEARCH')}:
        final_options = {
            'final_result_validator': validate_analysis_result,
            'final_result_correction': (
                'Return a final read-only analysis of this exact goal from already observed evidence. '
                'tool_calls must be empty. For completed status, result.findings must be a bounded '
                'nonempty string with the concrete design or confirmed local findings, source paths, '
                'compatibility criteria and limitations. Do not claim implementation or test success. '
                'Use rejected or blocked honestly if evidence cannot support completion; never use continue. '
                'Do not request more tools, broaden operator_scope, or invent facts.'),
            'final_result_response_profile': 'dev_analysis_final',
        }
    from .provider_preflight import status_for_task
    context['refresh_provider_health'] = lambda: status_for_task(engine, task_row)
    result = AgentRuntime(provider=engine.agent_provider).run(task_row, context, broker, **final_options)
    data = result.setdefault('data', {})
    if task_row['key'] == 'dev_plan' and data.get('passed'):
        validate_plan(data.get('plan'), engine.project_root)
    if task_row['role'] in {'QA', 'PRODUCT_ACCEPTANCE', 'SECURITY'}:
        # Independent failing tool evidence cannot be overwritten by a model's PASS.
        observations = data.get('tool_results', [])
        if any(item['name'] in {'run_tests', 'security_scan'} and item['result'].get('passed') is False for item in observations):
            data['passed'] = False
    # A model's opinion cannot replace actual tests/scans or the source freeze.
    if task_row['role'] in {'QA', 'PRODUCT_ACCEPTANCE'}:
        tests = broker.call(task_row['role'], 'run_tests', {})
        independent = [item['result'] for item in observations if item['name'] == 'run_tests' and item['result'].get('independent_tests_sha256') and item['result'].get('source_hashes') and item['result'].get('independent_review', {}).get('passed') is True and item['result']['independent_review'].get('tests_run', 0) > 0]
        data['independent_review_evidence'] = independent
        data['passed'] = data.get('passed', True) and bool(independent)
        data['mandatory_tests'] = tests
        data['passed'] = data.get('passed', True) and tests.get('passed') is True
        result['evidence'].append({'kind': 'mandatory_test_result', 'result': tests})
    if task_row['role'] == 'SECURITY':
        scan = broker.call('SECURITY', 'security_scan', {})
        data['mandatory_security'] = scan
        data['passed'] = data.get('passed', True) and scan.get('passed') is True
        result['evidence'].append({'kind': 'mandatory_security_scan', 'result': scan})
    if task_row['role'] == 'CLEANER':
        candidates = broker.call('CLEANER', 'cleanup_candidates', {})
        data['clean'] = data.get('passed', True) and not candidates.get('review', candidates.get('candidates', []))
        data['passed'] = data.get('passed', True) and data['clean']
        result['evidence'].append({'kind': 'mandatory_cleanup', 'result': candidates})
    if policy['feature_frozen']:
        expected = json.loads(freeze_path(engine, mission['id']).read_text())
        unchanged = expected == source_snapshot(engine)
        data['freeze_unchanged'] = unchanged
        data['passed'] = data.get('passed', True) and unchanged
    if task_row['role'] == 'CODE':
        diff = broker.call('CODE', 'git_diff', {})
        data['git_diff'] = diff
        writes = [item['result'] for item in data.get('tool_results', []) if item['name'] == 'write_file']
        changed = [item for item in writes if item.get('before_sha256') != item.get('sha256')]
        data['changed_by_this_attempt'] = [item['path'] for item in changed]
        data['passed'] = data.get('passed', True) and bool(diff.get('diff')) and bool(writes) and (bool(changed) or task_row['payload'].get('repair_round', 0) > 0)
        result['evidence'].append({'kind': 'code_diff', 'result': diff})
    data['tool_audit'] = events
    return result


def schedule_repair(engine, rejected_task, result):
    mission_id = rejected_task['mission_id']
    with engine.store.transaction() as db:
        mission = dict(db.execute('SELECT * FROM missions WHERE id=?', (mission_id,)).fetchone())
        persisted = db.execute('SELECT superseded,key FROM tasks WHERE id=?', (rejected_task['id'],)).fetchone()
        if persisted['superseded'] or persisted['key'] != f"dev_review_r{mission['repair_round']}":
            return False
        number = mission['repair_round'] + 1
        if number > mission['max_repairs'] or not result.get('data', {}).get('repairable'):
            engine.store.event(db, mission_id, 'repair_exhausted', 'Repair unavailable or configured budget exhausted', task_id=rejected_task['id'], data={'round': mission['repair_round'], 'limit': mission['max_repairs']})
            return False
        old_round = mission['repair_round']
        old = [dict(r) for r in db.execute('SELECT * FROM tasks WHERE mission_id=?', (mission_id,))]
        by_key = {r['key']: r['id'] for r in old}
        feedback = [by_key[f'dev_qa_r{old_round}'], by_key[f'dev_redteam_r{old_round}']]
        new = round_tasks(number, ('dev_architecture', 'dev_research', f'dev_code_r{old_round}'), feedback)
        old_by_key = {r['key']: r for r in old}
        for spec in new:
            previous_key = spec['key'].rsplit('_r', 1)[0] + '_r' + str(old_round)
            previous_payload = json.loads(old_by_key[previous_key]['payload'])
            for field in ('instruction', 'affected_files'):
                if field in previous_payload:
                    spec['payload'][field] = previous_payload[field]
        ids = {s['key']: uid('task') for s in new}
        all_ids = dict(by_key, **ids)
        for s in new:
            db.execute('INSERT INTO tasks(id,mission_id,key,role,operation,title,payload,status,stage,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                       (ids[s['key']], mission_id, s['key'], s['role'], s['operation'], s['title'], dump(s['payload']), s['status'], s['stage'], s['max_attempts'], now(), now()))
        for s in new:
            for dep in s['dependencies']:
                db.execute('INSERT INTO dependencies VALUES(?,?)', (ids[s['key']], all_ids[dep]))
        for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review'):
            db.execute('UPDATE tasks SET superseded=1 WHERE id=?', (by_key[f'{prefix}_r{old_round}'],))
        db.execute('DELETE FROM dependencies WHERE task_id=?', (by_key['dev_freeze'],))
        db.execute('INSERT INTO dependencies VALUES(?,?)', (by_key['dev_freeze'], ids[f'dev_review_r{number}']))
        # A cutoff after rejection may already have propagated dependency blocks.
        # Re-arm only unstarted downstream tasks; never erase executed attempts.
        for key in ('dev_freeze', 'dev_cleaner', 'dev_security', 'dev_final_qa'):
            task_id = by_key[key]
            blocked = db.execute("SELECT id FROM tasks WHERE id=? AND status='BLOCKED' AND attempt=0 AND error LIKE 'Blocked by dependency:%'", (task_id,)).fetchone()
            if blocked:
                db.execute("UPDATE tasks SET status='WAITING',error=NULL WHERE id=?", (task_id,))
                db.execute("UPDATE problems SET status='RESOLVED' WHERE task_id=? AND status='OPEN'", (task_id,))
        db.execute("UPDATE tasks SET status='WAITING',error=NULL WHERE id=? AND attempt=0", (by_key['dev_freeze'],))
        db.execute('UPDATE missions SET repair_round=?,clean=0 WHERE id=?', (number, mission_id))
        engine.store.event(db, mission_id, 'repair_scheduled', 'Independent rejection returned to CODE with persisted feedback', task_id=ids[f'dev_code_r{number}'], source='PRODUCT_ACCEPTANCE', target='CODE', data={'repair_round': number, 'previous_round': old_round, 'feedback_task_ids': feedback, 'reason': result['summary']})
        db.execute('INSERT INTO decisions VALUES(?,?,?,?,?,?)', (uid('decision'), mission_id, now(), 'repair', 'New revision tasks created; historical attempts and rejected evidence preserved', dump({'round': number, 'feedback': feedback})))
    engine.store.checkpoint(mission_id, f'Repair round {number} scheduled')
    return True


def recover_repairs(engine, mission_id):
    """Complete a repair transition interrupted after durable rejection evidence."""
    for rejected in engine.store.tasks(mission_id):
        if rejected['operation'] == 'dev_review' and rejected['status'] == 'FAILED' and not rejected['superseded'] and rejected['result']:
            schedule_repair(engine, rejected, rejected['result'])


PLAN_FINAL_CORRECTION = (
    'Final dev_plan result must include result.plan as a JSON array of 3–16 assignments. '
    'Every assignment must contain exactly role, instruction, affected_files. '
    'Allowed roles: ARCHITECT, RESEARCH, CODE, QA, PRODUCT_ACCEPTANCE, SECURITY, CLEANER. '
    'ARCHITECT, CODE and QA are mandatory. Instructions must be strings of 3–3000 characters; '
    'affected_files must be a list of at most 12 relative path strings. '
    'Return the complete FINAL response now with tool_calls=[]. Do not request tools again.'
)


def validate_plan_contract(plan):
    from .agent_runtime import MalformedModelOutput
    roles = {'ARCHITECT', 'RESEARCH', 'CODE', 'QA', 'PRODUCT_ACCEPTANCE', 'SECURITY', 'CLEANER'}
    if not isinstance(plan, list) or not 3 <= len(plan) <= 16:
        raise MalformedModelOutput('Plan requires 3–16 specialist assignments')
    assigned = set()
    for item in plan:
        if not isinstance(item, dict) or set(item) != {'role', 'instruction', 'affected_files'}:
            raise MalformedModelOutput('Plan assignment requires role, instruction, affected_files')
        if not isinstance(item['role'], str) or item['role'] not in roles or not isinstance(item['instruction'], str) or not 3 <= len(item['instruction']) <= 3000:
            raise MalformedModelOutput('Invalid specialist role or bounded instruction')
        paths = item['affected_files']
        if not isinstance(paths, list) or len(paths) > 12 or any(not isinstance(p, str) for p in paths):
            raise MalformedModelOutput('Invalid affected paths')
        assigned.add(item['role'])
    if not {'ARCHITECT', 'CODE', 'QA'} <= assigned:
        raise MalformedModelOutput('Architecture, code and independent QA assignments are mandatory')


def validate_plan_scope(plan, policy):
    from .agent_runtime import MalformedModelOutput
    validate_plan_contract(plan)
    from pathlib import PurePosixPath
    writable = policy['writable_paths']
    for item in plan:
        if item['role'] != 'CODE':
            continue
        if not item['affected_files']:
            raise MalformedModelOutput('CODE delegation requires affected files in the operator write scope')
        for path in item['affected_files']:
            parsed = PurePosixPath(path)
            if (not path or parsed.is_absolute() or '..' in parsed.parts
                    or '\\' in path or '\x00' in path or parsed.as_posix() != path):
                raise MalformedModelOutput('CODE affected files must be canonical relative paths')
            if not any(path.startswith(prefix) if prefix.endswith('/') else path == prefix
                       for prefix in writable):
                raise MalformedModelOutput('CODE delegation exceeds the operator write scope')


def validate_plan(plan, root):
    validate_plan_contract(plan)
    for item in plan:
        for path in item['affected_files']:
            safe_path(root, path)


def apply_plan(db, engine, task_row, result):
    """Map model-delegated instructions onto server-owned roles, without granting tools."""
    plan = result['data']['plan']
    validate_plan_scope(plan, json.loads(db.execute('SELECT policy FROM missions WHERE id=?', (task_row['mission_id'],)).fetchone()['policy']))
    for row in db.execute("SELECT id,role,payload FROM tasks WHERE mission_id=? AND status='WAITING'", (task_row['mission_id'],)).fetchall():
        assignments = [item for item in plan if item['role'] == row['role']]
        if not assignments:
            continue
        payload = json.loads(row['payload'])
        payload['instruction'] += '\nMission-specific delegation: ' + '\n'.join(item['instruction'] for item in assignments)
        payload['affected_files'] = list(dict.fromkeys(path for item in assignments for path in item['affected_files']))[:12]
        db.execute('UPDATE tasks SET payload=? WHERE id=?', (dump(payload), row['id']))
    engine.store.event(db, task_row['mission_id'], 'specialist_assignments', 'Validated model assignments delegated into the server-owned graph', task_id=task_row['id'], source='ORCHESTRATOR', target='Agents', data={'assignments': plan})
