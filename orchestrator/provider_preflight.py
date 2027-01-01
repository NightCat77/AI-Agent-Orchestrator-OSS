"""Fresh provider health is a budgeted runtime operation, never cached fiction."""
from .store import dump, now, uid
from .watchdog import LimitPause


def status_for_task(engine, task):
    from .development import provider_status, provider_available
    status = provider_status(engine, probe=False)
    if provider_available(status):
        return status
    probe = getattr(engine.agent_provider, 'budgeted_probe', None)
    if not status.get('configured') or probe is None:
        return status
    mission = {'id': task['mission_id']}
    routes = {}

    def before(route):
        reservation = engine.watchdog.before(task, route, estimated_input_tokens=512)
        routes[reservation] = route
        with engine.store.transaction() as db:
            engine.store.event(db, mission['id'], 'provider_health_route', route['reason'],
                               task_id=task['id'], data={'route': route, 'reservation_id': reservation})
        return reservation

    def after(reservation, metrics):
        engine.watchdog.after(reservation, metrics)
        with engine.store.transaction() as db:
            engine.store.event(db, mission['id'], 'provider_health_result',
                               'Provider health request accounted; availability still requires nonce validation',
                               task_id=task['id'], data={'route': routes[reservation],
                                   'reservation_id': reservation, 'metrics': metrics})

    return probe(before, after)


def resume_provider(engine, mission):
    from .development import provider_status
    tasks = engine.store.tasks(mission['id'])
    by_id = {task['id']: task for task in tasks}
    candidates = [task for task in tasks
                  if not task.get('superseded') and task['operation'] == 'agent_development'
                  and all(by_id[dependency]['status'] == 'DONE' for dependency in task['dependencies'])
                  and (task['status'] in {'READY', 'REVIEW', 'WAITING', 'PAUSED_LIMIT'}
                       or (task['key'] == 'dev_plan' and task['status'] == 'BLOCKED' and task['attempt'] == 0))]
    if not candidates:
        return provider_status(engine, probe=False), False
    # A durable model response can be reconciled without spending a new call.
    # Later inference in the same task uses its per-call refresh guard.
    candidates = [task for task in candidates
                  if (engine.journal.load(task['id']) or {}).get('pending_response') is None]
    if not candidates:
        return provider_status(engine, probe=False), False
    task = candidates[0]
    try:
        return status_for_task(engine, task), True
    except LimitPause as pause:
        from .engine import git_identity
        with engine.store.transaction() as db:
            db.execute("UPDATE tasks SET status='PAUSED_LIMIT',error=?,updated_at=? WHERE id=?",
                       (dump(pause.data), now(), task['id']))
            db.execute("UPDATE missions SET status='PAUSED_LIMIT',stop_requested=1,updated_at=? WHERE id=?",
                       (now(), task['mission_id']))
            engine.store.event(db, task['mission_id'], 'limit_paused',
                               'Mission paused before provider health inference; no new task attempt',
                               task_id=task['id'], data=pause.data)
            db.execute('INSERT INTO evidence VALUES(?,?,?,?,?)',
                       (uid('evidence'), task['mission_id'], task['id'], now(), dump({'kind':'limit_pause', **pause.data})))
        engine.store.checkpoint(task['mission_id'], 'PAUSED_LIMIT: provider preflight needs replenished budget',
                                **git_identity(engine.project_root))
        return None, True
