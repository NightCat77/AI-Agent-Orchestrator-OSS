"""Durable specialist sessions and conservative source reconciliation."""
from __future__ import annotations
import hashlib
import json
from .store import dump, now


class RuntimeJournal:
    def __init__(self, engine):
        self.engine = engine
        self.store = engine.store
        with self.store.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS agent_sessions(task_id TEXT PRIMARY KEY, mission_id TEXT NOT NULL, state TEXT NOT NULL, updated_at TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS source_guards(mission_id TEXT PRIMARY KEY, snapshot TEXT NOT NULL, updated_at TEXT NOT NULL)')

    def load(self, task_id):
        rows = self.store.query('SELECT state FROM agent_sessions WHERE task_id=?', (task_id,))
        return json.loads(rows[0]['state']) if rows else None

    def save(self, task, state):
        from .agent_runtime import _redact, AgentRuntimeError
        # A checkpoint must not turn a secret-bearing write into a different write.
        if dump(_redact(state)) != dump(state):
            raise AgentRuntimeError('Credential-shaped specialist state cannot be persisted')
        with self.store.transaction() as db:
            db.execute('INSERT OR REPLACE INTO agent_sessions VALUES(?,?,?,?)', (task['id'], task['mission_id'], dump(state), now()))

    def capture_sources(self, mission_id, snapshot=None):
        if snapshot is None:
            from .development import source_snapshot
            snapshot = source_snapshot(self.engine)
        with self.store.transaction() as db:
            db.execute('INSERT OR REPLACE INTO source_guards VALUES(?,?,?)', (mission_id, dump(snapshot), now()))
        return snapshot

    def reconcile_sources(self, mission, accept=False):
        from .development import source_snapshot
        current = source_snapshot(self.engine)
        rows = self.store.query('SELECT snapshot FROM source_guards WHERE mission_id=?', (mission['id'],))
        saved = json.loads(rows[0]['snapshot']) if rows else json.loads(mission['baseline'])
        expected = dict(saved)
        intents = []
        for row in self.store.query('SELECT task_id,state FROM agent_sessions WHERE mission_id=?', (mission['id'],)):
            session = json.loads(row['state'])
            call = session.get('pending_tool')
            if not isinstance(call, dict) or call.get('name') != 'write_file':
                continue
            args = call['arguments']
            path, content = args.get('path'), args.get('content')
            if not isinstance(path, str) or not isinstance(content, str):
                continue
            sha = hashlib.sha256(content.encode()).hexdigest()
            if saved.get(path) == args.get('expected_sha256') and current.get(path) == sha:
                expected[path] = sha
                intents.append({'task_id': row['task_id'], 'path': path, 'sha256': sha,
                                'original_execution': 'UNKNOWN', 'observed_state': 'matches persisted write intent'})
        matches = current == expected
        if matches or accept:
            self.capture_sources(mission['id'], current)
        if current != saved:
            with self.store.transaction() as db:
                self.store.event(db, mission['id'], 'source_reconciled' if matches else 'source_drift_accepted' if accept else 'source_drift',
                    'Source state compared with durable guard and pending write intents',
                    data={'matches': matches, 'operator_accepted': accept,
                          'changed_paths': sorted(p for p in set(saved)|set(current) if saved.get(p)!=current.get(p)), 'intents': intents})
        return matches or accept

    def reconcile_tool(self, task, call, broker):
        if call['name'] != 'write_file':
            return None
        args = call['arguments']
        # Reapply the same path/permission checks before recognizing a state match.
        path = broker._path(args['path'], write=True)
        desired = hashlib.sha256(args['content'].encode()).hexdigest()
        if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == desired:
            with self.store.transaction() as db:
                self.store.event(db, task['mission_id'], 'write_intent_reconciled',
                    'Observed source matches durable pending write; no repeated write', task_id=task['id'],
                    data={'path': args['path'], 'sha256': desired, 'original_execution': 'UNKNOWN'})
            return {'path': args['path'], 'before_sha256': args['expected_sha256'], 'sha256': desired,
                    'reconciled': True, 'original_execution': 'UNKNOWN', 'write_executed_now': False}
        return None
