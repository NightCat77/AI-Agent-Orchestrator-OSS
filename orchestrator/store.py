"""SQLite state journal. Every lifecycle mutation and its event share a transaction."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .security import redact_text, redact_value


def now():
    return datetime.now(timezone.utc).isoformat()


def uid(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA busy_timeout=30000")
        self.connection.executescript('''
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS missions(
          id TEXT PRIMARY KEY, goal TEXT NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL, git_sha TEXT, git_branch TEXT,
          stop_requested INTEGER NOT NULL DEFAULT 0, report TEXT, clean INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS tasks(
          id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id), key TEXT NOT NULL,
          role TEXT NOT NULL, operation TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL,
          status TEXT NOT NULL, stage TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 2, result TEXT, error TEXT,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          UNIQUE(mission_id,key));
        CREATE TABLE IF NOT EXISTS dependencies(
          task_id TEXT NOT NULL REFERENCES tasks(id), dependency_id TEXT NOT NULL REFERENCES tasks(id),
          PRIMARY KEY(task_id,dependency_id));
        CREATE TABLE IF NOT EXISTS attempts(
          id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES tasks(id), number INTEGER NOT NULL,
          status TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, error TEXT,
          UNIQUE(task_id,number));
        CREATE TABLE IF NOT EXISTS evidence(
          id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id),
          task_id TEXT REFERENCES tasks(id), created_at TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT, task_id TEXT,
          timestamp TEXT NOT NULL, type TEXT NOT NULL, source TEXT NOT NULL,
          target TEXT, message TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS checkpoints(
          id TEXT PRIMARY KEY, mission_id TEXT NOT NULL REFERENCES missions(id),
          created_at TEXT NOT NULL, git_sha TEXT, git_branch TEXT, reason TEXT NOT NULL,
          snapshot TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS decisions(
          id TEXT PRIMARY KEY, mission_id TEXT REFERENCES missions(id), created_at TEXT NOT NULL,
          kind TEXT NOT NULL, description TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS problems(
          id TEXT PRIMARY KEY, mission_id TEXT REFERENCES missions(id), task_id TEXT,
          created_at TEXT NOT NULL, status TEXT NOT NULL, description TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS agents(role TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS integrations(id TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS tasks_mission ON tasks(mission_id,status);
        CREATE INDEX IF NOT EXISTS events_mission ON events(mission_id,id);
        ''')
        # Additive migration: phase-one state and task identities remain intact.
        additions = {
            'missions': {'mode': "TEXT NOT NULL DEFAULT 'audit'", 'policy': "TEXT NOT NULL DEFAULT '{}'", 'repair_round': 'INTEGER NOT NULL DEFAULT 0', 'max_repairs': 'INTEGER NOT NULL DEFAULT 2', 'baseline': "TEXT NOT NULL DEFAULT '{}'"},
            'tasks': {'superseded': 'INTEGER NOT NULL DEFAULT 0'},
            'attempts': {'result': 'TEXT'},
        }
        for table, columns in additions.items():
            present = {row[1] for row in self.connection.execute('PRAGMA table_info(' + table + ')')}
            for name, definition in columns.items():
                if name not in present:
                    self.connection.execute('ALTER TABLE ' + table + ' ADD COLUMN ' + name + ' ' + definition)
        self.connection.execute("INSERT OR REPLACE INTO metadata VALUES('schema_version','2')")
        self.connection.commit()
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def transaction(self):
        with self._lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                yield self.connection
                self.connection.commit()
            except BaseException:
                self.connection.rollback()
                raise

    def query(self, sql, params=()):
        with self._lock:
            return [dict(row) for row in self.connection.execute(sql, params).fetchall()]

    def mission(self, mission_id):
        rows = self.query("SELECT * FROM missions WHERE id=?", (mission_id,))
        if not rows:
            raise KeyError(f"Unknown mission: {mission_id}")
        return rows[0]

    def tasks(self, mission_id=None):
        rows = self.query("SELECT * FROM tasks" + (" WHERE mission_id=?" if mission_id else "") + " ORDER BY created_at,rowid", (mission_id,) if mission_id else ())
        deps = self.query("SELECT task_id,dependency_id FROM dependencies")
        by_id = {}
        for dep in deps:
            by_id.setdefault(dep['task_id'], []).append(dep['dependency_id'])
        for row in rows:
            row['payload'] = json.loads(row['payload'])
            row['result'] = json.loads(row['result']) if row['result'] else None
            row['dependencies'] = by_id.get(row['id'], [])
        return rows

    @staticmethod
    def event(db, mission_id, kind, message, task_id=None, source='ORCHESTRATOR', target=None, data=None):
        db.execute("INSERT INTO events(mission_id,task_id,timestamp,type,source,target,message,data) VALUES(?,?,?,?,?,?,?,?)", (mission_id, task_id, now(), kind, source, target, redact_text(message), dump(redact_value(data or {}))))

    def decision(self, mission_id, kind, description, data=None):
        with self.transaction() as db:
            db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?)", (uid('decision'), mission_id, now(), kind, redact_text(description), dump(redact_value(data or {}))))
            self.event(db, mission_id, 'decision', description, data=data)

    def checkpoint(self, mission_id, reason, git_sha=None, git_branch=None):
        with self.transaction() as db:
            mission = dict(db.execute("SELECT * FROM missions WHERE id=?", (mission_id,)).fetchone())
            tasks = [dict(r) for r in db.execute("SELECT id,key,status,attempt,error FROM tasks WHERE mission_id=? ORDER BY rowid", (mission_id,))]
            snapshot = {'mission': mission, 'tasks': tasks, 'next_actions': [r['key'] for r in tasks if r['status'] != 'DONE']}
            db.execute("INSERT INTO checkpoints VALUES(?,?,?,?,?,?,?)", (uid('checkpoint'), mission_id, now(), git_sha, git_branch, redact_text(reason), dump(redact_value(snapshot))))
            self.event(db, mission_id, 'checkpoint', reason)

    def close(self):
        with self._lock:
            self.connection.close()
