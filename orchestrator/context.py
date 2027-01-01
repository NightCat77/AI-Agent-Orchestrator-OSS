"""Budgeted task-specific retrieval from durable state and authorized source files."""
from __future__ import annotations

import hashlib
import json
import re

from .security import SecurityError, read_source

CONTEXT_BUDGET = 24000


def _tokens(text):
    return set(re.findall(r'[\w.-]{3,}', str(text).lower()))


def _redact(value):
    from .security import redact_value
    return redact_value(value)


def _bounded(value, limit):
    value = _redact(value)
    text = json.dumps(value, ensure_ascii=False)
    if len(text) <= limit:
        return value, False
    return {'excerpt': text[:max(0, limit - 100)], 'truncated': True, 'original_chars': len(text)}, True


def build_context(store, task, mission, project_root, *, budget=CONTEXT_BUDGET):
    """Return goal, compact dependency_results, project_memory and provenance.

    Recency limits bound SQLite reads; lexical overlap ranks candidates. We read
    only explicitly affected source paths, never an arbitrary repository dump.
    Provenance identifies omissions so truncated context is not mistaken for full
    evidence. Callers may add event callbacks and local runtime paths afterward.
    """
    if not isinstance(budget, int) or not 4000 <= budget <= 32000:
        raise ValueError('Context budget must be between 4000 and 32000 characters')
    payload = task.get('payload', {})
    query = _tokens(mission.get('goal', '') + ' ' + task.get('title', '') + ' ' + str(payload.get('instruction', '')))
    affected = list(payload.get('affected_files', [])) if isinstance(payload.get('affected_files', []), list) else []
    for dep in store.tasks(mission['id']):
        if dep['id'] in task.get('dependencies', []):
            paths = (dep.get('result') or {}).get('data', {}).get('affected_files', [])
            if isinstance(paths, list):
                affected.extend(p for p in paths if isinstance(p, str) and p not in affected)
    if not isinstance(affected, list):
        affected = []
    affected = [p for p in affected if isinstance(p, str)][:12]
    query |= _tokens(' '.join(affected))
    retrieval = {'strategy': 'dependency-first + lexical overlap with recency tie-break', 'budget_chars': budget,
                 'selected': [], 'omitted': [], 'truncated': [], 'affected_files': affected}
    memory = {'charter': None, 'decisions': [], 'previous_evidence': [], 'affected_sources': []}
    result = {'goal': _redact(mission.get('goal', ''))[:4000], 'mission_id': mission['id'],
              'dependency_results': {}, 'project_memory': memory, 'retrieval': retrieval}
    # Keep metadata space reserved. Each selected item is independently bounded.
    remaining = budget - len(json.dumps(result, ensure_ascii=False)) - 2000
    def take(value, source, cap=2500):
        nonlocal remaining
        if remaining < 250:
            retrieval['omitted'].append({'source': source, 'reason': 'context budget'})
            return None
        bounded, truncated = _bounded(value, min(cap, remaining))
        remaining -= len(json.dumps(bounded, ensure_ascii=False)) + 60
        retrieval['selected'].append(source)
        if truncated:
            retrieval['truncated'].append(source)
        return bounded

    dependencies = set(task.get('dependencies', []))
    if dependencies:
        placeholders = ','.join('?' for _ in dependencies)
        rows = store.query('SELECT id,key,result,status FROM tasks WHERE mission_id=? AND id IN (' + placeholders + ') ORDER BY rowid',
                           (mission['id'], *sorted(dependencies)))
        for row in rows:
            raw = json.loads(row['result']) if row['result'] else None
            # Do not feed back prompts, full conversation rounds or duplicate tool
            # evidence; keep outcome and factual observations needed downstream.
            if isinstance(raw, dict):
                data = raw.get('data', {})
                compact_data = {k: v for k, v in data.items() if k not in {'prompt', 'rounds', 'structured_response', 'tool_evidence', 'tool_audit', 'tool_results'}} if isinstance(data, dict) else data
                raw = {'summary': raw.get('summary'), 'data': compact_data, 'task_status': row['status']}
            value = take(raw, 'task:' + row['id'], max(1500, min(5000, remaining // max(1, len(rows)))))
            if value is not None:
                result['dependency_results'][row['key']] = value
    try:
        charter = read_source(project_root, 'docs/PROJECT_CHARTER.md').decode('utf-8', errors='replace')
        memory['charter'] = take({'path': 'docs/PROJECT_CHARTER.md', 'content': charter}, 'file:docs/PROJECT_CHARTER.md', 2500)
    except (OSError, SecurityError):
        retrieval['omitted'].append({'source': 'file:docs/PROJECT_CHARTER.md', 'reason': 'unavailable or source policy'})

    candidates = []
    for row in store.query('SELECT id,kind,description,data FROM decisions WHERE mission_id=? OR mission_id IS NULL ORDER BY created_at DESC LIMIT 40', (mission['id'],)):
        value = {'id': row['id'], 'kind': row['kind'], 'description': row['description'], 'data': json.loads(row['data'])}
        score = len(query & _tokens(row['description'] + ' ' + row['kind']))
        if score or row['kind'] in {'repair', 'repair_requested', 'feature_freeze', 'charter'}:
            candidates.append((score + 2, 'decisions', 'decision:' + row['id'], value))
    for row in store.query('SELECT id,task_id,data FROM evidence WHERE mission_id=? ORDER BY created_at DESC LIMIT 60', (mission['id'],)):
        if row['task_id'] in dependencies:
            continue
        raw = json.loads(row['data'])
        if isinstance(raw, dict):
            raw = {k: v for k, v in raw.items() if k not in {'prompt', 'rounds'}}
            if isinstance(raw.get('response'), dict):
                response = raw['response']
                raw['response'] = {k: response[k] for k in ('reasoning_summary', 'result', 'blockers') if k in response}
        value = {'id': row['id'], 'task_id': row['task_id'], 'data': raw}
        score = len(query & _tokens(json.dumps(raw, ensure_ascii=False)[:8000]))
        if score:
            candidates.append((score, 'previous_evidence', 'evidence:' + row['id'], value))
    candidates.sort(key=lambda row: row[0], reverse=True)
    for _, category, source, value in candidates[:8]:
        item = take(value, source, 1500)
        if item is not None:
            memory[category].append(item)
    if len(candidates) > 8:
        retrieval['omitted'].append({'source': 'ranked memory candidates', 'count': len(candidates) - 8, 'reason': 'top eight retrieval cap'})
    for path in affected:
        try:
            content = read_source(project_root, path)
            if b'\x00' in content:
                retrieval['omitted'].append({'source': 'file:' + path, 'reason': 'binary file'})
                continue
            item = take({'path': path, 'sha256': hashlib.sha256(content).hexdigest(), 'content': content.decode('utf-8', errors='replace')}, 'file:' + path, 3000)
            if item is not None:
                memory['affected_sources'].append(item)
        except (OSError, SecurityError):
            retrieval['omitted'].append({'source': 'file:' + path, 'reason': 'unavailable or source policy'})
    retrieval['returned_chars'] = len(json.dumps(result, ensure_ascii=False))
    if retrieval['returned_chars'] > budget:
        raise ValueError('Context provenance exceeded the retrieval budget')
    return result
