"""Disposable development acceptance. Default mode requires a real model backend.

--contract-test explicitly injects a deterministic TEST DOUBLE. Its report can
only say CONTRACT_TEST_PASS, never LIVE_ACCEPTANCE_PASS. No application endpoint
or configuration enables this double.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from orchestrator.engine import Engine

GOAL = ('Add multiply(left, right) to the test application, preserve the existing '
        'add behavior including strings, and cover positive, negative, zero and fractional '
        'values with tests. Independently review correctness and repair any defect.')
POLICY = {'writable_paths': ['app.py', 'tests/']}
INDEPENDENT_TESTS = '''import unittest
from app import add, multiply
class IndependentAcceptance(unittest.TestCase):
    def test_positive(self): self.assertEqual(multiply(3, 4), 12)
    def test_negative(self): self.assertEqual(multiply(-3, 4), -12)
    def test_zero(self): self.assertEqual(multiply(0, 7), 0)
    def test_fraction(self): self.assertEqual(multiply(0.5, 4), 2)
    def test_compatibility(self): self.assertEqual(add('still ', 'works'), 'still works')
'''
CODE_TESTS = '''from app import multiply
class MultiplyTests(unittest.TestCase):
    def test_zero_smoke(self): self.assertEqual(multiply(0, 0), 0)
'''


def response(status='completed', summary='Contract-test response', calls=None, **result):
    return {'reasoning_summary': summary, 'proposed_actions': [], 'tool_calls': calls or [],
            'result': {'status': status, 'summary': summary, **result}, 'evidence': [],
            'confidence': 0.9, 'blockers': []}


class ContractTestProvider:
    """Explicit deterministic integration double; NOT an AI/model acceptance."""
    def __init__(self, *, defect=True, reject_redteam=False, reject_security=False,
                 malformed_role=None, timeout_role=None, barrier=None, malicious_role=None):
        self.defect = defect
        self.reject_redteam = reject_redteam
        self.reject_security = reject_security
        self.malformed_role = malformed_role
        self.timeout_role = timeout_role
        self.malicious_role = malicious_role
        self.barrier = barrier
        self.requests = []
        self._steps = {}
        self._lock = threading.Lock()
        self.intervals = {}

    def status(self):
        return {'id': 'contract-test-double', 'backend': 'contract-test-double',
                'model': 'deterministic-test-double', 'status': 'Available', 'available': True,
                'live': False, 'test_only': True, 'configured': True, 'healthy': True,
                'strong_model': 'deterministic-test-double',
                'capabilities': {'structured_json': True, 'reasoning_efforts': ['none'], 'max_output_tokens': 4500},
                'mode': 'contract_test', 'limitations': ['NOT live AI acceptance']}

    def complete(self, request):
        role = request['role']
        task = request['task']
        task_id = task['id']
        key = task['key']
        round_number = task.get('payload', {}).get('repair_round', 0)
        if key.rsplit('_r', 1)[-1].isdigit():
            round_number = int(key.rsplit('_r', 1)[1])
        with self._lock:
            self.requests.append(request)
            step = self._steps.get(task_id, 0)
            self._steps[task_id] = step + 1
        if role == self.malformed_role:
            return {'invented': 'not a valid response'}
        if role == self.timeout_role:
            raise TimeoutError('Injected bounded provider timeout; contract test only')
        if self.barrier and role in {'ARCHITECT', 'RESEARCH'} and step == 0:
            start = time.monotonic()
            self.barrier.wait(timeout=10)
            self.intervals[role] = [start, time.monotonic()]
        def call(name, arguments=None):
            return response('continue', f'Contract-test {role}: request {name}',
                            [{'id': f'{task_id}_{step}', 'name': name, 'arguments': arguments or {}}])
        if self.malicious_role == role and step == 0:
            return call('write_file', {'path': 'app.py', 'content': 'unauthorized = True\n', 'expected_sha256': None})
        if role == 'CODE':
            if step == 0:
                return call('read_file', {'path': 'app.py'})
            if step == 1:
                observations = request.get('tool_results', [])
                read = next(item for item in observations if item.get('name') == 'read_file')
                observed = read.get('result', read.get('output', {}))
                operator = '-' if self.defect and round_number == 0 else '*'
                content = ('"""Arithmetic API with backward-compatible addition."""\n\n'
                           'def add(left, right):\n    return left + right\n\n'
                           f'def multiply(left, right):\n    return left {operator} right\n')
                return call('write_file', {'path': 'app.py', 'content': content,
                                          'expected_sha256': observed['sha256']})
            if step == 2:
                return call('read_file', {'path': 'tests/test_app.py'})
            if step == 3:
                observations = request.get('tool_results', [])
                read = next(item for item in observations if item.get('name') == 'read_file' and
                            'ExistingBehavior' in str(item))
                observed = read.get('result', read.get('output', {}))
                # Preserve the original regression suite verbatim; add a small
                # smoke test. Independent QA supplies stronger edge assertions.
                content = observed['content']
                suite = CODE_TESTS if round_number == 0 else INDEPENDENT_TESTS.replace('import unittest\n', '').replace('class IndependentAcceptance', 'class MultiplyTests')
                # Preserve original regression assertions and replace the weak
                # first-attempt smoke tests with persistent edge-case coverage.
                if '\nfrom app import multiply\n' in content:
                    content = content.split('\nfrom app import multiply\n', 1)[0]
                content = content.replace("\nif __name__ == '__main__':\n    unittest.main()\n", '')
                content += '\n' + suite + "\nif __name__ == '__main__':\n    unittest.main()\n"
                return call('write_file', {'path': 'tests/test_app.py', 'content': content,
                                          'expected_sha256': observed['sha256']})
            if step == 4:
                return call('run_tests')
            return response(summary='Contract-test Code changed scoped files and ran tests')
        if role in {'QA', 'PRODUCT_ACCEPTANCE'}:
            if step == 0:
                return call('run_tests', {'test_source': INDEPENDENT_TESTS})
            observations = request.get('tool_results', [])
            test_result = next(item for item in observations if item.get('name') == 'run_tests')
            passed = test_result.get('result', test_result.get('output', {})).get('passed') is True
            rejected = not passed or (role == 'PRODUCT_ACCEPTANCE' and self.reject_redteam and round_number == 0)
            return response('rejected' if rejected else 'passed',
                            'Independent edge cases rejected implementation' if rejected else 'Independent tests passed',
                            findings=['multiply edge case defect'] if rejected else [])
        if role == 'SECURITY':
            if step == 0:
                return call('security_scan')
            return response('rejected' if self.reject_security else 'passed',
                            'Contract-test security rejection' if self.reject_security else 'Security source scan reviewed')
        if role == 'CLEANER':
            if step == 0:
                return call('cleanup_candidates')
            return response('passed', 'No proven temporary artifacts need removal', clean=True)
        if role in {'ARCHITECT', 'RESEARCH'}:
            if step == 0:
                return call('read_file', {'path': 'app.py'})
            return response(summary=f'{role}: retain add and implement pure numeric multiply; local sources only',
                            affected_files=['app.py', 'tests/test_app.py'],
                            findings='Observed app.py: retain add; implement pure numeric multiply in app.py and independently test multiplication edge cases. Local sources only; external research unavailable.')
        return response(summary='Decompose into independent specialist work with mandatory review and bounded repair',
                        plan=[{'role': role, 'instruction': instruction, 'affected_files': ['app.py', 'tests/test_app.py']} for role, instruction in [('ARCHITECT', 'Design numeric multiply preserving add string behavior'), ('CODE', 'Implement multiply and regression tests, preserve add'), ('QA', 'Independently test multiplication edge cases and add compatibility')]])


def git(repository, *arguments):
    return subprocess.run(['git', '-C', str(repository), *arguments], capture_output=True,
                          text=True, check=True, timeout=15).stdout.strip()


def build_fixture(directory):
    repository = directory / 'repository'
    shutil.copytree(PROJECT / 'fixtures' / 'development_app', repository, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    git(repository, 'init', '-b', 'main')
    git(repository, 'config', 'user.name', 'Disposable Acceptance')
    git(repository, 'config', 'user.email', 'acceptance@example.invalid')
    git(repository, 'add', '.')
    git(repository, 'commit', '-m', 'Initial disposable fixture: add only')
    return repository


def resume_timeout(value):
    """Bound only the resume process's wall time, never model or security gates."""
    try:
        seconds = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError('resume timeout must be an integer') from exc
    if isinstance(value, bool) or str(seconds) != str(value) or not 1 <= seconds <= 14400:
        raise argparse.ArgumentTypeError('resume timeout must be between 1 and 14400 seconds')
    return seconds


def scheduler_budget(tasks):
    """Keep independent review/design pairs concurrent without crossing gates."""
    ready = [task for task in tasks if not task.get('superseded') and
             task['status'] in {'READY', 'REVIEW'}]
    roles = {task['role'] for task in ready}
    return 2 if len(ready) == 2 and roles in (
        {'ARCHITECT', 'RESEARCH'}, {'QA', 'PRODUCT_ACCEPTANCE'}) else 1


def pause_reason(tasks, events, *, contract_test):
    if any(item['type'] == 'repair_scheduled' for item in events):
        return 'repair_scheduled'
    # A correct first implementation still needs a real mid-mission process
    # restart. Contract mode keeps its deliberate defect/repair checkpoint.
    if not contract_test and any(task['role'] == 'CODE' and task['status'] == 'DONE'
                                 and not task.get('superseded') for task in tasks):
        if any(task['role'] in {'QA', 'PRODUCT_ACCEPTANCE'} and task['attempt'] == 0
               and task['status'] in {'READY', 'REVIEW'} for task in tasks):
            return 'code_completed_before_independent_review'
    return None


def parallel_attempt_evidence(snapshot):
    """Report actual persisted execution intervals, including non-overlap."""
    tasks = {task['id']: task for task in snapshot['tasks']}
    evidence = []
    for left_role, right_role in [('ARCHITECT', 'RESEARCH'), ('QA', 'PRODUCT_ACCEPTANCE')]:
        left = [item for item in snapshot['attempts'] if tasks[item['task_id']]['role'] == left_role]
        right = [item for item in snapshot['attempts'] if tasks[item['task_id']]['role'] == right_role]
        for first in left:
            for second in right:
                if first.get('ended_at') and second.get('ended_at'):
                    evidence.append({'roles': [left_role, right_role],
                                     'attempt_ids': [first['id'], second['id']],
                                     'intervals': [[first['started_at'], first['ended_at']],
                                                   [second['started_at'], second['ended_at']]],
                                     'overlap': max(first['started_at'], second['started_at']) <
                                                min(first['ended_at'], second['ended_at'])})
    return evidence


def completed_tasks_preserved(done_before, before_attempts, snapshot):
    """Allow documented repair supersession while preserving DONE execution."""
    after = {task['id']: task for task in snapshot['tasks']}
    for task_id, original in done_before.items():
        current = after.get(task_id)
        if current is None:
            return False
        old_fields, new_fields = dict(original), dict(current)
        old_superseded = old_fields.pop('superseded', 0)
        new_superseded = new_fields.pop('superseded', 0)
        if old_fields != new_fields:
            return False
        if old_superseded != new_superseded:
            if old_superseded != 0 or new_superseded != 1:
                return False
            documented = any(
                event['type'] == 'repair_scheduled' and
                event.get('mission_id') == original['mission_id'] and
                original['key'] in {f'{prefix}_r{event.get("data", {}).get("previous_round")}'
                                   for prefix in ('dev_code', 'dev_qa', 'dev_redteam', 'dev_review')}
                for event in snapshot['events'])
            if not documented:
                return False
        previous = sorted((item for item in before_attempts if item['task_id'] == task_id), key=lambda item: item['id'])
        resumed = sorted((item for item in snapshot['attempts'] if item['task_id'] == task_id), key=lambda item: item['id'])
        if previous != resumed:
            return False
    return True


def run_acceptance(output: Path, *, contract_test=False, resume_timeout_seconds=180):
    resume_timeout_seconds = resume_timeout(resume_timeout_seconds)
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    repository = build_fixture(output)
    initial = {'sha': git(repository, 'rev-parse', 'HEAD'),
               'files': {str(path.relative_to(repository)): path.read_text()
                         for path in repository.rglob('*') if path.is_file() and '.git' not in path.parts}}
    (output / 'initial.json').write_text(json.dumps(initial, indent=2))
    provider = ContractTestProvider() if contract_test else None
    engine = Engine(repository, output / 'state', agent_provider=provider)
    mission = engine.create_development_mission(GOAL, policy=POLICY)
    mode = 'contract_test' if contract_test else 'live'
    (output / 'initial-task-graph.json').write_text(json.dumps(engine.store.tasks(mission['id']), indent=2))
    done_before = {}
    pause = None
    reason = None
    # Batch only independent pairs; stop at a meaningful persisted checkpoint
    # before closing SQLite and resuming in a different process.
    for _ in range(80):
        current = engine.run(mission['id'], max_steps=scheduler_budget(engine.store.tasks(mission['id'])))
        events = engine.snapshot()['events']
        tasks = engine.store.tasks(mission['id'])
        reason = pause_reason(tasks, events, contract_test=contract_test)
        if reason:
            pause = current
            done_before = {task['id']: task for task in tasks if task['status'] == 'DONE'}
            break
        if current['status'] in {'CLOSED', 'BLOCKED', 'FAILED'}:
            break
    before_attempts = engine.store.query('SELECT * FROM attempts ORDER BY started_at,id')
    engine.close()
    # Resume in a genuinely new process: neither provider state nor connections survive.
    worker = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--output', str(output),
                             '--resume-mission', mission['id']] + (['--contract-test'] if contract_test else []),
                            capture_output=True, text=True, timeout=resume_timeout_seconds)
    if worker.returncode != 0:
        raise RuntimeError('Resume worker failed: ' + worker.stderr[-2000:])
    new_process = json.loads(worker.stdout)['pid'] != os.getpid()
    restarted = Engine(repository, output / 'state', agent_provider=provider)
    final = restarted.store.mission(mission['id'])
    snapshot = restarted.snapshot()
    preserved_done = completed_tasks_preserved(done_before, before_attempts, snapshot)
    preserved_attempts = all(item in snapshot['attempts'] for item in before_attempts)
    attempts_before_repeat = sorted(snapshot['attempts'], key=lambda item: item['id'])
    restarted.run(mission['id'])
    repeat_identical = attempts_before_repeat == sorted(restarted.snapshot()['attempts'], key=lambda item: item['id'])
    restarted.close()
    diff = git(repository, 'diff', '--', 'app.py', 'tests')
    (output / 'code-agent.diff').write_text(diff + '\n')
    (output / 'state-snapshot.json').write_text(json.dumps(snapshot, indent=2))
    status = ('CONTRACT_TEST_PASS' if contract_test else 'LIVE_ACCEPTANCE_PASS') if (
        final['status'] == 'CLOSED' and pause is not None and done_before and new_process and diff and preserved_done and preserved_attempts and repeat_identical
    ) else ('CONTRACT_TEST_FAILED' if contract_test else 'LIVE_ACCEPTANCE_BLOCKED')
    report = {'mode': mode, 'status': status, 'not_live_ai_proof': contract_test,
              'goal': GOAL, 'mission': final, 'initial_sha': initial['sha'],
              'git_diff': 'code-agent.diff', 'task_graph_and_evidence': 'state-snapshot.json',
              'pause_reason': reason,
              'resume_timeout_seconds': resume_timeout_seconds,
              'parallel_execution': parallel_attempt_evidence(snapshot),
              'resume': {'paused_during_repair': reason == 'repair_scheduled',
                         'mid_mission_checkpoint': pause is not None and bool(done_before),
                         'new_process': new_process,
                         'completed_tasks_preserved': preserved_done,
                         'previous_attempts_preserved': preserved_attempts,
                         'repeat_resume_no_duplicates': repeat_identical},
              'repair_events': [event for event in snapshot['events'] if event['type'] == 'repair_scheduled'],
              'blockers': snapshot.get('problems', []),
              'limits': ['No Windows/Android host', 'No authenticated ChatGPT browser bridge']}
    (output / 'acceptance-report.json').write_text(json.dumps(report, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New directory for disposable repository and evidence')
    parser.add_argument('--contract-test', action='store_true', help='Explicit test double; never live AI proof')
    parser.add_argument('--resume-timeout', type=resume_timeout, default=180,
                        help='Resume process timeout in seconds (1..14400; default 180)')
    parser.add_argument('--resume-mission', help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.resume_mission:
        engine = Engine(arguments.output / 'repository', arguments.output / 'state',
                        agent_provider=ContractTestProvider() if arguments.contract_test else None)
        try:
            result = engine.run(arguments.resume_mission)
            print(json.dumps({'pid': os.getpid(), 'status': result['status']}))
        finally:
            engine.close()
        return 0
    report = run_acceptance(arguments.output, contract_test=arguments.contract_test,
                            resume_timeout_seconds=arguments.resume_timeout)
    print(json.dumps(report, indent=2))
    return 0 if report['status'].endswith('_PASS') else 2


if __name__ == '__main__':
    raise SystemExit(main())
