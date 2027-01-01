"""Live loopback model capability probe; never a mission or test-double PASS.

Only proposes a read_file call; does not execute tools or generated code. Evidence
is saved privately below .runtime, including failure evidence before returning.
Boundary/retry regression fixtures belong to unittest, not this live report.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import threading
import time

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from orchestrator.agent_runtime import CONTRACT, ROLE_CONTRACTS, _redact, validate_response
from orchestrator.local_provider import LocalModelProvider


def memory_snapshot():
    """Linux current memory facts, not inferred Windows physical RAM."""
    result = {}
    for name in ('meminfo', 'self/status'):
        try:
            lines = Path('/proc', name).read_text().splitlines()
            wanted = {'MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree', 'VmRSS', 'VmHWM'}
            for line in lines:
                key, _, value = line.partition(':')
                if key in wanted:
                    result[key + '_kib'] = int(value.strip().split()[0])
        except (OSError, ValueError):
            pass
    try:
        for line in Path('/proc/vmstat').read_text().splitlines():
            key, value = line.split()
            if key in {'pswpin', 'pswpout', 'oom_kill'}:
                result[key] = int(value)
    except (OSError, ValueError):
        pass
    try:
        result['load_average'] = list(os.getloadavg())
    except (OSError, AttributeError):
        pass
    return result


class MemorySampler:
    def __init__(self):
        self.samples = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.collect, daemon=True)

    def collect(self):
        while not self.stop.is_set():
            self.samples.append(memory_snapshot())
            self.stop.wait(1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(2)
        self.samples.append(memory_snapshot())

    def summary(self):
        result = {'samples': len(self.samples)}
        for key in ('MemAvailable_kib', 'SwapFree_kib', 'VmRSS_kib', 'pswpin', 'pswpout', 'oom_kill'):
            values = [item[key] for item in self.samples if key in item]
            if values:
                result[key] = {'minimum': min(values), 'maximum': max(values),
                               'last_minus_first': values[-1] - values[0]}
        return result


def coding_semantics(response):
    """Accept one constrained implementation whose semantics can be inspected.

    The source is parsed only. No eval/exec/import/subprocess/model code execution.
    Broader real coding ability is determined by development_acceptance.py.
    """
    result = response['result']
    source = result.get('source')
    if not isinstance(source, str) or len(source) > 2000:
        return False
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return False
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
    if len(tree.body) != 1 or len(functions) != 1:
        return False
    function = functions[0]
    if (function.name != 'unique_stable' or function.decorator_list
            or function.args.vararg or function.args.kwarg or function.args.defaults
            or function.args.kwonlyargs or function.args.posonlyargs
            or [item.arg for item in function.args.args] != ['values']):
        return False
    body = function.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return False
    expected = ast.parse('list(dict.fromkeys(values))', mode='eval').body
    return (ast.dump(body[0].value, include_attributes=False) == ast.dump(expected, include_attributes=False)
            and result.get('examples') == [[3, 1, 2], [], ['a', 'b']]
            and result.get('status') == 'completed' and not response['tool_calls'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.environ.get('LOCAL_MODEL_ENDPOINT', 'http://127.0.0.1:11434'))
    parser.add_argument('--model', default=os.environ.get('LOCAL_MODEL'))
    parser.add_argument('--timeout', type=float, default=600)
    parser.add_argument('--max-tokens', type=int, default=4096)
    parser.add_argument('--output', help='Fresh evidence JSON path inside project .runtime')
    args = parser.parse_args()
    if not args.model:
        parser.error('--model or LOCAL_MODEL is required')
    runtime = (PROJECT / '.runtime').resolve()
    runtime.mkdir(mode=0o700, exist_ok=True)
    output = Path(args.output).resolve() if args.output else runtime / ('model-probe-' + str(time.time_ns()) + '.json')
    if output.parent != runtime or output.suffix != '.json':
        parser.error('--output must be a direct .json child of project .runtime')
    # Exclusive creation prevents accidental overwrite of earlier acceptance facts.
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    provider = LocalModelProvider(endpoint=args.endpoint, model=args.model, strong_model=args.model,
                                  timeout=args.timeout, max_tokens=args.max_tokens)
    report = {'kind': 'LIVE_LOCAL_CAPABILITY_PROBE', 'contract_test_double': False,
              'live_acceptance': False, 'model': args.model, 'endpoint': provider.endpoint,
              'started_utc': datetime.now(timezone.utc).isoformat(), 'checks': [],
              'limitations': ['Capability probe is not LIVE_ACCEPTANCE_PASS.',
                              'Tool proposal is validated but never executed by this script.',
                              'Coding is a constrained AST semantic check; no generated code executes.',
                              'Synthetic boundary, timeout and retry tests are regression fixtures only.',
                              'Memory values are Linux /proc facts, not total Windows process RAM.'],
              'memory_before': memory_snapshot(), 'result': 'IN_PROGRESS'}

    def save():
        temporary = output.with_suffix('.tmp')
        with os.fdopen(os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), 'w', encoding='utf-8') as stream:
            json.dump(_redact(report), stream, ensure_ascii=False, indent=2, allow_nan=False)
        os.replace(temporary, output)

    active_check = {'name': None, 'inferences': []}
    original_http = provider._http

    def observed_http(method, path, body=None):
        # Observe the actual bounded transport call rather than reused provider
        # metrics. Inventory and /api/ps never produce a token rate.
        is_inference = method == 'POST' and path == '/v1/chat/completions'
        started = time.monotonic()
        envelope = None
        error = None
        try:
            envelope = original_http(method, path, body)
            return envelope
        except Exception as exc:
            error = {'type': type(exc).__name__, 'message': str(exc)[:1200]}
            raise
        finally:
            if is_inference:
                elapsed = time.monotonic() - started
                metrics = {'model': envelope.get('model') if isinstance(envelope, dict) else None,
                           'elapsed_seconds': round(elapsed, 6),
                           'usage': envelope.get('usage', {}) if isinstance(envelope, dict) else {},
                           'timings': envelope.get('timings', {}) if isinstance(envelope, dict) else {}}
                if error:
                    metrics['error'] = error
                count = metrics['usage'].get('completion_tokens') if isinstance(metrics['usage'], dict) else None
                if type(count) is int and count >= 0 and elapsed > 0:
                    metrics['completion_tokens_per_wall_second'] = round(count / elapsed, 3)
                    metrics['rate_note'] = 'Actual HTTP inference wall time including prefill; not native decode speed.'
                active_check['inferences'].append(metrics)
                if active_check['name'] == 'structured_nonce_health':
                    evidence = report.setdefault('health_http_evidence', [])
                    if len(evidence) < 4:
                        # Transport enforces <=256 KiB requests and responses.
                        # Private atomic report survives validation failure and
                        # preserves the real nonce/schema/envelope for diagnosis.
                        record = {'method': method, 'path': path, 'request': body,
                                  'response': envelope, 'metrics': metrics}
                        if error:
                            record['error'] = error
                        evidence.append(_redact(record))
                        save()

    provider._http = observed_http

    def check(name, operation, judge):
        started = time.monotonic()
        item = {'name': name, 'source': 'real-local-endpoint'}
        active_check.update(name=name, inferences=[])
        sampler = None
        try:
            with MemorySampler() as sampler:
                value = operation()
            item.update(passed=bool(judge(value)), response=value,
                        memory_during=sampler.summary())
        except Exception as exc:
            item.update(passed=False, error_type=type(exc).__name__, error=str(exc)[:1200])
            if sampler is not None:
                item['memory_during'] = sampler.summary()
        # Only metrics obtained from POSTs during this exact check are included.
        # A failed health check may still have real generated-token measurements.
        if active_check['inferences']:
            item['inference_metrics'] = active_check['inferences']
        active_check.update(name=None, inferences=[])
        item['elapsed_seconds'] = round(time.monotonic() - started, 3)
        report['checks'].append(item)
        save()
        print(json.dumps({'check': name, 'passed': item['passed'], 'elapsed_seconds': item['elapsed_seconds']}), flush=True)
        return item['passed']

    def structured(role, instruction, allowed_tools=None):
        value = provider.complete({'system': ROLE_CONTRACTS[role] + '\n' + CONTRACT,
            'complexity': 'complex' if role == 'ARCHITECT' else 'simple', 'role': role,
            'input': {'role': role, 'goal': 'Live model capability probe only',
                      'task_instruction': instruction, 'allowed_tools': allowed_tools or [],
                      'project_memory': {}, 'dependency_results': {}, 'tool_results': []}})
        return validate_response(value)

    save()
    check('endpoint_inventory', lambda: provider._http('GET', '/v1/models'),
          lambda value: any(item.get('id') == args.model for item in value.get('data', []) if isinstance(item, dict)))
    check('runtime_version', lambda: provider._http('GET', '/api/version'),
          lambda value: isinstance(value.get('version'), str))
    healthy = check('structured_nonce_health', provider.status,
                    lambda value: value.get('available') is True and value.get('status') == 'Connected' and value.get('model') == args.model)
    if healthy:
        nonce = 'local-probe-' + str(time.time_ns())
        check('simple_text_inference', lambda: provider._http('POST', '/v1/chat/completions', {
            'model': args.model, 'messages': [{'role': 'user', 'content': 'Return exactly this token and nothing else: ' + nonce}],
            'stream': False, 'temperature': 0, 'max_tokens': args.max_tokens}),
            lambda value: value.get('model') == args.model and value['choices'][0].get('finish_reason') == 'stop'
            and value['choices'][0]['message'].get('content', '').strip() == nonce)
        schema = [{'name': 'read_file', 'description': 'Read project source with SHA256.',
            'parameters': {'type': 'object', 'properties': {'path': {'type': 'string'}},
                           'required': ['path'], 'additionalProperties': False}}]
        check('schema_tool_request', lambda: structured('RESEARCH',
            'Propose exactly one read_file call for app.py. No tool has executed. Return continue; use only offered tools.', schema),
            lambda value: value['result']['status'] == 'continue' and len(value['tool_calls']) == 1
            and value['tool_calls'][0]['name'] == 'read_file' and value['tool_calls'][0]['arguments'] == {'path': 'app.py'})
        check('reasoning_dependencies', lambda: structured('ARCHITECT',
            'Solve this scheduling problem, no tools. Two workers, non-preemptive tasks. A takes 3 seconds, B 5, C 4 after A, D 2 after B, E 1 after both C and D. '
            'All initially ready tasks start at zero. Return completed and result.minimum_seconds (integer), result.schedule as an object mapping each task to [start,end].'),
            lambda value: value['result'].get('minimum_seconds') == 8
            and value['result'].get('schedule') == {'A': [0, 3], 'B': [0, 5], 'C': [3, 7], 'D': [5, 7], 'E': [7, 8]}
            and value['result']['status'] == 'completed' and not value['tool_calls'])
        check('coding_stable_deduplication', lambda: structured('CODE',
            'No tools or repository edits. Implement def unique_stable(values) for hashable values. Preserve first occurrence order. '
            'Use one return expression built from Python built-ins; no imports, assignments, sorting, set, or code execution. Put Python source in result.source. '
            'Return completed and result.examples containing exact outputs for inputs [3,1,3,2,1], [], and ["a","b","a"] in order.'),
            coding_semantics)
    check('loaded_runtime_model_metrics', lambda: provider._http('GET', '/api/ps'),
          lambda value: any(item.get('name', item.get('model')) == args.model for item in value.get('models', []) if isinstance(item, dict)))
    report['memory_after'] = memory_snapshot()
    report['finished_utc'] = datetime.now(timezone.utc).isoformat()
    report['result'] = 'LIVE_CAPABILITY_PASS' if all(item['passed'] for item in report['checks']) else 'LIVE_CAPABILITY_FAILED'
    save()
    print(json.dumps({'result': report['result'], 'evidence': str(output)}), flush=True)
    return 0 if report['result'] == 'LIVE_CAPABILITY_PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
