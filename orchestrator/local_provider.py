"""Explicit loopback-only OpenAI-compatible inference; never a cloud fallback."""
from __future__ import annotations

import copy
import http.client
import json
import math
import os
import socket
import threading
import time
import uuid
from urllib.parse import urlsplit

from .agent_runtime import (CONTRACT, MalformedModelOutput, ProviderRequestError,
                            ProviderTimeout, ProviderUnavailable, _redact, validate_response, validate_analysis_result)


# Dynamic objects are explicitly open because llama.cpp defaults omitted
# additionalProperties to false. Python contract validation remains authoritative.
RESPONSE_SCHEMA = {
    'type': 'object', 'additionalProperties': False,
    'required': ['reasoning_summary', 'proposed_actions', 'tool_calls', 'result',
                 'evidence', 'confidence', 'blockers'],
    'properties': {
        'reasoning_summary': {'type': 'string', 'maxLength': 6000},
        'proposed_actions': {'type': 'array', 'maxItems': 32,
                             'items': {'type': 'string', 'maxLength': 4000}},
        'tool_calls': {'type': 'array', 'maxItems': 16, 'items': {
            'type': 'object', 'additionalProperties': False,
            'required': ['id', 'name', 'arguments'], 'properties': {
                'id': {'type': 'string', 'minLength': 1, 'maxLength': 100},
                'name': {'type': 'string', 'minLength': 1, 'maxLength': 100},
                'arguments': {'type': 'object', 'additionalProperties': True}}}},
        'result': {'type': 'object', 'additionalProperties': True, 'required': ['status'], 'properties': {
            'status': {'enum': ['continue', 'completed', 'passed', 'rejected', 'blocked']}}},
        'evidence': {'type': 'array', 'maxItems': 64, 'items': {'type': 'object', 'additionalProperties': True}},
        'confidence': {'type': 'number', 'minimum': 0, 'maximum': 1},
        'blockers': {'type': 'array', 'maxItems': 32,
                     'items': {'type': 'string', 'maxLength': 4000}},
    },
}


# Server-selected grammar for the single final dev_plan correction round.
# Generation constraints never replace canonical plan/path authorization.
WINDOWS_FINDINGS_RESPONSE_SCHEMA = {
    'type': 'object', 'additionalProperties': False,
    'required': ['selected_signal_ids'],
    'properties': {'selected_signal_ids': {
        'type': 'array', 'minItems': 5, 'maxItems': 5, 'uniqueItems': True,
        'items': {'type': 'string', 'minLength': 3, 'maxLength': 64},
    }},
}

DEV_PLAN_FINAL_RESPONSE_SCHEMA = copy.deepcopy(RESPONSE_SCHEMA)
DEV_PLAN_FINAL_RESPONSE_SCHEMA['properties']['tool_calls']['maxItems'] = 0
DEV_PLAN_FINAL_RESPONSE_SCHEMA['properties']['result'].update({
    'required': ['status', 'plan'],
    'properties': {
        'status': {'enum': ['completed', 'passed', 'rejected', 'blocked']},
        'plan': {'type': 'array', 'minItems': 3, 'maxItems': 16, 'items': {
            'type': 'object', 'additionalProperties': False,
            'required': ['role', 'instruction', 'affected_files'],
            'properties': {
                'role': {'enum': ['ARCHITECT', 'RESEARCH', 'CODE', 'QA',
                                  'PRODUCT_ACCEPTANCE', 'SECURITY', 'CLEANER']},
                'instruction': {'type': 'string', 'minLength': 3, 'maxLength': 3000},
                'affected_files': {'type': 'array', 'maxItems': 12,
                                   'items': {'type': 'string'}},
            },
        }},
    },
})

# Trusted grammar for one bounded read-only analysis finalization. Rejection and
# blockers remain failures; successful completion additionally requires findings
# in the Python validator, even when a backend ignores generation constraints.
DEV_ANALYSIS_FINAL_RESPONSE_SCHEMA = copy.deepcopy(RESPONSE_SCHEMA)
DEV_ANALYSIS_FINAL_RESPONSE_SCHEMA['properties']['tool_calls']['maxItems'] = 0
DEV_ANALYSIS_FINAL_RESPONSE_SCHEMA['properties']['result'] = {
    'type': 'object', 'additionalProperties': False, 'required': ['status'],
    'properties': {
        'status': {'enum': ['completed', 'rejected', 'blocked']},
        'findings': {'type': 'string', 'minLength': 1, 'maxLength': 8000},
    },
}


def _validate_analysis_final_response(value):
    result = validate_response(value)
    if result['tool_calls']:
        raise MalformedModelOutput('Final analysis cannot contain tool calls')
    if set(result['result']) - {'status', 'findings'}:
        raise MalformedModelOutput('Final analysis result contains unoffered fields')
    validate_analysis_result(result['result'])
    return result


_UNSET = object()


def _configured_time(value, environment_name, default):
    """Read operator bounds only when the constructor argument was omitted."""
    if value is not _UNSET:
        return value
    configured = os.environ.get(environment_name)
    if configured is None:
        return default
    try:
        return float(configured)
    except (TypeError, ValueError):
        raise ValueError('Invalid local provider time/retry bounds') from None


def _json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate JSON key')
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))


def _validate_windows_findings_payload(value):
    if not isinstance(value, dict) or set(value) != {'selected_signal_ids'}:
        raise MalformedModelOutput('Windows model output must contain only selected_signal_ids')
    ids = value['selected_signal_ids']
    if (not isinstance(ids, list) or len(ids) != 5
            or any(not isinstance(item, str) or not 3 <= len(item) <= 64 for item in ids)
            or len(set(ids)) != 5):
        raise MalformedModelOutput('Windows model must select exactly five distinct signal IDs')
    return value


def _safe_rejection_diagnostic(provider_attempt, error, envelope=None, parsed=None):
    """Only bounded classifications/counts; never output text, names or arguments."""
    choices = envelope.get('choices') if isinstance(envelope, dict) else None
    choice = choices[0] if isinstance(choices, list) and len(choices) == 1 and isinstance(choices[0], dict) else {}
    finish = choice.get('finish_reason')
    finish = finish if isinstance(finish, str) and finish in {'stop', 'length', 'tool_calls', 'content_filter'} else ('missing' if finish is None else 'other')
    message = choice.get('message')
    content = message.get('content') if isinstance(message, dict) else None
    content_bytes = None
    if isinstance(content, str):
        try:
            content_bytes = len(content.encode('utf-8'))
            if parsed is None and content_bytes <= 128 * 1024:
                parsed = _json(content)
        except (ValueError, TypeError, RecursionError):
            parsed = None
    result = parsed.get('result') if isinstance(parsed, dict) else None
    status = result.get('status') if isinstance(result, dict) else None
    status = status if isinstance(status, str) and status in {'continue', 'completed', 'passed', 'rejected', 'blocked'} else None
    calls = parsed.get('tool_calls') if isinstance(parsed, dict) else None
    count = len(calls) if isinstance(calls, list) else None
    classification = 'unavailable'
    if count is not None and status is not None:
        classification = ('calls_with_noncontinue_status' if count and status != 'continue'
                          else 'continue_without_calls' if not count and status == 'continue'
                          else 'invariant_consistent')
    usage = envelope.get('usage') if isinstance(envelope, dict) else None
    def tokens(key):
        value = usage.get(key) if isinstance(usage, dict) else None
        return value if type(value) is int and 0 <= value <= 2147483647 else None
    return {'provider_attempt': provider_attempt, 'validation_error': str(error)[:512],
            'finish_reason': finish, 'result_status': status, 'tool_calls_count': count,
            'tool_calls_nonempty': bool(count) if count is not None else None,
            'status_tool_invariant': classification, 'content_bytes': content_bytes,
            'completion_tokens': tokens('completion_tokens'), 'prompt_tokens': tokens('prompt_tokens')}


class LocalModelRejection(MalformedModelOutput):
    """Same failure semantics, carrying only provider-derived safe metadata."""
    def __init__(self, error, diagnostics, rejected_response=None):
        super().__init__(str(error))
        self.provider_rejections = diagnostics[:2]
        # Per-call receipt, never shared mutable provider state. Only a complete
        # shape-valid continuation dead-end is retained, bounded and redacted.
        self.rejected_response = rejected_response


class LocalModelProvider:
    """Health means model identity plus validated inference, cached briefly.

    Transport ignores proxy environment variables and never follows redirects.
    Output remains untrusted; the existing broker exclusively owns permissions.
    """
    def __init__(self, endpoint=None, model=None, strong_model=None, *, timeout=_UNSET,
                 health_ttl=_UNSET, max_attempts=2, max_response_bytes=256 * 1024,
                 max_tokens=8192, temperature=_UNSET):
        timeout = _configured_time(timeout, 'LOCAL_MODEL_TIMEOUT', 180)
        health_ttl = _configured_time(health_ttl, 'LOCAL_MODEL_HEALTH_TTL', 60)
        if temperature is _UNSET:
            configured_temperature = os.environ.get('LOCAL_MODEL_TEMPERATURE')
            try:
                temperature = None if configured_temperature is None else float(configured_temperature)
            except (TypeError, ValueError):
                raise ValueError('Invalid local model temperature') from None
        if temperature is not None and (isinstance(temperature, bool)
                or not isinstance(temperature, (int, float)) or not math.isfinite(temperature)
                or not 0 <= temperature <= 2):
            raise ValueError('Invalid local model temperature')
        endpoint = endpoint or os.environ.get('LOCAL_MODEL_ENDPOINT', 'http://127.0.0.1:8080')
        try:
            url = urlsplit(endpoint)
            port = 80 if url.port is None else url.port
            valid = (isinstance(endpoint, str) and not any(c.isspace() or ord(c) < 32 for c in endpoint)
                     and url.scheme == 'http' and url.hostname in {'127.0.0.1', '::1'}
                     and url.username is None and url.password is None
                     and url.path in {'', '/', '/v1', '/v1/'} and not url.query
                     and not url.fragment and 1 <= port <= 65535)
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise ValueError('Local endpoint must be an HTTP numeric loopback URL without credentials')
        if (any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v)
                for v in (timeout, health_ttl)) or not 0 < timeout <= 3600
                or not 0 <= health_ttl <= 1800 or type(max_attempts) is not int or max_attempts not in (1, 2)):
            raise ValueError('Invalid local provider time/retry bounds')
        if type(max_response_bytes) is not int or not 1024 <= max_response_bytes <= 256 * 1024:
            raise ValueError('Invalid local response size bound')
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or not 128 <= max_tokens <= 32768:
            raise ValueError('Invalid local output token bound')
        self.host, self.port = url.hostname, port
        self.endpoint = endpoint.rstrip('/')
        self.model = model or os.environ.get('LOCAL_MODEL') or os.environ.get('NORMAL_MODEL')
        self.strong_model = (strong_model or os.environ.get('LOCAL_STRONG_MODEL')
                             or os.environ.get('STRONG_MODEL') or self.model)
        for name in (self.model, self.strong_model):
            if name is not None and (not isinstance(name, str) or not name.strip()
                                     or len(name) > 256 or any(ord(c) < 32 for c in name)):
                raise ValueError('Invalid local model identifier')
        self.timeout, self.health_ttl = timeout, health_ttl
        self.max_attempts, self.max_response_bytes = max_attempts, max_response_bytes
        self.max_tokens = max_tokens
        self.temperature = temperature
        self._health_until = 0
        self._lock = threading.Lock()
        self.metrics = {}
        self.last_envelope = None
        self._thread_metrics = threading.local()

    def _http(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        started = time.monotonic()
        deadline_expired = threading.Event()
        watchdog = None
        response = None
        try:
            encoded = None if body is None else json.dumps(body, ensure_ascii=False, allow_nan=False).encode('utf-8')
            if encoded is not None and len(encoded) > 256 * 1024:
                raise MalformedModelOutput('Local model request exceeds input bound')
            conn.connect()
            transport_socket = conn.sock
            def expire():
                deadline_expired.set()
                if transport_socket is not None:
                    try:
                        transport_socket.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            remaining = self.timeout - (time.monotonic() - started)
            if remaining <= 0:
                raise ProviderTimeout('Local model request timed out')
            # Enforce one deadline across request writes and trickled headers,
            # including when HTTPConnection detaches a Connection:close socket.
            watchdog = threading.Timer(remaining, expire)
            watchdog.daemon = True
            watchdog.start()
            conn.request(method, path, body=encoded, headers={'Content-Type': 'application/json',
                                                          'Accept': 'application/json'})
            response = conn.getresponse()
            if response.status != 200:
                raise ProviderRequestError('Local endpoint returned a non-success response (details redacted)')
            size = response.getheader('Content-Length')
            if size is not None and (not size.isdigit() or int(size) > self.max_response_bytes):
                raise MalformedModelOutput('Local endpoint response exceeds size bound')
            # Read bounded chunks with a total deadline, including slow streams.
            chunks, count = [], 0
            while True:
                remaining = self.timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise ProviderTimeout('Local model request timed out')
                # Connection: close detaches the socket; the response still owns it.
                response_socket = conn.sock or getattr(getattr(response.fp, 'raw', None), '_sock', None)
                if response_socket is not None:
                    response_socket.settimeout(remaining)
                chunk = response.read1(min(8192, self.max_response_bytes + 1 - count))
                count += len(chunk)
                if count > self.max_response_bytes:
                    raise MalformedModelOutput('Local endpoint response exceeds size bound')
                if not chunk:
                    break
                chunks.append(chunk)
            if deadline_expired.is_set():
                raise ProviderTimeout('Local model request timed out')
            # read1() can return EOF without IncompleteRead even when a declared
            # body was cut short. Parseable JSON is not proof of complete HTTP.
            if size is not None and count != int(size):
                raise ProviderRequestError('Local endpoint closed before its declared body completed')
            return _json(b''.join(chunks).decode('utf-8'))
        except (socket.timeout, TimeoutError):
            raise ProviderTimeout('Local model request timed out') from None
        except (OSError, http.client.HTTPException):
            if deadline_expired.is_set():
                raise ProviderTimeout('Local model request timed out') from None
            raise ProviderRequestError('Local model transport failed (details redacted)') from None
        except (ValueError, UnicodeError, RecursionError):
            if deadline_expired.is_set():
                raise ProviderTimeout('Local model request timed out') from None
            raise MalformedModelOutput('Local endpoint returned invalid JSON') from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            # A Connection:close response may own the detached socket, even
            # after an HTTP error before reading its body. Close both owners.
            try:
                if response is not None:
                    response.close()
            finally:
                conn.close()

    def _inference(self, model, system, request_input, response_schema=RESPONSE_SCHEMA, *,
                   max_tokens=None, temperature=_UNSET, response_validator=validate_response,
                   attempts=None, correction_message=None, reasoning_effort=None):
        messages = [{'role': 'system', 'content': _redact(system)},
                    {'role': 'user', 'content': json.dumps(_redact(request_input), ensure_ascii=False, allow_nan=False)}]
        self.metrics = {}
        self._thread_metrics.metrics = {}
        diagnostics = []
        attempt_limit = self.max_attempts if attempts is None else attempts
        if type(attempt_limit) is not int or attempt_limit not in (1, 2):
            raise ValueError('Invalid profile attempt bound')
        for attempt in range(attempt_limit):
            envelope, parsed = None, None
            try:
                output_tokens = self.max_tokens if max_tokens is None else max_tokens
                if isinstance(output_tokens, bool) or not isinstance(output_tokens, int) or not 128 <= output_tokens <= self.max_tokens:
                    raise ValueError('Invalid profile output token bound')
                effective_temperature = self.temperature if temperature is _UNSET else temperature
                if effective_temperature is not None and (
                        isinstance(effective_temperature, bool)
                        or not isinstance(effective_temperature, (int, float))
                        or not math.isfinite(effective_temperature)
                        or not 0 <= effective_temperature <= 2):
                    raise ValueError('Invalid profile temperature')
                body = {
                    'model': model, 'messages': messages, 'stream': False,
                    'max_tokens': output_tokens,
                    'response_format': {'type': 'json_schema', 'json_schema': {
                        'name': 'specialist_response', 'strict': True, 'schema': response_schema}}}
                if effective_temperature is not None:
                    body['temperature'] = effective_temperature
                if reasoning_effort is not None:
                    if reasoning_effort not in {'none', 'low'}:
                        raise ValueError('Unsupported local reasoning effort')
                    body['reasoning_effort'] = reasoning_effort
                envelope = self._http('POST', '/v1/chat/completions', body)
                self.last_envelope = copy.deepcopy(_redact(envelope)) if isinstance(envelope, dict) else None
                if not isinstance(envelope, dict) or envelope.get('model') != model:
                    raise ProviderUnavailable('Local inference model identity did not match configuration')
                choices = envelope.get('choices')
                if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
                    raise MalformedModelOutput('Local completion envelope is invalid')
                choice = choices[0]
                metrics = {
                    'model': model,
                    'usage': envelope.get('usage', {}),
                    'timings': envelope.get('timings', {}),
                    'finish_reason': choice.get('finish_reason'),
                    'max_tokens': output_tokens,
                    'temperature': effective_temperature,
                    'reasoning_effort': reasoning_effort,
                }
                self.metrics = metrics
                self._thread_metrics.metrics = copy.deepcopy(metrics)
                message = choice.get('message')
                if (choice.get('finish_reason') != 'stop' or not isinstance(message, dict)
                        or message.get('tool_calls') or message.get('refusal') not in (None, '')):
                    raise MalformedModelOutput('Local completion was incomplete or outside the JSON contract')
                content = message.get('content')
                if not isinstance(content, str) or len(content.encode('utf-8')) > 128 * 1024:
                    raise MalformedModelOutput('Local completion content is invalid or oversized')
                parsed = _json(content)
                result = response_validator(parsed)
                return result
            except (ValueError, TypeError, RecursionError):
                error = MalformedModelOutput('Local completion violated the specialist contract')
            except (MalformedModelOutput, ProviderRequestError) as exc:
                error = exc
            if isinstance(error, MalformedModelOutput):
                diagnostics.append(_safe_rejection_diagnostic(attempt + 1, error, envelope, parsed))
            if attempt + 1 == attempt_limit:
                if isinstance(error, MalformedModelOutput):
                    receipt = None
                    last = diagnostics[-1] if diagnostics else {}
                    if (last.get('finish_reason') == 'stop'
                            and last.get('status_tool_invariant') == 'continue_without_calls'
                            and str(error) == 'Tool calls require continue; final results cannot contain unexecuted calls'):
                        receipt = copy.deepcopy(_redact(parsed))
                    raise LocalModelRejection(error, diagnostics, receipt) from None
                raise error
            if isinstance(error, MalformedModelOutput):
                # No untrusted prior output is reflected into the correction.
                messages.append({'role': 'user', 'content': correction_message or 'Previous output violated the specialist contract. Return one complete JSON object matching the schema. Critical invariant: non-empty tool_calls => result.status must be \'continue\'; empty tool_calls => result.status must not be \'continue\'; final statuses completed/passed/rejected/blocked must have tool_calls=[]. No markdown or extra keys.'})

    def configuration_status(self):
        """Configuration metadata only; never performs or claims inference."""
        result = {'backend': 'local-openai-compatible', 'model': self.model,
                  'strong_model': self.strong_model, 'endpoint': self.endpoint,
                  'timeout_seconds': self.timeout, 'health_ttl_seconds': self.health_ttl,
                  'temperature': self.temperature,
                  'temperature_source': 'backend-default' if self.temperature is None else 'requested',
                  'configured': bool(self.model), 'healthy': False,
                  'capabilities': {'structured_json': True, 'reasoning_efforts': ['none'],
                      'max_output_tokens': self.max_tokens},
                  'limitations': ['Local structured tasks use direct reasoning=none; hidden low reasoning is not an adequate Gemma route after the recorded self-check loop.'],
                  'external_quota': 'UNKNOWN',
                  'available': False, 'status': 'Offline', 'reason': None}
        if not self.model:
            result['reason'] = 'LOCAL_MODEL (or NORMAL_MODEL) is required'
        else:
            result.update(status='Configured (not probed)', reason='Real structured inference health check is required')
        return result

    def cached_status(self):
        """Never starts an unaccounted health inference inside a routed call."""
        result = self.configuration_status()
        if time.monotonic() < self._health_until:
            result.update(available=True, healthy=True, status='Connected', reason=None)
        return result

    def budgeted_probe(self, before_probe, after_probe):
        return self.status(before_probe=before_probe, after_probe=after_probe)

    def status(self, *, before_probe=None, after_probe=None):
        result = self.configuration_status()
        if not self.model:
            return result
        with self._lock:
            try:
                if time.monotonic() >= self._health_until:
                    self._health_until = 0
                    models = self._http('GET', '/v1/models')
                    data = models.get('data') if isinstance(models, dict) else None
                    if not isinstance(data, list):
                        raise ProviderUnavailable('Local endpoint model inventory is invalid')
                    ids = {item.get('id') for item in data if isinstance(item, dict) and isinstance(item.get('id'), str)}
                    for model in dict.fromkeys((self.model, self.strong_model)):
                        if model not in ids:
                            raise ProviderUnavailable('Configured local model is absent from endpoint inventory')
                        token = uuid.uuid4().hex
                        started = time.monotonic()
                        health_schema = copy.deepcopy(RESPONSE_SCHEMA)
                        health_schema['properties']['tool_calls']['maxItems'] = 0
                        health_schema['properties']['result'] = {
                            'type': 'object', 'additionalProperties': False,
                            'required': ['status', 'health_token'],
                            'properties': {'status': {'const': 'completed'},
                                           'health_token': {'type': 'string', 'const': token}}}
                        route = {'backend': 'local-openai-compatible', 'model': model,
                                 'reasoning_effort': 'none', 'max_tokens': min(self.max_tokens, 512),
                                 'temperature': 0, 'profile': 'provider-health',
                                 'stage': 'PROVIDER_PREFLIGHT', 'fallback': {'allowed': False},
                                 'reason': 'Fresh structured health evidence is required before resuming model work'}
                        ticket = before_probe(route) if before_probe else None
                        self._thread_metrics.metrics = {}
                        try:
                            probe = self._inference(model, CONTRACT, {'role': 'HEALTH_CHECK',
                                'allowed_tools': [], 'instruction': 'Return completed status with result.health_token exactly ' + token + '. No tool calls.'}, response_schema=health_schema, max_tokens=route['max_tokens'], temperature=0, reasoning_effort='none', attempts=1)
                        finally:
                            if after_probe:
                                after_probe(ticket, self.call_metrics())
                        if probe['result'].get('status') != 'completed' or probe['result'].get('health_token') != token or probe['tool_calls']:
                            raise ProviderUnavailable('Local model failed the real structured inference health check')
                        self.metrics['health_response_seconds'] = round(time.monotonic() - started, 3)
                    self._health_until = time.monotonic() + self.health_ttl
                result.update(available=True, healthy=True, status='Connected', reason=None)
            except (ProviderUnavailable, ProviderRequestError, MalformedModelOutput) as exc:
                self._health_until = 0
                result.update(status='Unavailable', reason=str(exc))
        return result

    def call_metrics(self):
        return copy.deepcopy(getattr(self._thread_metrics, 'metrics', {}))

    def complete(self, request):
        # Clear before ANY profile/health/route failure, not just before HTTP.
        self._thread_metrics.metrics = {}
        profile = request.get('response_profile')
        profile_max_tokens = None
        profile_temperature = _UNSET
        profile_validator = validate_response
        profile_attempts = None
        profile_correction = None
        profile_reasoning_effort = None
        if profile is None:
            schema = RESPONSE_SCHEMA
        elif isinstance(profile, str) and profile == 'dev_plan_final':
            schema = DEV_PLAN_FINAL_RESPONSE_SCHEMA
        elif isinstance(profile, str) and profile == 'dev_analysis_final':
            schema = DEV_ANALYSIS_FINAL_RESPONSE_SCHEMA
            profile_validator = _validate_analysis_final_response
        elif isinstance(profile, str) and profile == 'windows_findings':
            schema = WINDOWS_FINDINGS_RESPONSE_SCHEMA
            profile_max_tokens = min(self.max_tokens, 4500)
            profile_temperature = 0
            profile_validator = _validate_windows_findings_payload
            profile_attempts = 1
            profile_reasoning_effort = 'none'
            profile_correction = (
                'Return only one JSON object with exactly five distinct selected_signal_ids from the supplied signals. '
                'No markdown, no extra keys.'
            )
        else:
            raise ProviderUnavailable('Unsupported local response profile')
        health = self.cached_status() if request.get('route') is not None else self.status()
        if not health['available']:
            raise ProviderUnavailable(health['reason'])
        model = self.strong_model if request.get('complexity') == 'complex' else self.model
        route = request.get('route')
        if route is not None:
            if (not isinstance(route, dict) or route.get('backend') != 'local-openai-compatible'
                    or route.get('model') not in {self.model, self.strong_model}
                    or route.get('reasoning_effort') != 'none' or type(route.get('max_tokens')) is not int
                    or not 128 <= route['max_tokens'] <= self.max_tokens or route.get('temperature') != 0
                    or profile == 'windows_findings'):
                raise ProviderUnavailable('Unsupported or mismatched server route')
            model = route['model']
            profile_max_tokens, profile_temperature = route['max_tokens'], route['temperature']
            profile_reasoning_effort, profile_attempts = route['reasoning_effort'], 1
        try:
            result = self._inference(
                model,
                request['system'],
                request['input'],
                schema,
                max_tokens=profile_max_tokens,
                temperature=profile_temperature,
                response_validator=profile_validator,
                attempts=profile_attempts,
                correction_message=profile_correction,
                reasoning_effort=profile_reasoning_effort,
            )
            self._health_until = time.monotonic() + self.health_ttl
            return result
        except (ProviderUnavailable, ProviderRequestError):
            self._health_until = 0
            raise


OpenAICompatibleLocalProvider = LocalModelProvider
