"""Deterministic, server-owned model routing. This module never probes a provider.

The caller supplies provider status obtained from its real health check, not from
environment configuration or a model response. Optional ``models`` is a mapping
of configured model IDs to independently checked status/capability dictionaries.
Without it the provider's health assertion must cover both configured models.

Repair evidence is constructed by the caller from persisted reviewer records:
``{task_id, status: REJECTED|FAILED, persisted: True, evidence_ids, repair_round}``.
The pure policy checks this shape and prior-round relationship; the caller owns
verification that these IDs actually exist in its store. Model-authored claims
must never be passed through as trusted repair evidence.
"""
from __future__ import annotations

import re


POLICY_VERSION = 'phase5-routing-v1'
_ROLES = frozenset({'ORCHESTRATOR', 'ARCHITECT', 'RESEARCH', 'CODE', 'QA',
                    'PRODUCT_ACCEPTANCE', 'SECURITY', 'CLEANER'})
_PROTECTED_ROLES = frozenset({'ORCHESTRATOR', 'ARCHITECT', 'SECURITY', 'PRODUCT_ACCEPTANCE'})
_PROTECTED_STAGES = frozenset({'architecture', 'architect', 'security',
                              'product_acceptance', 'red_team', 'final_qa'})
_EFFORTS = ('none', 'minimal', 'low', 'medium', 'high')
_HEALTHY_STATES = frozenset({'Connected', 'Healthy', 'Callable'})
_LIVE_BACKENDS = frozenset({'local-openai-compatible', 'openai-responses'})
_ID = re.compile(r'[A-Za-z0-9_.:/\\-]{1,512}\Z')


class RoutingError(RuntimeError):
    """A decision cannot be made honestly; never an implicit fallback request."""
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _identifier(value, name, *, maximum=256):
    if (not isinstance(value, str) or not 1 <= len(value) <= maximum
            or value != value.strip() or any(ord(char) < 32 for char in value)):
        raise RoutingError('invalid_input', 'Invalid ' + name)
    return value


def _healthy(status):
    if not isinstance(status, dict) or status.get('available') is not True:
        return False
    state = status.get('status')
    if state is not None and not isinstance(state, str):
        return False
    if 'healthy' in status:
        return status['healthy'] is True and status.get('status') not in {
            'Configured (not probed)', 'Offline', 'Unavailable', 'Not configured'}
    return status.get('status') in _HEALTHY_STATES


def _failures(evidence, repair_round):
    if not isinstance(evidence, (list, tuple)) or len(evidence) > 64:
        raise RoutingError('invalid_input', 'Failure evidence must be a bounded sequence of persisted records')
    output = []
    for item in evidence:
        if (not isinstance(item, dict) or item.get('persisted') is not True
                or not isinstance(item.get('status'), str)
                or item['status'] not in {'REJECTED', 'FAILED'}
                or not isinstance(item.get('task_id'), str)
                or _ID.fullmatch(item['task_id']) is None
                or type(item.get('repair_round')) is not int
                or not 0 <= item['repair_round'] < repair_round):
            raise RoutingError('repair_evidence_missing', 'Repair requires a persisted rejection from an earlier revision')
        ids = item.get('evidence_ids')
        if (not isinstance(ids, (list, tuple)) or not 1 <= len(ids) <= 64
                or any(not isinstance(value, str) or _ID.fullmatch(value) is None for value in ids)):
            raise RoutingError('repair_evidence_missing', 'Repair rejection must identify its persisted evidence')
        output.append({'task_id': item['task_id'], 'status': item['status'],
                       'repair_round': item['repair_round'],
                       'evidence_ids': sorted(set(ids))})
    if repair_round and not output:
        raise RoutingError('repair_evidence_missing', 'Repair escalation requires persisted failed reviewer evidence')
    return sorted(output, key=lambda item: (item['repair_round'], item['task_id'], item['status']))


def select_route(provider_status, *, role, stage, complexity, risk,
                 repair_round=0, failure_evidence=(), capability='structured_json'):
    """Return an auditable route or raise :class:`RoutingError` before inference.

    No alternative backend is considered. A separately configured strong model
    must be healthy; it never silently falls back to normal. When an operator
    intentionally configures the same model for both profiles, that limitation
    is explicit and the assurance profile/gates remain mandatory. This decision
    is not evidence that a model's work or a mission has passed acceptance.
    """
    if not isinstance(role, str) or role not in _ROLES:
        raise RoutingError('invalid_input', 'Unknown specialist role')
    stage = _identifier(stage, 'lifecycle stage', maximum=64)
    if (not isinstance(complexity, str) or complexity not in {'simple', 'complex'}
            or not isinstance(risk, str) or risk not in {'low', 'medium', 'high', 'critical'}):
        raise RoutingError('invalid_input', 'Unknown complexity or risk classification')
    if type(repair_round) is not int or not 0 <= repair_round <= 32:
        raise RoutingError('invalid_input', 'Invalid repair round')
    capability = _identifier(capability, 'requested capability', maximum=64)
    failures = _failures(failure_evidence, repair_round)
    if (not isinstance(provider_status, dict)
            or provider_status.get('configured') is not True
            or not _healthy(provider_status)):
        raise RoutingError('unavailable', 'Configured provider has no successful current health check; fallback is disabled')
    backend = _identifier(provider_status.get('backend'), 'provider backend')
    test_only = provider_status.get('test_only') is True
    if test_only and provider_status.get('live') is not False:
        raise RoutingError('unavailable', 'A test-only provider must be explicitly labelled non-live')
    if backend not in _LIVE_BACKENDS and not test_only:
        raise RoutingError('unavailable', 'Unsupported live backend; builder sessions and test doubles are not application providers')
    normal_model = _identifier(provider_status.get('model'), 'configured normal model')
    strong = provider_status.get('strong_model')
    strong_model = normal_model if strong is None else _identifier(strong, 'configured strong model')
    normalized_stage = stage.lower().replace('-', '_').replace(' ', '_')
    causes = []
    if role in _PROTECTED_ROLES:
        causes.append('protected role ' + role)
    if normalized_stage in _PROTECTED_STAGES:
        causes.append('protected stage ' + normalized_stage)
    if complexity == 'complex':
        causes.append('complex task')
    if risk in {'high', 'critical'}:
        causes.append(risk + ' risk')
    if repair_round:
        causes.append('repair revision ' + str(repair_round) + ' supported by persisted rejection')
    assurance = bool(causes)
    profile = 'assurance' if assurance else 'standard'
    model = strong_model if assurance else normal_model
    model_status = provider_status
    if 'models' in provider_status:
        models = provider_status['models']
        if not isinstance(models, dict) or not _healthy(models.get(model)):
            raise RoutingError('unavailable', 'Selected configured model is not healthy; fallback is disabled')
        model_status = models[model]
    capabilities = model_status.get('capabilities', provider_status.get('capabilities'))
    if not isinstance(capabilities, dict) or capabilities.get(capability) is not True:
        raise RoutingError('capability', 'Selected model does not explicitly support the requested capability')
    # All application specialists use a server-validated JSON contract, even
    # when the requested additional capability is e.g. a tool proposal.
    if capabilities.get('structured_json') is not True:
        raise RoutingError('capability', 'Selected model must support the structured JSON specialist contract')
    supported = capabilities.get('reasoning_efforts')
    if (not isinstance(supported, (list, tuple)) or not supported
            or any(value not in _EFFORTS for value in supported)):
        raise RoutingError('capability', 'Selected model has no declared supported reasoning modes')
    local = backend == 'local-openai-compatible'
    if local:
        if 'none' not in supported:
            raise RoutingError('capability', 'Local direct structured generation requires an explicitly supported none mode')
        reasoning = 'none'
        reasoning_reason = ('local direct structured generation uses none; hidden reasoning is not a quality gate '
                            '(the target Gemma low mode previously exhausted context in self-verification loops)')
    else:
        ranking = reversed(_EFFORTS) if assurance else iter(_EFFORTS)
        reasoning = next(value for value in ranking if value in supported)
        reasoning_reason = ('strongest declared reasoning mode for assurance' if assurance
                            else 'least costly declared reasoning mode for standard work')
    required_tokens = 4500 if assurance else (4096 if role == 'CODE' else 2048)
    maximum = capabilities.get('max_output_tokens')
    if type(maximum) is not int or not 128 <= maximum <= 32768:
        raise RoutingError('capability', 'Selected model has no valid declared output token limit')
    if maximum < required_tokens:
        raise RoutingError('capability', 'Selected model output limit cannot satisfy the required profile; no silent budget downgrade')
    limitations = []
    if assurance and normal_model == strong_model:
        limitations.append('No distinct stronger model is configured and verified; the same model receives the assurance profile and independent gates.')
    if local:
        limitations.append('Reasoning none is a direct structured generation mode, not proof of analytical quality; independent lifecycle acceptance is required.')
    elif assurance and reasoning in {'none', 'minimal', 'low'}:
        limitations.append('No medium/high reasoning mode is declared for this provider; assurance uses the strongest verified supported mode and independent gates.')
    decision_reason = ('; '.join(causes) if causes else 'simple non-protected low/medium-risk work uses the normal model')
    return {
        'policy_version': POLICY_VERSION,
        'backend': backend, 'model': model, 'profile': profile,
        'test_only': test_only,
        'reasoning_effort': reasoning, 'max_tokens': required_tokens,
        'temperature': 0,
        'fallback': {'allowed': False, 'on_unavailable': 'raise',
                     'reason': 'Backend changes require an explicit operator policy; no alternate backend is authorized.'},
        'reason': decision_reason + '; ' + reasoning_reason,
        'limitations': limitations,
        'inputs': {'role': role, 'stage': stage, 'complexity': complexity, 'risk': risk,
                   'repair_round': repair_round, 'failure_evidence': failures,
                   'capability': capability, 'provider_configured': True,
                   'provider_healthy': True, 'normal_model': normal_model,
                   'strong_model': strong_model,
                   'selected_capabilities': {'structured_json': True,
                       'requested_capability': capability,
                       'reasoning_efforts': sorted(set(supported), key=_EFFORTS.index),
                       'max_output_tokens': maximum}},
    }
