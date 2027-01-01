"""Operator-local session control CLI; no Codex authentication or launch."""
from __future__ import annotations
import json
from pathlib import Path


ACTIONS = ("create", "ready", "claim", "attach", "tool", "complete", "advance", "resume", "retry_review")

def register(sub):
    native = sub.add_parser("native", help="Session-driven Codex-native control; never launches or authenticates to Codex")
    native.add_argument("action", choices=ACTIONS)
    native.add_argument("--input", required=True, help="UTF-8 JSON object containing documented action parameters")


def execute(engine, action, input_path, emit):
    try:
        if action not in ACTIONS:
            raise ValueError("Unsupported native control action")
        path = Path(input_path)
        if path.stat().st_size > 262144:
            raise ValueError('native input exceeds 256 KiB')
        payload = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(payload, dict):
            raise ValueError('native input must be a JSON object')
        result = getattr(engine.native, action)(**payload)
        emit(result)
    except Exception as exc:
        from .engine import safe_error
        emit({'error': safe_error(exc), 'native_action': action})
        return 2
    finally:
        engine.close()
    return 0
