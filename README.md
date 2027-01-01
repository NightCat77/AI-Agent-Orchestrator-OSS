# AI Agent Orchestrator

A local, evidence-driven multi-agent orchestration toolkit for Python projects. It records work as a persistent task graph, tracks attempts and budgets, and exposes a local dashboard for examining the state of a mission.

## Why this project exists

Long software tasks can become difficult to resume or audit when planning, implementation, review and recovery are spread across different tools. This toolkit keeps durable, inspectable state in SQLite; makes task dependencies and checkpoints explicit; and separates claimed success from verified evidence. It is designed to work with a credential-free audit path and optionally with configured model providers. It does not grant model access, launch a ChatGPT session, or bypass a provider's usage limits.

## Features

- Persistent missions, dependency graph, checkpoints, and restart/recovery.
- A local dashboard showing task status, attempts, decisions, and evidence.
- Scoped development tools, bounded repairs, and separate validation roles.
- Explicit budget and capability checks; unavailable backends are reported as blocked, not simulated as successful.
- Optional configured local or API model providers, plus a session-driven Codex-native control interface.
- A separate Windows host component for supported read-only inspection; native Windows Python operation is not supported by this snapshot.

## Quick start (local audit and self-test)

Requirements: Python 3.11 or newer, Linux/POSIX. Use a disposable project directory for experiments. Development test isolation additionally requires the supported Linux sandbox capabilities described in the security model.

From the extracted repository root:

```bash
python3 -m orchestrator --help
python3 -m orchestrator self-test
python3 -m orchestrator --project . serve --port 8765
```

Open http://127.0.0.1:8765 in a local browser. Do not expose the dashboard to the internet. To create an audit mission, use a separate disposable project root:

```bash
python3 -m orchestrator --project /path/to/disposable-project mission "Audit repository structure and summarize findings"
python3 -m orchestrator --project /path/to/disposable-project status
```

The runtime stores its local state in `.runtime/` by default. Keep this directory private; it is not part of the source distribution. A provider-backed code-development mission needs its own authorized provider and scoped permissions. Never commit credentials or runtime evidence containing user data.

## Verification

```bash
python3 -m unittest discover -s tests -q
python3 -m orchestrator self-test
node --check orchestrator/static/app.js
```

Contract tests and offline checks are not a substitute for live provider validation. This snapshot is a review candidate, not an independently certified production release.

## Architecture and security

- [Architecture](docs/ARCHITECTURE.md)
- [Data and state schema](docs/STATE_SCHEMA.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Recovery protocol](docs/RESUME_PROTOCOL.md)
- [Project charter](docs/PROJECT_CHARTER.md)

## Status and licensing

This is a private review candidate prepared from an existing maintained codebase. Publication and the license remain subject to the owner's approval. No public release, usage metrics or third-party endorsements are claimed.
