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

Recorded validation on 1 January 2027: the credential-free self-test, recovery and JavaScript syntax checks passed. In a restricted Linux environment, the main unit suite recorded 356 passing, 61 failing and 7 skipped tests (424 total). Unavailable Linux sandbox capabilities affected some tests; not all failures have been isolated. The separate MCP suite did not run because the installed dependency version did not meet the declared requirement. These results are not a complete passing CI run. Live provider integration and native Windows operation are not certified.

## Architecture and security

- [Architecture](docs/ARCHITECTURE.md)
- [Data and state schema](docs/STATE_SCHEMA.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Recovery protocol](docs/RESUME_PROTOCOL.md)
- [Project charter](docs/PROJECT_CHARTER.md)

## Status and licensing

This is a public source preview of an earlier implementation. It is not a production-ready release. No usage metrics or third-party endorsements are claimed.

Copyright (C) 2026–2027 NightCat77. The source distributed in this repository is offered under the [GNU General Public License, version 3 only](LICENSE) (GPL-3.0-only), without warranty. External dependencies and tools retain their own licenses and terms. This license applies to the material distributed here, not to unrelated projects or unpublished material.
