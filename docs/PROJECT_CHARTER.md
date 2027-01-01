# Project Charter

## Purpose
Provide an auditable, persistent local orchestration runtime that supports task planning, controlled execution, evidence-based verification, and safe recovery after interruption.

## Principles
- The operator defines the goal, permitted scope, and budget. Do not expand authority without approval.
- Keep provider credentials and runtime data outside source control.
- Preserve task history and checkpoints. Report actual progress, failures, and blockers accurately.
- Differentiate unit, contract, integration, and real provider validation; never substitute one for another.
- Apply focused tests after changes and preserve useful evidence without exposing private data.
- Prefer local operation and explicit capability checks. In the absence of a supported provider, remain blocked rather than inventing results.

## Development
Public source contributions should remain focused, documented and tested. Keep examples synthetic and independent of real customer or maintainer data.
