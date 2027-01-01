# Session-driven Codex-native development

ASTRA is the top-level Codex session. The owner supplies one goal there. Python is a local control/persistence/governance layer; it never launches or authenticates into Codex. The coordinator uses the native collaboration tools exposed by the host session. A browser alone cannot launch native agents: it displays durable control state and directs continuation to that session. No new browser bridge is implied.

The original local OpenAI-compatible provider remains an optional separate backend. Historical Gemma failure does not satisfy this workflow. This interface is not an unattended standalone Python AI provider.

## Control interface

From the trusted control checkout, use `python -m orchestrator --project <target> --state-dir <private-state> native <action> --input <json-file>`. The target can be the operator-authorized project or a disposable acceptance clone. Input JSON is data, never shell text. All paths and writes still pass the broker and source guards. Do not place receipts or private state in Git.

Actions map directly to `NativeControl`: create(goal, policy, coordinator, max_repairs); ready(mission_id); claim(mission_id, task_id); attach(dispatch_id, native_agent_id, metadata); tool(dispatch_id, name, arguments, call_id); complete(dispatch_id, result, metadata); advance(mission_id); resume(mission_id, accept_git_change); retry_review(mission_id, task_id, reason, failed_call_id).

1. `create` records the goal ONCE, the authorized write scope, Git/source baseline, coordinator metadata and fixed lifecycle graph. Top-level model selection is Codex UI-owned; record UNKNOWN when not exposed.
2. `advance` executes only server-owned aggregation/freeze/closure, never native intelligence. `ready` returns the eligible minimal packets. Dependencies/DONE results are persisted; do not resend full mission history.
3. `claim` is the pre-dispatch permission/budget boundary. Do not launch an agent without its successful durable grant. PAUSED_LIMIT means STOP dispatching; persist checkpoint. The supported `budget` CLI updates only that mission without resetting accounting, then `native resume` reuses completed results.
4. Use the actual native spawn tool with the granted role/task/context and route. Record its returned ID with `attach`. Record actual requested/observed metadata; never invent model selection, token usage or subscription percentage. If launch fails or the session cuts off, retain the uncertain grant and reconcile the actual host handle/result; do not blindly relaunch.
5. Specialists use `native tool` for read/list/diff, scoped CODE writes, isolated independent QA/Product Acceptance tests, cleanup and security scans. Tool results are stored by the control layer. CODE cannot certify itself; reviewers cannot write production. No raw shell tool exists in this protocol. Agents may use their own tools to prepare a bounded source/test proposal, but target mutation and final gate evidence must pass through the broker.
6. `complete` submits the strict result envelope. Server-owned deterministic gates and tool receipts decide success; a model PASS alone does not. Rejected QA/Product Acceptance receipts feed the existing bounded repair graph and prior failed attempts remain inspectable.
7. Continue dependency-ready grants and deterministic advancement through Freeze, Cleaner, Security and independent Final QA. Report CLOSED only when the control layer records every required gate and source freeze unchanged.

Strict result envelope fields: `reasoning_summary`, `proposed_actions`, `tool_calls` (empty at final completion), `result`, `evidence`, `confidence`, `blockers`. Follow the role contract in the granted packet. Native result/metadata is session-reported evidence, not cryptographic host attestation; never accept it from an untrusted remote caller. This operator-local CLI has no remote native-dispatch endpoint.

## Bounded final-review recheck

A failed independent test always rejects its dispatch, even if a later test passes. Normal `resume` preserves that terminal failure and never silently rearms it. For a review harness error on the same frozen source, the trusted local coordinator may explicitly request `retry_review` with the actual failed independent `run_tests` call ID and a nonempty reason (at most 2000 UTF-8 bytes). Example input:

```json
{"mission_id":"<same-mission>","task_id":"<dev_final_qa-task>","reason":"Explain the review harness error and the independent recheck required","failed_call_id":"<actual-failed-independent-call>"}
```

This action only rearms a terminal failed native `dev_final_qa` task below its existing `max_attempts` bound. It requires the actual current REJECTED dispatch and FAILED attempt, a failed independent test receipt, passed server mandatory tests, unchanged frozen source, completed upstream lifecycle and no active dispatch. It cannot repair source, release Freeze, retry arbitrary stages or assert that the failed test was wrong. The reason is a trusted operator decision, not proof.

The decision durably records the prior task/attempt/dispatch, failed receipt and hashes, frozen source hashes, reason and bounded failed output. The fresh minimal packet carries this feedback and routing records the persisted rejection as assurance evidence. Obtain a new successful `claim` and watchdog reservation before launching a fresh native worker. A new mandatory test run and fresh independent review must pass; any failed test on that new dispatch still rejects it. All old attempts, receipts, results, evidence, DONE work and accounting remain inspectable. The old task problem is resolved only after the fresh final review succeeds; its failed history is retained. These control tests use labelled synthetic host handles and are engineering evidence, never live AI acceptance proof.

## Evidence and limits

Persist actual native handle, logical role/task/dependencies, minimized supplied context, route, start/end state, result, broker receipts, source hashes, attempts, checkpoints and watchdog accounting. Known internal dispatch counts can be budgeted. Unexposed native token usage and subscription allowance stay UNKNOWN. An unresolved in-flight dispatch is not success. Git/source drift is checked before another write; explicit operator acceptance is required to reconcile conflicting external edits. Preserve all historical failed runs.

## Trust boundary

The control broker constrains its own operations, source scope and lifecycle. Native Codex tools inherit the permissions of their host session; the Python grant is not an operating-system sandbox for those tools. The trusted local coordinator instructs specialists to use the broker for target changes and gate evidence, and out-of-band source drift is rejected by guards. Do not expose receipt ingestion as a remote unauthenticated API, or describe the control protocol as restricting all ambient host capabilities. Native identifiers are actual host handles recorded by the session, not cryptographically attested by standalone Python.
