# Windows Host: versioned transport and integration contract

Checkpoint A implements a real current-user Windows Host and fixed client bridge,
protocol/session authentication, durable journal and private atomic filesystem
primitive. The WSL `WindowsAdapter` deliberately remains Offline until Checkpoint B.
Only authenticated control heartbeat is currently executable; offered tool
capabilities and operation grants are empty. The fourteen future capability
definitions are marked unimplemented. No AI Windows task has run yet.

## Connection and handshake

Transport is exclusively `\\.\pipe\AI-Agent-Orchestrator.WindowsHost.v1`.
The pipe has a protected current-SID-only FullControl DACL, no inherited/wide ACE,
first-instance exclusivity and verified remote-client rejection. The fixed
WindowsHostBridge.exe is invoked by WSL Windows interop with one bounded JSON
stdin request and one UTF-8 JSON stdout result. Neither executable accepts CLI
arguments. There is no TCP/HTTP/LAN listener or arbitrary shell fallback.

Host and Bridge run as the current non-elevated Windows user from the trusted
logical `%LOCALAPPDATA%\AI-Agent-Orchestrator\WindowsHost` location.
Bootstrap alone may discover one Windows virtualization transition below
strictly validated LocalAppData. It pins the physical directory/FileId/volume
and uses that root for private state. Ordinary filesystem grants never inherit
this exception. Host and Bridge independently authenticate the same root digest.
Hostile processes already executing as this same user are an explicit non-goal;
ACL/DPAPI are not claimed as isolation from the same user.

Frames are big-endian uint32 lengths followed by at most 64KiB of bytes. Mutual
TLV/HMAC-SHA256 proof binds protocol, both CSPRNG nonces, session ID/expiry,
version/pipe and exact strict UTF-8 metadata bytes plus their digest. Session
expires after 30 seconds and accepts only one request, sequence 1. Request/response
MACs bind exact raw bytes; old proof/session/request replay is rejected.
DPAPI CurrentUser master material stays private in the pinned Windows runtime,
with separately derived authentication and journal keys; no secret enters Git,
model context, stdout or evidence history.

Both sides negotiate a version, random session nonce, authenticated host identity,
principal, expiry, and supported protocol/features. Host replies with its version,
Windows version, capability declarations, permission policy digest, granted repository
roots and limitations. The Orchestrator requests only a subset; the host independently
enforces the grant. No raw shell capability is granted by default.

## Capability declaration and permissions

Each capability declares: operation ID, typed argument/result schemas, allowed paths,
read/write/process/network effects, maximum output bytes, timeout, cancellation support,
and whether explicit user approval is required. Examples for future implementation
are scoped file reads/writes and approved process queries. PowerShell execution needs
a separately reviewed fixed operation/argument allowlist; arbitrary task text must
never become a command. Capabilities are advertised only when actually implemented.

Path grants use canonical Windows filesystem identities and account for drive/UNC
paths, junctions, symlinks, reparse points, alternate streams and case-insensitivity.
Operations must validate at execution time and prevent traversal/TOCTOU escapes.
Read permissions do not imply write, process or network permissions. The host runs
with the operator's least-privileged identity, never automatic administrator elevation.

## Requests, result and evidence

Request envelope fields: protocol version, session ID, request ID, mission/task/attempt
IDs, capability/operation ID, validated arguments, permission-grant ID, deadline and
idempotency key. Task/model text is untrusted data. Credentials are not supplied by
models or included in task context.

Result envelope fields: matching IDs, terminal status (`succeeded`, `rejected`,
`failed`, `cancelled`, `timed_out`), started/finished times, structured result,
redacted diagnostics, evidence references/digests, side effects and whether execution
actually began. Evidence identifies the real host/tool/version and changed files or
processes. Orchestrator records request/response in persistent History; a rejected or
disconnected request must never appear as successful execution.

## Heartbeat and status

An authenticated handshake plus fresh successful heartbeat produces Online. A declared
capability can be Unavailable while the host is Online. Expired heartbeat/session,
authentication failure or transport loss produces Offline with a concrete reason.
Reconnect requires reauthentication and reconciliation of in-flight request IDs.
No decorative activity, optimistic Connected status or silent success is allowed.

## Cancellation, timeout and restart

Cancellation addresses an existing request ID, returns acknowledgement, and eventually
returns a terminal result. Deadline enforcement belongs to the host as well as the
scheduler. The result reports partial side effects; cancellation is not proof that
an operation never ran. Process operations require explicit process-tree cleanup.
Retries reuse an idempotency key only where the host proves replay safety. After
restart reconcile durable request/result records; do not blindly repeat completed
or uncertain writes. Unknown outcome blocks dependent tasks until resolved.

## Security boundary and acceptance for implementation

The model proposes typed operations; Orchestrator role permissions, session grants and
host validation each enforce independent limits. Reject unknown capabilities, excessive
payloads, command injection, traversal, expired grants, replay and cross-task privilege
escalation. Do not forward secrets through logs. No self-updater accepts unsigned
remote scripts; update policy requires an explicit reviewed mechanism.

Before enabling the adapter, tests must prove authentication rejection, ACL enforcement,
malicious arguments, path/reparse races, role isolation, heartbeat loss, cancellation,
timeouts, restart/idempotency, sensitive-output redaction and real evidence. Physical capability/AI/adapter acceptance remains pending after Checkpoint A;
Android is outside Phase4.


## Implemented filesystem and journal primitives

Ordinary grants use fixed local DOS roots, exact case-insensitive canonical names,
pinned ancestors with FILE_LIST_DIRECTORY|READ_ATTRIBUTES and no delete sharing,
FileIdInfo identities, reparse/UNC/device/ADS/traversal/normalization rejection.
Regular source files must have exactly one hard link. Read/write grants differ.
Existing writes require exact SHA and unchanged identity at immediate pre-commit.
The same-directory CREATE_NEW temp is flushed, hashed and identity-checked.
The rename destination is derived from the verified parent handle and validated
leaf. Create-new uses FileRenameInfo 3/null RootDirectory; existing-target CAS
uses documented FileRenameInfoEx 22/REPLACE_IF_EXISTS|POSIX flags 3 while both
verified old read/share-delete handles remain open. Old-object and new-name
FileId/hash evidence precedes COMMITTED. There is no rename/API fallback.

The authenticated append journal flushes durable transitions. Exact committed
request replay requires current authority before lookup, then returns saved
metadata without another effect; changed raw request conflicts. Interrupted
write outcomes block writes. A truncated final tail preserves verified prefix
and all original bytes, permits only verified completed retrieval/control
heartbeat, and requires explicit recovery. Corrupt interior fails closed.
No automatic journal truncation, repair, rollover or blind write retry exists.
Journal ACL/type/single-link/FileId checks use its already-open exclusive handle.

Installer updates only DACL/protection after owner-match verification, using
SetNamedSecurityInfoW; no Owner/SACL/privilege changes or Set-Acl. Reviewed build
bytes are SHA-pinned before loading the resolver in memory; production binaries
are copied/hash-checked/private-ACL-checked before launch. No runtime process
executes from UNC, no service/autostart is enabled.

Checkpoint A evidence:225 focused Windows checks and one real WSL/Bridge/pipe
heartbeat PASS. See PHASE4_CHECKPOINT_A.md for the exact scope and limitations.
