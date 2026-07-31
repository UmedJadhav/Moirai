# Security contract and remaining gates

Status: **Active**. Configuration `5` combines the deny-by-default controlled
mutual-TLS request boundary, synchronous durable security ledger, and a
separately bounded authenticated monitoring boundary. Durable policy
publication, revocation, and operator-only metric access are implemented, but
that is not enough for production completion. Reconciliation, external
qualification, monitoring-system operation, and release gates below remain
open.

The trust boundaries, adversary capabilities, required controls, and residual
risks are defined in [threat-model.md](threat-model.md). That model still
requires candidate-specific cross-functional review and retained approval.

## Trust and configuration modes

The server accepts five strict configuration schemas:

| Configuration | Transport and identity | Policy | Intended use |
| ---: | --- | --- | --- |
| `1` | Plaintext loopback socket and one environment-backed shared token | All token holders have the same authority | Local development and integration on one trusted host only |
| `2` | TLS 1.3, mandatory validated client certificate, typed leaf-certificate fingerprint | No operation authorization | Authenticated transport compatibility and identity testing; not a controlled non-loopback deployment |
| `3` | Same authenticated transport as `2` | Required fingerprint-keyed roles plus query concurrency, query-rate, result, and response-byte limits | Historical readable schema; not the current controlled-deployment boundary |
| `4` | Same authenticated transport and policy as `3` | Required synchronous hash-chained audit ledger with a hard byte ceiling | Historical readable schema; not the current controlled-deployment boundary |
| `5` | Same reloadable identity and policy as `4`, plus a distinct mutual-TLS monitoring listener | At least one operator; monitoring is operator-only and independently bounded | Required controlled-deployment schema; still not promotion-ready |

Secure request envelopes carry an empty credential field. Identity comes only
from the validated TLS session. There is no anonymous or shared-token fallback
for configurations `2`, `3`, `4`, and `5`. Plaintext, absent client certificates,
untrusted chains, certificates outside their validity interval, and nonempty
request credentials are rejected.

The principal is the SHA-256 fingerprint of the validated leaf certificate.
Trust-root validation answers whether the certificate is acceptable for the TLS
session. The versions `3`, `4`, and `5` policy separately answer whether that exact principal
may perform an operation. A certificate signed by a trusted root is still
denied when its fingerprint has no policy entry.

## Authorization policy

Configurations `3`, `4`, and `5` require a bounded, nonempty principal map. Fingerprints are
canonical lowercase SHA-256 hexadecimal strings. Every entry selects exactly
one closed hierarchical role:

| Role | Permitted request classes |
| --- | --- |
| `reader` | Liveness/readiness probes, read-only queries, and cancellation of the principal's own work |
| `writer` | Everything permitted to `reader`, plus mutation queries |
| `operator` | Everything permitted to `writer`, plus administration and monitoring scrape |

The network boundary classifies parsed statements and protocol `3`
administrative operations before execution and performs authorization before
routing or invoking the server administration interface. Unknown principals
and disallowed operations return a permission denial. There is no configured
fallback role. Only `operator` may request status, drain, snapshot,
whole-store validation, backup, authorization-policy status or replacement, and
principal revocation. Remote restore remains unavailable.

Configuration `5` authorizes the closed monitoring operation immediately after
the mutual-TLS principal is derived, before reading HTTP headers. Reader,
writer, unknown, revoked, and persistence-poisoned principals therefore cannot
occupy a scrape slot through slow headers. Monitoring has its own global
connection limit and absolute request/response deadlines.

Runtime policy replacement and revocation are atomic and guarded by an expected
generation. A replacement is fully validated before publication, is bounded to
1,024 principals, and must retain an operator. Quota counters are retained for
principals that remain present, so an update cannot reset their current rate
allowance. A revoked principal is denied on its next request even on an
established TLS session; already admitted work is allowed to finish. The final
operator cannot revoke itself or be removed by replacement.

The server stores successful mutations as canonical bounded JSON in
`authorization-policy.json` inside the database directory. The first mutation
also publishes an owner-only initialization marker before publishing the
policy. Each publication uses a new file with exact verified ownership and
`0600` permissions, complete write and userspace flush, full-file
synchronization, atomic rename, and parent directory synchronization. The
durable policy is published before the live policy changes. A failure before
rename keeps an already initialized prior file authoritative, leaves the
in-memory generation unchanged, and permits the prior policy to remain usable.
A failure after rename or before the first policy is complete can leave the
filesystem outcome uncertain; it leaves the in-memory generation unchanged
and fails all later request admission closed until restart.

At startup, absence of both the marker and durable file selects the validated
configured policy at generation zero. Once initialized, the marker and policy
must both exist; either one missing fails startup closed instead of restoring
configured access. A present file supersedes the configured seed and both files
must be regular, current-owner, `0600` files opened without following symbolic
links. The policy must be no larger than 2 MiB, use the supported format,
contain a strictly increasing canonical principal list and valid bounded
quotas, include an operator, and match the canonical encoding exactly. Any
violation fails startup before listener creation. Restart loads whichever
complete policy file the filesystem made authoritative, preserving successful
generations and revocations.

Deterministic repository tests inject one failure at permission preparation,
write, flush, file synchronization, rename, and parent-directory
synchronization for both initialization-marker and policy publication. They
verify that safe failures retain the prior usable generation, uncertain
failures poison admission, restart selects exactly one complete generation,
incomplete initialization fails closed, and replacement and revocation never
partially change the live policy. Errors remain fixed and do not expose policy
paths or principal identifiers. These tests do not emulate kernel, filesystem,
device, or host-power behavior.

The policy file and initialization marker are service security state, not
database contents. Database backup and restore deliberately exclude both so
restoring data cannot silently roll authorization back. Operators must protect,
inspect, and recover them with the same host security controls as the server
configuration, while keeping their lifecycle independent from data backup and
restore.

Active request identifiers are associated with their authenticated principal.
A cancellation request can affect only an active request owned by the same
principal. Reusing another principal's identifier does not grant cancellation
authority.

## Per-principal resource controls

Each policy entry has explicit nonzero query limits for:

- concurrent read and write queries;
- read and write queries admitted during one fixed monotonic-time window;
- results returned by one query; and
- total encoded response bytes for one query, including frame headers.

There is no application wait queue. Query concurrency or query-rate exhaustion
rejects immediately. Accounting state is allocated only for configured
principals, so untrusted identities cannot grow it. Each principal has
independent query-concurrency and query-rate state. The fixed-window limiter
resets at its configured boundary; it is not a token bucket and does not smooth
bursts.

Authenticated and authorized probes and cancellation do not consume or depend
on per-principal query-concurrency or query-rate allowances. They therefore remain
available when that principal exhausts its query budget. They are still bounded
by the listener's global connection cap and socket deadlines. External load
qualification must demonstrate fair health and cancellation service when valid
principals flood this shared control path.

Result count and encoded response size are checked before any result chunk is
sent. A mutation response is checked against its minimum terminal frame before
execution. These per-principal limits do not replace the global network and
query limits in [supported-envelope.md](supported-envelope.md).

## Audit schema and coverage

Security events are deterministic JSON lines with this bounded schema:

- `timestamp_unix_ms`: an explicitly supplied Unix timestamp;
- `actor`: either a validated certificate fingerprint or a fixed internal
  component (`runtime`, `backup`, or `restore`);
- `action`: `authentication`, `protocol_validation`, `probe`, `monitor`, `read`, `write`,
  `cancel`, `drain`, `shutdown`, `backup`, `restore`, `identity_reload`,
  `authorization_policy`, or `principal_revocation`;
- `target`: a fixed kind and an allow-listed opaque identifier of at most 64
  bytes;
- `outcome`: `allowed`, `denied`, `succeeded`, `failed`, or
  `resource_exhausted`;
- optional `operation_id`: a 128-bit lowercase hexadecimal correlation,
  allocated randomly before a local backup or restore attempt or derived with
  a domain-separated digest of a bounded request identifier for protocol `4`
  server backup;
- optional `artifact_id`: a 128-bit lowercase hexadecimal correlation derived
  with a domain-separated SHA-256 truncation over canonical validated manifest
  bytes, without changing the stored manifest; and
- optional `request_id`: either the lowercase SHA-256 digest of the caller's
  request identifier or, for a monitoring scrape with no caller identifier, an
  operating-system-random opaque 256-bit correlation. Neither form contains
  request content or the original identifier.

The schema has no field for query text, credentials, private keys, raw request
identifiers, record contents, or filesystem paths. Validation errors omit the
rejected value. The controlled network records admission and denial before
routing and terminal outcomes on covered query and administrative paths. Owner cancellation emits
a terminal success event, cross-principal cancellation emits denial, query
cancellation observed before execution or after read execution emits terminal
failure, and duplicate active request identifiers emit terminal failure. A
required audit failure during pre-routing admission rejects the request instead
of executing it.

Policy inspection and mutation events use a fixed authorization-policy target
and never include policy entries, fingerprints being changed, quotas, or raw
request identifiers. The process records identity reload, drain, and shutdown outcomes. The local
administrative command records backup and restore success or failure to
standard error. Backup verification is read-only and currently has no audit
event.

TLS handshake failures occur before a validated certificate actor exists and
are not represented by the current security-event path. External connection
telemetry and a bounded non-sensitive authentication-failure event remain
required without allowing untrusted peers to create unbounded state or labels.
After TLS establishes a validated certificate principal, the controlled
boundary records pre-admission authentication and protocol rejection with the
fixed `authentication` or `protocol_validation` action, the fixed
`service/query-service` target, and the `denied` outcome. Covered failures
include nonempty secure-request credentials, oversized or malformed frames,
unsupported protocol versions, invalid request identifiers, and requests that
violate the selected version contract. A valid request identifier is retained
only as its SHA-256 correlation; failures without a valid decoded identifier
omit correlation. Repository tests exercise this bounded matrix and prove that
credentials, payloads, and raw request identifiers are absent. Completion
still requires qualified external evidence for both pre-identity handshake
telemetry and these known-principal paths.

Local backup and restore events retain one fixed target per action and carry a
random fixed-width operation identifier allocated before side effects. Backup,
verification, and restore derive a stable artifact identifier from the
canonical validated manifest bytes; the value is not stored, so the strict
manifest format and its bytes remain unchanged. Terminal events and
operator-visible results carry the same available values, permitting
deterministic reconciliation without recording paths, credentials, identities,
record contents, or raw command arguments. A failure that cannot validate an
input manifest omits only the artifact identifier.

For authenticated server backup, protocol `3` retains its existing response
shape. Protocol `4` derives a bounded operation identifier before authorization
and carries it on both the admission and terminal audit events. A successful
terminal event and response also carry the manifest-derived artifact
identifier; failures carry the operation identifier without an artifact
identifier. A protocol `4` client rejects a successful backup result missing
either correlation, while protocol `3` results reject either added field.
Repository tests cover success, operation failure, local uniqueness, unchanged
manifest compatibility, cross-operation linkage, mixed protocol versions, and
redaction. Delivery recovery after an audit-output failure remains an
operational qualification requirement.

## Durable audit ledger and limitations

Configurations `4` and `5` require `audit.path` and `audit.maximum_bytes`. The maximum
must be between one byte and 1 GiB, and the ledger must be outside the database
directory so database snapshots and backups cannot silently capture it. The
operator must create and protect the parent directory before startup. The
server refuses symbolic links and non-regular destinations, creates a missing
ledger owner-only, takes an exclusive process lease, and fails startup if the
ledger is already owned, oversized, corrupt, or uses an unsupported format.

Every accepted event is framed with a monotonic sequence, the previous frame's
SHA-256 digest, and its own digest. Startup verifies the complete chain. Only an
incomplete final frame can be removed during recovery; complete corruption is
reported without modifying the file. An event is acknowledged only after its
frame has been written and synchronized. A write with an uncertain result
poisons the open sink until restart and validation. Reaching the configured
byte ceiling fails closed rather than deleting old evidence.

The hash chain provides continuity and accidental or offline tamper evidence;
it is not a keyed authenticity proof against an actor that can rewrite the
entire file. There is no automatic archival, remote replication, retry queue,
or ledger rotation. The explicit closed-ledger archive and independent verifier
are defined in [`audit-custody.md`](audit-custody.md). Operators must monitor
capacity, stop admission before the ceiling, create and verify the archive,
transfer it to protected custody, and explicitly start with a new protected
destination. Configurations `1` through `3` retain their standard-stream
compatibility behavior and are not the controlled deployment baseline.

The fail-closed pre-routing rule does not make terminal events, side effects,
and responses atomic. Configurations `4` and `5` therefore own an independent
owner-only reconciliation journal at `<audit.path>.reconciliation`. It is a
synchronous hash chain with an exclusive lease and fixed 64 MiB ceiling. It
records a bounded non-sensitive marker after terminal audit delivery fails and
after a terminal event succeeds but controlled response delivery fails. A
journal failure poisons later audit admission. Startup verifies and recovers
only an incomplete tail; complete corruption fails closed. A strict closed-file
reader verifies the entire journal and returns at most 1,024 records per page,
optionally filtered by the SHA-256 request correlation.

A
mutation, backup, restore, drain, shutdown step, or identity operation may have
already changed state before its terminal event is attempted. Failure to record
that event cannot roll the side effect back. Conversely, a terminal event may
be recorded before response delivery fails, leaving the caller's observed
result uncertain. A covered post-execution audit failure returns an internal
status with the fixed warning that execution may have completed; it is distinct
from a pre-admission audit failure. Neither case is generally retry-safe:
replaying a mutation or
administrative operation without an idempotency record can repeat effects or
collide with an already published destination. A promotion candidate needs a
durable ledger or equivalent idempotency design plus a documented inspection
and reconciliation protocol for both cases. A response status alone must not be
used to infer that no side effect occurred after terminal audit or output
failure.

The journal makes these boundaries durable and discoverable; it does not make
an operation idempotent or prove whether a side effect is authoritative. The
evidence-preservation, strict journal-reading, authority-inspection, and
operator decision procedure for these cases is defined in
[audit-reconciliation.md](audit-reconciliation.md). It deliberately prohibits
automatic retries where a stable operation identifier or idempotency key is
absent.

## Identity and policy rotation

`SIGHUP` starts a single-flight reload for configurations `2`, `3`, `4`, and `5`. The
server reads and validates the certificate chain, private key, and client trust
roots as one candidate bundle and atomically publishes it for new handshakes.
Existing connections keep the identity established by their original
handshake. A failed reload retains the last valid bundle and emits a secret-free
failure event.

`SIGHUP` does not reload the authorization map or quotas. Protocol `3` instead
provides authenticated operator-only generation inspection, complete bounded
replacement, and single-principal revocation. New policy is consulted for every
later request, including requests on an established TLS connection. Already
admitted work is not interrupted, and trust-root removal still affects only new
handshakes.

Runtime policy mutations are durable and restart-safe. The configuration is a
seed only when no durable policy file exists; editing it does not overwrite a
published policy. There is no certificate revocation-list, online status, or
connection eviction. Removing a principal from authorization denies later
application requests but does not prevent a certificate trusted by the TLS
roots from completing a handshake. Operators must use policy status to confirm
the expected generation after restart and must qualify publication failure,
filesystem protection, and recovery on every supported deployment platform.

## Promotion blockers and required evidence

The security workstream remains active until all of the following are true:

- the durable ledger's archive, integrity-verification, capacity alerting,
  custody, and restart procedures have been exercised on every supported
  deployment platform;
- terminal events and externally visible results have a tested reconciliation
  rule when side effects, audit delivery, or response delivery partially fail;
- external authentication-failure evidence covers pre-identity TLS failures
  without inventing an actor and confirms the repository-tested
  known-principal secure-request matrix without sensitive or unbounded fields;
- local backup and restore correlations are externally exercised with audit
  failure, retry, and uncertain publication while preserving manifest linkage;
- globally bounded probe and same-principal cancellation traffic remains
  available and fair under query exhaustion and valid-principal control floods;
- durable policy publication, restart, file protection, uncertain-outcome
  recovery, and backup/restore separation have been qualified under native
  failures on every supported platform;
- credential revocation remains effective across restart in retained external
  evidence and its operational path preserves the tested established-session
  and already-admitted-work rules;
- external tests on every supported platform retain trusted, untrusted,
  missing, expired, not-yet-valid, rotated, revoked, plaintext, and anonymous
  client results plus packet-capture encryption evidence;
- fairness and isolation are demonstrated under concurrent saturation, rate
  bursts, slow peers, cancellation churn, reconnect churn, and audit-sink
  failures;
- security events feed bounded-cardinality telemetry, alerts, incident
  procedures, and retained long-duration evidence; and
- the exact qualified artifact, configuration, policy digest, trust material
  digests, procedures, results, and approvals are represented in the immutable
  release evidence bundle without retaining secret material.

Repository tests demonstrate local behavior. They do not replace independent
platform, load, failure, operator, and release qualification.
