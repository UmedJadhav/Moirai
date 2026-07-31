# Server operations

Status: **Active**. The server package supplies a bounded single-node process
boundary and a controlled mutual-TLS request boundary with durable security
events and an authenticated monitoring boundary under configuration `5`. It is not production-complete: audit-result
reconciliation, native-fault and platform qualification, release, and evidence
work remain open in the production completion checklist.

## Startup contract

Start the process with exactly one configuration path:

```text
moirai-server /absolute/path/to/server.json
```

Configuration versions `1` through `5` are decoded strictly. The loader validates
every configured resource bound and resolves each named secret reference before
it binds a listener or opens the database directory. Version `1` is restricted
to loopback plaintext and a shared token. Version `2` requires TLS 1.3, a server
certificate chain and private key, and client trust roots used for mandatory
client-certificate authentication but does not authorize operations. Version
`3` retains that transport and adds a required nonempty map from canonical
client-certificate fingerprints to one role and explicit per-principal query
concurrency, query-rate, result, and response-byte limits. Version `4` retains
those controls and requires a synchronous durable audit ledger outside the
database directory with a hard byte ceiling.
Version `5` adds a distinct mutual-TLS `GET /metrics` listener with an explicit
operator requirement and independent series, request, response, connection,
and absolute-deadline bounds.
Configuration, identity, authorization, and audit-dependency errors therefore
cannot create storage files or expose a partially configured service. Secret
values and certificate bodies are never printed by the process.

The private-key reference may select a process environment variable with an
`env:NAME` reference or an absolute protected file with a
`file:/absolute/path` reference. A bare name also selects an environment
variable. File-backed keys are limited to 64 KiB, must be regular files, must
not be symbolic links, and on Unix must not grant group or other permissions.
Certificate-chain and trust-root files are each limited to 1 MiB and must also
be regular, non-symbolic-link files. On Unix, they may not be writable by the
file's group or by other users.
Use the file-backed provider when live key rotation is required: publish the
replacement key atomically with owner-only permissions, then send `SIGHUP`
after the matching certificate and trust files are in place.

Configurations `3`, `4`, and `5` require the process entry point to install a
security audit sink. Policy and audit-control construction completes before
storage or listener side effects. Version `4` opens, exclusively leases, and
fully verifies its hash-chained ledger before opening storage. A sink failure
during required pre-routing admission fails the request closed.

After configuration succeeds, startup follows this order:

1. enter the `recovering` lifecycle state;
2. acquire the database directory's exclusive lease;
3. recover the snapshot and WAL with `Sync` durability;
4. run the complete authoritative-store validator;
5. construct a query router with the configured result and execution limits;
6. bind the configured monitoring listener, then start the bounded request listener;
7. transition to `ready`; and
8. start the automatic snapshot and WAL lifecycle worker.

Steps 2 through 5 run on a named startup worker while the process owner waits
for either a result, a termination signal, or the fixed five-minute startup
deadline. A termination signal interrupts the wait before readiness. Deadline
expiry, worker creation or loss, recovery failure, and validation failure are
reported as distinct startup failures; each closes the process without binding
the listener. The deadline bounds the process-owned startup wait. Qualification
must still demonstrate termination and safe lease recovery when native storage
operations underneath the worker stall or fail on every supported platform.

The process writes one successful startup line containing the bound socket
request address, monitoring address or `disabled`, and bounded recovery counters; it contains no record contents or
credentials. A failed recovery or validation never reaches readiness. A second
process cannot open a database directory while the first process owns its
lease.

All configuration versions permit diagnostics only on standard output or
standard error. File log sinks and `file:` environment overrides are rejected
before storage or listener side effects. This prevents a logging path or
symlink alias from appending to configuration or durable recovery files. Use
the process supervisor to collect and route the selected standard stream.

Every diagnostic line is serialized with audit output to the selected stream,
written completely, and flushed before the call returns. A write or flush
failure is sticky: the control loop stops admitting continued operation and the
process exits with shutdown-failure status, including when delivery first fails
on the final stopped or exporter-health diagnostic. Repository tests inject a
failed destination and prove that a nominally successful result cannot mask the
delivery failure. This detects loss; it does not make a broken standard stream
durable. Supervisor capture, rotation, backpressure, and native output-failure
behavior remain deployment qualification requirements.

Configuration `5` also publishes the JSON-lines exporter's live delivery
health through the authenticated monitoring listener. The fixed unlabeled
families expose pending work, drops, queue overflow, destination failures,
destination health, and the current worker state while the listener is ready.
Snapshot collection uses one nonblocking coherent-state attempt and
remains isolated from exporter queue and destination stalls. Alert routing,
retention, and supervisor-output qualification remain deployment
responsibilities.

The monitoring listener is withdrawn and joined before exporter shutdown.
Therefore its pull endpoint cannot report the normal terminal worker transition
or a shutdown-timeout increment. The final process diagnostic is the
authoritative source for those terminal values and must be ingested separately
when an operator wants a shutdown-timeout alert. A stopped-worker gauge during
the ready lifetime instead means the delivery worker exited unexpectedly.

## Health and admission

The versioned network protocol exposes separate liveness and readiness
requests. In secure mode, the peer identity established by the TLS handshake
authenticates these requests and execution; request envelopes carry no
credential:

- **Liveness** reports whether the process can serve lifecycle probes. It does
  not assert that queries are safe to admit.
- **Readiness** is true only in the `ready` state. It is false during startup,
  recovery, draining, storage poisoning, and stopping.

Query execution is admitted atomically with the readiness decision. Once drain
starts, new execution requests receive `unavailable`; they cannot race through
an earlier readiness observation. The listener continues to accept
authenticated and authorized lifecycle probes and same-principal cancellation
while it drains. Configurations `3`, `4`, and `5` do not charge that control traffic to the
principal's query-concurrency or query-rate allowance; the global connection
cap and socket deadlines still bound it. Readiness is a traffic-control signal, not
evidence that every release qualification gate has passed.

Under configurations `3`, `4`, and `5`, request processing also applies these controls before
routing:

- an unlisted certificate fingerprint is denied;
- `reader` permits probes, read-only queries, and cancellation of the
  principal's own work;
- `writer` adds mutation queries;
- `operator` adds the reserved administrative operation class;
- concurrent-query and fixed-window query-rate allowances are maintained
  independently for each configured principal and reject immediately when
  exhausted;
- result count and complete encoded response bytes, including frame headers,
  are checked before any query result chunk is sent; and
- cancellation cannot target work owned by another principal.

There is no application request queue. The query-rate limiter is a fixed-window
counter driven by monotonic time; operators should expect a hard reset at each
principal's configured window boundary, not token-bucket smoothing.

## Authenticated administration

Protocol `3` adds a closed administrative request family: `status`, `drain`,
`snapshot`, `validate`, and `backup`. The family is wired only when the listener
uses mutual TLS, configuration `3`, `4`, or `5` deny-by-default controls, and the
server-owned administration implementation. Only an `operator` principal can
reach that implementation. Protocols `1` and `2`, plaintext listeners,
uncontrolled TLS listeners, unknown principals, and reader or writer roles are
rejected before administrative code runs.

The request and response types are bounded and strict. Backup accepts only a
lowercase opaque artifact basename of at most 64 bytes; it cannot contain a
path separator or traversal name. The server resolves it under the fixed
`moirai-backups` directory beside the database and rejects a symbolic-link
backup root. The remote response contains bounded counts and lifecycle facts,
never a path, query, credential, or record value.

Status is read-only. Drain closes query admission. Snapshot, validation, and
backup are single-flight; a conflicting operation is rejected immediately.
Whole-store validation and backup additionally require the service to be
draining with zero admitted queries. Backup first publishes a synchronized
snapshot, validates the already-open quiescent store, stages and independently
verifies the recovery set, and atomically publishes only to an absent artifact
name.

The server checks the durable handle before every routed storage operation and
again after every failed operation. A newly poisoned handle therefore closes
the shared admission gate before the failed query returns. A 20-millisecond
process monitor is a backstop for poison caused outside routed query work. A
poisoned or otherwise unusable store moves the service to `poisoned`, makes
readiness false, and prevents further query admission. The process then attempts
the same bounded shutdown path and exits with failure status; operators must
recover the database through a new process. An in-process reset is not
supported.

## Automatic storage lifecycle

Every supported configuration enables one server-owned maintenance worker. It
waits for a fixed interval, then evaluates the durable store's WAL threshold.
When the threshold is reached it atomically publishes the newest snapshot and
reclaims the WAL prefix covered by that snapshot. Checks use fixed-delay
scheduling: the next interval begins after the preceding check finishes. A
manual administrative snapshot or another active writer defers that check; it
does not create an unbounded work queue.

The default interval is 60 seconds and the default trigger is 256 MiB. The
following environment controls are applied before effective configuration is
constructed and do not change any versioned document schema:

| Variable | Accepted value |
| --- | --- |
| `MOIRAI_LIFECYCLE_INTERVAL_MILLIS` | Integer from 10 through 3,600,000 |
| `MOIRAI_LIFECYCLE_WAL_THRESHOLD_BYTES` | Integer from 1 through 536,870,912 |

Invalid, non-Unicode, oversized, zero, or out-of-range values reject startup
before storage or listener side effects. Scheduler status exposes bounded
attempt, deferral, threshold-skip, snapshot, failure, and running-state
counters. Snapshot publication continues to emit the storage snapshot event
and metrics described in [observability.md](observability.md).

A transient writer conflict is a deferral. Any other maintenance error is
terminal for that worker and immediately moves the shared service lifecycle to
`poisoned`, closing query admission. The process health loop then reports a
runtime maintenance failure and enters the normal failed-shutdown path.

## Graceful shutdown

`SIGINT` and `SIGTERM` request graceful shutdown. `SIGHUP` requests a
resource-bounded, single-flight identity reload when configuration version `2`,
`3`, or `4` is active. Provider and filesystem work runs on a dedicated worker so
health checks and termination handling remain responsive. A reload reads and
validates a complete certificate chain, private key, and client trust-root set, then
publishes them atomically for new handshakes. Existing healthy connections
continue with the identity established by their original handshake. A failed
reload retains the last valid bundle and emits a secret-free
`identity_reload_failed` diagnostic. The authorization map and quotas are not
reloadable. Version `1` rejects reload because it has no reloadable identity
material. Local regular-file I/O is size-bounded but has
no hard latency deadline; supported-platform fault qualification must establish
the operational stop policy for a stalled filesystem or external provider.

During graceful shutdown, the server:

1. requests maintenance-worker termination and transitions to `draining`,
   immediately making readiness false and denying new execution;
2. continues accepting globally bounded lifecycle probes while admitted
   execution reaches zero;
3. transitions to `stopping`, stops accepting new connections, and waits for
   tracked connection handlers within the same shutdown deadline;
4. confirms that the maintenance worker has stopped within the shared shutdown
   deadline;
5. creates and synchronizes a final durable snapshot with the remaining
   deadline; and
6. releases the storage lease and exits successfully.

The one configured timeout covers both network drain and final maintenance. A
deadline expiry or final-snapshot failure produces a distinct nonzero exit
status. The process does not claim a clean shutdown in either case. Snapshot
publication is crash-safe, so an interrupted final snapshot does not invalidate
the previously durable recovery set. A filesystem synchronization call cannot
be cancelled safely; if final maintenance exceeds its deadline, the process
reports failure and exits immediately rather than attempting an in-process
restart while the maintenance worker may still hold the database lease.

Repository process qualification uses an explicitly enabled
`process-qualification` build feature and a file-coordinated, single-claim
execution gate. The gate is absent from ordinary builds and is not a service
configuration field. It makes these otherwise timing-sensitive boundaries
deterministic:

- work admitted before drain remains counted, new execution is rejected, the
  admitted request completes after release, shutdown reports zero remaining
  work, and a new process immediately reacquires the database lease;
- an unreleased admitted request exhausts the configured shutdown deadline,
  reports one active request, exits with failure status within the outer test
  bound, and leaves no process or lease behind; and
- a scheduled snapshot failure moves the process to the poisoned path, rejects
  subsequent execution or closes its listener, emits storage and runtime
  failure diagnostics, exits with failure status, and preserves the committed
  row for normal recovery and lease reacquisition.

These deterministic repository tests establish local lifecycle behavior. They
do not replace native storage-fault campaigns, supported-platform runs,
maximum-envelope endurance, or retained evidence tied to a candidate artifact.

The exit status contract is:

| Status | Meaning |
| ---: | --- |
| `0` | Signal received and bounded graceful shutdown completed |
| `2` | Invocation or configuration rejected before service startup |
| `3` | Database recovery, validation, or exclusive lease acquisition failed |
| `4` | Listener or lifecycle startup failed |
| `5` | Signal registration, drain, deadline, or final maintenance failed |

Diagnostics contain stable categories and may contain normalized paths and
socket addresses. They never contain authentication secret contents.

## Network security modes

Configuration version `1` is deliberately restricted to an explicitly
configured IPv4 or IPv6 loopback address. It uses a shared token read from an
environment variable. Traffic is plaintext, and all holders of the token have
the same authority. This is suitable only for local integration and operational
development on a trusted host. It is not supported across a host boundary,
through a proxy, on a shared untrusted machine, or on the public internet.

Configuration version `2` accepts only TLS 1.3 with mandatory client
certificates. It rejects plaintext, anonymous clients, untrusted chains,
expired or not-yet-valid certificates, and nonempty request credentials. A
validated peer is represented by a typed principal derived from its leaf
certificate fingerprint. That principal is authentication evidence only;
all such authenticated principals otherwise reach the router. This mode is not
approved as a controlled non-loopback deployment boundary.

Configuration version `3` introduces the controlled mutual-TLS authorization mode. It requires a
matching authorization entry for the authenticated fingerprint, applies the
closed role hierarchy and per-principal query and response limits described
above, and emits security audit events. The schema and repository tests
establish local behavior only; they do not satisfy the remaining audit-delivery,
administration, revocation, fairness, load, platform, or release-evidence gates. See
[security.md](security.md) for the trust, policy, event, and rotation contract.

Configuration version `4` adds the required controlled-deployment audit
destination. Its ledger uses monotonic sequence numbers and a SHA-256 hash
chain, synchronizes each accepted event, verifies all complete frames at
startup, and removes only an incomplete final frame. Startup fails on complete
corruption, an unsupported ledger format, an oversized file, or an existing
owner. The configured parent directory must already exist, and the hard byte
ceiling must be monitored and handled through a stop, archive, verify, and
new-ledger procedure.

Configuration version `5` is required for controlled deployments. Its
monitoring listener shares the request listener's reloadable identity, durable
authorization generation, revocations, and lifecycle. Only an operator is
admitted, and authorization completes before HTTP parsing. Exactly one strict
HTTP/1.1 `GET /metrics` request is handled per connection. Startup and drain
return `503`; plaintext, untrusted identities, non-operators, unknown headers,
request bodies, and unsupported methods or paths are rejected. A successful
response is one complete OpenMetrics 1.0.0 document ending in `# EOF`.

## Security audit behavior

Each event contains `timestamp_unix_ms`, a typed `actor`, an `action`, a fixed
target kind with a bounded opaque target identifier, an `outcome`, and an
optional request-correlation digest. Client actors use the validated
certificate fingerprint. Caller-provided request identifiers are SHA-256 hashed
before recording; query text, credentials, raw request identifiers, record
contents, and paths are not schema fields.

The controlled network path records authorization admission or rejection and
terminal results on covered read, write, and administrative paths. Owner cancellation and
duplicate active request identifiers have explicit terminal events. It also
records probe and cancellation admission. Once TLS has identified a client,
authentication and protocol-contract rejection is recorded before ordinary
authorization admission with fixed actions, the fixed service target, and a
denied outcome. Failures before a certificate identity exists cannot name a
client actor and remain dependent on bounded external connection telemetry.
The process records identity-reload, drain, and shutdown events.
The local administrative command records backup and restore completion or
failure; verification is read-only and currently has no event.

Under configuration `4` or `5`, server records use the synchronous durable ledger.
The same sink owns a separate owner-only reconciliation journal at the ledger
path plus `.reconciliation`. It records bounded evidence when terminal audit
delivery fails or when terminal audit succeeds and the controlled response
write fails. Startup reports verified journal record and byte counts. A journal
failure poisons later audit admission. After stopping the service, operators
can strictly verify and page records by request correlation with
`moirai-admin audit-reconcile`; the reader refuses the live lease or any torn,
corrupt, unsafe, oversized, or noncanonical journal.

Configurations `1` through `3` retain standard-stream compatibility behavior,
and the separate administrative command also retains standard-error delivery.
The durable ledger has no automatic archive, remote replication, retry queue,
or keyed authenticity proof. An event attempted after a database mutation,
completed backup or restore, or other side
effect cannot undo that side effect. Likewise, an output failure after a
terminal event can leave the caller's observed result uncertain, and blind
retry is not safe without an idempotency record. Operators must inspect and
reconcile uncertain operations and must not infer a complete action history
from the current stream.

## Not production complete until

- Recovery and whole-store validation either honor termination requests within
  a qualified bound or the deployment defines and proves a safe forced-stop
  policy for startup. Signal registration alone does not cancel synchronous
  startup work.
- The durable ledger's capacity alerting, archival, custody, verification, and
  restart procedure is exercised on every supported platform, and all
  standard-stream compatibility paths are excluded from controlled deployment.
- The reconciliation journal and audit ledger are jointly bound into
  create-only custody artifacts, and native-fault and process-crash exercises
  prove terminal-audit and output-delivery reconciliation for the candidate.
- Globally bounded probe and cancellation traffic remains fair under
  valid-principal control floods as well as query saturation and query-rate
  exhaustion.
- Durable policy publication and credential revocation are qualified under
  native failures and restart on every supported platform, including the
  treatment of already-established sessions and already-admitted work.
- Bounded-cardinality logs, metrics, traces, dashboards, and alerts prove the
  published availability, latency, recovery, and saturation objectives.
- Every pending storage, request, transaction, response, database, WAL,
  collection, traversal, and execution limit is enforced with stable errors.
- Empty, representative, and maximum-envelope recovery, backup, and restore
  drills meet their objectives on each supported filesystem.
- Deployment runs under a dedicated least-privilege account with protected
  files, service-manager limits, restart policy, staged rollout, and a tested
  rollback path.
- Native crash, disk-full, permission, read-only, short-write, sync, rename,
  power-loss, concurrency, overload, slow-peer, connection-churn, and endurance
  campaigns pass on the declared platform.
- Packet-capture encryption evidence, external credential-expiry and rotation
  qualification, artifact provenance, dependency policy, reproducible build,
  and clean-environment operator evidence is retained for the exact candidate
  artifact.
- Every applicable completion-checklist item maps to immutable evidence and the
  release receives explicit promotion approval.

## Operational checks

For local configuration `1` drills:

1. use a new database directory and a secret environment variable that is not
   present in shell history or the configuration file;
2. start the server and wait for the successful startup line;
3. authenticate and require both liveness and readiness to succeed;
4. issue a bounded smoke query;
5. send `SIGTERM`;
6. observe readiness become false if the probe wins the bounded drain window;
7. require exit status `0`; and
8. reopen the directory through normal validated recovery before calling the
   drill successful.

Retain the binary digest, release commit, redacted configuration digest,
platform, filesystem, commands, timestamps, probe results, exit status, and
recovery-validation output. Local repository tests are implementation evidence;
they do not replace native filesystem, maximum-envelope, endurance, security,
or release qualification.

For controlled mutual-TLS drills, use configuration `5`, separate credentials
for at least a reader and writer, and retain additional evidence for the
certificate chain, policy digest, role denials, quota exhaustion isolated
between principals, same-principal cancellation, audit records, plaintext and
anonymous rejection, operator-only monitoring, malformed and oversized scrape
rejection, drain withdrawal, identity rotation, and failed-reload retention. Never
retain private keys or request contents in the evidence bundle.
