# Threat model

Status: **Active**. This document defines the security assumptions and required
controls for the supported single-host deployment. It does not record a
completed review. Promotion requires review evidence tied to the exact
candidate artifact, configuration, trust material, and deployment environment.

## Scope and trust boundaries

The supported topology has one server process, one local database directory,
one separately protected audit destination, mutually authenticated TLS clients,
and site-owned deployment, secret, monitoring, and backup systems.

The following boundaries are security-relevant:

1. The network boundary terminates TLS, derives the certificate principal,
   decodes one bounded request, authorizes it, and applies quotas before routing.
2. The administration boundary accepts only authenticated operator requests and
   invokes narrow lifecycle, validation, backup, and policy-control operations.
3. The storage boundary owns the database directory, process lease, WAL,
   snapshots, state marker, and atomic publication steps.
4. The audit boundary synchronously appends bounded security events to a
   separately owned ledger and archives a closed ledger into protected custody.
5. The release boundary verifies the artifact, bill of materials, attestation,
   configuration contract, stored-format compatibility, and deployment result.
6. The observability boundary exports bounded non-sensitive events to a
   site-controlled destination and must not become a correctness dependency.

Replication, multi-writer coordination, network filesystems, hostile code
running with the server account, and protection from a fully compromised host
administrator are outside the supported envelope. Those exclusions do not
weaken validation of untrusted network input or recovery of damaged storage.

## Assets and security objectives

| Asset | Required property |
| --- | --- |
| Authoritative records | Confidentiality in transit; atomic, durable publication under the selected durability mode; deterministic recovery |
| Credentials and private keys | Never accepted in query payloads, logged, placed in backups, or exposed through diagnostics |
| Authorization policy | Authenticated operator control, bounded canonical representation, atomic publication, monotonic generation, restart-safe revocation |
| Audit ledger and archives | Complete bounded events, synchronized append, sequence and hash-chain continuity, exclusive ownership, protected custody |
| Backups | Complete immutable payload, store identity binding, checksum verification, no path escape or overwrite |
| Service availability | Bounded allocation, deadlines, connection and request ceilings, immediate overload rejection, preserved control access |
| Release artifact | Digest identity, strict archive contents, reviewed dependencies, verifiable build and promotion evidence |
| Telemetry | Bounded cardinality, no secrets or record values, delivery failure isolated from database correctness |

## Adversaries and capabilities

The design must account for:

- an unauthenticated remote peer that can open connections, trickle or truncate
  frames, send arbitrary bytes, and repeat requests;
- a certificate holder whose principal is absent from policy or has only a
  lower-privilege role;
- an authorized client attempting cross-principal cancellation, quota reset,
  identifier collision, oversized results, or control-path starvation;
- an operator making stale, conflicting, malformed, or lockout-inducing policy
  changes;
- damaged, truncated, reordered, missing, permission-changed, or capacity-
  exhausted local storage;
- a local process racing for the database, audit, backup, deployment, or result
  destination;
- a build or deployment input containing an unexpected file, link, owner,
  format version, dependency, or mismatched digest; and
- accidental disclosure through errors, debug output, audit events, metrics,
  retained test output, or release evidence.

## Threats and required controls

| Threat | Required prevention or detection | Required evidence before promotion |
| --- | --- | --- |
| Plaintext or peer impersonation | TLS 1.3, mandatory client certificate, approved trust roots, closed secure configuration | Packet capture, trusted/untrusted/absent/expired cases, platform results |
| Credential or payload disclosure | Indirect secret retrieval, empty secure credential field, redacted errors, closed audit and telemetry schemas | Secret scan, schema tests, log/crash-artifact inspection |
| Unauthorized read, write, cancellation, or administration | Deny-by-default principal policy, closed roles, statement classification, same-principal cancellation | Complete role-operation matrix and adversarial integration results |
| Revoked identity regains access after restart | Durable atomic policy publication, monotonic generation, initialization marker, fail-closed missing-state detection, startup validation, established-session request checks | Restart, deletion, and failure-boundary revocation results |
| Operator lockout or stale policy overwrite | Generation compare-and-swap, nonempty bounded policy, final-operator protection | Stale generation, duplicate, overflow, lockout, and concurrent update tests |
| Resource exhaustion | Frame-before-allocation check, bounded decoding, connections, active work, results, response bytes, storage, deadlines, and queues | Saturation, slow-peer, control-flood, capacity, and long-duration results |
| Partial or invented transaction | Checksummed framed WAL, ordered synchronization, poisoned uncertain state, atomic snapshots, validated recovery | Crash-boundary, torn-write, native fault, repeated-recovery, and host-power results |
| Corrupt authoritative or derived state | Whole-store validator, typed invariant catalogs, rebuildable derived indexes, readiness withdrawal | Positive corruption matrix and post-recovery validation reports |
| Backup substitution, escape, or overwrite | Fixed server-owned root, bounded names, regular-file checks, store identity, create-only publication | Malformed path/link/race tests and qualified restore drills |
| Audit deletion, truncation, or equivocation | Synchronous hash-chained frames, sequence continuity, torn-tail-only repair, no automatic deletion, custody manifest | Capacity, archive, transfer, independent verification, restart, and reconciliation exercises |
| Ambiguous side-effect outcome | Terminal audit attempt, explicit uncertainty status, operation correlation, idempotency or documented reconciliation | Injected audit/output failures and operator reconciliation drill |
| Compromised or mismatched release | Strict bundle verification, digest binding, dependency policy, bill of materials, signed attestation, compatibility preflight | Hosted candidate workflow, independent verification, clean-host comparison |
| Monitoring used as a data-exfiltration channel | Closed labels/subjects/metrics, opaque correlations, bounded exporter, no caller-controlled strings | Schema inspection, saturation and destination-failure tests |

## Administrative operation analysis

Administrative operations are not ordinary queries. Authorization must finish
before the injected administration interface is called. Snapshot, validation,
backup, drain, policy replacement, and revocation must have typed bounded
arguments and stable non-sensitive audit targets. Mutually exclusive operations
must reject before side effects.

A policy mutation is safe only if its durable representation is atomically
published before the new generation is reported successful. A publication
failure must not change the effective in-memory policy or report success, and
must fail later admission closed until restart. Because failure after rename
can leave either complete durable generation authoritative, restart must
strictly validate and load whichever complete file is present. Startup must
reject malformed, oversized, non-canonical, linked, permission-exposed, zero,
or unsupported-version policy state without opening the listener. Removing a
principal affects its next request on an established TLS session; already
admitted work follows the documented completion rule.

## Storage and host analysis

The server assumes the qualified local filesystem implements the append,
synchronization, rename, no-replace publication, directory synchronization, and
exclusive-open behavior described in
[storage-filesystem.md](storage-filesystem.md). Repository fault injection is
necessary but cannot prove those host properties. Native ext4 and XFS campaigns,
including power interruption and capacity exhaustion, remain mandatory.

Database-provided encryption at rest is outside the supported envelope. A
deployment that requires encryption must use qualified encrypted block storage;
the exact host mechanism and its retained qualification evidence remain a
candidate decision. Secure deletion is also not claimed until the envelope
names and qualifies a host mechanism. File permissions alone provide neither
encryption nor deletion assurance. A host administrator or process with the
server account's authority can read or replace database and audit files;
mitigating that actor requires a separate host-control and custody design.

## Detection and response

Readiness must withdraw for poisoned storage, incomplete recovery, or another
condition that makes admission unsafe. Security and lifecycle events must be
bounded, attributable when a validated principal exists, and correlated without
retaining raw caller identifiers. Alerts and runbooks must cover authentication
outage, overload, audit failure or capacity, storage exhaustion or corruption,
recovery failure, backup failure, and rollback.

An alert is not evidence of recovery. Each high-severity path requires a
controlled exercise in which an independent operator detects the condition,
uses the documented procedure, verifies authoritative state and audit
continuity, and records recovery time against the objective.

## Residual risks requiring an explicit decision

- The system has no replication or automatic failover; host loss can exceed the
  availability objective even when durability is correct.
- A fully privileged host actor is outside the application trust boundary.
- The audit hash chain detects discontinuity but is not a keyed proof against an
  actor able to rewrite the entire ledger and custody metadata.
- Control traffic shares globally bounded listener capacity; external fairness
  qualification must prove that valid-principal flooding does not starve probes
  or cancellation.
- Exact capacity, recovery time, backup time, and overload headroom remain
  claims only after reference-environment qualification.
- Spatial behavior remains outside production guarantees unless the supported
  envelope explicitly includes it and all differential and capacity gates pass.

Every accepted residual risk requires an owner, rationale, compensating
control, expiry, and artifact-specific approval in the release evidence bundle.

## Review and change control

The review must include storage, network, identity, authorization, audit,
operations, and release owners. Reviewers must map every row above to direct
candidate evidence, record unresolved findings by severity, and reject
promotion when a critical or high-severity finding lacks an approved
time-bounded exception.

Re-review is required when a trust boundary, principal source, role, protocol,
stored format, administrative operation, durability rule, deployment topology,
external dependency, or supported platform changes. The reviewed document
digest and exact candidate artifact digest belong in the release evidence
bundle.
