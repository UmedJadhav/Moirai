# Incident response

This guide is the operator-facing companion to the versioned monitoring
contract in `operations/monitoring`. It defines required actions and evidence;
it does not assert that a monitoring backend is installed or that an exercise
has been completed.

The JSON contract is authoritative for signal names, panel and objective
mappings, alert thresholds, ownership, and runbook identifiers. Run
`python3 operations/monitoring/validate.py` after any monitoring change. Native
signals are emitted by `moirai-observability` or exposed by `ExporterHealth`.
Signals marked `adapter_required` are evidence sources required by
`objectives.md`; a deployment must connect them before relying on the affected
alert. An adapter must preserve the declared meaning and must not invent a
successful value when evidence is absent.

## Common incident rules

1. Acknowledge the page, name an incident lead, record the start time, and stop
   unrelated deployment or maintenance changes.
2. Preserve the database, WAL, snapshots, backups, audit ledger, release
   directories, and monitoring output. Do not delete or edit evidence to make a
   retry possible.
3. Keep durability, authentication, authorization, validation, and required
   audit delivery fail-closed. Never trade correctness or security for a green
   readiness result.
4. Record every command and external control-plane action. Exclude credentials,
   raw request identifiers, query text, paths containing secrets, and record
   contents from tickets and monitoring labels.
5. End the incident only after the relevant validation steps pass for a full
   alert evaluation window. Preserve the alert evaluation and post-recovery
   evidence with the incident record.

## Storage exhaustion (`storage-exhaustion`)

**Detection.** Confirm whether WAL bytes after the recovery floor or qualified
host storage crossed the configured threshold. Separate database, WAL,
snapshot, audit-ledger, backup, temporary-workspace, and unrelated filesystem
usage.

**Immediate safety action.** Stop new write admission before a hard ceiling is
reached. Do not remove WAL segments, snapshots, ledgers, or backups manually.
Ensure enough free space remains for one synchronized recovery set and its
temporary publication files.

**Diagnosis.** Record the current WAL position and recovery floor, the last
successful snapshot, filesystem free space and inode state, recent maintenance,
and audit-ledger extent. Determine whether growth is valid retained history, a
failed lifecycle operation, or unrelated host consumption.

**Recovery.** Use only the documented synchronized snapshot and WAL reclamation
path. If that cannot complete with safe headroom, provision qualified storage
before reopening admission. Audit-ledger rotation requires stopping covered
admission, preserving and verifying the closed ledger, and selecting a new
protected destination.

**Validation.** Open through normal recovery, run whole-store validation,
confirm the snapshot and recovery floor, verify free-space headroom, and require
capacity signals below warning for one evaluation window.

**Escalation.** Page storage ownership immediately when reclamation fails,
metadata is inconsistent, or safe headroom cannot be established. Engage
security ownership for audit-ledger exhaustion.

**Evidence capture.** Retain before/after filesystem measurements, WAL and
snapshot metadata, lifecycle results, validation output, audit-ledger digests,
and the operator timeline.

## Storage corruption (`storage-corruption`)

**Detection.** Treat any checksum, format, recovery, validator, commit
reconciliation, partial-transaction, silent-truncation, or corrupt-backup
acceptance failure as confirmed; do not wait for a second sample.

**Immediate safety action.** Remove the instance from traffic and make the
affected recovery set read-only. Stop retries and automated repair. Preserve
the first error category and byte offset without logging record content.

**Diagnosis.** Acquire immutable digests of the recovery files and compare the
commit ledger, logical state digest, store identity, format versions, and
backup manifests. Establish whether the fault is media damage, incompatible
format, interrupted publication, or suspected tampering.

**Recovery.** Restore an independently verified immutable backup into a new
destination, or perform an approved forward repair. Never edit authoritative
files in place or downgrade stored formats.

**Validation.** Require byte-level verification, normal recovery, whole-store
validation, store-identity and state-digest agreement, and acknowledged-commit
reconciliation before traffic returns.

**Escalation.** Establish incident command for acknowledged loss, partial
visibility, silent truncation, or tamper evidence. Notify security ownership
when custody or integrity is uncertain.

**Evidence capture.** Preserve file and manifest digests, format identifiers,
error category and offset, host/storage details, reconciliation output,
validator report, restore source, and custody record.

## Recovery failure (`recovery-failure`)

**Detection.** Confirm a storage-recovery error, missing ready transition,
recovery-duration breach, or post-recovery validation failure. The service must
remain not-ready while investigation proceeds.

**Immediate safety action.** Prevent restart loops from repeatedly touching the
same directory. Do not skip recovery, validation, exclusive leasing, or format
checks.

**Diagnosis.** Classify the failure as lease, permission, capacity, filesystem,
unsupported version, checksum, snapshot position, WAL extent, validator, or
deadline. Compare replay count and WAL extent with the most recent successful
open.

**Recovery.** Correct a verified environmental cause or restore a verified
recovery set into a new destination. Use forward-compatible software when
stored formats preclude rollback.

**Validation.** Require a successful recovery event, readiness, whole-store
validation, commit reconciliation, and identical state across repeated opens.

**Escalation.** Escalate immediately on corruption, unsupported formats,
acknowledged-write mismatch, or risk of missing the applicable recovery-time
objective.

**Evidence capture.** Retain recovery observations and duration, replay and WAL
counts, fixed-category diagnostics, validation output, release and file
digests, and restart history.

## Slow synchronization (`slow-synchronization`)

**Detection.** Confirm the samples use `sync` durability and that p99 durable
transaction time exceeds 300,000 microseconds for ten consecutive minutes.
Exclude memory and flush modes from the calculation.

**Immediate safety action.** Freeze changes and reduce write admission while
preserving Sync durability. Never acknowledge work early or silently select a
weaker durability mode.

**Diagnosis.** Correlate storage-transaction duration with request duration,
WAL growth, device latency and queue depth, filesystem health, free space, and
concurrent snapshot, backup, or audit synchronization.

**Recovery.** Remove the verified I/O bottleneck or use an approved durable
failover or recovery procedure. Do not move authority with an ad hoc file copy.

**Validation.** Run representative bounded Sync writes and require p99 below
the paging threshold, zero durability errors, and stable WAL growth for one
complete window.

**Escalation.** Engage platform ownership for device or filesystem latency and
storage ownership for WAL, snapshot, or audit contention.

**Evidence capture.** Retain percentile inputs, durability labels, device and
filesystem measurements, maintenance timeline, configuration, and validation
results.

## Failed index rebuild (`index-rebuild-failure`)

**Detection.** Confirm that startup or recovery lacks a successful ready
transition, whole-store validation fails, or representative indexed queries
disagree with authoritative records. Current native telemetry detects the
readiness and recovery symptom; direct rebuild telemetry remains an adapter
requirement.

**Immediate safety action.** Keep the instance not-ready. Never serve a
partially rebuilt or unvalidated graph, vector, spatial, or relational index.

**Diagnosis.** Run whole-store validation and identify the exact invariant and
engine involved. Determine whether authoritative records are invalid or only
derived state is missing or inconsistent.

**Recovery.** Rebuild derived state from the authoritative store through the
supported startup path. Restore from backup only when authoritative validation
also fails.

**Validation.** Require whole-store validation, a successful ready transition,
and bounded representative indexed queries before enabling traffic.

**Escalation.** Escalate authoritative-record failures to storage ownership and
derived-only failures to the owning query engine.

**Evidence capture.** Retain lifecycle and recovery observations, validator
findings, index type and size, rebuild timing, release digest, and query checks.

## Authentication outage (`authentication-outage`)

**Detection.** Confirm a near-total rejected-request ratio, TLS or identity
reload failure, or a missed credential revocation or rotation deadline. Do not
record credentials or certificate private material.

**Immediate safety action.** Keep mutual TLS and authorization fail-closed. Do
not enable plaintext, anonymous access, policy bypass, or shared emergency
credentials.

**Diagnosis.** Check certificate validity windows, trust-root and identity
digests, listener mode, authorization-policy digest, reload outcome, system
time, and known-principal audit evidence. Account for existing sessions when
investigating revocation.

**Recovery.** Atomically publish a validated identity and trust bundle or
restart with reviewed policy. Follow the approved overlap and removal process
for credential rotation.

**Validation.** Test trusted, untrusted, expired, not-yet-valid, and unauthorized
clients; verify required roles, readiness, audit delivery, and the fifteen-minute
revocation bound.

**Escalation.** Start the critical security-response clock for credential
exposure, trust compromise, or an outage affecting all valid principals.

**Evidence capture.** Retain secret-free certificate and trust digests, policy
and configuration digests, rejection ratios, audit sequence range, response
clock, and client-matrix results.

## Overload (`overload`)

**Detection.** Confirm offered and admitted rates, rejection behavior, latency,
server errors, memory, worker and descriptor counts, storage, and exporter
queue health over the bounded window.

**Immediate safety action.** Hold documented connection and work limits. Reject
excess traffic promptly; do not create an application backlog or raise limits
beyond measured host evidence.

**Diagnosis.** Separate accepted work from rejected excess, locate the saturated
resource, and establish whether admitted requests still satisfy the error
objective. Check slow clients, connection churn, maintenance, and storage
contention.

**Recovery.** Reduce offered load or add previously qualified capacity. Keep
admission controls active until memory, workers, descriptors, and storage return
to baseline.

**Validation.** Require bounded memory, recovered worker and descriptor counts,
healthy telemetry delivery, no required database recovery, and admitted-request
objectives for one complete window.

**Escalation.** Escalate when resource growth continues, baseline does not
return, storage saturates, or traffic controls do not restore objectives.

**Evidence capture.** Retain arrival and admission series, request outcomes and
latency, host resources, configured limits, exporter health, and recovery
timeline.

## Audit or export failure (`audit-export-failure`)

**Detection.** Confirm operational exporter drops, queue overflow, destination
failure, stopped worker or shutdown timeout, or a required security-audit write,
flush, capacity, ownership, or chain-verification failure.
Also inspect pull-adapter health: dropped observations, lock contention,
series overflow, arithmetic saturation and snapshot encoding failures invalidate
measurement completeness. A successful scrape missing either required health
gauge is a monitoring failure, not evidence of healthy observation delivery.

**Immediate safety action.** Distinguish best-effort operational telemetry from
fail-closed security audit. Stop covered admission when audit delivery is
unavailable. Do not infer that a side effect failed merely because its terminal
audit event or response was uncertain.

**Diagnosis.** Inspect exporter health, destination and filesystem capacity,
worker state, audit owner lease, ledger size, frame chain, and monotonic sequence
continuity. Identify any operation whose effect and event require reconciliation.
For pull-adapter failures, inspect configured series and snapshot-byte bounds,
histogram sample expansion and scrape load. An output-limit failure rejects the
whole snapshot; use protected process diagnostics when no scrape is available.

**Recovery.** Restore the protected destination. For ledger capacity, stop
admission, preserve and verify the complete closed ledger, then configure a new
protected destination. Reconcile uncertain operations before any retry.
Preserve telemetry loss counters before any approved restart. Correct the cause,
then validate a new measurement window; clearing sticky health by restarting
does not recover missing samples or make the prior window valid. Telemetry
degradation alone is not proof of database corruption or an audit-chain gap.

**Validation.** Require a successful exporter flush with no pending loss, a
healthy destination and worker, verified audit-chain continuity, and a
controlled covered event with the expected next sequence.

**Escalation.** Escalate any audit gap, tamper indication, uncertain mutation or
administrative result, or inability to preserve the closed ledger.

**Evidence capture.** Retain exporter health snapshots and counter deltas,
ledger digests and sequence range, filesystem measurements, operation
reconciliation, custody evidence, and validation results.

## Backup failure (`backup-failure`)

**Detection.** Confirm a failed scheduled operation, newest verified backup
older than 18 hours, the 24-hour recovery-point breach, duration breach, failed
isolated restore, or corrupt-backup acceptance.

**Immediate safety action.** Preserve immutable backups and failure evidence.
Do not overwrite a destination, modify a manifest, or blindly retry an operation
whose publication or audit result is uncertain.

**Diagnosis.** Verify manifest syntax and membership, file sizes and checksums,
format identifiers, store identity, logical state digest, scratch capacity,
permissions, scheduler record, and terminal audit result.

**Recovery.** Correct the verified environmental cause and create a new
immutable backup, or select another independently verified backup and restore
it into a new destination.

**Validation.** Perform read-only verification and an isolated restore with
normal recovery, whole-store validation, identity and state-digest agreement,
and objective timing.

**Escalation.** Escalate corrupt-backup acceptance, absence of a current verified
recovery point, uncertain publication, or lack of any verified restore source.

**Evidence capture.** Retain manifest and artifact digests, operation
correlation, scheduler and audit records, timings, validation report, restore
destination digest, and environment details.

## Rollback failure (`rollback-failure`)

**Detection.** Confirm a rollback result failure, absent readiness, failed smoke
check, degraded audit or telemetry delivery, incompatible stored formats, or a
post-rollback validation mismatch.

**Immediate safety action.** Disable traffic and preserve both release
directories and durable storage. Do not copy binaries manually, rewrite the
`current` link, or downgrade data formats.

**Diagnosis.** Verify the target release manifest, archive and binary digests,
stored-format declaration, current-link target, configuration, drain and
activation hooks, recovery result, and validator output.

**Recovery.** Use the rollback coordinator's documented recovery result or an
approved forward deployment. Restore data only from an independently verified
backup into a new destination.

**Validation.** Require the exact requested version, readiness, smoke success,
healthy telemetry and audit delivery, whole-store validation, and successful
traffic-control evidence.

**Escalation.** Establish incident command for `recovery_failed`, incompatible
formats, integrity mismatch, or inability to return any validated release to
readiness.

**Evidence capture.** Retain dry-run and result files, release and artifact
digests, operator and incident references, hook results, validation output, and
post-recovery observations.

## Contract maintenance

Changes to objectives, emitted signal names, exporter health fields, panels,
alerts, ownership, or procedures must update the corresponding JSON documents
and validator expectations in the same review. The validator requires every
objective to map bidirectionally to at least one panel and alert, every alert to
name a bounded window, threshold basis, owner, signals, objectives, and runbook,
and every high-severity scenario to have a complete runbook. Passing validation
proves contract consistency only; deployment wiring and incident exercises
require separately retained evidence.
