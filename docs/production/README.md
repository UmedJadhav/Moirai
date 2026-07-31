# Production completion guide

The project is not production-ready. Production completion requires more than
passing repository tests: the deployable artifact, supported environment,
operating procedures, and retained qualification evidence must all refer to the
same release commit.

This directory records the contract and evidence requirements for that decision.
The [customer lifecycle](customer-lifecycle.md) covers dedicated SaaS admission,
ongoing ownership, suspension, export, and reviewed termination.
The authoritative item-by-item status and acceptance criteria are maintained in
[`completion-checklist.md`](completion-checklist.md).

## What remains

Work needed before production completion falls into three separate classes.
None may be inferred from another.

### Product and operational implementation

The release artifact must include and enforce:

- A fixed supported envelope with bounded input, transaction, response,
  database, WAL, collection, traversal, and execution limits.
- Verified backup and restore, including immutable manifests, isolated restore,
  complete validation, and safe publication.
- A deployable server with typed configuration, validated startup, readiness,
  liveness, drain, and bounded shutdown behavior.
- Reliable durable security audit delivery and reconciliation, authenticated
  administration, credential revocation, and final qualification of the
  implemented encrypted transport, authenticated identity, deny-by-default
  authorization, and per-principal resource controls.
- Bounded-cardinality telemetry, authenticated administration, dashboards,
  alerts, and executable runbooks.
- Adversarial format and protocol testing, deterministic concurrency testing,
  and reproducible overload and endurance tooling.
- Reproducible benchmark and capacity tooling, plus an explicit decision about
  which spatial behavior belongs to the supported envelope.
- Platform CI, dependency and license policy, verifiable release artifacts, and
  automated promotion and rollback.
- Complete user and operator documentation for deployment, security, backup,
  restore, upgrade, limits, incident response, and rollback.

The checklist may mark an item as implemented when its repository behavior is
present. That does not close any required system or operational qualification.

### Environment and system qualification

The exact release artifact must be exercised in the declared environment. At a
minimum, retained results must cover:

- Process termination, host restart, and host power interruption across write,
  snapshot, WAL replacement, and reclamation boundaries.
- Native disk-full, permission, read-only, short-write, synchronization, rename,
  and directory-synchronization failures.
- Recovery and repeated recovery on every supported filesystem and platform.
- Empty, representative, and maximum-envelope backup and restore drills.
- Credential trust, rejection, expiry, and rotation; authorization and quota
  enforcement; and encrypted on-wire traffic.
- Concurrent mutation, snapshot, validation, rebuild, backup, cancellation,
  drain, and shutdown schedules.
- Saturation, slow-peer, connection-churn, restart, recovery, and long-duration
  workloads without invariant failure, deadlock, orphaned work, or unexplained
  resource growth.
- Demonstrated capacity, latency, recovery, rebuild, backup, and restore limits
  on the reference environment.
- Staged deployment, incident response, rollback, and a clean-environment
  operator exercise.

Repository unit and integration tests are inputs to this work, not substitutes
for it.

### Release evidence and approval

Completion also requires an immutable evidence bundle for one release commit.
The bundle must identify the artifact digests, environment, commands or
procedures, start and finish times, results, and hashes of retained outputs. It
must include:

- Correctness, generated-state, recovery, storage-fault, security, concurrency,
  endurance, performance, and compatibility results.
- The enforced supported envelope and measured service objectives.
- The dependency resolution, advisory and license decisions, bill of materials,
  checksums, signatures, provenance, and reproducible-build instructions.
- Deployment, rollback, restore-drill, incident-exercise, and independent
  documentation-validation records.
- A mapping from every applicable readiness check to direct evidence.
- Every accepted risk with an owner, impact, mitigation, approval, and expiry.
- Final promotion approval for an artifact whose digest matches the qualified
  artifact.

## Required documents

| Document | Purpose |
| --- | --- |
| [`v1-decision.md`](v1-decision.md) | Approved SaaS scope, operational responsibility, support policy, and candidate approval boundary |
| [`supported-envelope.md`](supported-envelope.md) | Binding platform, durability, topology, security, and resource limits |
| [`objectives.md`](objectives.md) | Measurable availability, latency, recovery, backup, and security objectives |
| [`compatibility.md`](compatibility.md) | Stored-data, protocol, configuration, and upgrade compatibility rules |
| [`configuration-compatibility.md`](configuration-compatibility.md) | Configuration migration equivalence, retirement policy, and operator procedure |
| [`protocol.md`](protocol.md) | Framing, request, response, streaming, administration, version, and error contracts |
| [`transactions.md`](transactions.md) | Stable-snapshot visibility, commit ordering, recovery, and uncertain-outcome guidance |
| [`upgrades.md`](upgrades.md) | Configuration, stored-data, deployment, downgrade, and rollback procedure |
| [`limits.md`](limits.md) | Enforced storage, engine, service, protocol, security, and control ceilings |
| [`capacity.md`](capacity.md) | Reference-environment capacity, saturation, quality, and headroom qualification |
| [`storage-filesystem.md`](storage-filesystem.md) | Storage ordering, recovery, snapshot, backup, restore, and filesystem contract |
| [`backup-restore.md`](backup-restore.md) | Offline backup, verification, restore, safety bounds, and operator procedure |
| [`server-operations.md`](server-operations.md) | Local server configuration, startup, probes, drain, shutdown, and security limits |
| [`security.md`](security.md) | Trust modes, certificate identity, authorization roles, quotas, audit schema, rotation, and remaining security gates |
| [`threat-model.md`](threat-model.md) | Assets, trust boundaries, adversaries, required controls, residual risks, and review evidence |
| [`audit-custody.md`](audit-custody.md) | Closed-ledger archival, atomic publication, independent verification, and custody evidence |
| [`audit-reconciliation.md`](audit-reconciliation.md) | Uncertain side-effect, terminal-audit, and response-delivery reconciliation procedure |
| [`observability.md`](observability.md) | Bounded event and metric facade, names, units, labels, correlation, delivery behavior, implemented boundaries, and remaining monitoring work |
| [`incident-response.md`](incident-response.md) | Monitoring contract installation, alert ownership, evidence capture, and high-severity response procedures |
| [`deployment.md`](deployment.md) | Release-bundle preflight, locked publication, readiness, smoke, traffic activation, and retained result procedure |
| [`rollback.md`](rollback.md) | Explicit rollback preflight, drain, compatibility checks, atomic selection, validation, and recovery procedure |
| [`load-testing.md`](load-testing.md) | Bounded workload scenarios, strict adapter contracts, result manifests, and external endurance qualification procedure |
| [`benchmarking.md`](benchmarking.md) | Reproducible benchmark capture, environment fingerprints, comparison policy, and protected regression procedure |
| [`release-evidence.md`](release-evidence.md) | Canonical evidence catalog, bundle generation, hash verification, and non-approval semantics |
| [`supply-chain.md`](supply-chain.md) | Dependency policy, CI gates, release bundle verification, signed build attestations, and external evidence requirements |
| [`namespaces.md`](namespaces.md) | Authoritative namespace ownership and invariant-extension checklist |
| [`completion-checklist.md`](completion-checklist.md) | Current status, remaining work, dependencies, and evidence required per item |

The completion checklist remains authoritative for implementation gaps,
external qualification, independent exercises, and retained evidence that the
guides alone cannot satisfy.

## Evidence standard

An item is complete only when all of the following are true:

1. The required code and configuration are merged for the release commit.
2. Deterministic tests pass for that commit.
3. Required process, fault, filesystem, host, security, capacity, or endurance
   qualification has run in the declared environment.
4. The procedure and expected operator response are documented and independently
   exercised where applicable.
5. Retained evidence is hash-verifiable and names the exact commit and artifact.
6. A reviewer records the acceptance result and all open risks have an approved
   owner and expiry.

“Implemented,” “tests pass,” and “works in development” do not by themselves
meet this evidence standard.

## Final decision rule

The project may be called production-complete only when every applicable item in
[`completion-checklist.md`](completion-checklist.md) satisfies the evidence
standard, every readiness check maps to retained evidence, objectives and limits
are proven for the declared envelope, and the final promotion review approves
the exact qualified artifact.

Until that record exists, the project remains **not production-ready**.
