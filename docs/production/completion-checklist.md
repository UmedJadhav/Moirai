# Production completion checklist

This checklist is the concise answer to what remains before the project can be
described as production-ready. It tracks the authoritative R0 through R8 work items and release gates across
the contracts in this directory. When two contract requirements overlap, the
stricter requirement applies.

Repository tests establish implementation behavior. They are not, by
themselves, qualification evidence for a filesystem, host, deployment, security
boundary, capacity limit, or operating procedure. Evidence used for promotion
must identify the exact commit, artifact, environment, command or procedure,
start and finish times, result, and retained output.

The approved SaaS scope now has a runtime capability boundary: configuration 5
with `service_profile: "saas_v1"` rejects spatial statements and nested
explanations for every principal before query storage access. Router tests cover
all public execution/planning entry points; an authenticated process test covers
the deployed server path. The legacy/default `oss` profile remains unrestricted.
This implements exclusion enforcement, not the candidate-specific R6.3 approval,
risk acceptance, or deployment evidence. See [V1 decision](v1-decision.md) and
[configuration compatibility](configuration-compatibility.md).

The [console preview](../../console/README.md) now provides guided browser UX
with fictional local data, saved queries, results, and export. It does not yet
connect to a live instance or provide customer identity, setup, operational
status, or backup controls. Those integrations remain implementation work and
are not satisfied by preview tests.

## Status language

The status of repository behavior and the status of a release candidate are
tracked separately. Use these terms consistently in reviews and evidence:

- `Active` means implementation, qualification, or required evidence is still
  open. It is release-blocking unless the capability is explicitly excluded by
  the reviewed supported envelope.
- `Implemented` means the required repository behavior and deterministic tests
  exist. It does not mean that the behavior has been qualified on a supported
  host, filesystem, deployment, or workload.
- `Decision required` means repository behavior exists, but the capability may
  be promoted only after it is explicitly supported or excluded by the reviewed
  envelope. An exclusion requires retained evidence, an accepted risk, and a
  release-approver binding under the promotion contract.
- `Qualified` means the exact candidate artifact passed the required system,
  platform, fault, security, capacity, and operator exercises in the declared
  environment, with immutable evidence retained.
- `Excluded` means the capability is outside the supported envelope, is not
  advertised as supported, and cannot be reached through a supported
  configuration where that would weaken a production guarantee.
- `Accepted` means an independent reviewer approved the evidence for the exact
  candidate artifact. Accepted risks must name an owner, mitigation, and expiry.

A workstream is closed only when it is `Qualified` and `Accepted`, or when it is
explicitly `Excluded`. A repository row marked `Implemented` therefore remains
open for candidate qualification and review.

## Definition of production complete

The project may be called production complete only when all workstream rows in
this document are either `Qualified` and `Accepted` for the current candidate or
are explicitly `Excluded` by the reviewed supported envelope. In addition:

- every checkbox in the release-blocking checklist must be closed for the same
  immutable candidate artifact;
- every claimed platform, filesystem, topology, limit, compatibility window,
  durability guarantee, and service objective must have retained direct
  evidence;
- no critical or high-severity security finding, unexplained invariant failure,
  evidence-integrity failure, or unowned accepted risk may remain open;
- deployment, monitoring, alert routing, incident response, backup, restore,
  reconciliation, and rollback must be exercised by an independent operator in
  the declared environment; and
- the promotion record must name the artifact digests, evidence-bundle digest,
  approvers, accepted risks with owners and expiries, and the rollback target.

Passing repository tests, completing repository-owned behavior, or generating
a structurally valid evidence bundle is necessary but is not sufficient on its
own. Production completion is a reviewed claim about one artifact in one
declared operating envelope.

## Release-blocking summary

The project remains **not production-ready** until every item below is closed
for one immutable candidate artifact. A repository feature marked implemented
does not close its associated qualification or evidence requirement.

1. **Freeze the supported envelope.** Publish the supported topology,
   platforms, filesystems, durability guarantee, security model, compatibility
   window, resource limits, service objectives, and the decision to support or
   exclude spatial behavior.
2. **Finish the remaining runtime integration.** Install the selected monitoring
   backend, connect alert routing and retention, add cross-process trace
   propagation when required by the supported topology, and complete any
   capability retained in the supported envelope. Externally qualify the
   authenticated metrics boundary, diagnostic capture and failure handling,
   startup termination, combined audit custody, and the durable policy
   publication and revocation boundary, including failure and restart cases.
3. **Qualify storage and recovery externally.** Retain crash, host-power,
   native storage-fault, repeated-recovery, lifecycle, backup, restore, and
   audit-custody results on every declared platform and filesystem, including
   representative and maximum-envelope data.
4. **Qualify security and operations externally.** Review the candidate threat
   model and retain packet-capture, trust, expiry, rotation, revocation,
   authorization, quota, overload,
   control-plane fairness, audit continuity, secret-provider, deployment,
   rollback, and incident-exercise results for the candidate artifact.
5. **Prove concurrency and endurance.** Complete cancellation, drain,
   shutdown, lock/lifecycle, slow-peer, connection-churn, saturation, restart,
   recovery, sanitizer or interpreter where supported, and long-duration soak
   campaigns without invariant failure, deadlock, orphaned work, or unexplained
   resource growth.
6. **Measure the capacity envelope.** Run comparable reference-host benchmarks
   from idle through saturation, publish only demonstrated limits and headroom,
   establish protected regression thresholds, and reduce configured limits
   when evidence cannot sustain them.
7. **Close platform and supply-chain gates.** Require the hosted CI matrix,
   retain fuzz campaign results, review dependencies and bills of materials,
   verify signed attestations and downloaded artifacts, compare clean-host
   builds, and prove that applicable failing checks block promotion.
8. **Verify and independently exercise documentation.** Keep the protocol,
   transaction, upgrade, limits, capacity, security-control, and operator
   guidance synchronized with the candidate behavior; then have an independent
   operator deploy, exercise, restore, and roll back in a clean environment.
9. **Assemble qualification evidence.** Generate the canonical hash-verifiable
   bundle containing direct retained evidence for every R0.1–R8.2 item and
   artifact digests that match the qualified candidate exactly.
10. **Record promotion approval.** Review the complete qualification bundle,
    objectives, risks, deployment, and rollback record; authenticate approval
    of the exact artifact; then publish the separate R8.3 promotion envelope
    that binds those immutable inputs by digest. No test result, implementation
    status, or structurally valid qualification bundle substitutes for this
    decision.

The detailed rows below are authoritative for scope, dependencies, and required
evidence. If this summary and a row differ, the stricter requirement applies.

## Current status at a glance

The project owner has approved the V1 SaaS scope and accepted operational
responsibility in [v1-decision.md](v1-decision.md). This resolves the product
direction; candidate capability records, qualification and independent artifact
approval remain open. The [Linux operations kit](../../operations/linux/README.md)
adds supervision and monitoring templates plus tested restic custody and
isolated restore-drill tooling. Site installation, authenticated scheduling,
full monitoring adapters and Linux exercises are still required.

The built-in TLS traffic generator now executes bounded paced synthetic queries
with weighted categories and independent expected-result checks; see
[load testing](load-testing.md). This closes the basic protocol traffic component,
not the complete scenario runner. Maintenance/restart/recovery composition,
sustained overload and slow-peer qualification, independent storage/orphan accounting, and
qualification campaigns remain open. Local containers and VMs are valid tools
for completing and testing these components; a representative production host
is a final qualification requirement, not a prerequisite for implementation.
The Linux normal-load adapter now connects the generator to the existing result
contract with independently reconciled counts and measured storage boundaries;
it explicitly rejects unsupported scenario actions.
The snapshot adapter additionally retains an authenticated snapshot interval
between successful traffic observations. The coordinator independently validates
and retains this versioned evidence; event-only snapshot reports cannot qualify.
The connection-churn adapter reconciles bounded fresh TLS liveness cycles and
query traffic, with independent native Linux resource cleanup checks.
The slow-peer adapter exercises bounded authenticated partial-frame cohorts,
with a separately counted successful read probe during a full cohort and native
Linux cleanup checks. Handshake stalls and write backpressure retain component
tests but are not modes of this bundled adapter.
The saturation adapter reconciles authenticated pre-execution admission
rejections separately from quota and uncertain failures, then requires a complete
query campaign matching the reviewed normal catalog rate, concurrency, and mix.
Native Linux integration includes independent cleanup after both campaigns.
Backup, restart, and recovery adapters
remain implementation work, alongside the independent host/site checks above.

Repository implementation is strongest in the invariant framework, generated
state model, and versioned protocol. Those rows are marked `Implemented` below.
Every other workstream still has open implementation, environment
qualification, retained-evidence, or review work, and the promotion review has
not started. No workstream is currently recorded as both `Qualified` and
`Accepted` for a candidate artifact.

This status must be updated only from direct repository evidence or an immutable
candidate evidence record. A planned campaign, an unretained local run, or a
passing component test must not change a row to `Qualified`.

## Decisions required before candidate qualification

Qualification must not begin against an ambiguous target. The release owner
must freeze and review these decisions first:

1. **Deployment boundary:** topology, writer model, process ownership, service
   manager, supported operating system and architecture, local filesystems, and
   whether any cross-process trace boundary is part of the supported topology.
2. **Data guarantee:** production durability mode, acknowledgement semantics,
   recovery point and recovery time objectives, backup and restore objectives,
   snapshot and log-retention rules, encryption-at-rest decision, and secure
   deletion decision.
3. **Security boundary:** controlled network configuration, trust roots,
   approved secret provider, certificate issuance and rotation, authorization
   policy ownership, revocation procedure, audit-custody destination, monitoring
   authentication, and incident ownership.
4. **Capability boundary:** supported query and administration operations,
   spatial support or explicit exclusion, approximate-search support or explicit
   exclusion, and all other experimental or local-only behavior that must not be
   included in the production claim.
5. **Compatibility boundary:** supported configuration and protocol versions,
   readable stored-data versions, client/server combinations, upgrade window,
   rolling-deployment constraints, downgrade behavior, and rollback target.
6. **Capacity and objectives:** maximum data and request sizes, concurrency and
   rate ceilings, response bounds, resource headroom, latency and availability
   objectives, alert thresholds, and the reference workload used to prove them.

Changing one of these decisions after qualification invalidates the affected
evidence and requires the corresponding exercises to be repeated.

## Required completion packets

The final evidence bundle must contain all of the following packets. Each packet
must identify the same clean release commit and artifact digests.

| Packet | Must contain | Closes |
| --- | --- | --- |
| Release contract | Reviewed supported envelope, objectives, limits, compatibility window, explicit exclusions, owners, and accepted-risk policy | R0 |
| Correctness | Whole-store validation, generated-state results, corruption detection, minimized failure traces, and invariant-catalog review | R1 |
| Storage and recovery | Process-crash and host-power matrices, native storage faults, repeated recovery, backup/restore drills, lifecycle growth, timed restore, and filesystem results | R2 |
| Server and security | Startup/shutdown and supervisor results, protocol matrix, encrypted-traffic capture, identity and rotation matrix, authorization and quotas, policy publication, audit continuity, reconciliation, and custody exercises | R3 |
| Monitoring and operations | Authenticated metric collection, objective mappings, exporter health, dashboards, alert routing, health behavior, trace decision, and successful high-severity runbook exercises | R4 |
| Adversarial and endurance | Hosted fuzz results, deterministic concurrency schedules, cancellation and drain cases, overload, slow-peer and churn results, restart/recovery workloads, soak results, and resource-growth analysis | R5 |
| Performance and capability | Comparable reference-host benchmarks, regression thresholds, measured capacity and headroom, recovery/rebuild/backup timings, search-quality results where applicable, and the spatial support decision | R6 |
| Platform and supply chain | Required hosted CI results, deliberate blocking-check evidence, dependency and license review, bills of materials, clean-host build comparison, checksums, attestations, provenance, promotion, and rollback results | R7 |
| Documentation and approval | Clean-environment independent operator exercise, candidate threat-model review, complete evidence mapping, risk register, rollback target, independent bundle validation, and signed promotion decision | R8 |

No packet may be replaced by a summary assertion. The evidence must retain the
underlying commands or procedures, environment identity, timestamps, results,
and output digests.

## Candidate closure record

Maintain one record per work-item row when preparing a candidate. Empty fields
are open blockers; use `not applicable` only with an approved supported-envelope
exclusion.

```text
Work item:
Disposition: qualified / excluded
Owner:
Release commit:
Artifact digest:
Environment or exclusion reference:
Procedure identifier and revision:
Evidence record and digest:
Result:
Reviewer:
Accepted risk identifiers, owners, and expiries:
Closed at (UTC):
```

The promotion record must enumerate a closure for every R0.1–R8.2 item and fail
validation on a missing work item, mismatched commit or artifact, failed result,
expired risk, or evidence-integrity error. R8.3 is closed only by the separate
promotion envelope after the qualification bundle is finalized.

## Workstream checklist

| Work item | Current state | Work still required | Required completion evidence | Depends on |
| --- | --- | --- | --- | --- |
| R0.1 Supported envelope | Active | Repository behavior now enforces storage key, record, field, transaction, network, result, connection, complete 16 MiB response stream, cooperative 30-second execution deadline, 512 MiB serialized authoritative state, 512 MiB WAL-after-recovery-floor, vector collection/dimension/embedding, graph entity/edge/traversal, and combined spatial point/box geometry limits with typed side-effect-free rejection and persisted-state validation. Qualify the complete maximum envelope on the supported deployment platforms and reduce any limit that the retained evidence cannot sustain. | Direct validation tests for every limit, retained maximum-envelope results, and a reviewed support document with no unresolved requirement. | None |
| R0.2 Service and recovery objectives | Active | Connect each objective to emitted telemetry, alerts, controlled qualification, and retained results. | Measurement source, evaluation window, alert threshold, and a passing result for every objective. | R4, R5, R6 |
| R0.3 Compatibility identifiers | Active | Configuration schemas `1` through `5` have hash-pinned valid, invalid, unsupported-version, migration-equivalence, and retirement-policy fixtures with strict side-effect-free decoding. Protocol versions `1` through `4` have a complete hash-pinned, socket-free request, response, terminal-status, streaming, administration, malformed-input, and unsupported-version matrix. WAL, snapshot, store-state, store-identity, backup-manifest, and complete recovery-set fixtures have complete SHA-256 manifests, supported open tests, and stable non-destructive rejection. Exercise stored-data upgrades when another readable stored format exists and run every compatibility suite on each qualified platform. | Deterministic fixtures, stable invalid- and unsupported-version rejection, migration and upgrade results, cross-platform results, and compatibility documentation. | R2.5, R3.1 |
| R1.1 Engine audit APIs | Implemented | Preserve the typed invariant catalogs and positive corruption detection whenever mutable record or index surfaces change. | Passing engine audit and corruption suites for the release commit. | R0 |
| R1.2 Whole-store validator | Implemented | Preserve namespace coverage, cross-engine checks, recovery integration, and live-index validation as storage and engines evolve. | Passing aggregate, persisted-corruption, recovery, and live-index reports for the release commit. | R1.1 |
| R1.3 Generated state model | Implemented | Extend the command model for every new mutable surface and retain scheduled traces. | Passing fixed-seed and scheduled budgets with seed and minimized trace retention on failure. | R1.2 |
| R2.1 Crash-process harness | Active | Run the existing commit, snapshot, WAL-replacement, and reclamation boundary matrix on both supported filesystems, then add host-power campaigns. | Acknowledgement-model ledger, validator output after restart, repeated-recovery results, and retained ext4/XFS traces. | R0, R1, R2.2, R2.3 |
| R2.2 Storage fault seam | Active | Exercise native disk-full, permission, read-only, short-write, synchronization, rename, and directory-sync failures on qualified storage. | Deterministic injected tests plus retained native-failure results proving safe recovery or a non-destructive error. | R0, R1 |
| R2.3 Snapshot and WAL lifecycle | Active | The server now runs bounded fixed-delay lifecycle checks with validated controls, single-flight administrative coordination, failure poisoning, status counters, and deadline-aware shutdown. Run controlled maximum-envelope endurance and capacity tests and qualify the complete behavior on ext4 and XFS. Repository tests already cover injected cleanup/reclamation failures, exact process boundaries, required-snapshot corruption, scheduled success and failure, drain interaction, and repeated bounded maintenance. | Public-API and scheduled lifecycle results, long-running growth results, crash/fault matrix, and ext4/XFS qualification artifacts. | R2.1, R2.2, R3.1 |
| R2.4 Backup and restore | Active | Authenticated operator backup is integrated through a drained, quiescent already-open store, a fixed server-owned backup root, bounded artifact names, single-flight maintenance, independent verification, and non-sensitive correlation. Database, backup, publication, and configured scratch directories are checked for effective-user ownership, private write permissions, final-component type, and symbolic links before mutation; new database and backup directories are created as `0700` independent of umask. Repository qualification seams deterministically cover publication rename, publication-parent synchronization, staging removal, and cleanup-parent synchronization; cleanup diagnostics retain both the initiating and cleanup failures; and a gated two-publisher schedule proves one create-only winner, existing-destination rejection for the loser, winner verification, and losing-staging cleanup. Run maximum-envelope capacity and restore-time drills; qualify these boundaries and uncertain outcomes on supported filesystems under native faults. Remote restore remains out of scope for the current administrative contract. | Maximum-envelope round trips and timings, native fault, directory-trust, and filesystem results, operator drill artifacts, and server administration results tied to the release commit. | R1, R2.3, R3.1, R4.2 |
| R2.5 Stored-format fixtures | Active | Immutable store-identity and backup-manifest fixtures now cover complete empty and representative recovery sets, malformed inputs, every independently versioned manifest field, and identity versions `0`, `2`, and `65535`; tests hash every byte, verify and restore supported sets, open recovered stores, and prove non-destructive rejection. Exercise upgrades when another readable stored format exists and run the fixture suites on each qualified platform. | Complete hash manifests, supported verify/restore/open results, stable unsupported-version rejection, cross-version upgrade results, and cross-platform results. | R0.3, R7.1 |
| R3.1 Server package | Active | Repository behavior now includes versioned strict configuration, secret resolution before side effects, validated durable recovery before readiness, a signal-interruptible five-minute startup construction deadline, explicit lifecycle admission, authenticated liveness/readiness and bounded administration, an operator-only mutual-TLS metrics listener with absolute request and response deadlines, signal-driven drain, deadline-bounded listener shutdown and final snapshot, and process coverage for startup, query, exclusive lease, monitoring startup rollback, drain, policy restart, invalid configuration, storage poison, admitted-work completion and deadline exhaustion, diagnostic-destination failure, recovery, and lease reacquisition. Diagnostic writes and flushes are serialized; failure is sticky, terminates the process with a failure status, and does not retain the store lease. Qualify supervisor capture and diagnostic failure handling, startup termination, monitoring behavior, and lease recovery under native stalls; complete native-fault, supported-platform, maximum-envelope, endurance, and release qualification evidence. | Passing repository process tests, followed by retained supervisor-output, native-fault, monitoring, security, platform, maximum-envelope, endurance, and release evidence tied to one artifact; `docs/production/server-operations.md`. | R0, R1, R2 |
| R3.2 Versioned protocol | Implemented for versions `1` through `4` | Preserve the complete immutable hash-pinned matrix and declared compatibility windows. Decoding remains isolated from execution; version `1` retains its health, execution, cancellation, terminal-status, and streaming shapes, version `2` adds lifecycle liveness and readiness, version `3` adds strict operator administration, and version `4` requires stable operation and artifact correlations on successful backup results without changing version `3`. Run the fixture suite on every qualified platform and retain mixed-version process results tied to the release artifact. | Exact fixtures for versions `1` through `4`, stable unsupported-version behavior, cross-platform fixture results, and mixed-version process results tied to the release artifact. | R0.3, R3.1 |
| R3.3 TLS and identity | Active | Retain packet-capture encryption evidence and qualify expiry, revocation, rotation, reload, and secret-provider behavior on every supported deployment platform. Repository behavior includes mandatory client-authenticated TLS 1.3 under strict configuration `2`, typed certificate principals, indirect private-key retrieval, atomic certificate/key/trust reload for new handshakes, failed-reload retention, and a closed secure-mode default. Configuration `1` remains explicitly local-only. | Trusted, untrusted, missing, expired, plaintext, successful-rotation, failed-reload-retention, and secret-redaction tests plus packet-capture and external platform evidence tied to the candidate artifact. | R3.1, R3.2 |
| R3.4 Authorization, quotas, and audit | Active | Repository behavior now includes strict configurations `3` through `5`; fingerprint-keyed roles and bounded quotas; pre-routing deny-by-default policy; same-principal cancellation; operator-only metrics admission; bounded non-sensitive events, including fail-closed redacted post-TLS authentication, protocol rejection, and monitoring access attributed to a known certificate principal; random fixed-width local backup/restore operation correlation, request-derived server backup operation correlation, and manifest-derived artifact correlation carried through terminal events and results without changing stored manifests; a configuration `4` synchronous hash-chained ledger with exclusive ownership, hard retention ceiling, restart verification, torn-tail recovery, and fail-closed delivery; an independent 64 MiB hash-chained reconciliation journal for terminal-audit and response-delivery failures with strict bounded correlation lookup, restart recovery, failure poisoning, and deterministic mutation/administration injection tests; a create-only combined custody archive that exclusively leases, verifies, copies, and atomically binds both closed chains in a strict canonical manifest while preserving ledger-only archive compatibility, with deterministic short-write, write, flush, synchronization, permission, rename, uncertain-publication, and cleanup-failure coverage; deterministic administrator commands for combined creation, independent verification, and reconciliation inspection; and operator-only generation-checked durable policy replacement and principal revocation with quota-state retention, final-operator protection, established-session enforcement, startup validation, safe pre-publication failure handling, uncertain-publication poisoning, restart resolution, and fail-closed missing-state detection. Policy generation and revocation survive restart in a canonical database-local policy file guarded by an initialization marker; both are deliberately excluded from data backups. Qualify the ledger, journal, combined archive, and policy boundary under native faults and process crashes; exercise publication uncertainty, transfer, continuity, immutable custody, uncertain-outcome reconciliation, and backup/restore correlation; retain bounded external pre-identity failure telemetry and qualify the known-principal matrix; and retain external fairness, control-flood, overload, failure, platform, and long-duration results. | Passing operation-denial and saturation tests; bounded external pre-identity and known-principal qualification results; stable non-sensitive administrative correlation tests; external fairness results; combined archive and reconciliation failure/recovery/continuity evidence; terminal-event reconciliation tests; durable authenticated policy-control and revocation results under native faults and restart; schema checks proving no sensitive values; `docs/production/security.md`; `docs/production/audit-custody.md`; `docs/production/audit-reconciliation.md`. | R3.3 |
| R4.1 Events and metrics | Active | A backend-neutral bounded facade defines closed event, metric, unit, subject, and label catalogs; opaque observer-scoped correlation; drop accounting isolated from correctness; and lifecycle, request, cancellation, active-work, connection-worker, router, recovery, commit, synchronization, snapshot presence and age, authoritative-engine validation, whole-store validation, derived-index rebuild, and approximate-search observations. Typed spans have fixed non-sensitive fields, opaque local parentage, RAII closure, and sink-failure isolation across service startup/shutdown, storage recovery/maintenance, decoded requests, statement routing, durable commits, snapshot publication, aggregate validation, and observed derived-index rebuilds. The fixed-capacity JSON-lines exporter provides ordered push delivery and bounded shutdown. A separate nonblocking `OpenMetricsSink` atomically aggregates the closed five-label schema into bounded deterministic counter, gauge, summary, and adapter-health output; series overflow, contention, output limits, and arithmetic saturation are explicit and never return partial snapshots. Configuration `5` installs an operator-only mutual-TLS HTTP/1.1 endpoint with strict parsing, independent connection and byte limits, absolute read/write deadlines, lifecycle withdrawal, bounded shutdown, and fixed monitoring audit events. A configuration-free qualification sampler deterministically selects bounded exact recall baselines; the shipped router remains exact-only, so recall is not a live-service signal. Install and qualify the selected monitoring backend, add cross-process trace propagation when required, add narrower spans only when objective evidence justifies them, and retain external exercise/load/platform evidence; make and qualify a separate product decision before advertising approximate runtime queries. | The current schema, exporters, authenticated endpoint, span boundaries, qualification sampler, and tests in `docs/production/observability.md`, followed by backend installation, complete objective mappings, dashboards and alerts, runbook exercises, and qualified load/platform results. | R2, R3 |
| R4.2 Health and administration | Active | Authenticated lifecycle probes and bounded protocol `3` and `4` operator administration now cover status, drain, snapshot, whole-store validation, backup, durable authorization-policy status and replacement, and principal revocation through narrow typed interfaces with strict bounded data, pre-invocation authorization, generation checks for policy mutations, single-flight maintenance rejection, quiescence requirements, and stable non-sensitive audit correlation. Protocol `3` retains its established backup result, while protocol `4` adds required operation and artifact correlations. Policy changes publish atomically before becoming live, survive restart, and poison later mutation admission after a publication failure. Direct process tests now cover storage-maintenance poison, admission closure, failed-shutdown diagnostics, recovery, and lease reacquisition. Complete external policy-fault, control-flood, fairness, and overload qualification. | Existing lifecycle, process-poison, authorization, durable policy-mutation, restart, established-session revocation, success/failure, mutual-exclusion, strict-decoding, and non-destructive-rejection tests, followed by native policy-publication failure evidence and external control-flood, fairness, and overload results tied to the release artifact. | R2, R3, R4.1 |
| R4.3 Dashboards, alerts, and runbooks | Active | Version-controlled, strictly validated contracts now map all documented objectives to 12 panels and 24 bounded alerts, with 11 complete runbooks covering storage exhaustion and corruption, recovery failure, slow synchronization, failed index rebuild, authentication outage, overload, audit and telemetry export failure, backup failure, and rollback. Install the contracts in the selected monitoring backend, connect the explicitly identified evidence adapters, verify ownership and routing, and retain a successful controlled exercise for every high-severity runbook. | Green contract validation plus backend export and installation evidence, verified alert routing, complete objective data, and a successful controlled exercise for every high-severity runbook. | R0.2, R4.1, R4.2 |
| R5.1 Fuzz targets | Active | Nine bounded `cargo-fuzz` targets cover WAL, snapshot, store-state, identity, backup-manifest, query, public protocol-envelope, direct transport-length allocation admission, and stored-engine validation entry points. The production frame reader uses the directly tested public length decoder before allocation. Corpus seeding derives from immutable non-secret fixtures; a deterministic minimized-regression policy is documented. CI definitions include a short smoke run and a scheduled campaign with 30-day corpus/artifact retention. No hosted campaign result is yet attached. | Green hosted smoke result, retained scheduled campaign artifacts, and deterministic tests for every confirmed finding. | R1, R2, R3 |
| R5.2 Concurrent state tests | Active | Barrier- and channel-driven schedules cover uncommitted-writer visibility, commit and abort handoff, snapshot exclusion, aggregate validation, derived-index rebuild, immutable-backup verification, live-source backup exclusion, directory-lease transfer, cancellation during drain, bounded shutdown retry, competing drain/poison/stop transitions, structural proof that active-request publication occurs while the lifecycle lock remains held before drain can observe the admission, early cancellation of an accepted partial frame without a tombstone, and shutdown rejection of a request completed only after readiness withdrawal without applying its mutation. Retain sanitizer or interpreter results where supported. | Passing deterministic storage and service schedules plus targeted lock/lifecycle model and sanitizer or interpreter evidence. | R1, R2, R3, R4 |
| R5.3 Overload and soak harness | Active | A strict bounded harness now defines normal, saturation, slow-peer, connection-churn, snapshot, backup, restart, and recovery workloads; isolates adapter environments; cleans process groups; integrates normal and snapshot traffic, authenticated admission saturation followed by catalog-bound normal query recovery, separately budgeted TLS connection churn, and authenticated partial-frame peers with a successful read oracle during a full cohort; reconciles timing and client evidence; offers bounded native Linux process and dedicated cgroup v2 cleanup observations that retain reparented/session-detached members; and retains commit-addressed partial and complete manifests covering load, latency, errors, resources, storage growth, recovery events, and orphan checks. Connect the remaining workload, site sampler, orphan-check, supervisor, and authenticated administration adapters, then run and retain qualification campaigns on supported environments. | Green deterministic harness tests plus commit-addressed endurance results containing load, latency, errors, resources, storage growth, and recovery events with no unexplained growth or orphaned work. | R2, R3, R4, R5.2 |
| R6.1 Benchmark runner | Active | A strict runner now captures existing Criterion targets and bounded process workloads with commit cleanliness, toolchain and host facts, environment fingerprints, artifact hashes, failure manifests, and fail-closed comparison policies. Produce two comparable reference-host runs, justify thresholds from retained evidence, and connect protected regression enforcement. | Green deterministic runner tests, two comparable reference-host runs, justified regression limits, and protected regression enforcement. | R0, R2, R3 |
| R6.2 Capacity envelope | Active | A strict canonical catalog and runner now require four unconditional per-dataset campaigns plus a spatial campaign when supported, complete coverage of operations, limits, concurrent activities, endurance, overload, and approximate-search quality, exact artifact/environment/capability-decision/input fingerprints, bounded shell-free adapter execution, create-only evidence, and independent assertion recomputation. Excluding spatial behavior cannot remove any non-spatial coverage. Connect qualified site adapters, run two comparable reference-host campaigns, review the results, and publish only demonstrated maxima, headroom, throughput, concurrency, quality, and recovery time. | Green adversarial harness tests plus direct retained evidence for every applicable R0 limit or a reduction to the measured value; predictable rejection beyond it; two comparable verified campaigns tied to the release artifact and capability envelope. | R6.1, R5.3 |
| R6.3 Spatial decision | Decision required | Authoritative unified entities now represent mutually exclusive finite Cartesian points or inclusive axis-aligned boxes through six query-selected properties. Atomic derived rebuilds enforce a 250,000-geometry bound and reject a concurrently changed source with a typed error before publication; service queries materialize from the exact owned source snapshot used by their local index. Point/box intersection, radius, and nearest evaluation have deterministic ordering and boundary semantics; live validation covers both geometry kinds; generated and boundary suites compare intersection with exhaustive evaluation; recovery rejects interrupted and malformed persisted-box rebuilds before publication; deterministic point/box mutation schedules preserve the preceding generation; a 2,048-geometry schedule proves bounded rebuild/query cancellation; and bounded cancellable `SPATIAL INTERSECTS` statements execute through the authenticated network boundary. The service currently rebuilds per statement. Capacity qualification now fails closed without a canonical supported/excluded capability envelope. Support requires the isolated spatial campaign; exclusion requires retained approval and non-expired risk identity and still requires all non-spatial capacity coverage. Complete full 250,000-geometry and distribution-sensitive capacity/cancellation runs on supported platforms and deployment qualification if supported, or record the authenticated exclusion decision. | Reviewed capability envelope tied to one artifact; when supported, green geometry, parser, router, network, validation, generated differential, recovery, concurrency, cancellation, and maximum-envelope capacity evidence; when excluded, retained approval and owned non-expired risk evidence. | R0, R1, R6.1 |
| R7.1 CI matrix | Active | Repository CI separates formatting, strict Clippy, Rust `1.85.0` and current tests, rustdoc, immutable fixtures, generated-state smoke, dependency policy, verified release-bundle jobs, and a bounded libFuzzer smoke job. The pinned strict dependency-policy command passes locally. Configure every applicable job as a protected merge requirement and retain hosted green-run and deliberate-failure evidence. | Required green Linux x86-64 minimum/current and fuzz-smoke jobs, plus hosting evidence that a deliberate failure in each applicable job blocks merge. | R0, R2.5, R5.1 |
| R7.2 Dependency and artifact policy | Active | `deny.toml` enforces advisory, license, source, wildcard, workspace, and duplicate policy; all four pinned cargo-deny checks pass locally; weekly update proposals are configured; release automation creates checksummed Linux archives, component CycloneDX bills of materials, commit/tool metadata, strict archive-header verification, and a signed build attestation. A strict create-only comparator now checks two verified bundles for the same candidate, binds the exact comparator and verifier source digests, revalidates immutable inputs, rejects path and directory-identity races, and retains canonical match or inspectable difference evidence. Run two independent clean-host builds, retain and independently review their comparison result, complete the bill-of-material and downloaded-attestation reviews, exercise artifact retention and compromise procedures, and retain evidence tied to the candidate commit. | A green strict dependency-policy workflow run; two independent clean-host builds with retained comparator output and artifact verification; complete dependency resolution and bill-of-material review; successful signed-attestation verification; and no unaccepted prohibited license or advisory. | R7.1 |
| R7.3 Release and rollback automation | Active | Repository automation verifies the release bundle and configuration contract, rejects unsupported stored formats before mutation, serializes publication, installs versioned releases, atomically selects `current`, runs bounded readiness/smoke/traffic/drain hooks, emits strict result manifests, cleans only marker-owned interrupted staging, and performs explicit validated rollback. Connect site-owned supervisor, traffic, configuration-validation, and authenticated operator hooks; exercise promotion and rollback on qualified Linux filesystems; and retain results. | Green deterministic automation tests plus successful staged promotion and rollback; incompatible binaries reject stored data before mutation. | R0.3, R3, R4, R7.2 |
| R8.1 User and operator documentation | Active | Storage, backup/restore, local server-operation, protocol, transaction, upgrade, limits, capacity, security-contract, threat-model, audit-custody, uncertain-outcome reconciliation, configuration-compatibility, deployment, rollback, load-testing, benchmarking, monitoring-contract, incident-response, and release-evidence references exist. Complete candidate-specific threat review and validate the complete set independently. | Reviewed threat model plus clean-environment commands and an independent operator exercise covering deploy through rollback and uncertain-outcome reconciliation. | R2 through R7 |
| R8.2 Release evidence bundle | Active | A strict create-only generator and independent validator bind canonical manifests to one clean commit, artifact digest, named environment, exact procedure, UTC start and finish times, result, and retained-output digest. The authoritative catalog maps every R0.1–R8.3 item exactly once, while qualification evidence is required for exactly R0.1–R8.2; CI checks the catalog identity, membership, and schema. Generate and retain the real correctness, recovery, security, endurance, performance, compatibility, supply-chain, exercise, and documentation records for one candidate artifact. Structural validity does not imply that any result passed or that promotion is approved. | Hash-verifiable complete qualification bundle mapping every R0.1–R8.2 checkbox to direct retained evidence for one release commit and artifact, followed by independent validation. | R2 through R7 |
| R8.3 Promotion review | Not started | Repository tooling validates the authoritative gate-to-item map, decision-required exclusions, accepted risks, temporal ordering, authenticated human approval record, independently verified rollback artifact, final qualification state, and create-only publication of a separate envelope bound to the qualification-bundle digest. Conduct the actual independent review of all gates, objectives, limits, risks, artifacts, deployment, rollback, and the exact supported envelope. | Authenticated approval record and promotion envelope for the exact qualified artifact, with owners and expiries for accepted risks and independently verified deployment and rollback evidence. | R8.1, R8.2 |

## Critical dependency path

The shortest release path is constrained by these joins:

1. Freeze and enforce R0 so later qualification has a fixed target.
2. Finish R2 storage lifecycle before backup, storage telemetry, recovery
   campaigns, and endurance evidence can close.
3. Build and secure R3 before realistic overload, operations, and deployment
   evidence can exist.
4. Complete R4 before R0 objectives and R5 endurance runs can be measured and
   diagnosed.
5. Complete R5 and R6 before publishing capacity and reliability claims.
6. Complete R7 before a releasable artifact can be identified and verified.
7. Complete R8 against that exact artifact and evidence bundle.

R1 is implemented and remains a required oracle throughout R2, R5, and release
qualification. Its passing state does not waive any system-level gate.

## Sole completion criterion

The project is production-complete only after every applicable R0 through R8
item above has its required evidence attached to one release commit, every
release gate is mapped to that evidence, no system-level
requirement is represented only by a unit test, all unresolved risks have an
approved owner and expiry, and R8.3 records promotion approval for an artifact
that matches the qualified commit and declared support envelope.

Until that review is recorded, the project remains **not production-ready**.
