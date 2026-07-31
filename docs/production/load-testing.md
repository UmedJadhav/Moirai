# Load and endurance qualification

The repository includes a bounded workload coordinator for repeatable service
qualification. It defines the required normal, saturation, slow-peer,
connection-churn, snapshot, backup, restart, and recovery scenarios, but it does
not yet compose all scenario actions into a bundled runner. The server now
includes a bounded TLS traffic generator described below. A read-only Linux resource
sampler is available below; the deployment tooling also supplies a systemd
activation adapter. Site-owned wiring and remaining adapters use argv-only commands and must
exercise the exact release artifact in the intended deployment environment.

No checked-in value or locally generated example is a performance claim. Only
a retained result from the qualified host, filesystem, network boundary,
configuration, artifact digest, and commit may support a release decision.

## Built-in TLS traffic generator

Run against an explicitly selected disposable synthetic database:

```sh
moirai-server traffic /etc/moirai/operator.json /etc/moirai/traffic.json
```

The first argument uses the protected mutual-TLS operator configuration from
[server operations](server-operations.md). Both files must be protected regular
files at absolute paths. The traffic specification rejects unknown and duplicate
members. An example for the independently seeded row used by the process tests:

```json
{
  "schema_version": 1,
  "duration_millis": 1000,
  "rate_per_second": 10,
  "concurrency": 2,
  "request_timeout_millis": 2000,
  "max_start_lag_millis": 500,
  "queries": [{
    "category": "read",
    "weight": 100,
    "query": "SELECT * FROM operator_records",
    "expected_count": 1,
    "expected_sha256": "6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"
  }]
}
```

This oracle represents one row, key `1`, with integer field `value = 7`; it is
not a query for arbitrary customer data. Build expected results independently
from synthetic fixture definitions, not by trusting output from the candidate.
The digest is SHA-256 of the JSON-serialized ordered `Vec<WireItem>`; count and
digest must both match. No query, result contents, endpoint, digest, credential,
or remote error message is emitted. Retain input identities separately in the
controlled run record. Request IDs are `traffic-N`, scoped to this invocation;
they are not globally unique audit correlations or idempotency keys.

Limits: 50 ms–24 h duration, 1–100,000 requested operations/second, 1–128
workers, 1–60,000 ms per-request deadline, 1–1000 ms allowed start lag, and at
most 10,000,000 planned requests per invocation. The protected spec is limited
to 128 KiB, with at most 32 queries of 4096 bytes each. Each response is limited
to 32 items and 64 KiB per frame. These are generator safety bounds, not supported
service capacity. Request timeout is the traffic spec's value, independently
of the operator configuration's administration timeout.

Weights must be positive integers totaling 100. A deterministic permutation
spreads each exact 100-request mix across the timeline; shorter remainders need
not match the full percentages. Read and analytical categories accept SELECT,
NEIGHBORS, SIMILAR, and FIND NODE; writes accept INSERT and EMBED STORE only.
The caller must independently verify whether a read is indexed or analytical.
Schema changes, administrative operations, and spatial operations are rejected.
Provision fixture schema before the run. Writes are real mutations, never
retried, and require a disposable database plus separately verified Sync server
configuration. A matching response alone does not prove persistence after crash.

Workers own interleaved slots on a monotonic timeline. They do not create an
unbounded queue or increase concurrency to catch up. Excess start lag or a slot
missed beyond the duration stops further work and records unoffered requests.
In-flight requests finish under their request deadlines. Scheduled-to-terminal
latencies include generator queueing; exact nearest-rank percentiles use a
bounded in-memory sample set. Connections are opened per request by the existing
protocol client; this is not a persistent-session workload. Retain independent
telemetry to evaluate this connection pattern and generator saturation.

The separate `moirai-traffic-result` schema reports planned/offered/completed
counts, category counts, matching successes, result mismatches, remote/transport
failures or uncertainty, unoffered slots, elapsed time, maximum start lag, and
latencies. A failed or uncertain write may have committed: never infer rollback
or retry from that counter. Exit 0 requires all planned requests to complete
and match; 1 reports a workload failure, 2 rejects configuration/execution, and
3 means output delivery failed. Keep the outer coordinator's process deadline
and cleanup when integrating this command.

This is a traffic component, not a drop-in `moirai-load-runner-result` producer.
Schema 1 does not perform maintenance; the explicit snapshot extension below
uses schema 2. Neither asserts storage accounting, overload classification,
slow-peer actions, crash recovery correctness, or orphan freedom. Scenario
composition and independent checks remain required. Container or VM success is
functional evidence only until representative-host qualification is retained.

### Normal-load coordinator adapter

[`normal_runner.py`](../../scripts/load/normal_runner.py) connects the traffic
component to the existing `moirai-load-runner-result` contract on Linux. A
site dispatcher may select it for `normal`; it rejects the other seven scenarios
and any requested maintenance, restart, slow peer, or explicit connection cycle.
The complete catalog remains mandatory: this adapter does not remove those
scenarios or finish the campaign integration.

Its argv is `python3 /opt/moirai-tools/scripts/load/normal_runner.py CONFIG_PATH`.
Use this protected, strict configuration with absolute, non-symlink paths:

```json
{
  "schema_version": 1,
  "binary": "/opt/moirai/releases/0.1.0/bin/moirai-server",
  "tls_configuration": "/etc/moirai/operator.json",
  "traffic_spec": "/etc/moirai/traffic.json",
  "data_directory": "/var/lib/moirai/data"
}
```

Select the exact reviewed release binary, not a shell wrapper or daemonizing
program. Bind its identity, the TLS endpoint, and the measured data directory
to the same service in retained deployment evidence; the adapter cannot infer
that correspondence from paths. Protect ancestors against administrative
replacement and prohibit concurrent release/configuration changes during a run.
The config is limited to 16 KiB with no group/other permissions; the protected
traffic template is limited to 128 KiB. The binary cannot be group/other writable.

Coordinator environment values override the template's duration, rate, and
concurrency. Duration must be exactly representable in integer milliseconds.
Query weights must already match the coordinator's read/write/analytical mix;
the adapter never silently relabels or rewrites queries to make a mix pass.
The reviewed Rust generator independently validates the resulting specification
before connecting. Credentials are file-based, never inherited environment data.

The adapter measures logical storage before and after using the bounded
directory traversal described for the Linux sampler below. It generates the
temporary owner-only traffic spec inside the coordinator's private workspace
(the parent of `MOIRAI_LOAD_OUTPUT`), so outer cleanup covers abrupt termination.
Normal success and failure remove that exact temporary directory. The adapter
must run under the coordinator or an equivalent reviewed process-group and
workspace owner; it is not an unattended standalone lifecycle supervisor.

The child inherits the coordinator's process group. Its stdout is capped at
32 KiB and stderr discarded; its deadline is duration plus request timeout plus
five seconds. Outer runner grace must additionally cover both storage scans
and process cleanup. The adapter terminates its direct child on local failure;
the coordinator remains responsible for group-wide cleanup and orphan checks.
Blocking kernel filesystem operations retain the sampler's qualification caveat.

A passing adapter result requires zero uncertain failures, zero result mismatches,
zero unoffered requests, exact planned/offered/completed/success counts, bounded
start lag, monotonic latency percentiles, a sufficient independently observed
duration, and independently recomputed category counts including partial
100-request cycles. Only then does it emit `steady_state_completed` with measured
storage values. It does not reinterpret failures as overload evidence or assert
orphan freedom. Failures exit 2 with a fixed diagnostic and no result; output
delivery failure exits 3. Independent server telemetry and the remaining
coordinator checks are still required for qualification.

### Saturation and normal-rate query recovery

Use `python3 scripts/load/saturation_runner.py CONFIG_PATH` with the normal
protected runner configuration. The traffic template uses schema `5` and the
normal paced-query fields, plus a required `recovery` object containing
`duration_millis`, `rate_per_second`, `concurrency`, `settle_millis`, and `queries`.
The recovery query list has the same independent count/SHA-256 oracle format as
the overload query list. The adapter prepares separate native traffic specs:
schema `5` for overload, followed by schema `1` for recovery.

The coordinator attaches the reviewed catalog's `normal` workload to saturation
and supplies `MOIRAI_LOAD_NORMAL_RATE_PER_SECOND`, `MOIRAI_LOAD_NORMAL_CONCURRENCY`,
and its three `*_PERCENT` values. Recovery must match that exact rate,
concurrency, and query mix; an arbitrary lower-rate probe cannot substitute.
These reference values are retained in the workload definition and checked again
against the returned evidence. The bundled generator's existing rate, concurrency,
query, and total-request limits still apply. Saturation must exceed the normal
rate. Other maintenance, restart, slow-peer, and churn actions are rejected.

Overload succeeds only when every scheduled request has a terminal outcome,
at least one query matches its independent oracle, and at least one request is
explicitly rejected by authenticated principal admission. The two reserved
rate/concurrency details in [the protocol contract](protocol.md) are counted
separately. Generic `resource_exhausted`, result-count/response-byte quotas,
authorization failures, TLS/I/O errors, deadlines, cancellation, mismatches,
and uncertain writes remain failures. No operation is retried. Latencies cover
all offered overload requests, including the identified admission rejections;
normal, snapshot, churn, and slow-peer campaigns still require all query results
to succeed.

After overload finishes, the adapter waits the explicitly declared 0–60 second
settle interval and runs one 1–60 second normal-rate query campaign. Every
recovery request must succeed with its independent oracle; liveness or status
alone cannot establish recovery. Choose the settle interval for the configured
admission window. Recovery counts and latencies are recorded separately and are
not added to the overload catalog rate or request totals. Storage observations
span both campaigns. Outer runner grace must cover two request-timeout windows,
settle time, recovery duration, process startup, both storage scans, and cleanup;
the coordinator continues sampling until the runner exits.

Schema `5` runner evidence retains exact admission counts, the overload finish,
settle duration, recovery interval, normal catalog reference, complete recovery
counts, observed duration, scheduling lag, and latency distribution. The
coordinator independently reconciles these against the workload and its observed
runner lifetime. Event-only `overload_rejected` evidence cannot qualify. Client
outcomes do not replace baseline/resource/orphan checks. Native Linux process
integration exercises a real TLS admission window, normal-rate recovery, and
independent cleanup. This is a short integration check, not sustained capacity
or target-platform qualification.

### Snapshot during traffic

[`snapshot_runner.py`](../../scripts/load/snapshot_runner.py) handles the
`snapshot` scenario through the same protected adapter configuration and process
boundaries as the normal runner. Point `traffic_spec` at a complete traffic
template with `"schema_version": 2` and the additional required field
`"maintenance": "snapshot"`. All other traffic-template fields are unchanged.
Schema 1 rejects maintenance; schema 2 requires the snapshot action. Null,
unknown actions, fewer than three planned requests, or fewer than two traffic
workers are rejected. Neither adapter silently upgrades a template.

Select this argv in the site's scenario dispatcher:

```text
python3 /opt/moirai-tools/scripts/load/snapshot_runner.py CONFIG_PATH
```

The coordinator must request both `MOIRAI_LOAD_SCENARIO=snapshot` and
`MOIRAI_LOAD_MAINTENANCE=snapshot`, with no restart, slow-peer, or explicit
connection-cycle action. The generator uses one additional bounded maintenance
thread and one authenticated snapshot request, with no retries. Reserve principal
concurrency for the traffic workers plus maintenance and count the extra request
in the rate budget. The selected synthetic client principal must have snapshot
administration permission; successful reads alone do not establish that authority.

The maintenance thread waits for a successful query observation before issuing
the snapshot. It requires the snapshot response before the declared traffic
interval ends and at least one further successful query observation afterward.
Queries retain their pacing, concurrency, result bounds, and independent expected
results. Snapshot failures or uncertain outcomes abort the scenario without a
success record; do not retry them automatically. Ordinary query failures still
fail the scenario even when a snapshot completed. Queries may wait on the store's
snapshot synchronization: this does not promise lock-free maintenance or a
particular latency. This is not a backup, restore, or power-loss exercise.

The traffic result uses schema 2 and retains this additional object (illustrative
values, not observed performance):

```json
{
  "snapshot": {
    "started_micros": 1000,
    "finished_micros": 8000,
    "successful_before_start": 1,
    "successful_at_finish": 2,
    "wal_position": 17
  }
}
```

Times are monotonic offsets from the generator's scheduled traffic start;
counts are client-accounted successes, not an independent server event clock.
The WAL position comes from the authenticated snapshot response. Query latency
percentiles exclude the administrative request, whose interval is retained
separately. Independent server audit/telemetry and storage qualification remain
necessary to substantiate the client observations.

After its normal accounting and storage checks, the adapter emits schema 2
`moirai-load-runner-result`, scenario `snapshot`, event `snapshot_completed`, and
the retained `snapshot` object. The coordinator independently checks its exact
shape, integer bounds, ordered times strictly within the declared duration,
positive preceding successes, monotonic success counts, and a later successful
request. It preserves this object in the final scenario record. Runner schema 2
is accepted only for snapshots. Schema 1 remains available to existing test
fixtures, but an event-only snapshot cannot pass qualification admission:
`snapshot_evidence_missing` requires upgrading the real adapter and evidence.

## Scenario catalog

[`qualification-scenarios.json`](../../scripts/load/qualification-scenarios.json)
is the canonical schema `1` catalog. It contains every required scenario exactly
once. The coordinator rejects duplicate, missing, unknown, or behaviorally
inconsistent entries. The workload mix uses percentages for point/indexed reads,
synchronized writes, and bounded analytical reads; they must total 100.

| Scenario | Required behavior | Minimum qualification duration |
| --- | --- | ---: |
| `normal` | Declared sustained mixed load and steady-state completion | 60 minutes |
| `saturation` | A rate above `normal`, overload rejection, and bounded recovery to ordinary load | 10 minutes |
| `slow_peer` | At least one deliberately slow connection and confirmed release of those connections | 10 minutes |
| `connection_churn` | A nonzero connection-cycle budget and confirmed connection cleanup | 10 minutes |
| `snapshot` | A synchronized snapshot while the declared workload runs | 10 minutes |
| `backup` | An authenticated, independently verified backup while the declared workload runs | 10 minutes |
| `restart` | A graceful restart and return to readiness | 5 minutes |
| `recovery` | An unclean stop, recovery, whole-store validation, and return to readiness | 5 minutes |

Qualification catalogs cannot reduce these durations. Tests may use
`execution_class: "test"`, whose duration floor is 50 milliseconds; such a
result is permanently labeled `test` and is not qualification evidence. Every
duration is capped at 24 hours.

Qualification results must meet three additional admission checks: the observed
runner interval must reach the declared duration, offered requests must be at
least `ceil(duration_seconds * rate_per_second)`, and every offered request must
have a terminal outcome before completion. A generator that cannot sustain its
declared offered rate must fail qualification, not quietly lower the workload.
Test-class fixtures do not make these qualification claims and retain their
short-duration contract. Process cleanup and orphan-check time do not extend
the observed runner interval.

Duration-to-millisecond, request-target, and snapshot-deadline calculations use
the decimal duration sent to adapters. Fractional targets round upward; binary
floating-point representation must not add a phantom millisecond or request.
Snapshot timestamps must remain strictly before the declared deadline, including
when that deadline is an exact integer number of microseconds.

These checks reject obvious under-runs; they do not independently establish
continuous traffic, the request mix, concurrency, or honest adapter counters.
Exit observation can lag while a sampler runs. Retain reviewed generator pacing
and timestamps plus independent server/host telemetry before claiming sustained
load; sleeping and emitting plausible totals is not qualification evidence.

The catalog's rates are controlled inputs, not demonstrated capacity. Adjusting
them requires a reviewed catalog change and produces a new catalog SHA-256 in
the result.

## Site execution configuration

Create a strict JSON execution document outside the repository:

```json
{
  "schema_version": 1,
  "execution_class": "qualification",
  "runner": {
    "command": ["/opt/moirai-qualification/run-workload"],
    "timeout_seconds": 120
  },
  "resource_sampler": {
    "command": ["/opt/moirai-qualification/sample-process"],
    "timeout_seconds": 5,
    "interval_seconds": 5
  },
  "orphan_checker": {
    "command": ["/opt/moirai-qualification/check-orphans"],
    "timeout_seconds": 30
  }
}
```

Unknown or duplicate members, shell command strings, empty or oversized argv,
and unbounded time values are rejected. Commands are executed directly without
a shell. Standard error is discarded; standard output must contain only the
document described below. The coordinator gives child processes a minimal
environment containing `PATH`, fixed locale and timezone, and the declared
workload variables. It does not forward credentials or arbitrary parent
environment variables.

Site wrappers must obtain mutual-TLS credentials and other sensitive material
from the approved local secret provider. Never put a secret, certificate,
private-key value, token, query text, record contents, customer identifier, or
endpoint credential in argv, JSON output, an event name, or an error code.

The runner receives:

| Variable | Meaning |
| --- | --- |
| `MOIRAI_LOAD_SCENARIO` | One of the eight closed scenario names |
| `MOIRAI_LOAD_DURATION_SECONDS` | Declared duration |
| `MOIRAI_LOAD_RATE_PER_SECOND` | Target offered rate |
| `MOIRAI_LOAD_CONCURRENCY` | Target client concurrency |
| `MOIRAI_LOAD_READ_PERCENT` | Read percentage |
| `MOIRAI_LOAD_WRITE_PERCENT` | synchronized-write percentage |
| `MOIRAI_LOAD_ANALYTICAL_PERCENT` | bounded analytical-read percentage |
| `MOIRAI_LOAD_SLOW_PEER_CONNECTIONS` | Required slow-peer count |
| `MOIRAI_LOAD_CONNECTION_CYCLES` | Required connect/disconnect cycles |
| `MOIRAI_LOAD_MAINTENANCE` | `none`, `snapshot`, or `backup` |
| `MOIRAI_LOAD_RESTART_MODE` | `none`, `graceful`, or `unclean` |

The resource sampler and orphan checker receive the same values so that they
can identify the supervised service without an unbounded command construction.
Only the orphan checker also receives `MOIRAI_LOAD_BASELINE`, an absolute path
to the coordinator's pre-load resource sample in its private workspace.

## Adapter result contracts

The runner exits zero and writes one strict JSON object to standard output.
The baseline schema 1 is shown below; snapshot qualification requires the
schema-2 extension and interval evidence described above:

```json
{
  "schema_version": 1,
  "kind": "moirai-load-runner-result",
  "scenario": "normal",
  "offered_requests": 1440000,
  "completed_requests": 1440000,
  "successful_requests": 1439000,
  "rejected_requests": 500,
  "cancelled_requests": 0,
  "failed_requests": 500,
  "latency_micros": {
    "count": 1439500,
    "p50": 10000,
    "p95": 50000,
    "p99": 100000,
    "maximum": 300000
  },
  "errors": [{"code": "internal", "count": 500}],
  "storage_before_bytes": 1000000,
  "storage_after_bytes": 1200000,
  "events": ["steady_state_completed"],
  "recovery_events": []
}
```

The numbers above illustrate the schema only and are not observed results.
Terminal categories must sum to `completed_requests`; error-code counts must sum
to `failed_requests`; completed cannot exceed offered; latency percentiles must
be monotonic; and latency count cannot exceed completed. Error and event values
are bounded lowercase identifiers, not free-form messages.

The `recovery` scenario must emit structured `recovery_started`,
`whole_store_validated`, and `recovery_ready` entries:

```json
{
  "event": "recovery_ready",
  "elapsed_millis": 65000,
  "validation_passed": true,
  "acknowledged_write_mismatches": 0,
  "partial_transactions": 0
}
```

Every recovery entry must report successful validation, zero acknowledged-write
mismatches, and zero partial transactions. Otherwise the coordinator rejects
the result.

The sampler exits zero and emits:

```json
{
  "schema_version": 1,
  "kind": "moirai-resource-sample",
  "rss_bytes": 104857600,
  "cpu_millis": 120000,
  "open_file_descriptors": 42,
  "worker_threads": 16,
  "storage_bytes": 1200000
}
```

The coordinator records monotonic elapsed time for each sample and computes
only maxima and sample count. CPU and storage values retain their adapter-defined
cumulative meaning; document the operating-system commands and process boundary
used by the sampler in the retained environment record.

### Linux resource sampler

[`linux_resource_sample.py`](../../scripts/load/linux_resource_sample.py) implements
the sampler result schema for one process in the local Linux PID namespace:

```sh
python3 scripts/load/linux_resource_sample.py \
  --pid 1234 --start-ticks 567890 \
  --executable /opt/moirai/releases/VERSION/bin/moirai-server \
  --data-directory /var/lib/moirai/database --timeout-seconds 3
```

The PID and start ticks must come from the site's reviewed supervisor selection;
start ticks are field 22 of `/proc/PID/stat`, parsed with its parenthesized command
field intact. Never discover a process by name alone. The sampler checks the
start identity and executable inode before and after collection. It does not
prove that this process owns the selected database; bind those paths through
the reviewed unit configuration. After an intentional restart, the site wrapper
must select and retain the new generation; a stale selector fails closed.

CPU is cumulative user plus system time for this process, converted using the
host clock-tick frequency, excluding children. RSS uses the kernel's approximate
resident-page counter, not precise memory attribution. Threads include the main
thread; descriptors are a bounded live enumeration. These are observations over
an interval, not an atomic snapshot. See the upstream
[procfs accounting documentation](https://docs.kernel.org/filesystems/proc.html).

Storage is the sum of logical regular-file lengths under the selected directory,
including nested directories and counting each hard-link name separately. It is
not allocated disk usage, total volume usage, or a transaction-consistent size.
Traversal rejects symbolic links, special files, cross-device entries, changed
directory identities, more than 100,000 entries, and depth beyond 32. Files are
not opened and contents are never emitted. Concurrent disappearance fails the
sample rather than producing a silently partial value.

Protect input ancestors and serialize administrative path changes. Metadata
reads require a qualified local filesystem; the 1–30 second cooperative budget
cannot interrupt a kernel-blocked filesystem call, so retain the coordinator's
outer process timeout. The default inner budget is three seconds; use a larger
outer sampler timeout. Success emits only the fixed numeric schema. Failure
exits 2 with a fixed diagnostic and no sample; output-delivery failure exits 3.
This utility neither supplies an orphan check nor closes a qualification gate.

After the runner exits, the orphan checker emits baseline and final file
descriptors and worker threads, plus active request and child-process counts.
Before starting any traffic, the coordinator runs and validates one resource
sample under the usual sampler timeout and process cleanup rules. Failure stops
the scenario without starting its runner. The checker must take its baseline
counts from `MOIRAI_LOAD_BASELINE`; the coordinator compares them against its
in-memory copy, so replacing the file cannot inflate the accepted baseline.
Successful scenario results retain this sample as `resource_baseline`, separate
from the during-load samples and their summary. Its `elapsed_millis: 0` denotes
the pre-load reference, not workload duration. Baseline collection does not count
toward the required workload interval.

The check passes only when active requests and child processes are zero and the
final descriptor and thread counts do not exceed baseline. A failed orphan
check fails the complete run.
The same supervised service and measurement policy must be used for baseline
and final observations. These count comparisons do not identify leaked handles
or prove that a replacement process after restart has the correct identity;
the site adapter must verify process identity and independently obtain active
request and child-process observations. No missing observation may become zero.

## Running the coordinator

### Connection-churn adapter

Use `python3 scripts/load/connection_churn_runner.py /etc/moirai/churn-runner.json`
with the same protected runner configuration shape as the normal adapter. The
traffic specification uses schema `3`, adds `connection_cycles`, and omits
maintenance. Its cycle budget must exactly match the coordinator environment.
Normal, snapshot, restart, recovery, and slow-peer combinations are rejected.
The cycle budget is 1 through 10,000,000; query-worker concurrency is 1 through
127, with one additional churn worker. Provision server and principal admission
for the combined workload rather than silently reducing either budget.

The query workload keeps its existing paced requests, mix, result oracle, and
latency observations. Separately, the churn worker evenly schedules the declared
number of liveness calls across the same campaign. Each call opens a fresh TCP
connection, authenticates TLS, receives the bounded liveness response, and drops
the client socket before returning. Calls are not retried. Thus total planned
client connections are query requests plus explicit churn cycles; the cycle
budget does not count the normal query connections. Liveness success does not
prove readiness, authorization for queries, or server cleanup.

Schema `3` results retain `connection_churn` with the fixed scope
`fresh_tls_liveness_client_calls`, planned/attempted/successful/failed-or-uncertain/
returned cycle counts, maximum scheduling lag, per-call timeout, first and last
start offsets, and final return offset. All starts must be inside the campaign.
The last request may finish within its configured timeout after the campaign;
this grace is recorded, not represented as completion inside the campaign.
Completion beyond that bound fails. The adapter also reconciles return timing
with the traffic report duration; qualification independently checks it against
the coordinator-observed runner lifetime. Query pacing, churn pacing, and the
final campaign wait poll cancellation at bounded ten-millisecond sleep intervals.
Aborted campaigns report incomplete work promptly; successful campaigns retain
the full configured duration.

A successful adapter result requires the entire cycle budget, no failed or
uncertain calls, matching successful query traffic, and bounded timing. The
coordinator independently validates counts and timing and refuses qualification
with a schema `1` event marker alone. The `connections_closed` event records
client-call completion only. It does **not** replace the separate baseline,
resource sampler, or orphan checker, all of which remain required. Peer-side
TLS tests verify distinct authenticated sockets and observed EOF; a native
Linux process integration runs churn between independent procfs/TLS cleanup
observations. Neither test establishes sustained capacity or platform
qualification.

### Linux partial-frame slow-peer adapter

Configure the runner as `python3 scripts/load/slow_peer_runner.py` followed by
the same protected runner configuration used by the normal adapter. Its traffic
template uses schema `4`, the normal query fields, and this additional object:

```json
"slow_peer": {
  "mode": "tls_partial_frame",
  "connections": 16,
  "hold_millis": 500,
  "connect_timeout_millis": 1000
}
```

The connection count must match the catalog. The adapter supports 1–64 peers,
100–1000 ms holds, and 1–1000 ms total connect/handshake/write deadlines. Query
concurrency plus peers plus one separate read probe cannot exceed 128. Each
cohort has a five-second setup limit; the whole run has a deadline and a maximum
of one million connections. The duration must be at least twice the hold time.
Other maintenance, restart, and churn actions are rejected.

Every peer completes TLS 1.3 with the configured server trust and client identity,
sends exactly one byte of a four-byte frame header, and remains pending for the
hold interval. Completed cohorts close locally and new cohorts replace them.
An early EOF, TLS close, unexpected application data, setup failure, or query
failure fails the run; none is retried. The final cohort may end early when the
query process completes. There are setup gaps between cohorts: this is bounded
repeated partial-frame pressure, not continuous occupancy of every peer slot.
Choose a hold below the service read deadline. Slow handshake and blocked-write
modes are not exercised by this adapter; their component tests remain separate.

The normal generator retains the catalog's paced query count, mix, and result
oracles. In the first complete cohort, one additional authenticated read query
uses an existing read oracle (`expected_count` 1–32). Its success and observed
interval must lie within the full cohort's pending interval. This probe is
accounted separately as `oracle_probes: 1`; it is not added to the catalog rate,
latency distribution, or normal request counts. Reserve the extra request in
the principal's admission budget.

Schema `4` results retain `slow_peer`: actual opened/released/peak counts,
completed cohorts, hold/setup bounds, traffic-process and release timestamps,
and the separate probe interval. `held_during_traffic_micros` measures summed
peer holds intersecting the **traffic subprocess lifetime**, including its
startup and idle periods. It is not a measure of query execution overlap; the
separate successful read probe establishes actual work during one full cohort.
The coordinator independently reconciles counts and timing, checks release
against its observed runner lifetime, and rejects an event-only qualification.
Client release evidence never replaces the independent baseline/resource/orphan
contract. Native Linux integration observes retained server descriptors during
holds and verifies procfs/TLS cleanup afterward.

PEM identity inputs are bounded regular files opened without following symlinks
or blocking on FIFOs. Certificates/roots are limited to 1 MiB and cannot be
group/world writable; private keys are limited to 64 KiB with no group/world
permissions. Encrypted keys fail without prompting. OpenSSL loads bounded private
snapshots inside the coordinator-owned workspace before any network operation.
Use `--init` when running the Python tests in a container so timed-out process
groups are reaped; a Python PID 1 without a reaper can leave zombie children.

### Linux cleanup adapter

For a non-restarted service, configure the orphan-check command as
`python3 scripts/load/linux_orphan_check.py /etc/moirai/load-cleanup.json`.
The protected JSON configuration has exactly these fields:

```json
{
  "schema_version": 1,
  "pid": 1234,
  "start_ticks": 5678,
  "executable": "/opt/moirai/bin/moirai-server",
  "data_directory": "/var/lib/moirai/data",
  "tls_configuration": "/etc/moirai/operator.json"
}
```

Use the same PID generation, executable, and database selection as the resource
sampler. Paths must be absolute and free of symbolic links; protect the
configuration as `0600`. The operator configuration must authenticate the same
service selected by the kernel measurements. The adapter cannot independently
bind a remote TLS endpoint to a local PID; site installation must verify that
mapping. It inherits the coordinator process group and uses a bounded 32 KiB
operator response with no mutation or retry. Set the outer checker timeout above
14 seconds to cover two three-second samples, a five-second authenticated status
request, a three-second child scan, and process startup overhead.

The adapter checks executable identity and process generation before and after
status, requires a healthy ready/draining service, and reports the actual active
request count. It enumerates direct children across every thread, with bounded
reads and fail-closed handling of missing or malformed observations. Nonzero
active requests or children are reported, not converted into execution errors;
the coordinator rejects the resulting cleanup check. Missing evidence exits 2
with a fixed diagnostic and no result. Output failure exits 3.

Configuration schema `2` requires the same fields plus `cgroup_directory`, an
absolute, symlink-free path to the service's dedicated cgroup v2 directory.
The adapter verifies the opened filesystem type and walks domain cgroups only,
including nested directories. It requires the selected server PID to be present,
compares membership before and after the authenticated status request, and
reports every other member as residual work even after reparenting or a session
change. Missing controls, threaded cgroups, duplicate PIDs, changing membership,
replaced directories, links, excessive depth, and exceeded bounds fail closed.
Each traversal has a three-second deadline, a 4,096-directory bound, and a
100,000-process bound. Allow an outer timeout above 20 seconds for this mode.

Install the service in a dedicated, non-delegated cgroup; keep the checker and
operator client outside it. The service must lack permission to migrate itself
or its children outside that subtree. Verify this restriction in site tests.
This read-only adapter does not create, freeze, terminate, or configure cgroups.
It detects work escaping a process group while remaining inside the selected
cgroup; it cannot detect processes already migrated outside that boundary.

These are sequential observations, not an atomic quiescence proof. Stop external
traffic and allow the service to settle before checking. Direct-child counts do
not detect already reparented processes or descendants that escaped containment;
retain independent supervisor/cgroup containment evidence. Graceful and unclean
restart scenarios are explicitly rejected until their new process identity is
verified through a restart-aware adapter. This command does not drain or restart
the service and does not replace final platform qualification.

### Execute a campaign

First produce a plan. This parses and cross-validates all inputs without
starting adapters or creating a work directory:

```sh
bash scripts/load/run.sh \
  --scenarios scripts/load/qualification-scenarios.json \
  --execution /etc/moirai/load-execution.json \
  --release-commit 0123456789abcdef0123456789abcdef01234567 \
  --artifact-sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --result /var/lib/moirai-evidence/load-plan.json \
  --dry-run
```

Review the plan and both input digests, then run with a new result path and no
`--dry-run`. The coordinator executes scenarios in catalog order. Each runner
gets its declared duration plus the bounded runner timeout as cleanup grace.
On expiry, the coordinator terminates the runner's complete process group,
escalates to a kill after one second, fails the run, and preserves completed
scenario records. Sampler and orphan commands have independent bounds.
Process-group cleanup also runs when a runner, sampler, or orphan-check parent
exits normally, and when inspection or interruption raises an error. A surviving
group after a successful parent exit fails with `runner_descendants` or
`command_descendants`; killing leftover children does not turn that run into a
pass. TERM-resistant group members are killed even if their parent has exited.
Adapters must not daemonize or escape their session: process groups are not a
containment boundary, and site qualification still requires independent orphan
checks (including supervisor/cgroup inspection where appropriate).

Command output is captured only in an owner-only random work directory beside
the result. The directory carries an exact ownership marker and is removed on
success, adapter failure, timeout, or interruption. The coordinator never scans
for or removes similarly named paths from an earlier invocation.

The final schema `1` `moirai-load-result` records:

- the exact release commit and artifact SHA-256;
- SHA-256 digests of the scenario catalog and execution configuration;
- execution class and UTC start/finish times;
- the complete scenario definitions and required events;
- target and observed offered/completed load and terminal categories;
- p50, p95, p99, and maximum latency in microseconds;
- bounded error counts;
- resource samples and maxima;
- storage before, after, and signed growth;
- structured recovery events and correctness counters;
- orphan-check inputs and outcome; and
- a stable failure code and scenario when execution fails.

It does not contain adapter commands or inherited environment data. An existing
result is replaced only when it identifies itself as this result schema;
unknown files are never overwritten. Exit `0` means planned or completed, `2`
means rejected or failed, and `3` means a result could not be safely published.

## External qualification procedure

For release evidence, retain the result, both hashed input documents, release
bundle and attestation, service configuration digest, workload adapter and
sampler source revisions, host inventory, kernel, filesystem and mount options,
CPU topology, memory, storage device and firmware, network topology, monitoring
health, and relevant server audit/observation streams.

Run on the minimum supported host and every qualified filesystem. Seed the
maximum declared dataset through an independently recorded procedure. Reconcile
the runner's offered/completed counts with server counters, response byte and
item accounting, acknowledged commit ledger, recovery state digest, backup
manifest, whole-store validator, and observation-delivery health. Investigate
every mismatch, incomplete request, unexpected rejection, resource discontinuity,
positive storage growth after cleanup, and nonzero monitoring drop.

Compare repeated runs only when commit, artifact, configuration, catalog,
adapters, host class, filesystem, and dataset identity are controlled. Do not
merge results from different environments into a single percentile. A local
green fake-runner test proves coordinator behavior only; it supplies no service
capacity, latency, reliability, or recovery evidence.
