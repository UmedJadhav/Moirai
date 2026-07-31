# Operational Observability Contract

Status: **Active**. The repository has a bounded backend-neutral event and
metric facade, a process-owned JSON-lines exporter, and instrumentation for
service lifecycle, decoded network requests, active request and connection
workers, router execution, durable recovery, commit synchronization, snapshot
publication, authoritative and whole-store validation, derived-index rebuilds,
and approximate search. It also emits bounded structured spans for service
startup and shutdown, storage recovery, automatic storage maintenance, and
decoded network requests, statement routing, durable commits, snapshot
publication, aggregate whole-store validation, and observed derived-index
rebuilds. This is not the complete monitoring surface required for production
promotion.

## Delivery and safety contract

Libraries emit through `moirai-observability`; they do not install a global
subscriber or select a monitoring backend. The server application may create a
`JsonLinesExporter`, construct an `Observer` from its sink, and inject that
observer at startup. The application retains ownership of the exporter through
shutdown. Supported destinations are standard error and an append-only file;
the library never chooses or installs either destination implicitly.

The exporter has a fixed nonzero queue and one named delivery worker. Request,
router, and storage threads use a nonblocking enqueue. A full queue rejects the
new observation immediately. Destination writes and flushes occur only on the
worker, so a stalled or failed destination cannot stall or change application
work. Records already accepted remain ordered. There is no unbounded buffer or
retry queue.

Observation delivery is best effort. A closed or full bounded sink:

- never changes a request, router, recovery, commit, drain, or shutdown result;
- increments the observer's saturating dropped-delivery counter; and
- returns a typed `Dropped` result only to the instrumentation call site.

Asynchronous destination failures cannot be returned to the instrumentation
call that has already completed. They instead mark the destination unhealthy
and increment `destination_failures`; later queued observations are discarded
and counted without attempting to append after a potentially partial line.
`accepted`, `delivered`, `dropped`, `queue_overflow`, `destination_failures`,
`rejected_after_close`, `shutdown_timeouts`, `pending`, `destination_healthy`,
and `worker_running` are available as a nonblocking health snapshot.

When the authenticated pull endpoint is configured, the process passes a
read-only exporter-health provider to `OpenMetricsSink`. Every scrape therefore
includes the current JSON-lines delivery state while the service is running,
not only the final shutdown diagnostic. The provider performs one nonblocking
coherent-state lock attempt; it does not enqueue work, acquire the exporter
sender lock, contact the destination, or keep the delivery worker alive. A
concurrent health transition makes that scrape fail completely with a bounded
`503` rather than returning cross-counter combinations that never existed. A
stalled or failed push destination cannot delay a scrape or application
correctness.

This differs deliberately from security audit delivery, whose fail-closed rules
remain independent. Operational-observation loss never weakens the audit
ledger's guarantees.

## OpenMetrics pull adapter

`OpenMetricsSink` is the repository-owned adapter from the closed observation
schema to the OpenMetrics text format. Configuration `5` installs a dedicated
bounded pull listener and injects the sink alongside the JSON-lines exporter.
It serves only HTTP/1.1 `GET /metrics`, identifies successful responses as
`application/openmetrics-text; version=1.0.0`, and closes every connection after
one response. Mutual TLS is mandatory. The listener shares atomic identity
reload and the durable certificate-principal policy with the request listener,
admits only operators, and records the closed `monitor` audit action without
request headers, paths, certificate fingerprints, or metric contents. Each
scrape receives an operating-system-random opaque audit correlation. If a
terminal monitor event cannot reach the durable audit ledger, the same
correlation is written to the reconciliation journal before the handler fails.

Request headers, complete responses, live connections, retained series, and
read/write time are independently bounded. Request and response deadlines are
absolute rather than inactivity timers. Authorization occurs immediately after
the TLS identity is known, before HTTP headers are read. During startup or
drain, the endpoint returns a bounded `503`; shutdown stops the listener and
joins tracked handlers within the service deadline. Snapshot or output-limit
failure returns a complete `503`, never a prefix of exposition. The server does
not select or qualify an external monitoring system, dashboard, alert route,
or retention policy.

Construction requires a nonzero maximum retained-series count and a nonzero
maximum encoded-snapshot size. A configured response bound that cannot contain
all fixed health families and current application series yields a complete
bounded `503`; configuration `5` retains its original 2 KiB minimum and no
existing accepted configuration is narrowed. A new label-distinct series is rejected before
any measurement from its observation is applied when it would exceed the
series limit. Observation admission uses a nonblocking lock attempt; contention
rejects and counts the complete observation instead of delaying application
work. A pull copies the bounded map while holding the lock and performs all
text encoding after releasing it. Snapshot encoding writes through a
byte-limited buffer and returns a typed error without partial text when the
complete exposition cannot fit. Retained series are ordered independently of
arrival order, and every successful result ends in `# EOF`.

The adapter maps dots to underscores, adds the fixed unit to duration, age, and
recall family names, and uses these aggregation rules:

- attempt and transition measurements are monotonic OpenMetrics counters;
- active-work, active-worker, snapshot-presence, and snapshot-age measurements
  are last-value gauges; and
- durations are cumulative histograms with inclusive, fixed microsecond buckets,
  exact saturating `_sum` and `_count`, and a `+Inf` bucket equal to `_count`;
- sizes, result counts, validation counts, replay counts, index
  sizes, and recall values are summaries containing exact saturating `_sum`
  and `_count` samples without process-local quantiles.

Duration bucket boundaries are `0`, `100`, `500`, `1000`, `5000`, `10000`,
`25000`, `50000`, `100000`, `150000`, `200000`, `300000`, `400000`, `500000`,
`1000000`, `2000000`, `4000000`, `10000000`, `30000000`, `60000000`,
`120000000`, `300000000`, `600000000`, and `1800000000` microseconds.
They include the declared latency objectives and paging thresholds. Values beyond
the largest finite boundary remain in `+Inf`; they are not clamped or discarded.
Quantile estimates are bucket-interpolated, not exact sampled percentiles; retain
raw campaign measurements for qualification. Apply `rate` before aggregating
buckets across processes so resets are handled per source.

This changes duration family metadata from `summary` to `histogram` while
preserving existing sum/count names and labels. Do not mix old summary-only
instances into histogram queries during upgrades. Each retained label-distinct
metric occupies a fixed 208-byte value payload (plus map/key overhead); snapshots
clone these bounded values. `max_series` counts these metric/label groups, not
wire samples: one duration group emits 27 samples, including 25 buckets. Plan
scrape cardinality and byte bounds accordingly; an undersized snapshot limit
fails the entire scrape rather than returning truncated metrics.

For example, a per-instance p99 estimate for successful decoded probes is:

```promql
histogram_quantile(0.99,
  sum by (job, instance, le) (
    rate(moirai_network_request_duration_microseconds_bucket{
      job="moirai",operation="probe",outcome="success"
    }[5m])
  )
)
```

This is not eligible-request availability or a complete end-to-end client
latency measurement. Empty traffic yields no meaningful percentile; missing
series, scrape failure, exporter loss, and adapter health need separate alerts.
The current closed labels do not distinguish all query workload classes, so
graph, exact-vector and mixed-workload objective filters still need adapters.
CI feeds every catalog metric through Prometheus's OpenMetrics TSDB importer
using the `openmetrics_fixture` example. The example adds fixed timestamps
required for offline import; it does not exercise the authenticated HTTP path.

Every family declares `# TYPE` and a nonempty `# HELP`. Families with byte,
second, microsecond, transaction, or basis-point units also declare `# UNIT`,
and their metric name ends in the same unit token. Counter metadata uses the
family name while its samples use the required `_total` suffix. Count-valued
families omit `# UNIT`; no conversion to floating-point base units occurs, so
the pull representation preserves the facade's exact integer values.

Every application metric has the closed `layer`, `operation`,
`outcome`, `durability`, and `subject` labels; histogram bucket samples additionally
have the fixed `le` boundary label. Request and transaction
correlations, span identifiers, paths, request contents, and arbitrary labels
are not admitted to this adapter. Arithmetic overflow saturates rather than
wrapping and changes adapter health to degraded.

Each snapshot also exports fixed, unlabeled adapter health metrics for accepted
and dropped observations, incorporated measurements, series-limit rejection,
lock contention, synchronization failure, arithmetic saturation, snapshot
failure, current series use, and overall health. `health()` exposes the same
counters plus snapshot-attempt count to the owning process. Operators must alert on any
dropped observation, overflow, synchronization failure, arithmetic saturation,
snapshot failure, or a zero health gauge. Selecting and operating an external
monitoring backend, retention, dashboards, routing, and controlled alert
exercises remain deployment-owned qualification work.

Configured server snapshots also export fixed, unlabeled JSON-lines exporter
families. Counters are `moirai_exporter_accepted_total`,
`moirai_exporter_delivered_total`, `moirai_exporter_dropped_total`,
`moirai_exporter_queue_overflow_total`,
`moirai_exporter_destination_failures_total`,
`moirai_exporter_rejected_after_close_total`, and
`moirai_exporter_shutdown_timeouts_total`. Gauges are
`moirai_exporter_pending`, `moirai_exporter_destination_healthy`,
`moirai_exporter_worker_running`, and `moirai_exporter_healthy`. These families
do not consume the configured application-series budget and introduce no
labels. The overall exporter health gauge is zero after any observed delivery
loss, destination failure, rejection after closure, shutdown timeout, unhealthy
destination, or stopped worker. Counter values remain monotonic and saturating
for the lifetime of the exporter.

The server withdraws and joins the authenticated monitoring listener before it
closes the JSON-lines exporter. Consequently, normal terminal transition values
such as `worker_running = 0` and a shutdown-timeout increment cannot be scraped
from that process. `worker_running = 0` remains a live fault signal if the
delivery worker exits unexpectedly while the listener is still ready. Shutdown
timeouts are final lifecycle evidence emitted by the process diagnostic and
returned by `shutdown`; any backend alert for that signal must ingest the final
diagnostic rather than claim that a pull observes it. Runtime pull alerts use
drops, overflow, destination failures, pending work, destination health, and
unexpected worker exit.

## Lifecycle and operator policy

`flush(timeout)` inserts an ordered marker into the same bounded queue and
waits only for the caller-supplied duration. It reports queue saturation,
closure, destination failure, and deadline expiry as typed errors. A successful
flush covers observations accepted before the marker, not concurrent records
accepted afterward.

`shutdown(timeout)` first closes admission, drains every accepted observation,
performs a final flush, and waits only for the caller-supplied duration. A
successful result contains final health evidence with zero pending items and a
stopped worker. A blocked operating-system write can outlive a shutdown
deadline, but it remains isolated to the exporter worker and exits after that
write returns. The application must treat `shutdown_timeouts > 0`,
`queue_overflow > 0`, `destination_failures > 0`, a nonzero final `pending`, or
an unhealthy destination as degraded monitoring and alert accordingly.

Exporter construction errors are redacted and never include a configured file
path. The application should validate and protect the configured destination,
ensure rotation is performed by an operationally controlled mechanism, and set
retention and filesystem-capacity alerts. A regular file destination is opened
in append mode. Standard error is intended for a supervisor that captures and
rotates process output.

## Cardinality and sensitive-data rules

Labels are closed enums. An observation contains exactly one value for each of:

| Label | Allowed values |
| --- | --- |
| `layer` | `server`, `network`, `router`, `storage`, `engine`, `validator`, `index` |
| `operation` | `startup`, `recovery`, `ready`, `drain`, `shutdown`, `probe`, `execute`, `cancel`, `route`, `commit`, `snapshot`, `synchronize`, `validate`, `rebuild`, `search`, `observe_activity` |
| `outcome` | `in_progress`, `success`, `error`, `rejected`, `cancelled` |
| `durability` | `none`, `memory`, `flush`, `sync` |
| `subject` | `none`, `relational`, `graph`, `vector`, `unified`, `storage`, `relational_range_index`, `columnar_index`, `graph_csr_index`, `vector_hnsw_index`, `spatial_index`, `network_request`, `network_worker` |

No free-form label exists. Each observation accepts at most eight metric
samples. The in-memory sink has a fixed nonzero capacity and rejects, rather
than evicts or grows after, exhaustion.

Raw request identifiers are never retained or hashed directly. Each active
observer obtains a fresh 256-bit operating-system random namespace and allocates
request correlations from an internal sequence, independent of caller-provided
identifiers. Transaction correlations combine the observer namespace, a
separate domain, and the internal transaction number. Only the resulting
SHA-256 digests are exposed. A synchronous scoped context carries the opaque
request correlation through routing and storage so a commit event contains both
opaque correlations. Observer construction fails rather than using a
predictable namespace when operating-system entropy is unavailable.

Observations must never contain query text, credentials, filesystem paths,
record contents, certificate fingerprints, or raw request identifiers. Current
event construction exposes no field capable of accepting those values.

Span fields are closed and bounded too. `span_name` is one of
`moirai.service.startup`, `moirai.service.shutdown`,
`moirai.storage.recovery`, `moirai.storage.maintenance`,
`moirai.network.request`, `moirai.router.execution`, `moirai.storage.commit`,
`moirai.storage.snapshot`, `moirai.store.validation`, or
`moirai.index.rebuild`; `span_boundary` is `started` or `finished`. `span_id`
and optional `parent_span_id` are observer-scoped SHA-256 digests derived from
an internal sequence and a distinct domain. A span start uses `in_progress`;
its finish uses exactly one terminal outcome. The API has no free-form span
name, attribute map, event message, or externally supplied trace identifier.
Finished spans carry one saturating `moirai.span.duration` measurement in
microseconds; start records carry no measurement.

Span guards are synchronous, non-transferable, and scoped to their current
thread. Nested request, router, spatial-rebuild, recovery, validation, commit,
and maintenance work retains an opaque local parent relationship. Every guard
closes on ordinary return, early error, cancellation, rejection, or unwinding;
the default terminal outcome is `error` unless the operation explicitly records
another result. Start and finish delivery use the same nonblocking bounded sink,
so either record may be dropped without changing application behavior.

## Event catalog

| Event | Boundary | Terminal outcomes |
| --- | --- | --- |
| `moirai.span.lifecycle` | open and close of one repository-owned structured span | `in_progress` on start; `success`, `error`, `rejected`, or `cancelled` on finish |
| `moirai.service.lifecycle` | startup, ready, drain, shutdown | success, error |
| `moirai.network.request` | one decoded and supported-version request | success, error, rejected, cancelled |
| `moirai.router.execution` | parse and statement routing | success, error, rejected |
| `moirai.storage.recovery` | durable open and WAL recovery | success, error |
| `moirai.storage.transaction` | durable commit attempt | success, error |
| `moirai.storage.snapshot` | durable snapshot publication | success, error |
| `moirai.storage.snapshot.status` | point-in-time installed snapshot presence and age | success |
| `moirai.storage.synchronization` | commit flush or synchronization | success, error |
| `moirai.engine.validation` | one selected authoritative namespace | success, error |
| `moirai.store.validation` | one aggregate whole-store validation | success, error |
| `moirai.index.rebuild` | one derived-index rebuild | success, error |
| `moirai.index.approximate_search` | one bounded approximate lookup | success, error |
| `moirai.work.activity` | active request or connection-worker gauge change | success |

Malformed frames and unsupported protocol versions that cannot safely yield a
request correlation are not currently represented as request events. Connection
admission before frame decoding is also outside this slice.

## Metric catalog

Metric names have fixed units; callers cannot substitute another unit.

| Metric | Unit | Emitted with |
| --- | --- | --- |
| `moirai.span.duration` | `us` | every finished structured span |
| `moirai.service.lifecycle.transitions` | `1` | service lifecycle |
| `moirai.network.requests` | `1` | network request |
| `moirai.network.request.duration` | `us` | network request |
| `moirai.network.response.bytes` | `By` | network request |
| `moirai.network.cancellations` | `1` | network request; one for a cancelled terminal outcome and zero otherwise |
| `moirai.router.executions` | `1` | router execution |
| `moirai.router.execution.duration` | `us` | router execution |
| `moirai.storage.recoveries` | `1` | storage recovery |
| `moirai.storage.recovery.duration` | `us` | storage recovery |
| `moirai.storage.wal.bytes` | `By` | successful storage recovery |
| `moirai.storage.replayed.transactions` | `transactions` | successful storage recovery |
| `moirai.storage.transactions` | `1` | durable commit |
| `moirai.storage.transaction.duration` | `us` | durable commit |
| `moirai.storage.snapshots` | `1` | snapshot publication |
| `moirai.storage.snapshot.duration` | `us` | snapshot publication |
| `moirai.storage.snapshot.records` | `1` | successful snapshot publication |
| `moirai.storage.snapshot.bytes` | `By` | successful snapshot publication |
| `moirai.storage.snapshot.present` | `1` | snapshot status; zero or one |
| `moirai.storage.snapshot.age` | `s` | snapshot status; zero when no snapshot is installed |
| `moirai.storage.synchronizations` | `1` | commit synchronization |
| `moirai.storage.synchronization.duration` | `us` | commit synchronization |
| `moirai.engine.validations` | `1` | authoritative namespace validation |
| `moirai.engine.validation.duration` | `us` | authoritative namespace validation |
| `moirai.validation.issues` | `1` | engine or aggregate validation |
| `moirai.store.validations` | `1` | aggregate validation |
| `moirai.store.validation.duration` | `us` | aggregate validation |
| `moirai.store.validation.engines` | `1` | aggregate validation |
| `moirai.store.validation.live_indexes` | `1` | aggregate validation |
| `moirai.index.rebuilds` | `1` | derived-index rebuild |
| `moirai.index.rebuild.duration` | `us` | derived-index rebuild |
| `moirai.index.entries` | `1` | successful derived-index rebuild |
| `moirai.index.approximate_searches` | `1` | approximate lookup |
| `moirai.index.approximate_search.duration` | `us` | approximate lookup |
| `moirai.index.approximate_search.visited` | `1` | approximate lookup |
| `moirai.index.approximate_search.results` | `1` | approximate lookup |
| `moirai.index.approximate_search.recall.samples` | `1` | explicitly sampled approximate lookup when a caller supplies a complete exact bounded baseline |
| `moirai.index.approximate_search.recall` | `bp` | sampled approximate lookup compared with a complete exact bounded key set |
| `moirai.work.active` | `1` | admitted network request activity |
| `moirai.workers.active` | `1` | accepted connection-worker activity |

Durations and byte/count conversions saturate at `u64::MAX`. Network response
bytes count bytes successfully written, including frame headers. Recovery error
events report zero WAL bytes and replayed transactions because no trusted report
was returned.

## Verification present in the repository

Deterministic tests cover:

- stable names, fixed units, closed labels, metric-count bounds, digest domain
  separation, scoped correlation restoration, bounded sink order, overflow, and
  saturating drop counts;
- structured-span start/finish pairing, opaque nested parentage, terminal
  success, error, rejection, and cancellation, default error closure, and sink
  failure isolation;
- router success, parse rejection, execution failure, request correlation,
  spatial-rebuild parentage, and unchanged results when span delivery fails;
- durable recovery, successful commit, request-to-transaction linkage, and a
  successful commit while span and event delivery are unavailable;
- successful and failed snapshot publication, synchronization outcomes and
  durations, point-in-time snapshot presence and age, and unchanged storage
  results when observation delivery fails;
- authoritative and aggregate validation success and failure, exact bounded
  subjects, correct failure reporting after the issue cap is saturated, and
  observed server startup and administrative validation, including aggregate
  span closure and result invariance under sink exhaustion;
- derived-index rebuild span closure, success and failure events,
  approximate-search visited/result
  counts, bounded sampled recall at 50% and 100%, invalid and oversized sample
  rejection, deterministic qualification selection, exact-baseline candidate
  refusal, bounded subjects, and unchanged index results when delivery fails;
- network success, authentication rejection, router failure, response-byte
  measurement, correlation, active-request and worker gauge transitions,
  balanced worker counts after thread-start failure, and unchanged responses
  while the sink is full;
- opaque request allocation independent of caller input and request-to-router-
  to-transaction propagation through injectable sinks.
- JSON-lines validity and acceptance ordering, fixed-capacity saturation,
  destination failure isolation, bounded flush and shutdown, worker exit after
  destination recovery, final delivery counters, and the absence of any
  free-form sensitive-value field in the serialized schema.

The shipped router and server use exact vector ranking; they do not execute the
optional `HnswIndex` search path. Recall therefore remains a qualification
signal and must not be presented as live-service telemetry.

`HnswIndex::search_with_qualification_recall_sampling_and_observer` provides a
configuration-free policy for controlled campaigns. A stable zero-based query
sequence selects every 128th lookup, beginning with sequence zero. A selected
lookup computes the complete exact top-k set only when the index retains at
most 4,096 entries and the effective result set contains at most 1,024 keys,
then delegates to the observed recall API. It returns an explicit disposition
when the interval, empty-index, candidate, or result bound prevents sampling.
Every branch returns the ordinary approximate-search result, and observer
failure cannot change that result. Campaign evidence must retain the sequence,
disposition, bounds, dataset fingerprint, neighbor count, and resulting recall.

## Remaining promotion work

The following work remains open:

- any engine-operation signals required by the final objective mappings beyond
  authoritative validation;
- a product decision and runtime integration before approximate search can be
  advertised as a shipped query path, including workload-class sampling and
  live-service cost qualification;
- structured spans for narrower authoritative-engine operations or internal
  storage synchronization steps when objective or incident-response evidence
  demonstrates that the current router, commit, snapshot, validation, and
  rebuild boundaries are insufficient;
- cross-process trace-context ingestion and export, which is intentionally not
  accepted by the current local opaque-span API;
- deployment-specific alerting for the scrape-visible exporter health families,
  plus a trace backend if cross-process trace propagation is required;
- installation of the version-controlled dashboards, alerts,
  objective-to-signal mappings, and runbooks in the selected backend;
- deployment-specific retention, routing, and evidence adapters; and
- staged exercises and qualified-platform/load evidence.

Until these items and the wider completion checklist are closed, this
observability slice must not be presented as production-complete.
