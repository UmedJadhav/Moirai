# Service and recovery objectives

These objectives define the measurements required for production promotion.
They are product targets, not claims about current benchmark results. Every
objective is evaluated only inside the [supported envelope](supported-envelope.md).

## Measurement rules

- A calendar month is the service-objective window for availability, error rate,
  and request latency.
- Latency and throughput measurements use server-side monotonic timestamps from
  immediately after a complete frame is decoded until the final response frame
  is written. Connection establishment and client network transit are reported
  separately.
- Availability and error measurements come from service request counters.
  Latency comes from server histograms. Recovery comes from startup events.
  Backup and restore come from administrative operation records.
- Invalid requests, failed authentication, authorization denial, explicit client
  cancellation, and connection attempts rejected above the documented limit do
  not count as service failures. Internal errors, missed deadlines, unexpected
  disconnects, and unavailability within the supported load do count.
- Scheduled maintenance counts as unavailable. No maintenance exclusion is used.
- A month with fewer than 10,000 eligible requests does not establish production
  compliance; it must be supplemented by a controlled qualification run.

Repository-owned structured spans delimit decoded request handling, service
startup and shutdown, statement routing, durable recovery and maintenance,
transaction commits, snapshot publication, aggregate whole-store validation,
and observed derived-index rebuilds. Their names, fields, parent links, and
outcomes are closed and non-sensitive. They support local causal diagnosis but
do not by themselves establish an objective result: objective evaluation still
requires installation of the selected monitoring backend, retained histograms
and counters, and evidence tied to the candidate artifact. Cross-process trace
propagation is not part of the current contract.

## Availability and correctness

| Objective | Target | Measurement source and window |
| --- | ---: | --- |
| Request availability | At least 99.90% | Successful eligible requests divided by all eligible requests, monthly |
| Server-attributable error rate | At most 0.10% | `internal`, `deadline_exceeded`, and unexpected transport termination counters divided by eligible requests, monthly |
| Acknowledged write loss | 0 | Commit identifiers reconciled against recovered state after every restart and restore, continuously |
| Partial transaction visibility | 0 | Whole-store validation and transaction trace checks after every recovery exercise and endurance run |
| Silent result truncation | 0 | Response item and byte accounting compared with terminal frame status, continuously |

Any acknowledged write loss, partial transaction, or silent truncation is an
immediate release blocker regardless of aggregate availability.

## Latency targets

Latency is evaluated at p50, p95, and p99 for each class. A percentile passes
only when at least 10,000 samples exist in the monthly window or controlled run.
The qualified dataset is at most 512 MiB serialized state with no more than the
entity, edge, vector, and connection limits in the support contract.

| Workload class | p50 | p95 | p99 | Required labels |
| --- | ---: | ---: | ---: | --- |
| Health request | 2 ms | 10 ms | 25 ms | protocol version, build, host |
| Point read or indexed equality read, warm cache | 5 ms | 20 ms | 50 ms | operation, index use, result count |
| Bounded graph or spatial read returning at most 100 items, warm cache | 15 ms | 75 ms | 200 ms | operation, visited count, result count |
| Exact vector query over 100,000 vectors of 128 dimensions, returning at most 100 items | 150 ms | 750 ms | 2 s | dimension, candidate count, metric, result count |
| `Sync` write transaction of at most 64 KiB | 10 ms | 50 ms | 150 ms | bytes, mutation count, synchronization duration |
| Mixed request population at sustained target load | 25 ms | 150 ms | 500 ms | operation class and admission result |

The exact-vector target is a support ceiling, not a promise that every supported
dimension and collection size can be combined at the lowest percentile. Capacity
qualification must publish the tested dimension, item count, and hardware; a
deployment may admit only combinations proven to meet these targets.

## Throughput and overload

On the minimum qualified host—8 physical x86-64 cores, 32 GiB RAM, and durable
local SSD storage—the service must sustain for one hour:

- 500 point or indexed reads per second with 16 concurrent clients.
- 100 `Sync` write transactions per second when each transaction is at most
  4 KiB and contains at most 16 mutations.
- A mixed workload of 400 requests per second comprising 80% point or indexed
  reads, 15% `Sync` writes, and 5% bounded graph, spatial, or vector reads.

During the sustained run, monthly-style availability and latency targets above
must hold, resident memory must not grow by more than 5% after the first 15
minutes, and open file descriptors and worker threads must return to their
baseline after clients disconnect.

At or above 64 accepted connections, excess connections must receive a bounded
unavailable response or disconnect within 100 ms. The service must not create an
application request backlog. For 10 minutes at twice the supported arrival rate,
memory must remain within 10% of the pre-overload value, admitted requests must
continue to satisfy the error objective, and recovery must not be required when
load returns to normal.

Measurement sources are request counters, latency histograms, admission counters,
process RSS, worker count, file-descriptor count, and host CPU and storage metrics
captured by the qualification harness.

## Recovery objectives

| Objective | Target | Measurement source and evaluation |
| --- | ---: | --- |
| Recovery point for acknowledged `Sync` commits | 0 lost commits | Commit ledger compared with recovered store after every crash test and restart |
| Process-crash recovery time | At most 2 minutes | Process start until readiness succeeds, for the maximum supported database and a 512 MiB WAL tail |
| Host-restart recovery time | At most 5 minutes | Service start until readiness succeeds after an unclean host restart on qualified storage |
| Recovery validation | 100% of starts | Startup event proves full validation completed before readiness |
| Repeated recovery stability | Identical state after 10 consecutive opens | State digest and validator report in every crash-matrix case |

The service must remain not-ready while recovery or validation is running. A
recovery that removes an invalid WAL suffix must emit its byte offset and reason
without exposing record contents.

## Backup and restore objectives

| Objective | Target | Measurement source and evaluation |
| --- | ---: | --- |
| Backup schedule | One verified backup every 24 hours | Backup manifest and scheduler event stream, rolling 30 days |
| Backup operation success | At least 99.0% | Verified backups divided by scheduled backups, rolling 30 days |
| Backup recovery point | At most 24 hours | Age of newest verified backup, measured every 5 minutes |
| Backup completion | At most 10 minutes | Administrative operation duration for the maximum supported database |
| Restore completion | At most 30 minutes | Restore start until validation succeeds for the maximum supported database |
| Restore drill | One successful isolated restore every 30 days | Drill record containing manifest digest, state digest, duration, and validation report |
| Corrupt backup acceptance | 0 | Negative restore suite and every restore attempt |

A backup is successful only when its manifest, sizes, checksums, format
identifiers, and logical store identity validate. Copy completion alone is not
success.

## Security response objectives

The clock starts when the maintainer receives a credible report or an automated
scan identifies an applicable issue, whichever occurs first.

| Severity | Triage | Mitigation available | Corrected release | Measurement source |
| --- | ---: | ---: | ---: | --- |
| Critical | 4 hours | 24 hours | 72 hours | Security issue timestamps and release record |
| High | 1 business day | 3 calendar days | 7 calendar days | Security issue timestamps and release record |
| Medium | 5 business days | 14 calendar days | 30 calendar days | Security issue timestamps and release record |
| Low | 10 business days | 30 calendar days | 90 calendar days | Security issue timestamps and release record |

Credential exposure is treated as critical. Revocation must take effect within
15 minutes of operator action, and a routine credential rotation must complete
without downtime at least once every 90 days. The evidence source is the security
audit event stream and the rotation exercise record.

## Alert mapping requirements

Operational alerts must be derived from these targets:

- Page when eligible-request availability is below 99.0% or server-attributable
  errors exceed 1.0% for 5 consecutive minutes.
- Page on any validator failure, acknowledged-write mismatch, partial transaction,
  corrupt-backup acceptance, or recovery failure.
- Page when p99 latency for any workload class exceeds twice its objective for
  10 consecutive minutes.
- Warn when the newest verified backup is older than 18 hours; page at 24 hours.
- Warn when recovery exceeds 60 seconds; page at the applicable 2- or 5-minute
  objective.
- Warn at 80% of any documented capacity limit and reject new work at 100%.

The alert implementation and incident exercises must link back to the exact row
in this document that they protect.
