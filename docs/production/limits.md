# Enforced limits and rejection behavior

This guide collects the release-contract ceilings enforced by the current
artifact. Deployment configuration may lower configurable values but must not
raise them. Capacity evidence may require lowering a contract value.

## Storage and engine limits

| Resource | Maximum |
| --- | ---: |
| UTF-8 key or entity key | 1,024 bytes |
| Serialized authoritative record | 256 KiB |
| Fields in one record | 1,024 |
| Serialized write transaction | 8 MiB |
| Serialized authoritative database state | 512 MiB |
| WAL bytes after recovery floor | 512 MiB |
| Vector collections | 64 |
| Vector dimension | 4,096 |
| Stored embeddings | 250,000 |
| Graph entities | 250,000 |
| Graph edges | 1,000,000 |
| Graph traversal depth | 32 |
| Spatial geometries | 250,000 points and boxes combined per rebuilt index |

Database-wide embedding and graph counts include dedicated-engine and unified
records. Replacement does not consume an additional slot. Recovered state is
revalidated so serialized input cannot bypass constructor checks.

## Service and protocol limits

| Resource | Maximum |
| --- | ---: |
| Request or response frame | 1 MiB |
| Request identifier | 128 bytes |
| Query results | 1,000 items |
| Items per response chunk | 64 |
| Complete response stream | 16 MiB encoded and 1,000 items |
| Query execution | 30 seconds |
| Socket read inactivity | 5 seconds |
| Socket write inactivity | 5 seconds |
| Accepted connections | 64 |
| Waiting application requests | 0 |
| Authorization principals | 1,024 |
| Concurrent queries per principal | 64 |
| Queries per principal window | 1,000,000 |
| Principal request window | 1 hour |
| Per-principal response | 16 MiB |
| Backup artifact basename | 64 bytes |

The minimum frame configuration is 512 bytes. A controlled principal's result
and byte quotas can only be lower than the global result and stream ceilings.
Probe and same-principal cancellation traffic bypass query counters but remains
bounded by connection and socket limits.

## Security and control limits

| Resource | Maximum |
| --- | ---: |
| Configuration document | 1 MiB |
| Certificate chain or trust-root file | 1 MiB |
| Private-key secret | 64 KiB |
| Environment or secret reference | 4 KiB |
| Audit event | 4 KiB |
| Audit ledger | 1 GiB |
| Retained in-memory audit entries | 1,000,000 |
| Measurements in one observation | 8 |
| Server telemetry queue | 1,024 observations |

## Rejection contract

Limit enforcement occurs before allocation, mutation, publication, or result
streaming wherever the complete size is knowable. Rejection is typed and does
not silently truncate data. Transaction, state, and recovered-data violations
leave the prior committed state unchanged. Spatial rebuilds stage a complete
generation and retain the prior generation on rejection.

A WAL ceiling response instructs the operator to run lifecycle maintenance.
Connection and request overload reject immediately; there is no application
wait queue. Audit-ledger capacity is fail-closed and requires the documented
closed-ledger archive procedure before admission resumes.

The binding topology and semantics are in
[supported-envelope.md](supported-envelope.md). Every maximum still requires
reference-environment qualification before it becomes a release claim.
