# Supported production envelope

This document is the binding support contract for the first production release.
It deliberately describes a narrow single-node service. A capability is supported
only after its implementation, validation tests, and qualification evidence all
satisfy the production readiness gates.

Values marked **contract enforcement pending** are fixed release requirements,
not current runtime guarantees. The service must not be promoted while any such
item remains pending.

## Deployment and consistency

- One server process owns one database directory on one host.
- One active write transaction is permitted. Concurrent write attempts fail
  immediately; they are not queued.
- Any number of in-process readers may run within the resource limits below.
- A transaction reads from the stable view captured when it begins and observes
  its own buffered writes.
- A successful commit is atomic: all mutations in its WAL frame become visible
  together. Abort, drop before commit, and commit validation failure publish no
  mutations.
- Queries outside a transaction observe committed records. They do not observe
  partially published batches.
- After an uncertain storage failure, the handle is unusable until it is closed
  and reopened through recovery.
- A database directory has exactly one owner. Sharing it between server
  processes, containers, or hosts is unsupported even when the filesystem
  offers advisory locking.

Replication, quorum reads, distributed transactions, automatic failover, and
read replicas are unsupported.

## Qualified platform

| Component | Supported contract |
| --- | --- |
| Operating system | 64-bit Linux with kernel 6.1 or newer |
| Architecture | x86-64 |
| C library | glibc 2.36 or newer |
| Filesystem | Local ext4 in ordered mode, or local XFS |
| Storage | Local durable block storage with working file and directory synchronization |
| Source build | Stable Rust 1.85.0 or newer within the 1.x series |

macOS, Windows, 32-bit targets, non-x86 architectures, network filesystems,
userspace filesystems, object-store mounts, and ephemeral container filesystems
are unsupported until separately qualified. A successful build on an
unqualified platform is not a support commitment.

## Durability acknowledgements

The store exposes three durability settings. Production deployments must use
`Sync`.

| Setting | Acknowledgement point | Crash guarantee | Production status |
| --- | --- | --- | --- |
| `Memory` | The complete WAL frame has been written through the process file handle and the batch has been published in memory. | The commit may be lost after a process, kernel, or power failure. | Unsupported for production data. |
| `Flush` | The file handle has been flushed and the batch has been published in memory. | Stable-media persistence is not promised; the commit may be lost after a kernel or power failure. | Unsupported for production data. |
| `Sync` | `sync_data` for the complete WAL frame succeeds before the batch is published in memory. | An acknowledged commit must survive process and host restart on qualified storage. | Required. Host-power-loss evidence is still a release gate. |

WAL transactions are checksum-protected atomic batches. Recovery accepts complete
valid frames and removes an incomplete or corrupt suffix. Snapshot publication
writes and synchronizes a temporary file, renames it, then synchronizes the
database directory. A snapshot does not weaken the acknowledgement guarantee of
an earlier `Sync` commit.

The current codec bounds each WAL frame body at 64 MiB and recovery input after
the snapshot at 1 GiB. The stricter supported limits below leave operational
headroom inside those codec guards.

## Resource limits

Binary units are powers of two. Counts include live and logically deleted data
until reclamation completes.

| Resource | Supported maximum | Current enforcement |
| --- | ---: | --- |
| UTF-8 storage key or entity key | 1,024 bytes | Enforced at the shared storage boundary and during durable recovery |
| Serialized authoritative record | 256 KiB | Enforced before publication and during durable recovery |
| Fields in one record | 1,024 | Enforced by record construction, the shared storage boundary, and durable recovery |
| Serialized write transaction | 8 MiB | Enforced before WAL append; the decoder retains a 64 MiB compatibility ceiling |
| Network request or response frame | 1 MiB | Enforced by the default server and client frame bound |
| Request identifier | 128 bytes | Enforced |
| Query results | 1,000 items | Enforced by default router, server, and client bounds |
| Items in one response chunk | 64 | Enforced by the default server configuration |
| Complete response stream | 16 MiB encoded and 1,000 items | Enforced globally before the first result frame is sent and while clients receive frames; configurations `3`, `4`, and `5` also enforce a per-principal encoded-byte allowance |
| Query execution time | 30 seconds | Enforced by one monotonic router deadline with cooperative checks during storage materialization, traversal, filtering, ranking, planning, and immediately before writes publish |
| Socket read or write inactivity | 5 seconds | Enforced by the default server configuration |
| Accepted connections | 64 | Enforced by the default server configuration |
| Monitoring request headers | 2 KiB to 64 KiB | Configuration `5` enforces the configured bound and reserves enough space for standard scraper headers |
| Complete monitoring response | 16 MiB | Configuration `5` prepares one bounded response; snapshot overflow returns a complete error |
| Monitoring connections | 64 | Configuration `5` uses an independent no-queue connection cap |
| Monitoring request or response deadline | 30 seconds | Configuration `5` enforces independent absolute deadlines |
| OpenMetrics retained series | 4,096 | Configuration `5` rejects an entire observation before exceeding the configured cap |
| Application request queue | 0 waiting requests | The server has no application queue; connections above the limit are rejected |
| TLS certificate chain or client trust-root file | 1 MiB each | Enforced before parsing at startup and reload |
| TLS private-key secret | 64 KiB | Enforced by every secret-provider result |
| Serialized authoritative database state | 512 MiB | Enforced before WAL append and snapshot publication, and during snapshot and WAL recovery |
| WAL bytes after the recovery floor | 512 MiB | Enforced before append and during open and reconciliation relative to the installed recovery floor |
| Vector collections | 64 per database | Enforced before collection creation and by invariant validation |
| Vector dimension | 4,096 | Enforced for collection declarations, stored embeddings, query vectors, and decoded records |
| Stored embeddings | 250,000 per database | Enforced before first insertion and by invariant validation |
| Graph entities | 250,000 per database | Enforced before creation and by invariant validation |
| Graph edges | 1,000,000 per database | Enforced before connection and by invariant validation |
| Graph traversal depth | 32 edges | Enforced for bounded breadth-first traversal and shortest-path exploration |
| Spatial geometries | 250,000 points and boxes combined per query index | Enforced while staging a complete rebuild before index publication |

Limit violations must fail with a stable resource-exhaustion or validation error;
they must not truncate records, results, transactions, or identifiers silently.
Capacity qualification may reduce a limit. Increasing one requires new
performance, recovery, and endurance evidence.

Database-wide embedding, graph-entity, and graph-edge counts include both
dedicated engine records and authoritative unified records. Replacing an
existing embedding does not consume another slot. Limit checks occur before
publication and return typed resource or validation errors without truncation.
Invariant validation reports persisted states above these limits, while decoded
collection and entity records are revalidated before use. Spatial rebuilds stage
all geometries separately, so a failed capacity or coordinate check preserves
the previous generation intact.

## Spatial semantics

- A spatial value is either a point with two finite 64-bit coordinates or an
  inclusive axis-aligned bounding box with finite minimum-x, minimum-y,
  maximum-x, and maximum-y coordinates in a Cartesian plane.
- Point and box coordinate names are six distinct, non-empty authoritative
  unified-entity properties selected by the query. An entity may provide one
  complete point or one complete box, never both.
- A box minimum cannot exceed its corresponding maximum. Degenerate boxes are
  valid and boundary contact counts as intersection.
- Units and axis meaning are application-defined but must be consistent within a
  database.
- Rectangle bounds are axis-aligned and inclusive on all four boundaries.
- Radius and nearest-neighbor distance use Euclidean distance. Box distance is
  zero on or inside the box and otherwise uses the nearest boundary point. A
  radius is finite and non-negative.
- Rectangle and service-query results use canonical entity-key order. Distance
  results use ascending distance, then canonical entity key.
- An entity with no configured geometry properties is not indexed. A partial,
  non-numeric, inverted, non-finite, or ambiguous geometry makes an index
  rebuild fail atomically.
- `SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS
  [a, b, c, d] LIMIT n` rebuilds from authoritative entities with cooperative
  deadline checks, retains at most the configured result limit, materializes
  entities from the same owned source snapshot used by the derived index, and
  is exposed through the normal authenticated execution and streaming boundary.
- A reusable rebuild stages all geometry privately and rescans its source before
  publication. A concurrent source change returns a typed error and preserves
  the preceding generation. Interrupted and malformed persisted-box rebuilds
  likewise fail before an index becomes visible.

The service currently rebuilds this derived index for each spatial statement.
That favors authoritative correctness and bounded stale-state risk over reuse,
but its latency and concurrency cost are not yet qualified at the maximum
geometry limit. Spatial behavior remains outside production guarantees until
R6.3 full-limit capacity, supported-platform, deployment, and promotion evidence
is complete. Repository schedules at 2,048 mixed geometries prove bounded
cancellation but do not establish the 250,000-geometry operating envelope.

Geographic coordinates, coordinate reference systems, spherical distance,
altitude, polygons, lines, arbitrary geometry intersection, and antimeridian
handling are unsupported.

## Identity and tenant boundary

The supported deployment contains one tenant and one database. Tenant data is
not co-located, and there is no tenant identifier in storage or protocol keys.

Production network access requires all of the following before promotion:

- TLS 1.3 for every non-loopback connection.
- A distinct revocable credential for each client identity; no built-in or
  development credential is accepted.
- Authorization at the request boundary with `reader`, `writer`, and `operator`
  roles. `reader` executes read-only queries, `writer` also executes mutations,
  and `operator` additionally performs lifecycle and recovery operations.
- Authentication and authorization failures are recorded without credentials or
  record contents.

Configuration version `1` uses a shared transport token and remains
development-only, loopback-only, and unsuitable as a production security
boundary. Configuration version `2` provides TLS 1.3, mandatory
client-certificate authentication, a typed certificate principal, and atomic
server-identity and trust-root reload for new handshakes, but it deliberately
has no operation policy.

Configuration version `3` introduces controlled authorization and quotas. It
maps each canonical client-certificate fingerprint to exactly
one `reader`, `writer`, or `operator` role and explicit per-principal query
concurrency, query-rate, result, and response-byte limits.
Unknown principals and disallowed operations fail before routing. Query
concurrency and fixed-window query-rate exhaustion reject immediately without
an application queue and without consuming another principal's allowance.
Authenticated and authorized probes and same-principal cancellation bypass
query counters while remaining bounded by the global connection cap and socket
deadlines. Result count and complete encoded response size are checked before
any query result chunk is sent. Cancellation is accepted only from the principal that owns the
active request identifier.

The controlled boundary emits bounded structured audit events with typed
actors, actions, targets, outcomes, explicit timestamps, and SHA-256 request
correlations. It contains no query text, credentials, raw caller request
identifiers, record contents, or filesystem paths. Admission fails closed when
an authenticated principal's required pre-routing event cannot be accepted.
Post-TLS authentication and protocol validation failures use fixed actions and
the fixed service target; failures that occur before certificate identity is
known cannot be attributed to a client actor. Runtime identity reload,
drain, and shutdown and local administrative backup and restore also emit
events. Configuration `4` retains those controls and requires a synchronous,
hash-chained ledger outside the database directory. The ledger has exclusive
process ownership, a hard configured byte ceiling, restart verification,
torn-tail recovery, and fail-closed event synchronization. Configuration `5`
additionally requires a distinct mutual-TLS OpenMetrics listener, at least one
operator, operator-only admission before HTTP parsing, complete-snapshot
responses, and independent byte, connection, and absolute-deadline bounds.

Configuration `5` is required for a controlled non-loopback deployment, but it
does not make the service promotion-ready. Protocol `3` operators can inspect
and atomically replace the bounded runtime policy or revoke one principal with
generation checking and final-operator protection. Successful mutations are
durably published before becoming live, affect later requests on established
sessions, and survive restart. Ledger archival and custody, terminal-event
reconciliation after side effects or output failure, native-fault policy
publication qualification, and external fairness, overload, platform, and
long-duration evidence remain open.

Multi-tenancy, row-level policy, delegated authorization, anonymous access, and
public internet exposure are unsupported.

## Compatibility summary

Backup manifest, WAL, snapshot, store-state, store-identity, network-protocol,
and server-configuration versions are separate public contracts. The stored
formats use their declared `1` identifiers; server configuration `1` is a
strict local-only schema, configuration `2` supplies authenticated transport,
configuration `3` adds controlled authorization and quotas, configuration `4`
adds the durable audit ledger contract, and configuration `5` adds the
authenticated monitoring boundary; network
protocols `1` through `4` form the current compatibility window. Exact acceptance,
upgrade, and rejection rules are defined in
[compatibility.md](compatibility.md).

Stored-data upgrades are forward-only. Live downgrade and mixed-version rolling
operation are unsupported. A backup manifest records its own format and every
stored format needed to interpret its recovery set. Release evidence separately
records the protocol and server-configuration formats used by the qualified
artifact.

## Explicit exclusions

The following are outside this support envelope:

- More than one server for the same database.
- Automatic replication, sharding, failover, or leader election.
- Online downgrade or direct editing of WAL and snapshot files.
- Unlimited records, vectors, graph topology, connections, results, or runtime.
- Approximate search without a published recall threshold for the qualified
  dataset class.
- Encryption at rest supplied by the database; use qualified encrypted block
  storage when required.
- Secure deletion, unless the reviewed candidate envelope names a host mechanism
  and retains direct qualification evidence for it.
- Storage on a filesystem or platform not listed above.
- Any security boundary based solely on the development shared token.
