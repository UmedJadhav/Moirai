# Moirai Architecture Guide

This document explains how Moirai is structured internally, why key boundaries exist, and how to make safe changes without breaking storage, durability, or security invariants. It is written for contributors reading the codebase for the first time and reviewers checking cross-crate changes.

---

## 1. Design Principles & System Invariants

Every crate in the workspace is built around six non-negotiable invariants:

1. **Safe Rust everywhere:** `#![forbid(unsafe_code)]` is enforced at the workspace root (`Cargo.toml`), alongside `missing_docs = "warn"` and `clippy::pedantic`.
2. **One authoritative store, explicit key ownership:** All durable state lives in one ordered key-value store (`KeyValueStore`). Each engine owns a disjoint key prefix; no engine may mutate another engine's prefix.
3. **Single-writer, atomic publication:** At most one write transaction is active per store. Mutations are validated in full and synced to the write-ahead log before becoming visible to readers.
4. **Authoritative vs. derived separation:** Persisted records are the sole source of truth. Live performance and spatial indexes live outside the store, are disposable, and must be deterministically rebuildable from authoritative records.
5. **Determinism everywhere:** Keys iterate in canonical lexical order, numeric values forbid `NaN` and infinities (`FiniteF64`), ties break deterministically, and randomized state-machine suites use a fixed seed (`0x4d4f49524149`).
6. **Fail-closed boundaries with hard bounds:** Input frames, record sizes, transaction sizes, database sizes, query result counts, connection counts, and audit ledgers enforce explicit ceilings *before* allocation or publication. Uncertain durable I/O poisons the live handle rather than guessing.

---

## 2. Workspace Crate Dependency Graph

Dependencies flow strictly downward from the process boundary to core types, with no circular dependencies between engines or layers.

```mermaid
flowchart TD
    server[moirai-server]
    backup[moirai-backup]
    network[moirai-network]
    router[moirai-query-router]
    validator[moirai-store-validator]
    perf[moirai-performance-index]
    spatial[moirai-spatial-index]
    ql[moirai-query-language]
    durable[moirai-durable-store]
    unified[moirai-unified-engine]
    rel[moirai-relational-engine]
    graph[moirai-graph-engine]
    vec[moirai-vector-engine]
    audit[moirai-security-audit]
    obs[moirai-observability]
    tensor[moirai-tensor-store]
    core[moirai-core-types]

    server --> backup & durable & network & obs & router & ql & audit & validator & tensor & core
    backup --> durable & audit & validator & tensor
    network --> router & obs & ql & audit & vec & tensor & core
    router --> ql & obs & rel & spatial & unified & vec & tensor & core
    validator --> durable & graph & obs & perf & rel & spatial & unified & vec & tensor & core
    perf --> graph & obs & rel & vec & tensor & core
    spatial --> unified & tensor & core
    durable --> obs & tensor & core
    unified --> vec & tensor & core
    rel --> tensor & core
    graph --> tensor & core
    vec --> tensor & core
    tensor --> core
```

### Layer Breakdown

- **Foundation (`moirai-core-types`, `moirai-tensor-store`):** Value types (`ScalarValue`, `FiniteF64`, `TensorData`, `DenseVector`, `SparseVector`), exact similarity/distance math, and the thread-safe ordered `KeyValueStore` trait plus its in-memory `MemoryStore` implementation with atomic `StoreMutation` batch rollback.
- **Durability (`moirai-durable-store`):** Implements `KeyValueStore` on top of `MemoryStore` with an exclusive directory lease (`store.lock`), single-writer transactions, checksummed WAL frames, synchronized snapshots, WAL reclamation, and deterministic crash recovery.
- **Authoritative Engines (`moirai-relational-engine`, `moirai-graph-engine`, `moirai-vector-engine`, `moirai-unified-engine`):** Encode domain models into `TensorData` records under owned key prefixes, maintain persisted derived pointers atomically within mutation batches, and expose `audit_invariants` routines.
- **Derived Indexes (`moirai-performance-index`, `moirai-spatial-index`):** Build in-memory secondary structures (range B-trees, columnar projections, CSR graph arrays, adaptive dense/sparse embeddings, deterministic HNSW graphs, and 2D point/box indexes) from authoritative scans and validate them against source records.
- **Query Pipeline (`moirai-query-language`, `moirai-query-router`):** Lexes and parses text queries into a spanned AST, builds candidate-set logical plans (`EXPLAIN`), enforces `ExecutionLimits` and cooperative deadlines, and dispatches to the engines and spatial index.
- **Verification & Ops (`moirai-store-validator`, `moirai-observability`, `moirai-security-audit`, `moirai-network`, `moirai-backup`, `moirai-server`):** Cross-engine validation, bounded telemetry/OpenMetrics, hash-chained security audit ledgers, mTLS 1.3 network serving, atomic offline backup/restore (`moirai-admin`), and signal-driven process orchestration (`moirai-server`).

---

## 3. Storage Substrate & Namespace Contract

Every engine interacts with storage through `KeyValueStore`:

- Point reads (`get`), writes (`put`), deletes (`delete`), ordered lexical prefix scans (`scan_prefix`), and atomic all-or-nothing batch application (`apply_batch`).
- Keys are bounded UTF-8 strings (max 1,024 bytes); values are `TensorData` records (max 1,024 fields, 256 KiB serialized).

### Namespace Ownership Map

Storage keys are part of the persistence API. Changing a prefix or encoding changes how existing stores recover. The authoritative contract lives in [docs/production/namespaces.md](docs/production/namespaces.md):

| Key / Prefix | Owning Engine | Role | Persisted Derived State? |
| --- | --- | --- | --- |
| `_meta:table:{table}` | `RelationalEngine` | Schema, next `RowId` allocator, declared equality-index columns | Authoritative |
| `table:{table}:row:{row_id}` | `RelationalEngine` | Row field values (20-digit zero-padded ID) | Authoritative |
| `table:{table}:index:{col}:{hex}` | `RelationalEngine` | Equality index pointers to canonical row keys | Derived (rebuildable) |
| `_meta:graph` | `GraphEngine` | Next `NodeId` and `EdgeId` allocators | Authoritative |
| `graph:node:{node_id}` | `GraphEngine` | Standalone graph node record | Authoritative |
| `graph:edge:{edge_id}` | `GraphEngine` | Standalone graph edge record (`from`/`to` endpoints) | Authoritative |
| `graph:out:{node_id}`, `graph:in:{node_id}` | `GraphEngine` | Sorted unique incident edge pointers | Derived (rebuildable) |
| `_meta:vector:{collection}` | `VectorEngine` | Collection dimension and distance metric | Authoritative |
| `vector:{collection}:item:{hex}` | `VectorEngine` | Embedding and item metadata | Authoritative |
| `unified/meta` | `UnifiedEngine` | Next unified edge ID allocator | Authoritative |
| `unified/entity/{hex}` | `UnifiedEngine` | Canonical entity: properties, optional `_table`, optional `_embedding`, `_out`/`_in` | Authoritative (`_out`/`_in` derived) |
| `unified/edge/{edge_id}` | `UnifiedEngine` | Directed or undirected edge between `EntityKey`s | Authoritative |
| `_...` (any other) | Reserved | Rejected by `moirai-store-validator` during recovery | Disallowed |

**Important separation rule:** The standalone relational, graph, and vector families are independent identity domains. Equal names or IDs across standalone families do *not* create foreign keys. Applications needing unified multi-model entities use `UnifiedEngine`, where properties, embeddings, and edges live under `unified/*`.

---

## 4. Transactions, Durability, and Crash Recovery

`moirai-durable-store` enforces single-writer stable-snapshot isolation and crash-safe persistence on top of local POSIX filesystems (see [docs/production/transactions.md](docs/production/transactions.md) and [docs/production/storage-filesystem.md](docs/production/storage-filesystem.md)).

### Directory Layout

| File | Purpose |
| --- | --- |
| `store.lock` | Persistent advisory lock file holding the exclusive single-process directory lease |
| `store.wal` | Append-only framed, checksummed transaction log |
| `snapshot.bin` | Last published point-in-time full store snapshot |
| `store.state` | Checksummed lifecycle marker published before WAL reclamation; mandates a valid snapshot on open |
| `store.identity` | Persistent logical store identity (installed atomically by `moirai-backup` on first backup) |
| `snapshot.tmp`, `store.state.tmp`, `store.wal.recovery.tmp` | Atomic publication workspaces; cleaned up and directory-synced on startup |
| `snapshot.reclaim.tmp` | Position-zero bridge snapshot protecting recovery across WAL replacement |

### Commit Protocol

When a caller opens a write transaction, the store acquires the exclusive writer slot (a concurrent writer fails immediately) and captures a stable committed snapshot. Reads inside the transaction merge buffered mutations over the captured snapshot in lexical order.

```mermaid
sequenceDiagram
    participant Caller
    participant Tx as WriteTransaction
    participant Val as Pre-Commit Validation
    participant WAL as store.wal
    participant Mem as MemoryStore (Authoritative View)

    Caller->>Tx: put / delete (buffered locally)
    Caller->>Tx: commit()
    Tx->>Val: 1. Check handle health & construct visible state
    Val->>Val: 2. Enforce 512 MiB authoritative state ceiling
    Val->>Val: 3. Encode checksummed WAL frame (<= 8 MiB)
    Val->>Val: 4. Enforce 512 MiB WAL-after-recovery-floor ceiling
    Val->>WAL: 5. Append complete WAL frame
    WAL->>WAL: 6. Apply durability op (Sync => sync_data)
    alt Write or sync fails
        WAL-->>Tx: Poison live DurableStore handle
        Tx-->>Caller: Typed DurableError (close & recover)
    else Durable append succeeds
        WAL->>Mem: 7. Publish batch atomically & release writer slot
        Mem-->>Caller: CommitReceipt (tx_id, mutations, wal_end)
    end
```

### Snapshot Publication & WAL Reclamation

1. **Snapshot:** Captures a stable view and WAL offset, writes and `sync_all`s `snapshot.tmp`, atomically renames over `snapshot.bin`, and `sync_all`s the database directory before advancing the in-memory recovery floor.
2. **WAL Reclamation:** Publishes `store.state` and a position-zero bridge snapshot (`snapshot.reclaim.tmp`) before rewriting `store.wal.recovery.tmp` and atomically renaming it over `store.wal`, ensuring a crash at any byte boundary still recovers a consistent snapshot + WAL suffix.
3. **Startup Recovery:** Acquires `store.lock`, verifies directory ownership/permissions (`0700`, no symlinks), reconciles any bridge snapshot, removes known abandoned `*.tmp` files and syncs the directory, loads `snapshot.bin`, replays complete checksum-valid WAL frames, truncates and syncs any torn/corrupt suffix, and runs `moirai-store-validator` before serving traffic.

---

## 5. Query Execution Pipeline

Text queries follow a bounded, deterministic pipeline from raw UTF-8 bytes to chunked streaming results:

```mermaid
flowchart LR
    Text["UTF-8 Query Text"] --> Lex["Lexer<br/>(BytePos & Span)"]
    Lex --> Parse["Pratt Parser<br/>(Typed AST)"]
    Parse --> Policy["Profile & Quota Gate<br/>(oss vs saas_v1, Role)"]
    Policy --> Plan["QueryRouter Planner<br/>(Stage Order & EXPLAIN)"]
    Plan --> Exec["Engine / Spatial Dispatch<br/>(ExecutionLimits & MonotonicClock)"]
    Exec --> Res["QueryResult<br/>(<= 1,000 items, <= 16 MiB)"]
```

- **`moirai-query-language`:** Handwritten lexer and Pratt expression parser that preserve exact byte spans (`Span`) for diagnostics and provide a deterministic pretty printer for round-trip verification.
- **`moirai-query-router`:**
  - Evaluates `EXPLAIN` statements into an `ExplainPlan` with ordered `PlanStage` entries and estimated cardinalities without mutating or scanning data unnecessarily.
  - Enforces `ExecutionLimits` (`max_results`, `max_elapsed`) against an injectable `MonotonicClock` trait (allowing deterministic deadline tests without sleeping).
  - Routes `FIND NODE ... WHERE ... SIMILAR TO ... CONNECTED TO ...` through `UnifiedEngine`, relational statements through `RelationalEngine`, and `SPATIAL INTERSECTS` through `SpatialIndex` built over authoritative unified entities.
  - Under `service_profile = "saas_v1"` (config v5), spatial statements (including nested `EXPLAIN`) are rejected with `permission_denied` prior to storage access.

---

## 6. Network, Security, and Server Lifecycle

### Wire Protocol (`moirai-network`)

- **Framing:** 4-byte unsigned big-endian body length followed by one UTF-8 JSON envelope. Frame length (max 1 MiB) is checked *before* allocation or JSON decoding.
- **Protocol versions (v1–v4):** Independent of config versions and stored-format versions.
  - `v1`: `health`, `execute` (chunked streaming with monotonic `sequence` ending in `done: true`), `cancel`.
  - `v2`: `liveness`, `readiness`.
  - `v3`: Operator-only `administration` (status, drain, snapshot, validate, backup, authorization policy status/CAS replacement, principal revocation).
  - `v4`: Adds mandatory 32-char hex `operation_id` and `artifact_id` correlation fields to successful backup responses.
- **Client deadline model:** The blocking `Client` enforces one absolute budget covering connect, TLS handshake, request write, and all response chunks. Clients never auto-retry mutating requests because timeouts leave server-side mutation outcome uncertain.

### Security, Authorization, and Audit (`moirai-network`, `moirai-security-audit`)

- **Transport:** Config v1 is loopback plaintext with a shared token (development only). Configs v2–v5 require mutually authenticated TLS 1.3 (`rustls` with `ring`); leaf certificate SHA-256 fingerprints identify principals.
- **Authorization & Quotas (v3+):** Deny-by-default roles (`reader`, `writer`, `operator`) and per-principal limits on concurrency, windowed request rate, results per request, and encoded response bytes. Runtime policy changes use compare-and-swap generations and persist to a `0600` durable policy file with an initialization marker outside database backups.
- **Audit Ledger (v4+):** `DurableAuditSink` writes synchronous hash-chained frames (up to 1 GiB) alongside an independent `.reconciliation` journal (up to 64 MiB). Pre-routing audit failure fails the request closed; post-execution audit failure returns `internal` with an explicit uncertain-outcome notice so callers reconcile rather than blindly retrying.

### Process Lifecycle (`moirai-server`)

Startup validates config (v1–v5), resolves secret references (`env:NAME` or `0600` `file:/abs/path`), and verifies the audit ledger *before* opening storage or binding sockets:

1. Enter `recovering` state on a bounded startup worker (5-minute deadline).
2. Acquire `store.lock`, recover snapshot + WAL with `Sync` durability, and run full `moirai-store-validator`.
3. Bind the optional mTLS OpenMetrics listener (`GET /metrics`, config v5) and the main request listener.
4. Transition to `ready` and launch the background snapshot/WAL lifecycle worker.
5. Handle `SIGHUP` for live TLS certificate/trust/key reload (reloading identity does *not* alter `service_profile`) and `SIGINT`/`SIGTERM` for graceful drain and bounded shutdown.

---

## 7. Backup, Restore, and Store Validation

`moirai-backup` (CLI binary `moirai-admin`) operates on closed stores or via quiescent server administration:

- **Store identity & state digest:** First backup atomically installs `store.identity`. `manifest.json` records format versions for manifest, WAL, snapshot, store state, and identity, plus each payload's byte length, SHA-256 digest, record count, and whole-store logical state digest.
- **Read-only verification (`verify_backup`):** Validates byte metadata and checksums, copies payloads to an isolated private workspace, opens them via normal recovery, runs `moirai-store-validator`, and compares the logical state digest—never mutating the backup directory.
- **No-replace restore (`restore_backup`):** Rejects any existing target path, verifies containment rules (target cannot be inside source), stages under a random sibling directory with explicit `0700`/`0600` modes, recovers and validates the staged copy, and atomically publishes via rename + parent-directory sync.
- **Security state separation:** `authorization-policy.json` and its marker are deliberately excluded from data backups so restoring data never rolls back credential revocations.
- **Audit custody:** `moirai-admin audit-archive-create` and `audit-archive-verify` create and verify immutable combined archives (`ledger.bin`, `reconciliation.bin`, `manifest.json`) from closed audit ledgers.

---

## 8. Contributor Guide

### Recommended Reading Order

If you are new to the codebase, read in this order:

1. [crates/core-types/src/lib.rs](crates/core-types/src/lib.rs) and [crates/tensor-store/src/lib.rs](crates/tensor-store/src/lib.rs) — value types and the `KeyValueStore` contract.
2. [crates/durable-store/src/lib.rs](crates/durable-store/src/lib.rs) — transactions, WAL framing, snapshots, and recovery.
3. [docs/production/namespaces.md](docs/production/namespaces.md) and [crates/unified-engine/src/lib.rs](crates/unified-engine/src/lib.rs) — how multi-model records share one store safely.
4. [crates/query-router/src/lib.rs](crates/query-router/src/lib.rs) — how statements are planned, bounded, and dispatched.
5. [crates/store-validator/src/lib.rs](crates/store-validator/src/lib.rs) — how whole-store invariants are checked.
6. [crates/server/src/lib.rs](crates/server/src/lib.rs) — how all subsystems wire together at process startup and shutdown.

### Rules for Making Safe Changes

- **Touching storage keys or engine records:** Update the owning engine's `audit_invariants`, `moirai-store-validator`, and [docs/production/namespaces.md](docs/production/namespaces.md) together. Add recovery-rejection tests for any new corruption class.
- **Touching wire protocol or server configuration:** Protocol versions and config versions evolve independently. Never edit canonical fixture bytes in place without a reviewed version bump; update decoders, encoders, `SHA256SUMS` fixture manifests, migration tests, and [docs/production/compatibility.md](docs/production/compatibility.md) together.
- **Qualification hooks stay out of release builds:** Fault-injection and crash-test hooks live behind opt-in Cargo features (`durability-qualification`, `process-qualification`). Always run the release-binary clippy check and standalone `moirai-backup` tests separately from `--all-features`.
- **Testing expectations for stateful changes:** Cover normal execution, rejection with atomic rollback (unchanged prior state), restart/recovery equivalence, and derived-index rebuild equivalence. Use independent reference models and deterministic clocks/seeds (`0x4d4f49524149`) rather than wall-clock sleeps.

### Verification Workflow

Run owning-crate tests first while iterating, then run the full gates before opening a change:

```sh
# Fast iteration on one crate
cargo test --locked -p <crate-name>

# Full workspace verification
cargo fmt --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --release -p moirai-server --bin moirai-server -p moirai-backup --bin moirai-admin -- -D warnings
cargo test --locked --workspace --all-targets --all-features
cargo test --locked -p moirai-backup
RUSTDOCFLAGS='-D warnings' cargo doc --locked --workspace --all-features --no-deps
python3 scripts/ci/verify-production-docs.py
python3 -m unittest discover -s scripts/ci/tests -q
```

For parser, wire-frame, WAL, snapshot, or backup-manifest changes, also run the deterministic fuzz smoke suite in [fuzz/README.md](fuzz/README.md):

```sh
bash fuzz/run-smoke.sh
```
