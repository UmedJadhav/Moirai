# Moirai

A single-node, from-scratch Rust data system that stores structured records, property graphs, and dense/sparse vectors over one transactional key-value substrate.

[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](Cargo.toml)
[![Edition 2024](https://img.shields.io/badge/edition-2024-blue.svg)](Cargo.toml)
[![Unsafe Code Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey.svg)](Cargo.toml)

---

## Why Moirai Exists

Modern applications routinely need to answer a single question across three data models at once: *filter records by structured attributes, follow explicit graph relationships, and rank candidates by vector similarity*.

The conventional solution stitches together three separate databases—a relational store, a graph database, and a vector index—using out-of-band ETL pipelines or dual writes. That architecture introduces predictable failure modes:

- **Cross-store drift:** an entity's attributes, edges, and embeddings can update at different times or fail halfway through, leaving stale pointers and silently wrong answers.
- **Duplicated operational surface:** three write-ahead logs, three backup formats, three security boundaries, and three recovery procedures that do not share a point-in-time snapshot.
- **Hidden resource bounds:** unbounded queries, opaque memory growth, and silent truncation under load make tail latency and failure modes hard to reason about.

Moirai addresses this problem from first principles by building all engines over **one authoritative, single-writer, checksummed key-value store** with explicit namespace ownership, atomic multi-record batches, rebuildable derived indexes, and hard-bounded network, memory, and storage ceilings.

## Key Properties

- **One authoritative substrate, zero duplicated entity records:** `UnifiedEngine` stores an entity's structured properties, graph adjacency, and embedding under a single canonical key, while standalone relational, graph, and vector engines share the same store in strictly isolated key namespaces.
- **Single-writer transactional durability:** stable-snapshot transactions with read-your-writes visibility, framed checksummed write-ahead logging (`store.wal`), atomic snapshots (`snapshot.bin`), and deterministic crash recovery that truncates corrupt or torn tails.
- **Rebuildable derived state:** range/columnar relational indexes, compressed sparse-row (CSR) graph indexes, deterministic HNSW approximate vector indexes, and 2D spatial indexes are disposable structures rebuilt and validated against authoritative records.
- **Memory-safe and deterministic by construction:** `#![forbid(unsafe_code)]` across the entire 17-crate workspace, ordered lexical scans, finite-number validation (no `NaN` or infinities), and deterministic tie-breaking.
- **Fail-closed security and bounded operations:** versioned binary-length/JSON wire protocol (v1–v4), mutual TLS 1.3 with certificate-fingerprint RBAC, per-principal concurrency/rate/result/byte quotas, hash-chained durable security audit ledgers, and explicit storage/query/connection limits.
- **Whole-store invariant verification:** `moirai-store-validator` audits every namespace, allocator, foreign endpoint, and derived index on startup, after recovery, and during backup verification.

## High-Level Architecture

```mermaid
flowchart TB
    Client["Clients / Operators<br/>(mTLS 1.3 or loopback v1)"]
    Metrics["Monitoring Scraper<br/>(mTLS GET /metrics)"]

    subgraph Process["moirai-server (Validated Single-Node Process)"]
        Net["moirai-network<br/>Length-Framed JSON Protocol v1-v4<br/>mTLS 1.3, RBAC, Quotas, Streaming"]
        Audit["moirai-security-audit<br/>Hash-Chained Durable Ledger<br/>& Reconciliation Journal"]
        Obs["moirai-observability<br/>Bounded Metrics, Spans, OpenMetrics"]

        QL["moirai-query-language<br/>Span-Aware Lexer & Pratt Parser"]
        QR["moirai-query-router<br/>Planner, EXPLAIN, Deadlines & Limits"]

        subgraph Engines["Authoritative Data Engines"]
            Rel["moirai-relational-engine<br/>Schemas, Rows, Equality Indexes"]
            Graph["moirai-graph-engine<br/>Nodes, Edges, BFS, Shortest Paths"]
            Vec["moirai-vector-engine<br/>Exact Dense & Sparse Top-K"]
            Uni["moirai-unified-engine<br/>Canonical Multi-Model Entities"]
        end

        subgraph Derived["Disposable / Rebuildable Derived Indexes"]
            Perf["moirai-performance-index<br/>Range, Columnar, CSR, HNSW"]
            Spat["moirai-spatial-index<br/>2D Points & Inclusive Boxes"]
        end

        Val["moirai-store-validator<br/>Whole-Store & Namespace Audits"]
        Dur["moirai-durable-store<br/>Single-Writer TX, Checksummed WAL, Snapshots"]
        Mem["moirai-tensor-store<br/>Ordered In-Memory KeyValueStore"]
        Core["moirai-core-types<br/>Finite Scalars, Tensors, Vector Math"]
    end

    Admin["moirai-admin (moirai-backup)<br/>Offline Backup, Verify, Restore & Audit Custody"]

    Client --> Net
    Metrics --> Obs
    Net --> Audit
    Net --> QL --> QR
    QR --> Rel & Graph & Vec & Uni & Spat
    Rel & Graph & Vec & Uni --> Dur
    Perf -.-> Rel & Graph & Vec
    Spat -.-> Uni
    Val -.-> Rel & Graph & Vec & Uni & Perf & Spat
    Dur --> Mem --> Core
    Admin --> Dur & Val & Audit
```

For internals, commit ordering, namespace contracts, crate dependencies, and contributor workflows, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Interactive Console Preview

The repository includes a zero-install local browser console ([console/demo.html](console/demo.html)) that demonstrates how structured filters, explicit graph traversals, and exact vector similarity work together on a single connected dataset.

### Combined Structured + Graph + Vector Walkthrough

Step 4 of the guided walkthrough executes a unified query (`FIND NODE note WHERE category = 'Research' SIMILAR TO 'note:001' CONNECTED TO 'note:001' LIMIT 5`) to narrow results using facts, relationships, and cosine similarity in one statement:

![Moirai console unified multi-model walkthrough](docs/assets/console-unified-walkthrough.png)

### Exact Vector Similarity Search

The query workspace supports switching between relational, graph, and exact vector starters with table and JSON result views, saved queries, and JSON export:

![Moirai console exact vector similarity search](docs/assets/console-vector-query.png)

### Collections Overview

Inspect the three data perspectives—structured records (`notes`), graph links (`connections`), and sample embeddings (`embeddings`)—from one workspace:

![Moirai console collections view](docs/assets/console-collections.png)

> Note: The browser console evaluates fictional data locally in JavaScript for UX exploration. It does not connect to a live `moirai-server` instance or represent durability or production qualification evidence.

## Quick Start

### Prerequisites

- **Rust 1.85.0+** (Edition 2024) with Cargo
- **Python 3.10+** (optional, for documentation and harness checks)

### 1. Build and run the test suite

```sh
cargo build --locked --workspace
cargo test --locked --workspace
```

### 2. Validate a configuration and start a local server

Configuration `1` provides a loopback-only plaintext mode with a shared token for local development (production deployments use configuration `5` with mTLS 1.3, RBAC, durable audit logging, and an authenticated OpenMetrics listener):

```sh
# Set the local development auth token
export MOIRAI_TEST_AUTH_SECRET="local-dev-token-change-me"

# Validate configuration and secret resolution without creating storage files
cargo run --locked -p moirai-server --bin moirai-server -- \
  check-config crates/server/tests/fixtures/valid-config-v1.json

# Start the server (Ctrl+C or SIGTERM triggers graceful drain and shutdown)
cargo run --locked -p moirai-server --bin moirai-server -- \
  crates/server/tests/fixtures/valid-config-v1.json
```

### 3. Run offline backup, verification, and restore

With the server stopped, use `moirai-admin` to create and verify an immutable, checksum-manifested backup:

```sh
# Create a verified backup from a closed database directory
cargo run --locked -p moirai-backup --bin moirai-admin -- \
  backup /path/to/store /path/to/backup-001

# Verify manifest, checksums, isolated recovery, and logical state digest
cargo run --locked -p moirai-backup --bin moirai-admin -- \
  verify /path/to/backup-001

# Restore to a new, non-existent directory checking expected store identity
cargo run --locked -p moirai-backup --bin moirai-admin -- \
  restore /path/to/backup-001 /path/to/restored-store <EXPECTED_STORE_IDENTITY>
```

### 4. Try the zero-install browser walkthrough

Open [console/demo.html](console/demo.html) in a modern browser and choose **Start walkthrough** to explore a self-contained research notebook demo (filtering facts, traversing graph links, comparing embeddings, and combining all three). See [console/README.md](console/README.md) for local serving and browser tests.

## Query Language Overview

Moirai includes a span-aware handwritten lexer, Pratt expression parser, deterministic pretty-printer, and bounded query router supporting relational, graph, vector, unified multi-model, and spatial statements.

### Combined structured + graph + vector query

```text
FIND NODE person
  WHERE role = 'engineer'
  SIMILAR TO 'user:alice'
  CONNECTED TO 'user:bob'
  LIMIT 5
```

Prefix any statement with `EXPLAIN` to inspect candidate-set stage ordering and estimated cardinalities without executing data operations:

```text
EXPLAIN FIND NODE person
  WHERE role = 'engineer'
  SIMILAR TO 'user:alice'
  CONNECTED TO 'user:bob'
  LIMIT 5
```

### Bounded 2D spatial intersection

```text
SPATIAL INTERSECTS
  USING x, y, min_x, min_y, max_x, max_y
  BOUNDS [0, 0, 10, 10]
  LIMIT 100
```

## Workspace Layout

Moirai is organized into 17 focused crates with unidirectional dependencies:

| Layer | Crate | Responsibility |
| --- | --- | --- |
| **Core & Storage** | [`moirai-core-types`](crates/core-types) | Finite scalars, ordered tensor records, dense/sparse vectors, exact vector math |
| | [`moirai-tensor-store`](crates/tensor-store) | Cloneable, ordered in-memory `KeyValueStore` with atomic mutation batches |
| | [`moirai-durable-store`](crates/durable-store) | Single-writer transactions, framed checksummed WAL, snapshots, crash recovery |
| **Data Engines** | [`moirai-relational-engine`](crates/relational-engine) | Schema-validated tables, predicates, updates, deletes, persisted equality indexes |
| | [`moirai-graph-engine`](crates/graph-engine) | Labeled property nodes/edges, deterministic BFS, shortest paths, adjacency checks |
| | [`moirai-vector-engine`](crates/vector-engine) | Exact dense/sparse vector collections (cosine, dot product, Euclidean top-k) |
| | [`moirai-unified-engine`](crates/unified-engine) | Canonical entities combining properties, embeddings, and graph edges |
| **Derived Indexes** | [`moirai-performance-index`](crates/performance-index) | Rebuildable range, columnar, CSR graph, adaptive embedding, and HNSW indexes |
| | [`moirai-spatial-index`](crates/spatial-index) | Rebuildable 2D point and inclusive bounding-box index (intersects, radius, kNN) |
| **Query Layer** | [`moirai-query-language`](crates/query-language) | Span-aware lexer, Pratt parser, AST, and deterministic pretty printer |
| | [`moirai-query-router`](crates/query-router) | Statement dispatch, logical candidate-set planner, `EXPLAIN`, execution budgets |
| **Service & Ops** | [`moirai-network`](crates/network) | Length-framed JSON protocol v1–v4, mTLS 1.3, RBAC, per-principal quotas, streaming |
| | [`moirai-server`](crates/server) | Process lifecycle, config v1–v5 loader, SIGHUP TLS reload, probes, operator CLI |
| | [`moirai-backup`](crates/backup) | Atomic manifest-verified backup, isolated verification, no-replace restore (`moirai-admin`) |
| | [`moirai-store-validator`](crates/store-validator) | Cross-engine invariant audits, namespace ownership checks, recovery gates |
| | [`moirai-security-audit`](crates/security-audit) | Synchronous hash-chained audit ledger, reconciliation journal, custody archives |
| | [`moirai-observability`](crates/observability) | Bounded metrics, structured JSON-lines events, spans, and OpenMetrics exposition |

Outside the main Cargo workspace, [`fuzz/`](fuzz/README.md) provides 9 libFuzzer targets covering WAL, snapshots, store state, backup manifests, query parsing, wire frames, and engine record validation.

## Guarantees, Limits, and Non-Goals

Moirai intentionally defines a narrow, verifiable single-node contract rather than unbounded best-effort behavior.

### Supported Guarantees & Enforced Ceilings

- **Consistency:** Single-node, single-writer stable-snapshot isolation. Concurrent write transactions fail immediately rather than queuing; readers observe complete committed batches.
- **Durability:** With `Sync` durability (required for production), `sync_data` completes on the checksummed WAL frame before in-memory publication. Uncertain I/O failures poison the live handle until recovery.
- **Hard Ceilings:** 1,024-byte keys, 256 KiB records, 8 MiB write transactions, 512 MiB authoritative state, 512 MiB WAL-after-recovery-floor, 1 MiB network frames, 1,000 results / 16 MiB streams, 30s query timeout, 5s socket read/write inactivity deadlines, 64 concurrent connections (see [docs/production/limits.md](docs/production/limits.md)).

### Explicit Non-Goals

- **Not a distributed database:** Replication, consensus, distributed transactions, automatic failover, and shared-directory multi-process access are out of scope.
- **Not a browser-exposed client backend:** Client certificate private keys stay outside browsers; production access requires mTLS 1.3 or a reviewed authenticated backend boundary.
- **Not production-qualified out of the box:** Passing repository tests is necessary but not sufficient for production release. Environment qualification (Linux x86-64 ext4/XFS power-loss, native storage fault, capacity, and endurance evidence) is tracked in [docs/production/completion-checklist.md](docs/production/completion-checklist.md).

## Verification, Benchmarks, and Fuzzing

Run the standard repository gates:

```sh
cargo fmt --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --release -p moirai-server --bin moirai-server -p moirai-backup --bin moirai-admin -- -D warnings
cargo test --locked --workspace --all-targets --all-features
cargo test --locked -p moirai-backup
RUSTDOCFLAGS='-D warnings' cargo doc --locked --workspace --all-features --no-deps
python3 scripts/ci/verify-production-docs.py
```

Keep the release-binary clippy check and standalone `moirai-backup` test invocation separate from `--all-features`. Workspace-wide `--all-features` activates opt-in qualification hooks via Cargo feature unification; the separate commands verify that production release binaries build cleanly without qualification hooks.

- **Benchmarks:** `cargo bench --workspace`
- **Fuzzing:** `bash fuzz/run-smoke.sh` (requires pinned nightly + `cargo-fuzz`; see [fuzz/README.md](fuzz/README.md))
- **Deterministic state-machine tests:** Generated workloads use fixed seed `0x4d4f49524149` for reproducible replay.

## Documentation

- **[ARCHITECTURE.md](ARCHITECTURE.md):** Deep-dive into internals, crate boundaries, commit protocol, recovery, query execution, security architecture, and contributor guidance.
- **[docs/production/README.md](docs/production/README.md):** Production contracts, runbooks, threat model, limits, and qualification requirements:
  - [Supported Envelope](docs/production/supported-envelope.md) & [Enforced Limits](docs/production/limits.md)
  - [Transactions & Consistency](docs/production/transactions.md) & [Storage & Filesystem Contract](docs/production/storage-filesystem.md)
  - [Storage Namespace Ownership](docs/production/namespaces.md)
  - [Network Protocol](docs/production/protocol.md) & [Security Contract](docs/production/security.md)
  - [Server Operations](docs/production/server-operations.md) & [Backup and Restore](docs/production/backup-restore.md)
  - [Production Completion Checklist](docs/production/completion-checklist.md)

## License

Licensed under the MIT License. See [Cargo.toml](Cargo.toml).
