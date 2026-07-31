# Storage namespace ownership

This document defines who may interpret and mutate each logical key family in a
shared `KeyValueStore`. It is both an operator contract and a developer review
checklist. Storage keys are persistence API: changing a prefix, encoding, owner,
or relationship rule changes how existing data is interpreted.

## Governing rules

1. Exactly one engine owns the encoding and mutation rules for each reserved
   key family. Other components may scan it for validation or rebuild input, but
   must not write it directly.
2. Identity is scoped to the owning family unless this document explicitly says
   otherwise. Equal text, equal integers, labels, table names, collection names,
   and property values do not create relationships between families.
   `AuthoritativeNamespace::relationship` is the executable declaration for the
   four engine identity domains.
3. The standalone relational, graph, and vector engines are independent data
   models. A relational row ID is not a graph node ID; a vector item key is not
   either of them; none is a unified entity key.
4. The unified engine is a separate canonical-entity model. Its structured
   properties, optional table annotation, optional embedding, and edges are
   fields and records within `unified/*`; they are not references to standalone
   tables, vector collections, nodes, or edges.
5. Store-resident derived records must be mutated atomically with their source
   records or rebuilt by their owner. Live derived indexes outside the key-value
   store are disposable and must be rebuilt and validated against an explicit
   source generation after recovery.
6. Engine APIs, not hand-built keys or tensor fields, are the supported write
   path. Direct writes can bypass validation, allocator advancement, endpoint
   checks, and atomic maintenance of derived state.
7. Validation requiring several scans needs a quiescent store or a stable
   snapshot. `KeyValueStore` guarantees ordered prefix scans, not a multi-scan
   snapshot.

## Complete logical key map

`{name}` components accepted by the relational and vector engines contain only
ASCII letters, digits, and underscore. Decimal identifiers use 20 digits with
leading zeroes. Hex components are lowercase encodings produced by the named
owner and are not caller-defined path segments.

| Key or prefix | Code identifier / constructor | Owner and authority | Identity scope and allowed relationships | Derived and recovery treatment |
|---|---|---|---|---|
| `_meta:table:{table}` | `relational-engine::METADATA_PREFIX`, `metadata_key` | `RelationalEngine`; authoritative schema, next row ID, and declared equality-index columns for one table | `{table}` scopes the schema and allocator. It does not name a unified table or any object in another family. | Must survive recovery. The allocator must be nonzero and greater than every row ID. Index declarations determine which stored equality-index families are required. |
| `table:{table}:row:{row_id}` | `table_prefix`, `row_prefix`, `row_key` | `RelationalEngine`; authoritative row values | `RowId` is table-local. A row may only be interpreted using the schema at `_meta:table:{table}`. No graph, vector, or unified reference is implied by matching values. | Source of truth for equality, range, and columnar indexes. Preserve on recovery; use it to rebuild derived relational indexes. |
| `table:{table}:index:{column}:{value_hex}` | `index_prefix`, `index_key` | `RelationalEngine`; persisted equality-index pointers maintained with rows | Exists only for a column declared in the owning table metadata. Pointers may name only canonical row keys in the same table whose indexed value matches `{value_hex}`. | Derived from authoritative rows and rebuildable with `RelationalEngine::rebuild_index`. Validation compares entries and rows in both directions. |
| `_meta:graph` | `graph-engine::METADATA_KEY` | `GraphEngine`; authoritative next node and edge IDs | Allocators apply only to the standalone graph family. They have no relationship to unified edge IDs or relational row IDs. | Must survive recovery. Each counter must be nonzero and greater than every corresponding stored ID. |
| `graph:node:{node_id}` | `graph-engine::NODE_PREFIX`, `node_key` | `GraphEngine`; authoritative standalone node record | `NodeId` belongs only to this graph. Standalone edges may reference it; no other engine namespace may. | Preserve on recovery. Nodes are the endpoint source of truth for graph-edge validation and CSR rebuilds. |
| `graph:edge:{edge_id}` | `graph-engine::EDGE_PREFIX`, `edge_key` | `GraphEngine`; authoritative standalone edge record | `EdgeId` belongs only to this graph. `from` and `to` may name only existing `graph:node:*` IDs. Parallel edges and self-loops are allowed. | Preserve on recovery. Edges are the source of truth for adjacency records and CSR indexes. |
| `graph:out:{node_id}` | `outgoing_key` | `GraphEngine`; persisted outgoing adjacency | May contain only canonical `graph:edge:*` pointers incident in the permitted direction on the matching standalone node. | Derived from `graph:edge:*`; required for every node, sorted and unique, and checked exactly against edges. Rebuild rather than treating it as independent authority. |
| `graph:in:{node_id}` | `incoming_key` | `GraphEngine`; persisted incoming adjacency | May contain only canonical `graph:edge:*` pointers incident in the permitted direction on the matching standalone node. | Derived from `graph:edge:*`; required for every node, sorted and unique, and checked exactly against edges. Rebuild rather than treating it as independent authority. |
| `_meta:vector:{collection}` | `vector-engine::COLLECTION_PREFIX`, `collection_key` | `VectorEngine`; authoritative collection name, dimension, and distance metric | `{collection}` scopes vector item keys. It is not a relational table or unified grouping. | Must survive recovery. Dimension must be greater than zero and the embedded name must match the storage key. |
| `vector:{collection}:item:{key_hex}` | `item_prefix`, `item_key` | `VectorEngine`; authoritative embedding and item metadata | Item key identity is collection-local. `{key_hex}` is the lowercase hex encoding of the embedded item key. It has no implicit entity, row, or node relationship. | Preserve on recovery. Items must belong to declared collection metadata, match its dimension, and contain finite embedding values. They are the source for HNSW rebuilds. |
| `unified/meta` | `unified-engine::METADATA_KEY` | `UnifiedEngine`; authoritative next unified edge ID | Allocator applies only to `unified/edge/*`. | Must survive recovery. The counter must exceed every stored unified edge ID. |
| `unified/entity/{entity_key_hex}` | `unified-engine::ENTITY_PREFIX`, `entity_storage_key` | `UnifiedEngine`; authoritative canonical entity, scalar properties, optional embedding, and optional table annotation; also stores derived `_out` and `_in` fields | Embedded `EntityKey` is global only within the unified family, must contain `:`, must not start with `_`, and is hex-encoded in the storage key. Its `_table` value is an annotation, not a foreign key to `_meta:table:*`. Its `_embedding` is not a `vector:*` item. | Preserve authoritative fields on recovery. `_out` and `_in` are sorted, unique edge-key lists derived from `unified/edge/*` and must match them exactly. Entities are the source for spatial-index rebuilds. |
| `unified/edge/{edge_id}` | `unified-engine::EDGE_PREFIX`, `edge_storage_key` | `UnifiedEngine`; authoritative relationship between canonical unified entities | Endpoints may name only existing `EntityKey` values stored under `unified/entity/*`. IDs are unrelated to standalone graph edge IDs. Directed and undirected edges are allowed. | Preserve on recovery. Edges are the source of truth for entity `_out` and `_in` fields; endpoint existence and both adjacency directions are validated. |
| `_…` outside the three metadata forms above | `store-validator::validate_reserved_namespaces` | Reserved for engine metadata; currently unowned | No application key may begin with `_`. Recognized forms are exactly `_meta:graph`, `_meta:table:*`, and `_meta:vector:*`. | Whole-store validation reports `unknown_reserved_namespace`; recovery validation must reject the store. |
| Any other nonempty caller prefix that does not overlap a reserved family | `KeyValueStore::{get, put, delete, scan_prefix}` | Application that declares the prefix | Opaque to engines. The application defines identity and relationships, and must prevent collisions itself. | Durable storage replays it, but engine audits do not validate its record schema. Include application validators in startup and pre-commit policy before relying on it. |

The broad engine-owned families are `table:`, `graph:`, `vector:`, and
`unified/`. A key under one of these families that is not produced by a known
constructor is not an extension point: the corresponding engine audit reports
an unexpected record. The `_` prefix is reserved even though metadata currently
uses only `_meta:*`.

## Identity and relationship contract

### Standalone families

The standalone engines can safely share one store because their key families do
not overlap, not because their records are joined. Their only valid internal
relationships are:

- relational table metadata to rows in that table, and declared equality-index
  entries back to those rows;
- standalone graph edges to standalone graph nodes, with adjacency entries back
  to those edges;
- vector collection metadata to vector items in that collection.

No engine audit interprets values in one standalone family as references into
another. Applications that need such a join must keep an application-owned
mapping with its own invariant checker, or store the data as unified entities.
Matching a relational table name with a vector collection name is not a mapping.
Matching a row ID with a node ID is not a mapping.

### Unified family

`UnifiedEngine` owns its complete relationship graph. A unified entity combines
properties, optional table annotation, optional embedding, and adjacency at one
canonical `EntityKey`. A unified edge refers only to canonical unified entity
keys. The optional table annotation and embedding enable unified query behavior
but never authorize reads from or writes to the standalone relational or vector
families.

Consequently, it is valid for a store to contain both standalone and unified
data with similar labels and values. They remain independent records. Mirroring
between them is an application workflow and must define direction of authority,
atomicity, reconciliation, deletion behavior, and validation explicitly; the
provided engines do not perform that mirroring.

## Derived state and live indexes

Persisted derived state is owned by its engine:

- relational equality entries derive from table rows;
- standalone graph incoming and outgoing lists derive from graph edges;
- unified entity `_in` and `_out` fields derive from unified edges.

These records participate in the same mutation batches as their sources. A
recovery or repair tool must compute them from their stated source, never choose
the derived copy as the winner.

The following structures are live, application-owned indexes and do not reserve
key prefixes:

| Live type | Authoritative source | Validation identity |
|---|---|---|
| `RelationalRangeIndex` | Rows in one `RelationalEngine` table and column | table, column, `IndexGeneration` |
| `ColumnarSnapshot` | Rows and schema in one `RelationalEngine` table | table, `IndexGeneration` |
| `CsrGraph` | Nodes and edges in `GraphEngine` | standalone graph, `IndexGeneration` |
| `HnswIndex` | Items in one `VectorEngine` collection | collection, `IndexGeneration` |
| `SpatialIndex` | Mutually exclusive point or inclusive bounding-box numeric properties on `UnifiedEngine` entities | configured point x/y and box min-x/min-y/max-x/max-y property names plus caller-owned `u64` generation |

The subsystem that mutates the source owns generation advancement. The
validator does not synthesize generations or maintain an index registry. On
startup, prefer `open_durable_store_with_rebuilt_indexes`: it validates recovered
authoritative state, rebuilds application-owned indexes while the handle is
private, validates generation and contents, and only then returns them. Passing
prebuilt indexes to `open_durable_store_validated_with_indexes` is safe only when
the caller can prove they describe the recovered source generation.

## Validation and recovery consequences

`ValidationPolicy::all()` inspects reserved metadata, every authoritative engine
family, live derived indexes supplied by the caller, and supplied spatial
indexes. The authoritative audits establish these boundaries:

- relational: schema, row encoding and types, row IDs, allocator, declared
  equality indexes, pointers, and unexpected `table:*` keys;
- graph: node and edge encoding, endpoint existence, adjacency equality,
  allocators, and unexpected `graph:*` keys;
- vector: collection and item identities, metadata, dimensions, finite values,
  and unexpected `vector:*` keys;
- unified: entity and edge identities, reserved fields, endpoints, adjacency,
  allocator, and unexpected `unified/*` keys;
- storage: unrecognized `_` keys;
- live indexes: source-generation equality and a fresh-source content comparison.

These checks are intentionally intra-family. They do not assert a relationship
between standalone records and unified records because no such relationship is
part of the storage contract. Application-owned namespaces and mappings need
additional validators composed into the recovery and transaction-validation
hooks.

Recovery replays `snapshot.bin` and valid frames from `store.wal` into one
logical key space. `store.lock` protects single ownership of the durable
directory, and `snapshot.tmp` is a temporary snapshot output before atomic
rename. These files are owned exclusively by `DurableStore`; they are not
logical namespaces and must never be edited as key-value records. Unsupported
WAL or snapshot versions are rejected. Production startup must use a validated
open path so recovered logical state passes validation before publication.

## Adding a namespace

Every item below is required before a new namespace is production-ready.

- [ ] Choose a prefix that cannot overlap `_`, `table:`, `graph:`, `vector:`,
      `unified/`, or an existing application prefix. Record one owning crate and
      one owning public API.
- [ ] Specify the complete key grammar, separators, component validation,
      canonical encoding, maximum sizes, and lexical ordering assumptions.
- [ ] Define identity scope for every identifier. State explicitly whether each
      relationship is forbidden, local to the namespace, or references a named
      foreign namespace.
- [ ] For every allowed foreign reference, define authority, creation order,
      atomic update behavior, deletion behavior, recovery behavior, and how
      dangling references are detected.
- [ ] Classify every field and record as authoritative, derived, cache-only, or
      allocator metadata. Name the source used to rebuild each derived value.
- [ ] Define allocator initialization, overflow behavior, monotonicity, and the
      invariant that prevents reuse of visible identifiers.
- [ ] Route all mutations through owner APIs and atomic `StoreMutation` batches;
      do not expose raw key assembly as an application write contract.
- [ ] Add a deterministic aggregate audit that checks malformed keys and values,
      missing and unexpected records, both directions of each relationship,
      allocator bounds, canonical order, uniqueness, and unknown keys under the
      broad family prefix.
- [ ] Register reserved metadata with
      `store-validator::validate_reserved_namespaces` when the prefix begins
      with `_`; otherwise ensure the owning audit scans and rejects unknown
      records under its broad prefix.
- [ ] Add the owner audit to `ValidationEngine`, `ValidationPolicy::all()`,
      recovery validation, and transaction-visible validation. Define a stable
      issue code and safe identifier for every corruption class.
- [ ] Add the identity domain to `AuthoritativeNamespace::ALL`, make
      `AuthoritativeNamespace::relationship` state its relationship with every
      existing domain, and map each live index through
      `LiveIndexKind::source_namespace`.
- [ ] Add valid empty, minimal, and populated tests; direct corruption tests for
      every invariant class; rollback/failure-injection tests for multi-record
      mutations; and close/reopen recovery tests.
- [ ] If live indexes exist, define source generation ownership, deterministic
      rebuild, full content comparison, stale-generation rejection, and a
      `RecoveredIndexSet` integration.
- [ ] Define snapshot, WAL, backup, restore, and stored-data compatibility
      expectations. Add immutable fixtures when the namespace changes the
      persisted contract.
- [ ] Update this table, operator recovery procedures, capacity estimates, and
      migration tooling before any data using the prefix is admitted.

## Source anchors

The contract above is tied to these implementations:

- `crates/tensor-store/src/lib.rs`: `KeyValueStore`, `StoreMutation`, key
  validation, and ordered prefix scans;
- `crates/relational-engine/src/lib.rs`: relational prefix constants and key
  constructors, `RelationalEngine::audit_invariants`, and `rebuild_index`;
- `crates/graph-engine/src/lib.rs`: graph prefix constants and key constructors,
  `GraphEngine::audit_invariants`, and atomic node/edge operations;
- `crates/vector-engine/src/lib.rs`: collection/item key constructors and
  `VectorEngine::audit_invariants`;
- `crates/unified-engine/src/lib.rs`: unified constants, typed field codecs,
  `EntityKey`, and `UnifiedEngine::audit_invariants`;
- `crates/performance-index/src/lib.rs` and `crates/spatial-index/src/lib.rs`:
  live rebuild and source-comparison contracts;
- `crates/store-validator/src/lib.rs`: reserved-prefix policy, coordinated
  authoritative audits, `AuthoritativeNamespace` relationships, live-index
  source ownership, and validated recovery;
- `crates/durable-store/src/lib.rs`: physical files, transaction publication,
  snapshots, WAL replay, and recovery-validation hook.
