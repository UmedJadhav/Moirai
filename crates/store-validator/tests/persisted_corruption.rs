#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

use moirai_core_types::{DenseVector, ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore};
use moirai_graph_engine::{GraphEngine, GraphInvariantCode, Properties as GraphProperties};
use moirai_relational_engine::{
    Column, ColumnType, RelationalEngine, RelationalInvariantCode, Row, Schema, Value,
};
use moirai_store_validator::{
    StorageInvariantCode, ValidationPolicy, open_durable_store_validated,
};
use moirai_tensor_store::KeyValueStore;
use moirai_unified_engine::{
    EntityKey, Properties as UnifiedProperties, UnifiedEngine, UnifiedInvariantCode,
};
use moirai_vector_engine::{
    DistanceMetric, Embedding, Metadata, VectorEngine, VectorInvariantCode,
};

const SYNC: DurabilityLevel = DurabilityLevel::Sync;

#[derive(Debug, Clone)]
enum PersistenceProbe {
    Present { key: String, value: TensorData },
    Absent(String),
}

#[derive(Clone)]
struct CorruptionCase {
    name: &'static str,
    code: ExpectedCode,
    issues: Vec<ExpectedIssue>,
    inject: fn(&DurableStore) -> PersistenceProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ExpectedEngine {
    Storage,
    Relational,
    Graph,
    Vector,
    Unified,
}

impl ExpectedEngine {
    const fn label(self) -> &'static str {
        match self {
            Self::Storage => "Storage",
            Self::Relational => "Relational",
            Self::Graph => "Graph",
            Self::Vector => "Vector",
            Self::Unified => "Unified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedCode {
    Storage(StorageInvariantCode),
    Relational(RelationalInvariantCode),
    Graph(GraphInvariantCode),
    Vector(VectorInvariantCode),
    Unified(UnifiedInvariantCode),
}

impl ExpectedCode {
    const fn engine(self) -> ExpectedEngine {
        match self {
            Self::Storage(_) => ExpectedEngine::Storage,
            Self::Relational(_) => ExpectedEngine::Relational,
            Self::Graph(_) => ExpectedEngine::Graph,
            Self::Vector(_) => ExpectedEngine::Vector,
            Self::Unified(_) => ExpectedEngine::Unified,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Storage(code) => code.machine_label(),
            Self::Relational(code) => code.machine_label(),
            Self::Graph(code) => code.machine_label(),
            Self::Vector(code) => code.machine_label(),
            Self::Unified(code) => code.machine_label(),
        }
    }

    const fn key(self) -> (ExpectedEngine, &'static str) {
        (self.engine(), self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedIssue {
    code: ExpectedCode,
    identifier: &'static str,
}

const fn issue(code: ExpectedCode, identifier: &'static str) -> ExpectedIssue {
    ExpectedIssue { code, identifier }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExclusionEnforcement {
    BoundaryEnforced,
    CapacityEnvelope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PersistedCoverageExclusion {
    code: ExpectedCode,
    enforcement: ExclusionEnforcement,
}

const PERSISTED_COVERAGE_EXCLUSIONS: [PersistedCoverageExclusion; 4] = [
    PersistedCoverageExclusion {
        code: ExpectedCode::Vector(VectorInvariantCode::NonFiniteEmbedding),
        enforcement: ExclusionEnforcement::BoundaryEnforced,
    },
    PersistedCoverageExclusion {
        code: ExpectedCode::Graph(GraphInvariantCode::ResourceLimit),
        enforcement: ExclusionEnforcement::CapacityEnvelope,
    },
    PersistedCoverageExclusion {
        code: ExpectedCode::Vector(VectorInvariantCode::ResourceLimit),
        enforcement: ExclusionEnforcement::CapacityEnvelope,
    },
    PersistedCoverageExclusion {
        code: ExpectedCode::Unified(UnifiedInvariantCode::ResourceLimit),
        enforcement: ExclusionEnforcement::CapacityEnvelope,
    },
];

fn known_invariant_codes() -> Vec<ExpectedCode> {
    StorageInvariantCode::ALL
        .into_iter()
        .map(ExpectedCode::Storage)
        .chain(
            RelationalInvariantCode::ALL
                .into_iter()
                .map(ExpectedCode::Relational),
        )
        .chain(GraphInvariantCode::ALL.into_iter().map(ExpectedCode::Graph))
        .chain(
            VectorInvariantCode::ALL
                .into_iter()
                .map(ExpectedCode::Vector),
        )
        .chain(
            UnifiedInvariantCode::ALL
                .into_iter()
                .map(ExpectedCode::Unified),
        )
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedIssue {
    code: ExpectedCode,
    identifier: String,
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "keeping the complete attribution matrix together makes omissions visible"
)]
fn persisted_corruption_matrix_rejects_representative_authoritative_violations() {
    macro_rules! case {
        ($name:literal, $primary:expr, $inject:ident; $(($code:expr, $identifier:literal)),+ $(,)?) => {
            CorruptionCase {
                name: $name,
                code: $primary,
                issues: vec![$(issue($code, $identifier)),+],
                inject: $inject,
            }
        };
    }

    let cases: [CorruptionCase; 33] = [
        case!("unknown reserved namespace", ExpectedCode::Storage(StorageInvariantCode::UnknownReservedNamespace), inject_unknown_reserved_namespace;
            (ExpectedCode::Storage(StorageInvariantCode::UnknownReservedNamespace), "_meta:unknown")),
        case!("relational table identifier", ExpectedCode::Relational(RelationalInvariantCode::TableIdentifier), inject_relational_table_identifier;
            (ExpectedCode::Relational(RelationalInvariantCode::TableIdentifier), "_meta:table:bad-name")),
        case!("relational schema", ExpectedCode::Relational(RelationalInvariantCode::Schema), inject_relational_schema;
            (ExpectedCode::Relational(RelationalInvariantCode::Schema), "people")),
        case!("relational row identifier", ExpectedCode::Relational(RelationalInvariantCode::RowIdentifier), inject_relational_row_identifier;
            (ExpectedCode::Relational(RelationalInvariantCode::RowIdentifier), "table:people:row:1")),
        case!("relational row schema", ExpectedCode::Relational(RelationalInvariantCode::RowSchema), inject_relational_row_schema;
            (ExpectedCode::Relational(RelationalInvariantCode::RowSchema), "table:people:row:00000000000000000001")),
        case!("relational index definition", ExpectedCode::Relational(RelationalInvariantCode::IndexDefinition), inject_relational_index_definition;
            (ExpectedCode::Relational(RelationalInvariantCode::IndexDefinition), "people.missing")),
        case!("relational index contents", ExpectedCode::Relational(RelationalInvariantCode::IndexContents), inject_relational_index_contents;
            (ExpectedCode::Relational(RelationalInvariantCode::IndexContents), "table:people:index:rank:7b22696e74223a317d")),
        case!("relational identifier allocator", ExpectedCode::Relational(RelationalInvariantCode::IdentifierAllocator), inject_relational_identifier_allocator;
            (ExpectedCode::Relational(RelationalInvariantCode::IdentifierAllocator), "people")),
        case!("relational unexpected record", ExpectedCode::Relational(RelationalInvariantCode::UnexpectedRecord), inject_relational_unexpected_record;
            (ExpectedCode::Relational(RelationalInvariantCode::UnexpectedRecord), "table:ghost:row:00000000000000000001")),
        case!("graph node identifier", ExpectedCode::Graph(GraphInvariantCode::NodeIdentifier), inject_graph_node_identifier;
            (ExpectedCode::Graph(GraphInvariantCode::NodeIdentifier), "graph:node:00000000000000000099")),
        case!("graph node record", ExpectedCode::Graph(GraphInvariantCode::NodeRecord), inject_graph_node_record;
            (ExpectedCode::Graph(GraphInvariantCode::NodeRecord), "graph:node:00000000000000000001")),
        case!("graph edge identifier", ExpectedCode::Graph(GraphInvariantCode::EdgeIdentifier), inject_graph_edge_identifier;
            (ExpectedCode::Graph(GraphInvariantCode::EdgeIdentifier), "graph:edge:00000000000000000099")),
        case!("graph edge record", ExpectedCode::Graph(GraphInvariantCode::EdgeRecord), inject_graph_edge_record;
            (ExpectedCode::Graph(GraphInvariantCode::EdgeRecord), "graph:edge:00000000000000000001")),
        case!("graph missing endpoint", ExpectedCode::Graph(GraphInvariantCode::MissingEndpoint), inject_graph_missing_endpoint;
            (ExpectedCode::Graph(GraphInvariantCode::MissingEndpoint), "graph:edge:00000000000000000001"),
            (ExpectedCode::Graph(GraphInvariantCode::AdjacencyContents), "graph:out:00000000000000000002"),
            (ExpectedCode::Graph(GraphInvariantCode::AdjacencyContents), "graph:in:00000000000000000002")),
        case!("graph adjacency contents", ExpectedCode::Graph(GraphInvariantCode::AdjacencyContents), inject_graph_adjacency_contents;
            (ExpectedCode::Graph(GraphInvariantCode::AdjacencyContents), "graph:out:00000000000000000001")),
        case!("graph identifier allocator", ExpectedCode::Graph(GraphInvariantCode::IdentifierAllocator), inject_graph_identifier_allocator;
            (ExpectedCode::Graph(GraphInvariantCode::IdentifierAllocator), "_meta:graph")),
        case!("graph unexpected record", ExpectedCode::Graph(GraphInvariantCode::UnexpectedRecord), inject_graph_unexpected_record;
            (ExpectedCode::Graph(GraphInvariantCode::UnexpectedRecord), "graph:mystery")),
        case!("vector collection identifier", ExpectedCode::Vector(VectorInvariantCode::CollectionIdentifier), inject_vector_collection_identifier;
            (ExpectedCode::Vector(VectorInvariantCode::CollectionIdentifier), "_meta:vector:other")),
        case!("vector collection metadata", ExpectedCode::Vector(VectorInvariantCode::CollectionMetadata), inject_vector_collection_metadata;
            (ExpectedCode::Vector(VectorInvariantCode::CollectionMetadata), "_meta:vector:items")),
        case!("vector item identifier", ExpectedCode::Vector(VectorInvariantCode::ItemIdentifier), inject_vector_item_identifier;
            (ExpectedCode::Vector(VectorInvariantCode::ItemIdentifier), "vector:items:item:6f74686572")),
        case!("vector item metadata", ExpectedCode::Vector(VectorInvariantCode::ItemMetadata), inject_vector_item_metadata;
            (ExpectedCode::Vector(VectorInvariantCode::ItemMetadata), "vector:items:item:706f696e74")),
        case!("vector embedding dimension", ExpectedCode::Vector(VectorInvariantCode::EmbeddingDimension), inject_vector_embedding_dimension;
            (ExpectedCode::Vector(VectorInvariantCode::EmbeddingDimension), "vector:items:item:706f696e74")),
        // `non_finite_embedding` cannot enter logical storage through the safe
        // vector constructors or deserializers, so it is enforced at the value
        // boundary instead of represented as a persisted recovery case.
        case!("vector unexpected record", ExpectedCode::Vector(VectorInvariantCode::UnexpectedRecord), inject_vector_unexpected_record;
            (ExpectedCode::Vector(VectorInvariantCode::UnexpectedRecord), "vector:ghost:item:00")),
        case!("unified entity identifier", ExpectedCode::Unified(UnifiedInvariantCode::EntityIdentifier), inject_unified_entity_identifier;
            (ExpectedCode::Unified(UnifiedInvariantCode::EntityIdentifier), "unified/entity/706572736f6e3a77726f6e67")),
        case!("unified entity record", ExpectedCode::Unified(UnifiedInvariantCode::EntityRecord), inject_unified_entity_record;
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyOrdering), "unified/entity/706572736f6e3a6c656674:_out"),
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyOrdering), "unified/entity/706572736f6e3a6c656674:_in"),
            (ExpectedCode::Unified(UnifiedInvariantCode::EntityRecord), "unified/entity/706572736f6e3a6c656674")),
        case!("unified edge identifier", ExpectedCode::Unified(UnifiedInvariantCode::EdgeIdentifier), inject_unified_edge_identifier;
            (ExpectedCode::Unified(UnifiedInvariantCode::EdgeIdentifier), "unified/edge/00000000000000000099"),
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyContents), "unified/entity/706572736f6e3a6c656674:_out"),
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyContents), "unified/entity/706572736f6e3a7269676874:_in")),
        case!("unified edge record", ExpectedCode::Unified(UnifiedInvariantCode::EdgeRecord), inject_unified_edge_record;
            (ExpectedCode::Unified(UnifiedInvariantCode::EdgeRecord), "unified/edge/00000000000000000000")),
        case!("unified reserved field", ExpectedCode::Unified(UnifiedInvariantCode::ReservedField), inject_unified_reserved_field;
            (ExpectedCode::Unified(UnifiedInvariantCode::ReservedField), "unified/entity/706572736f6e3a6c656674:_future")),
        case!("unified missing endpoint", ExpectedCode::Unified(UnifiedInvariantCode::MissingEndpoint), inject_unified_missing_endpoint;
            (ExpectedCode::Unified(UnifiedInvariantCode::MissingEndpoint), "unified/edge/00000000000000000000")),
        case!("unified adjacency ordering", ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyOrdering), inject_unified_adjacency_ordering;
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyOrdering), "unified/entity/706572736f6e3a6c656674:_out"),
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyContents), "unified/entity/706572736f6e3a6c656674:_out")),
        case!("unified adjacency contents", ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyContents), inject_unified_adjacency_contents;
            (ExpectedCode::Unified(UnifiedInvariantCode::AdjacencyContents), "unified/entity/706572736f6e3a6c656674:_out")),
        case!("unified identifier allocator", ExpectedCode::Unified(UnifiedInvariantCode::IdentifierAllocator), inject_unified_identifier_allocator;
            (ExpectedCode::Unified(UnifiedInvariantCode::IdentifierAllocator), "unified/meta")),
        case!("unified unexpected record", ExpectedCode::Unified(UnifiedInvariantCode::UnexpectedRecord), inject_unified_unexpected_record;
            (ExpectedCode::Unified(UnifiedInvariantCode::UnexpectedRecord), "unified/mystery")),
    ];

    assert_complete_primary_coverage(&cases);
    for case in &cases {
        assert_recovery_rejection(case);
    }
}

fn assert_complete_primary_coverage(cases: &[CorruptionCase; 33]) {
    let known = known_invariant_codes();
    for exclusion in PERSISTED_COVERAGE_EXCLUSIONS {
        assert!(
            known.contains(&exclusion.code),
            "persisted coverage exclusion is not an engine invariant: {exclusion:?}"
        );
        assert!(matches!(
            exclusion.enforcement,
            ExclusionEnforcement::BoundaryEnforced | ExclusionEnforcement::CapacityEnvelope
        ));
    }

    let known_keys = known
        .iter()
        .copied()
        .map(ExpectedCode::key)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        known_keys.len(),
        known.len(),
        "engine invariant labels must be unique within each engine"
    );
    let expected = known
        .into_iter()
        .filter(|code| {
            !PERSISTED_COVERAGE_EXCLUSIONS
                .iter()
                .any(|exclusion| exclusion.code == *code)
        })
        .map(ExpectedCode::key)
        .collect::<BTreeSet<_>>();

    let mut actual = BTreeSet::new();
    let mut engine_counts = BTreeMap::new();
    for case in cases {
        assert!(
            actual.insert(case.code.key()),
            "duplicate primary coverage for {:?}",
            case.code
        );
        *engine_counts.entry(case.code.engine()).or_insert(0_usize) += 1;
    }
    assert_eq!(actual, expected, "primary invariant coverage is incomplete");

    let mut expected_engine_counts = BTreeMap::new();
    for (engine, _) in &expected {
        *expected_engine_counts.entry(*engine).or_insert(0_usize) += 1;
    }
    assert_eq!(
        engine_counts, expected_engine_counts,
        "primary invariant coverage counts differ from engine catalogs"
    );
}

fn assert_recovery_rejection(case: &CorruptionCase) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let (probe, before) = {
        let (store, _) = DurableStore::open(directory.path(), SYNC).expect("open durable store");
        let probe = (case.inject)(&store);
        let snapshot = store.scan_prefix("").expect("snapshot logical keyspace");
        (probe, snapshot)
    };

    let first = recovery_summary(directory.path());
    let second = recovery_summary(directory.path());
    assert_eq!(first, second, "{} attribution changed", case.name);
    assert_eq!(
        parse_summary(&first),
        case.issues
            .iter()
            .map(|expected| ParsedIssue {
                code: expected.code,
                identifier: expected.identifier.to_owned(),
            })
            .collect::<Vec<_>>(),
        "{} produced an unexpected exact issue sequence: {first}",
        case.name,
    );

    let (raw, _) = DurableStore::open(directory.path(), SYNC)
        .unwrap_or_else(|error| panic!("{} did not release private handle: {error}", case.name));
    assert_eq!(
        raw.scan_prefix("").expect("snapshot rejected keyspace"),
        before,
        "{} changed the logical keyspace during rejected recovery",
        case.name
    );
    match probe {
        PersistenceProbe::Present { key, value } => assert_eq!(
            raw.get(&key).expect("inspect persisted key"),
            Some(value),
            "{} was silently repaired",
            case.name
        ),
        PersistenceProbe::Absent(key) => assert!(
            raw.get(&key).expect("inspect absent key").is_none(),
            "{} was silently repaired",
            case.name
        ),
    }
}

fn parse_summary(summary: &str) -> Vec<ParsedIssue> {
    summary
        .split("; ")
        .map(|entry| {
            let (heading, _) = entry
                .split_once(": ")
                .unwrap_or_else(|| panic!("recovery issue lacks a message separator: {entry}"));
            let (attribution, identifier) = heading
                .split_once(" at ")
                .unwrap_or_else(|| panic!("recovery issue lacks an identifier: {entry}"));
            let (engine, code) = attribution
                .split_once('/')
                .unwrap_or_else(|| panic!("recovery issue lacks engine/code attribution: {entry}"));
            let matched = known_invariant_codes()
                .into_iter()
                .filter(|expected| expected.engine().label() == engine && expected.label() == code)
                .collect::<Vec<_>>();
            assert_eq!(
                matched.len(),
                1,
                "recovery issue attribution is unknown or ambiguous: {entry}"
            );
            ParsedIssue {
                code: matched[0],
                identifier: identifier.to_owned(),
            }
        })
        .collect()
}

fn recovery_summary(path: &std::path::Path) -> String {
    match open_durable_store_validated(path, SYNC, &ValidationPolicy::all()) {
        Err(DurableError::RecoveryValidation(summary)) => summary,
        Err(error) => panic!("unexpected recovery error: {error}"),
        Ok(_) => panic!("corrupt state was published"),
    }
}

fn put(store: &DurableStore, key: &str, value: TensorData) -> PersistenceProbe {
    store
        .put(key.to_owned(), value.clone())
        .unwrap_or_else(|error| panic!("persist {key}: {error}"));
    PersistenceProbe::Present {
        key: key.to_owned(),
        value,
    }
}

fn delete(store: &DurableStore, key: &str) -> PersistenceProbe {
    store
        .delete(key)
        .unwrap_or_else(|error| panic!("delete {key}: {error}"));
    PersistenceProbe::Absent(key.to_owned())
}

fn record(store: &DurableStore, key: &str) -> TensorData {
    store
        .get(key)
        .unwrap_or_else(|error| panic!("read {key}: {error}"))
        .unwrap_or_else(|| panic!("missing setup record {key}"))
}

fn rewrite_json_field(
    store: &DurableStore,
    key: &str,
    field: &str,
    from: &str,
    to: &str,
) -> PersistenceProbe {
    let mut data = record(store, key);
    let Some(TensorValue::Scalar(ScalarValue::Bytes(bytes))) = data.remove(field) else {
        panic!("missing JSON field {field} at {key}");
    };
    let text = String::from_utf8(bytes).expect("generated JSON is UTF-8");
    assert!(
        text.contains(from),
        "setup JSON did not contain {from}: {text}"
    );
    data.insert(
        field,
        TensorValue::Scalar(ScalarValue::Bytes(text.replace(from, to).into_bytes())),
    )
    .expect("replace generated JSON field");
    put(store, key, data)
}

fn relational_engine(store: &DurableStore) -> RelationalEngine<DurableStore> {
    RelationalEngine::new(store.clone())
}

fn relational_schema() -> Schema {
    Schema::new(vec![
        Column::new("rank", ColumnType::Integer, false).expect("valid column"),
    ])
    .expect("valid schema")
}

fn create_relational_row(store: &DurableStore) {
    let engine = relational_engine(store);
    engine
        .create_table("people", relational_schema())
        .expect("create table");
    let mut row = Row::new();
    row.insert("rank", Value::Int(1)).expect("valid row");
    engine.insert("people", row).expect("insert row");
}

fn inject_unknown_reserved_namespace(store: &DurableStore) -> PersistenceProbe {
    put(store, "_meta:unknown", TensorData::new())
}

fn inject_relational_table_identifier(store: &DurableStore) -> PersistenceProbe {
    relational_engine(store)
        .create_table("people", relational_schema())
        .expect("create table");
    put(
        store,
        "_meta:table:bad-name",
        record(store, "_meta:table:people"),
    )
}

fn inject_relational_schema(store: &DurableStore) -> PersistenceProbe {
    relational_engine(store)
        .create_table("people", relational_schema())
        .expect("create table");
    put(store, "_meta:table:people", TensorData::new())
}

fn inject_relational_row_identifier(store: &DurableStore) -> PersistenceProbe {
    create_relational_row(store);
    put(
        store,
        "table:people:row:1",
        record(store, "table:people:row:00000000000000000001"),
    )
}

fn inject_relational_row_schema(store: &DurableStore) -> PersistenceProbe {
    create_relational_row(store);
    put(
        store,
        "table:people:row:00000000000000000001",
        TensorData::new(),
    )
}

fn inject_relational_index_definition(store: &DurableStore) -> PersistenceProbe {
    relational_engine(store)
        .create_table("people", relational_schema())
        .expect("create table");
    rewrite_json_field(
        store,
        "_meta:table:people",
        "metadata",
        "\"indexes\":[]",
        "\"indexes\":[\"missing\"]",
    )
}

fn inject_relational_index_contents(store: &DurableStore) -> PersistenceProbe {
    create_relational_row(store);
    relational_engine(store)
        .create_index("people", "rank")
        .expect("create index");
    let key = store
        .scan_prefix("table:people:index:rank:")
        .expect("scan index")
        .into_iter()
        .next()
        .expect("index record")
        .0;
    delete(store, &key)
}

fn inject_relational_identifier_allocator(store: &DurableStore) -> PersistenceProbe {
    create_relational_row(store);
    rewrite_json_field(
        store,
        "_meta:table:people",
        "metadata",
        "\"next_row_id\":2",
        "\"next_row_id\":1",
    )
}

fn inject_relational_unexpected_record(store: &DurableStore) -> PersistenceProbe {
    put(
        store,
        "table:ghost:row:00000000000000000001",
        TensorData::new(),
    )
}

fn graph_engine(store: &DurableStore) -> GraphEngine<DurableStore> {
    GraphEngine::new(store.clone())
}

fn create_graph(store: &DurableStore) {
    let engine = graph_engine(store);
    let left = engine
        .create_node("left", GraphProperties::new())
        .expect("create left node");
    let right = engine
        .create_node("right", GraphProperties::new())
        .expect("create right node");
    engine
        .create_edge(
            left.id(),
            right.id(),
            "connects",
            true,
            GraphProperties::new(),
        )
        .expect("create graph edge");
}

fn inject_graph_node_identifier(store: &DurableStore) -> PersistenceProbe {
    create_graph(store);
    put(
        store,
        "graph:node:00000000000000000099",
        record(store, "graph:node:00000000000000000001"),
    )
}

fn inject_graph_node_record(store: &DurableStore) -> PersistenceProbe {
    put(store, "graph:node:00000000000000000001", TensorData::new())
}

fn inject_graph_edge_identifier(store: &DurableStore) -> PersistenceProbe {
    create_graph(store);
    put(
        store,
        "graph:edge:00000000000000000099",
        record(store, "graph:edge:00000000000000000001"),
    )
}

fn inject_graph_edge_record(store: &DurableStore) -> PersistenceProbe {
    put(store, "graph:edge:00000000000000000001", TensorData::new())
}

fn inject_graph_missing_endpoint(store: &DurableStore) -> PersistenceProbe {
    create_graph(store);
    delete(store, "graph:node:00000000000000000002")
}

fn inject_graph_adjacency_contents(store: &DurableStore) -> PersistenceProbe {
    create_graph(store);
    delete(store, "graph:out:00000000000000000001")
}

fn inject_graph_identifier_allocator(store: &DurableStore) -> PersistenceProbe {
    create_graph(store);
    rewrite_json_field(
        store,
        "_meta:graph",
        "metadata",
        "\"next_node_id\":3",
        "\"next_node_id\":1",
    )
}

fn inject_graph_unexpected_record(store: &DurableStore) -> PersistenceProbe {
    put(store, "graph:mystery", TensorData::new())
}

fn vector_engine(store: &DurableStore) -> VectorEngine<DurableStore> {
    VectorEngine::new(store.clone())
}

fn create_vector_item(store: &DurableStore) {
    let engine = vector_engine(store);
    engine
        .create_collection("items", 3, DistanceMetric::Cosine)
        .expect("create collection");
    engine
        .upsert(
            "items",
            "point",
            Embedding::Dense(DenseVector::new(vec![1.0, 2.0, 3.0]).expect("finite vector")),
            Metadata::new(),
        )
        .expect("insert vector item");
}

fn inject_vector_collection_identifier(store: &DurableStore) -> PersistenceProbe {
    vector_engine(store)
        .create_collection("items", 3, DistanceMetric::Cosine)
        .expect("create collection");
    put(
        store,
        "_meta:vector:other",
        record(store, "_meta:vector:items"),
    )
}

fn inject_vector_collection_metadata(store: &DurableStore) -> PersistenceProbe {
    put(store, "_meta:vector:items", TensorData::new())
}

fn inject_vector_item_identifier(store: &DurableStore) -> PersistenceProbe {
    create_vector_item(store);
    put(
        store,
        "vector:items:item:6f74686572",
        record(store, "vector:items:item:706f696e74"),
    )
}

fn inject_vector_item_metadata(store: &DurableStore) -> PersistenceProbe {
    create_vector_item(store);
    let key = "vector:items:item:706f696e74";
    let mut data = record(store, key);
    data.remove("metadata");
    put(store, key, data)
}

fn inject_vector_embedding_dimension(store: &DurableStore) -> PersistenceProbe {
    create_vector_item(store);
    rewrite_json_field(
        store,
        "_meta:vector:items",
        "collection",
        "\"dimension\":3",
        "\"dimension\":2",
    )
}

fn inject_vector_unexpected_record(store: &DurableStore) -> PersistenceProbe {
    put(store, "vector:ghost:item:00", TensorData::new())
}

fn unified_engine(store: &DurableStore) -> UnifiedEngine<DurableStore> {
    UnifiedEngine::new(store.clone())
}

fn unified_entity_key(value: &str) -> EntityKey {
    EntityKey::new(value).expect("valid entity key")
}

fn unified_storage_key(value: &str) -> String {
    use std::fmt::Write as _;

    let encoded = value.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("writing to a string cannot fail");
        encoded
    });
    format!("unified/entity/{encoded}")
}

fn create_unified_graph(store: &DurableStore) {
    let engine = unified_engine(store);
    let left = unified_entity_key("person:left");
    let right = unified_entity_key("person:right");
    engine
        .create(left.clone(), "person", UnifiedProperties::new(), None, None)
        .expect("create left entity");
    engine
        .create(
            right.clone(),
            "person",
            UnifiedProperties::new(),
            None,
            None,
        )
        .expect("create right entity");
    engine
        .connect(&left, &right, "knows", true)
        .expect("connect entities");
}

fn inject_unified_entity_identifier(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    put(
        store,
        &unified_storage_key("person:wrong"),
        record(store, &unified_storage_key("person:left")),
    )
}

fn inject_unified_entity_record(store: &DurableStore) -> PersistenceProbe {
    put(
        store,
        &unified_storage_key("person:left"),
        TensorData::new(),
    )
}

fn inject_unified_edge_identifier(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    put(
        store,
        "unified/edge/00000000000000000099",
        record(store, "unified/edge/00000000000000000000"),
    )
}

fn inject_unified_edge_record(store: &DurableStore) -> PersistenceProbe {
    put(
        store,
        "unified/edge/00000000000000000000",
        TensorData::new(),
    )
}

fn inject_unified_reserved_field(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    let key = unified_storage_key("person:left");
    let mut data = record(store, &key);
    data.insert("_future", TensorValue::Pointer("value".to_owned()))
        .expect("insert reserved field");
    put(store, &key, data)
}

fn inject_unified_missing_endpoint(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    delete(store, &unified_storage_key("person:right"))
}

fn inject_unified_adjacency_ordering(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    let key = unified_storage_key("person:left");
    let mut data = record(store, &key);
    let edge = "unified/edge/00000000000000000000".to_owned();
    data.insert("_out", TensorValue::Pointers(vec![edge.clone(), edge]))
        .expect("replace adjacency");
    put(store, &key, data)
}

fn inject_unified_adjacency_contents(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    let key = unified_storage_key("person:left");
    let mut data = record(store, &key);
    data.insert("_out", TensorValue::Pointers(Vec::new()))
        .expect("replace adjacency");
    put(store, &key, data)
}

fn inject_unified_identifier_allocator(store: &DurableStore) -> PersistenceProbe {
    create_unified_graph(store);
    rewrite_json_field(
        store,
        "unified/meta",
        "_metadata",
        "\"next_edge_id\":1",
        "\"next_edge_id\":0",
    )
}

fn inject_unified_unexpected_record(store: &DurableStore) -> PersistenceProbe {
    put(store, "unified/mystery", TensorData::new())
}
