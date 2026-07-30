#![allow(missing_docs)]

use std::collections::BTreeMap;

use moirai_core_types::{DenseVector, ScalarValue};
use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore};
use moirai_graph_engine::GraphEngine;
use moirai_performance_index::{
    ColumnarSnapshot, CsrGraph, HnswConfig, HnswIndex, IndexGeneration, RelationalRangeIndex,
};
use moirai_relational_engine::{Column, ColumnType, RelationalEngine, Row, Schema};
use moirai_spatial_index::SpatialIndex;
use moirai_store_validator::{
    LiveIndexAudit, LiveIndexInvariantReport, LiveIndexKind, LiveIndexValidationReport,
    RecoveredIndexSet, ValidationEngine, ValidationPolicy,
    open_durable_store_validated_with_indexes, open_durable_store_with_rebuilt_indexes,
    validate_store_with_indexes,
};
use moirai_tensor_store::MemoryStore;
use moirai_unified_engine::{EntityKey, UnifiedEngine};
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine};

fn dense(values: &[f32]) -> Embedding {
    Embedding::Dense(DenseVector::new(values.to_vec()).expect("finite non-empty embedding"))
}

fn score_schema() -> Schema {
    Schema::new(vec![
        Column::new("score", ColumnType::Integer, false).expect("valid column"),
    ])
    .expect("valid schema")
}

struct GraphIndexSet {
    index: CsrGraph,
    generation: IndexGeneration,
}

struct SpatialIndexSet {
    index: SpatialIndex,
    generation: u64,
}

impl RecoveredIndexSet for SpatialIndexSet {
    fn validation_targets(&self) -> Vec<LiveIndexAudit<'_>> {
        vec![LiveIndexAudit::Spatial {
            index: &self.index,
            source_generation: self.generation,
        }]
    }
}

impl RecoveredIndexSet for GraphIndexSet {
    fn validation_targets(&self) -> Vec<LiveIndexAudit<'_>> {
        vec![LiveIndexAudit::GraphCsr {
            index: &self.index,
            source_generation: self.generation,
        }]
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_indexes_are_checked_against_one_authoritative_store() {
    let store = MemoryStore::new();
    let relational = RelationalEngine::new(store.clone());
    let graph = GraphEngine::new(store.clone());
    let vector = VectorEngine::new(store.clone());
    let unified = UnifiedEngine::new(store.clone());
    relational
        .create_table("scores", score_schema())
        .expect("create table");
    vector
        .create_collection("items", 2, DistanceMetric::Cosine)
        .expect("create collection");

    let generation = IndexGeneration::new(7);
    let range = RelationalRangeIndex::rebuild(&relational, "scores", "score", generation)
        .expect("range index");
    let columnar =
        ColumnarSnapshot::rebuild(&relational, "scores", generation).expect("columnar snapshot");
    let csr = CsrGraph::rebuild(&graph, generation).expect("graph snapshot");
    let hnsw = HnswIndex::rebuild(&vector, "items", generation, HnswConfig::default())
        .expect("vector index");
    let mut spatial = SpatialIndex::new("x", "y").expect("spatial fields");
    spatial
        .rebuild(&unified, generation.get())
        .expect("spatial index");
    let targets = [
        LiveIndexAudit::RelationalRange {
            index: &range,
            source_generation: generation,
        },
        LiveIndexAudit::Columnar {
            index: &columnar,
            source_generation: generation,
        },
        LiveIndexAudit::GraphCsr {
            index: &csr,
            source_generation: generation,
        },
        LiveIndexAudit::VectorHnsw {
            index: &hnsw,
            source_generation: generation,
        },
        LiveIndexAudit::Spatial {
            index: &spatial,
            source_generation: generation.get(),
        },
    ];

    let valid = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
        .expect("fresh indexes are valid");
    assert_eq!(valid.live_indexes().len(), 5);
    assert!(
        valid
            .live_indexes()
            .iter()
            .all(|item| item.report().is_valid())
    );
    assert_eq!(
        valid
            .live_indexes()
            .iter()
            .map(LiveIndexValidationReport::kind)
            .collect::<Vec<_>>(),
        [
            LiveIndexKind::RelationalRange,
            LiveIndexKind::Columnar,
            LiveIndexKind::GraphCsr,
            LiveIndexKind::VectorHnsw,
            LiveIndexKind::Spatial,
        ]
    );

    let mut row = Row::new();
    row.insert("score", ScalarValue::Int(10))
        .expect("row value");
    relational.insert("scores", row).expect("insert row");
    graph
        .create_node("node", BTreeMap::new())
        .expect("create node");
    vector
        .upsert("items", "one", dense(&[1.0, 0.0]), Metadata::new())
        .expect("insert vector");
    unified
        .create(
            EntityKey::new("place:one").expect("entity key"),
            "place",
            BTreeMap::from([
                ("x".to_owned(), ScalarValue::Int(1)),
                ("y".to_owned(), ScalarValue::Int(2)),
            ]),
            None,
            None,
        )
        .expect("create entity");

    let error = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
        .expect_err("source changes make every index stale");
    let report = error.report();
    assert_eq!(report.live_indexes().len(), 5);
    assert_eq!(
        report
            .issues()
            .iter()
            .filter(|issue| issue.engine() == ValidationEngine::DerivedIndex)
            .count(),
        4
    );
    assert_eq!(
        report
            .issues()
            .iter()
            .filter(|issue| issue.engine() == ValidationEngine::SpatialIndex)
            .count(),
        1
    );
    assert!(report.issues().iter().any(|issue| {
        issue.engine() == ValidationEngine::DerivedIndex && issue.code() == "contents_mismatch"
    }));
    assert!(report.issues().iter().any(|issue| {
        issue.engine() == ValidationEngine::SpatialIndex && issue.code() == "missing_point"
    }));
}

#[test]
fn policy_can_exclude_supplied_live_indexes() {
    let store = MemoryStore::new();
    let graph = GraphEngine::new(store.clone());
    let built_generation = IndexGeneration::new(3);
    let csr = CsrGraph::rebuild(&graph, built_generation).expect("graph snapshot");
    let targets = [LiveIndexAudit::GraphCsr {
        index: &csr,
        source_generation: IndexGeneration::new(4),
    }];
    let policy = ValidationPolicy::all().with_derived_indexes(false);

    let report =
        validate_store_with_indexes(&store, &policy, &targets).expect("target is excluded");

    assert!(report.live_indexes().is_empty());
}

#[test]
fn generation_mismatch_is_preserved_in_underlying_report() {
    let store = MemoryStore::new();
    let graph = GraphEngine::new(store.clone());
    let csr = CsrGraph::rebuild(&graph, IndexGeneration::new(2)).expect("graph snapshot");
    let targets = [LiveIndexAudit::GraphCsr {
        index: &csr,
        source_generation: IndexGeneration::new(3),
    }];

    let error = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
        .expect_err("generation mismatch");
    let item = &error.report().live_indexes()[0];

    assert_eq!(item.identifier(), "graph");
    assert!(matches!(
        item.report(),
        LiveIndexInvariantReport::Derived(report)
            if report.violations().len() == 1
    ));
    assert_eq!(error.report().issues()[0].code(), "generation_mismatch");
}

#[test]
fn recovery_adapter_rejects_a_stale_live_index() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let generation = IndexGeneration::new(1);
    let csr = {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        let graph = GraphEngine::new(store);
        graph
            .create_node("first", BTreeMap::new())
            .expect("create first node");
        CsrGraph::rebuild(&graph, generation).expect("graph snapshot")
    };
    let targets = [LiveIndexAudit::GraphCsr {
        index: &csr,
        source_generation: generation,
    }];

    let (store, _) = open_durable_store_validated_with_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        &targets,
    )
    .expect("matching index permits recovery");
    drop(store);

    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("reopen durable store");
        GraphEngine::new(store)
            .create_node("second", BTreeMap::new())
            .expect("create second node");
    }

    let result = open_durable_store_validated_with_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        &targets,
    );

    assert!(matches!(result, Err(DurableError::RecoveryValidation(_))));
}

#[test]
fn recovery_can_rebuild_and_return_a_validated_index_set() {
    let directory = tempfile::tempdir().expect("temporary directory");
    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        GraphEngine::new(store)
            .create_node("persisted", BTreeMap::new())
            .expect("create node");
    }
    let generation = IndexGeneration::new(9);

    let (store, _, indexes) = open_durable_store_with_rebuilt_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        |recovered| {
            CsrGraph::rebuild(&GraphEngine::new(recovered.clone()), generation)
                .map(|index| GraphIndexSet { index, generation })
                .map_err(|error| error.to_string())
        },
    )
    .expect("rebuild and validate indexes");

    assert_eq!(indexes.index.generation(), generation);
    assert_eq!(GraphEngine::new(store).all_nodes().expect("nodes").len(), 1);
}

#[test]
fn recovery_rebuilds_and_validates_persisted_bounding_boxes() {
    let directory = tempfile::tempdir().expect("temporary directory");
    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        UnifiedEngine::new(store)
            .create(
                EntityKey::new("shape:persisted").expect("key"),
                "shape",
                BTreeMap::from([
                    ("min_x".to_owned(), ScalarValue::Int(-2)),
                    ("min_y".to_owned(), ScalarValue::Int(-1)),
                    ("max_x".to_owned(), ScalarValue::Int(3)),
                    ("max_y".to_owned(), ScalarValue::Int(4)),
                ]),
                None,
                None,
            )
            .expect("persist bounds");
    }
    let generation = 11;

    let (store, _, indexes) = open_durable_store_with_rebuilt_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        |recovered| -> Result<SpatialIndexSet, String> {
            let unified = UnifiedEngine::new(recovered.clone());
            let mut index =
                SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")
                    .map_err(|error| error.to_string())?;
            index
                .rebuild(&unified, generation)
                .map_err(|error| error.to_string())?;
            Ok(SpatialIndexSet { index, generation })
        },
    )
    .expect("rebuild and validate bounds");

    assert_eq!(indexes.index.len(), 1);
    assert_eq!(indexes.index.generation(), generation);
    assert_eq!(
        UnifiedEngine::new(store)
            .entities()
            .expect("entities")
            .len(),
        1
    );
}

#[test]
fn recovery_rejects_corrupt_persisted_bounding_box_without_publication() {
    let directory = tempfile::tempdir().expect("temporary directory");
    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        UnifiedEngine::new(store)
            .create(
                EntityKey::new("shape:partial").expect("key"),
                "shape",
                BTreeMap::from([
                    ("min_x".to_owned(), ScalarValue::Int(-2)),
                    ("min_y".to_owned(), ScalarValue::Int(-1)),
                    ("max_x".to_owned(), ScalarValue::Int(3)),
                ]),
                None,
                None,
            )
            .expect("persist incomplete bounds");
    }

    let Err(error) = open_durable_store_with_rebuilt_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        |recovered| -> Result<SpatialIndexSet, moirai_spatial_index::SpatialError> {
            let mut index =
                SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")?;
            index.rebuild(&UnifiedEngine::new(recovered.clone()), 1)?;
            Ok(SpatialIndexSet {
                index,
                generation: 1,
            })
        },
    ) else {
        panic!("corrupt bounds were published");
    };
    assert!(matches!(
        error,
        DurableError::RecoveryValidation(summary)
            if summary.contains("incomplete bounding-box coordinates")
    ));

    let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("failed validation released the private recovered handle");
    assert_eq!(
        UnifiedEngine::new(store)
            .entities()
            .expect("inspect persisted state")
            .len(),
        1
    );
}

#[test]
fn interrupted_persisted_bounding_box_rebuild_is_typed_and_not_published() {
    let directory = tempfile::tempdir().expect("temporary directory");
    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        UnifiedEngine::new(store)
            .create(
                EntityKey::new("shape:persisted").expect("key"),
                "shape",
                BTreeMap::from([
                    ("min_x".to_owned(), ScalarValue::Int(-2)),
                    ("min_y".to_owned(), ScalarValue::Int(-1)),
                    ("max_x".to_owned(), ScalarValue::Int(3)),
                    ("max_y".to_owned(), ScalarValue::Int(4)),
                ]),
                None,
                None,
            )
            .expect("persist bounds");
    }

    let Err(error) = open_durable_store_with_rebuilt_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        |recovered| -> Result<SpatialIndexSet, moirai_spatial_index::SpatialError> {
            let mut index =
                SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")?;
            index.rebuild_with_cancellation(&UnifiedEngine::new(recovered.clone()), 1, || true)?;
            Ok(SpatialIndexSet {
                index,
                generation: 1,
            })
        },
    ) else {
        panic!("interrupted rebuild was published");
    };
    assert!(matches!(
        error,
        DurableError::RecoveryValidation(summary)
            if summary.contains("spatial execution interrupted")
    ));

    let (_, _, indexes) = open_durable_store_with_rebuilt_indexes(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
        |recovered| -> Result<SpatialIndexSet, moirai_spatial_index::SpatialError> {
            let mut index =
                SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")?;
            index.rebuild(&UnifiedEngine::new(recovered.clone()), 2)?;
            Ok(SpatialIndexSet {
                index,
                generation: 2,
            })
        },
    )
    .expect("retry rebuild");
    assert_eq!(indexes.index.len(), 1);
    assert_eq!(indexes.index.generation(), 2);
}
