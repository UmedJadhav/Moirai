#![allow(missing_docs)]

use moirai_core_types::{DenseVector, ScalarValue, TensorData};
use std::{collections::BTreeMap, num::NonZeroUsize};

use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore};
use moirai_graph_engine::GraphEngine;
use moirai_relational_engine::{Column, ColumnType, RelationalEngine, Row, Schema};
use moirai_store_validator::{
    AuthoritativeNamespace, LiveIndexKind, NamespaceRelationship, ValidationEngine,
    ValidationPolicy, commit_transaction_validated, open_durable_store_validated, validate_store,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore};
use moirai_unified_engine::{EntityKey, UnifiedEngine};
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine};

#[test]
fn authoritative_namespace_contract_is_complete_and_pairwise_independent() {
    assert_eq!(AuthoritativeNamespace::COUNT, 4);
    assert_eq!(AuthoritativeNamespace::Relational as u8, 0);
    assert_eq!(AuthoritativeNamespace::Graph as u8, 1);
    assert_eq!(AuthoritativeNamespace::Vector as u8, 2);
    assert_eq!(AuthoritativeNamespace::Unified as u8, 3);
    assert_eq!(
        AuthoritativeNamespace::ALL,
        [
            AuthoritativeNamespace::Relational,
            AuthoritativeNamespace::Graph,
            AuthoritativeNamespace::Vector,
            AuthoritativeNamespace::Unified,
        ]
    );
    let expected_engines = [
        ValidationEngine::Relational,
        ValidationEngine::Graph,
        ValidationEngine::Vector,
        ValidationEngine::Unified,
    ];

    for (index, namespace) in AuthoritativeNamespace::ALL.into_iter().enumerate() {
        assert_eq!(namespace.validation_engine(), expected_engines[index]);
        for other in AuthoritativeNamespace::ALL {
            let expected = if namespace == other {
                NamespaceRelationship::SameAuthority
            } else {
                NamespaceRelationship::Independent
            };
            assert_eq!(namespace.relationship(other), expected);
        }
    }
}

#[test]
fn live_index_contract_names_each_authoritative_source() {
    assert_eq!(
        LiveIndexKind::RelationalRange.source_namespace(),
        AuthoritativeNamespace::Relational
    );
    assert_eq!(
        LiveIndexKind::Columnar.source_namespace(),
        AuthoritativeNamespace::Relational
    );
    assert_eq!(
        LiveIndexKind::GraphCsr.source_namespace(),
        AuthoritativeNamespace::Graph
    );
    assert_eq!(
        LiveIndexKind::VectorHnsw.source_namespace(),
        AuthoritativeNamespace::Vector
    );
    assert_eq!(
        LiveIndexKind::Spatial.source_namespace(),
        AuthoritativeNamespace::Unified
    );
}

#[test]
fn matching_names_in_independent_namespaces_do_not_create_a_cross_view_invariant() {
    let store = MemoryStore::new();
    let relational = RelationalEngine::new(store.clone());
    relational
        .create_table(
            "people",
            Schema::new(vec![
                Column::new("name", ColumnType::String, false).expect("valid column"),
            ])
            .expect("valid schema"),
        )
        .expect("create table");
    let mut row = Row::new();
    row.insert("name", ScalarValue::String("relational value".to_owned()))
        .expect("valid row field");
    relational.insert("people", row).expect("insert row");

    UnifiedEngine::new(store.clone())
        .create(
            EntityKey::new("people:0").expect("valid entity key"),
            "person",
            BTreeMap::from([(
                "name".to_owned(),
                ScalarValue::String("unified value".to_owned()),
            )]),
            None,
            Some("people".to_owned()),
        )
        .expect("create entity");

    let report = validate_store(&store, &ValidationPolicy::all())
        .expect("independent namespaces remain valid");
    assert!(report.is_valid());
}

#[test]
fn empty_store_passes_every_engine_check() {
    let report = validate_store(&MemoryStore::new(), &ValidationPolicy::all())
        .expect("empty state is valid");

    assert!(report.is_valid());
    assert_eq!(report.relational().expect("relational report").tables(), 0);
    assert_eq!(report.graph().expect("graph report").nodes(), 0);
    assert_eq!(report.vector().expect("vector report").collections(), 0);
    assert!(report.unified_checked());
}

#[test]
fn malformed_relational_namespace_is_reported_without_hiding_other_results() {
    let store = MemoryStore::new();
    store
        .put(
            "table:missing:row:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("inject malformed relational state");

    let error = validate_store(&store, &ValidationPolicy::all()).expect_err("state must fail");
    let report = error.report();

    assert_eq!(report.issues().len(), 1);
    assert_eq!(report.issues()[0].engine(), ValidationEngine::Relational);
    assert_eq!(report.issues()[0].code(), "unexpected_record");
    assert!(report.graph().is_some());
    assert!(report.vector().is_some());
    assert!(report.unified_checked());
}

#[test]
fn policy_can_exclude_an_engine_namespace() {
    let store = MemoryStore::new();
    store
        .put(
            "table:missing:row:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("inject malformed relational state");
    let policy = ValidationPolicy::all().with_relational(false);

    let report = validate_store(&store, &policy).expect("excluded namespace is not inspected");

    assert!(report.relational().is_none());
    assert!(report.is_valid());
}

#[test]
fn unknown_reserved_namespace_is_reported_with_its_key() {
    let store = MemoryStore::new();
    store
        .put("_meta:unknown".to_owned(), TensorData::new())
        .expect("inject reserved record");

    let error = validate_store(&store, &ValidationPolicy::all()).expect_err("state must fail");
    let issue = &error.report().issues()[0];

    assert_eq!(issue.engine(), ValidationEngine::Storage);
    assert_eq!(issue.code(), "unknown_reserved_namespace");
    assert_eq!(issue.identifier(), Some("_meta:unknown"));
}

#[test]
fn issue_limit_is_enforced_without_skipping_later_audits() {
    let store = MemoryStore::new();
    store
        .put(
            "table:missing:row:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("inject malformed relational state");
    store
        .put(
            "vector:missing:item:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("inject malformed vector state");
    let policy = ValidationPolicy::all().with_issue_limit(NonZeroUsize::MIN);

    let error = validate_store(&store, &policy).expect_err("state must fail");
    let report = error.report();

    assert_eq!(report.issues().len(), 1);
    assert!(report.issues_truncated());
    assert!(report.graph().is_some());
    assert!(report.unified_checked());
}

#[test]
fn graph_audit_contributes_multiple_violations_to_one_report() {
    let store = MemoryStore::new();
    for key in ["graph:unknown:a", "graph:unknown:b"] {
        store
            .put(key.to_owned(), TensorData::new())
            .expect("inject malformed graph state");
    }

    let error = validate_store(&store, &ValidationPolicy::all()).expect_err("state must fail");
    let graph_issues = error
        .report()
        .issues()
        .iter()
        .filter(|issue| issue.engine() == ValidationEngine::Graph)
        .collect::<Vec<_>>();

    assert_eq!(graph_issues.len(), 2);
    assert!(
        graph_issues
            .iter()
            .all(|issue| issue.code() == "unexpected_record")
    );
    assert_eq!(
        error
            .report()
            .graph()
            .expect("graph audit completed")
            .violations()
            .len(),
        2
    );
}

#[test]
fn recovery_adapter_rejects_persisted_invalid_state() {
    let directory = tempfile::tempdir().expect("temporary directory");
    {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        let mut transaction = store.begin().expect("begin transaction");
        transaction
            .put(
                "table:missing:row:00000000000000000001".to_owned(),
                TensorData::new(),
            )
            .expect("stage malformed state");
        transaction.commit().expect("persist malformed state");
    }

    let result = open_durable_store_validated(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
    );

    assert!(matches!(result, Err(DurableError::RecoveryValidation(_))));
}

#[test]
fn transaction_adapter_rejects_invalid_merged_view_without_publication() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let (store, _) =
        DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("open durable store");
    let mut transaction = store.begin().expect("begin transaction");
    transaction
        .put(
            "table:missing:row:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("stage malformed state");

    let result = commit_transaction_validated(transaction, &ValidationPolicy::all());

    assert!(matches!(result, Err(DurableError::Validation(_))));
    assert!(
        store
            .get("table:missing:row:00000000000000000001")
            .expect("read store")
            .is_none()
    );
}

#[test]
fn valid_store_report_is_stable_across_recovery() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let before = {
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");

        let relational = RelationalEngine::new(store.clone());
        relational
            .create_table(
                "recovery_records",
                Schema::new(vec![
                    Column::new("name", ColumnType::String, false).expect("valid column"),
                ])
                .expect("valid schema"),
            )
            .expect("create relational table");
        let mut row = Row::new();
        row.insert("name", ScalarValue::String("durable row".to_owned()))
            .expect("valid row field");
        relational
            .insert("recovery_records", row)
            .expect("insert relational row");

        GraphEngine::new(store.clone())
            .create_node("durable node", BTreeMap::new())
            .expect("create graph node");

        let vector = VectorEngine::new(store.clone());
        vector
            .create_collection("recovery_vectors", 2, DistanceMetric::Cosine)
            .expect("create vector collection");
        vector
            .upsert(
                "recovery_vectors",
                "durable-item",
                Embedding::Dense(
                    DenseVector::new(vec![1.0, 0.0]).expect("finite non-empty vector"),
                ),
                Metadata::new(),
            )
            .expect("insert vector item");

        UnifiedEngine::new(store.clone())
            .create(
                EntityKey::new("recovery:entity").expect("valid entity key"),
                "durable entity",
                BTreeMap::from([(
                    "name".to_owned(),
                    ScalarValue::String("durable entity".to_owned()),
                )]),
                None,
                Some("recovery_records".to_owned()),
            )
            .expect("create unified entity");

        let report = validate_store(&store, &ValidationPolicy::all()).expect("valid state");
        assert_eq!(report.relational().expect("relational report").tables(), 1);
        assert_eq!(report.graph().expect("graph report").nodes(), 1);
        assert_eq!(report.vector().expect("vector report").collections(), 1);
        assert_eq!(report.unified().expect("unified report").entities(), 1);
        store.create_snapshot().expect("create snapshot");
        report
    };

    let (store, _) = open_durable_store_validated(
        directory.path(),
        DurabilityLevel::Sync,
        &ValidationPolicy::all(),
    )
    .expect("recover valid state");
    let after = validate_store(&store, &ValidationPolicy::all()).expect("valid recovered state");

    assert_eq!(before, after);
}
