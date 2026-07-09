//! Temporary course exercises for entity decoding and property replacement.

use moirai_core_types::{DenseVector, ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, MemoryStore};
use moirai_unified_engine::{
    EntityKey, Properties, UnifiedEngine, UnifiedError, UnifiedInvariantCode,
    UnifiedInvariantViolation,
};
use moirai_vector_engine::{Embedding, MAX_VECTOR_DIMENSION};

#[test]
fn audit_preserves_corrupt_state_and_first_violation_matches_strict_check() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    store
        .put("unified/entity/00".into(), TensorData::new())
        .expect("malformed record");
    store
        .put("unified/mystery".into(), TensorData::new())
        .expect("unowned record");
    let before = store.scan_prefix("").expect("before");
    let report = engine.audit_invariants().expect("audit");
    assert_eq!(report.entities(), 1);
    assert_eq!(report.edges(), 0);
    assert!(!report.is_valid());
    assert_eq!(
        report
            .violations()
            .iter()
            .map(UnifiedInvariantViolation::code)
            .collect::<Vec<_>>(),
        [
            UnifiedInvariantCode::AdjacencyOrdering,
            UnifiedInvariantCode::AdjacencyOrdering,
            UnifiedInvariantCode::EntityRecord,
            UnifiedInvariantCode::UnexpectedRecord,
        ]
    );
    assert!(matches!(
        engine.check_invariants(),
        Err(UnifiedError::InvariantViolation(first)) if first == report.violations()[0]
    ));
    assert_eq!(
        UnifiedEngine::new(store.clone())
            .audit_invariants()
            .expect("new reader"),
        report
    );
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn embedding_replacement_and_removal_preserve_other_views() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let properties = Properties::from([("active".into(), ScalarValue::Bool(true))]);
    engine
        .create(
            key(),
            "person",
            properties.clone(),
            None,
            Some("people".into()),
        )
        .expect("create");
    for values in [vec![1.0, 0.0], vec![0.0, 1.0, 0.0]] {
        let embedding = Embedding::Dense(DenseVector::new(values).expect("vector"));
        let updated = engine
            .set_embedding(&key(), embedding.clone())
            .expect("set");
        assert_eq!(updated.embedding(), Some(&embedding));
        assert_eq!(updated.properties(), &properties);
        assert_eq!(updated.table(), Some("people"));
        assert_eq!(updated.label(), "person");
        assert_eq!(engine.entity(&key()).expect("read"), Some(updated));
    }
    for _ in 0..2 {
        let cleared = engine.clear_embedding(&key()).expect("clear");
        assert_eq!(cleared.embedding(), None);
        assert_eq!(cleared.properties(), &properties);
        assert_eq!(cleared.table(), Some("people"));
        assert_eq!(engine.entity(&key()).expect("read"), Some(cleared));
    }
}

#[test]
fn embedding_rejection_and_prepublication_cancellation_leave_records_unchanged() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    let embedding = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("vector"));
    engine
        .create(
            key(),
            "person",
            Properties::new(),
            Some(embedding.clone()),
            None,
        )
        .expect("create");
    let before = store.scan_prefix("").expect("before");
    let oversized =
        Embedding::Dense(DenseVector::new(vec![1.0; MAX_VECTOR_DIMENSION + 1]).expect("vector"));
    assert!(
        matches!(engine.set_embedding(&key(), oversized), Err(UnifiedError::DimensionTooLarge { maximum: MAX_VECTOR_DIMENSION, actual }) if actual == MAX_VECTOR_DIMENSION + 1)
    );
    let mut checks = 0;
    assert!(matches!(
        engine.set_embedding_with_cancellation(&key(), embedding.clone(), || {
            checks += 1;
            checks == 2
        }),
        Err(UnifiedError::ExecutionInterrupted)
    ));
    assert_eq!(checks, 2, "replacement reaches the final publication check");
    let missing = EntityKey::new("user:missing").expect("key");
    assert!(matches!(
        engine.set_embedding(&missing, embedding),
        Err(UnifiedError::EntityNotFound(_))
    ));
    assert!(matches!(
        engine.clear_embedding(&missing),
        Err(UnifiedError::EntityNotFound(_))
    ));
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

const STORAGE_KEY: &str = "unified/entity/757365723a616461";

fn key() -> EntityKey {
    EntityKey::new("user:ada").expect("key")
}

fn record() -> TensorData {
    let store = MemoryStore::new();
    UnifiedEngine::new(store.clone())
        .create(key(), "person", Properties::new(), None, None)
        .expect("create");
    store.get(STORAGE_KEY).expect("get").expect("record")
}

#[test]
fn readback_preserves_all_views_and_scans_in_canonical_order() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    assert_eq!(engine.entity(&key()).expect("missing"), None);
    for name in ["user:z", "user:a", "user:m"] {
        let key = EntityKey::new(name).expect("key");
        let created = engine
            .create(key.clone(), "person", Properties::new(), None, None)
            .expect("create");
        assert_eq!(engine.entity(&key).expect("read"), Some(created));
    }
    assert_eq!(
        engine
            .entities()
            .expect("scan")
            .iter()
            .map(|e| e.key().as_str())
            .collect::<Vec<_>>(),
        ["user:a", "user:m", "user:z"]
    );
}

#[test]
fn replacement_changes_only_properties_and_rejection_changes_nothing() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    let embedding = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("vector"));
    engine
        .create(
            key(),
            "person",
            Properties::new(),
            Some(embedding.clone()),
            Some("people".into()),
        )
        .expect("create");
    let mut data = store.get(STORAGE_KEY).expect("get").expect("record");
    data.insert("_out", TensorValue::Pointers(vec!["edge/1".into()]))
        .expect("adjacency");
    store.put(STORAGE_KEY.into(), data).expect("fixture");
    let properties = Properties::from([("role".into(), ScalarValue::String("engineer".into()))]);
    let updated = engine
        .update_properties(&key(), properties.clone())
        .expect("update");
    assert_eq!(updated.properties(), &properties);
    assert_eq!(updated.label(), "person");
    assert_eq!(updated.embedding(), Some(&embedding));
    assert_eq!(updated.table(), Some("people"));
    assert_eq!(engine.entity(&key()).expect("read"), Some(updated));
    assert_eq!(
        store
            .get(STORAGE_KEY)
            .expect("get")
            .expect("record")
            .get("_out"),
        Some(&TensorValue::Pointers(vec!["edge/1".into()]))
    );
    let before = store.scan_prefix("").expect("before");
    assert!(matches!(
        engine.update_properties(
            &key(),
            Properties::from([("_bad".into(), ScalarValue::Bool(true))])
        ),
        Err(UnifiedError::ReservedProperty(_))
    ));
    let missing = EntityKey::new("user:missing").expect("key");
    assert!(
        matches!(engine.update_properties(&missing, Properties::new()), Err(UnifiedError::EntityNotFound(found)) if found == missing)
    );
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn malformed_fields_are_typed_errors_not_partial_entities() {
    for (field, value) in [
        ("_key", TensorValue::Scalar(ScalarValue::Bool(true))),
        ("_label", TensorValue::Pointer("wrong".into())),
        ("_properties", TensorValue::Pointer("wrong".into())),
        ("_embedding", TensorValue::Pointers(vec![])),
        ("_out", TensorValue::Pointer("wrong".into())),
        ("_in", TensorValue::Pointer("wrong".into())),
        ("_table", TensorValue::Pointers(vec![])),
    ] {
        let store = MemoryStore::new();
        let mut data = record();
        data.insert(field, value).expect("fixture");
        store.put(STORAGE_KEY.into(), data).expect("put");
        assert!(
            matches!(
                UnifiedEngine::new(store).entity(&key()),
                Err(UnifiedError::CorruptData(_))
            ),
            "{field}"
        );
    }
}

#[test]
fn unordered_or_duplicate_adjacency_is_rejected_without_repair() {
    for field in ["_out", "_in"] {
        for values in [vec!["z".into(), "a".into()], vec!["a".into(), "a".into()]] {
            let store = MemoryStore::new();
            let mut data = record();
            data.insert(field, TensorValue::Pointers(values))
                .expect("fixture");
            store.put(STORAGE_KEY.into(), data.clone()).expect("put");
            let engine = UnifiedEngine::new(store.clone());
            let Err(UnifiedError::InvariantViolation(violation)) = engine.entity(&key()) else {
                panic!("typed adjacency error")
            };
            assert_eq!(violation.code(), UnifiedInvariantCode::AdjacencyOrdering);
            assert_eq!(violation.engine(), "unified");
            assert_eq!(violation.identifier(), "adjacency");
            assert!(matches!(
                engine.update_properties(&key(), Properties::new()),
                Err(UnifiedError::InvariantViolation(_))
            ));
            assert_eq!(store.get(STORAGE_KEY).expect("get"), Some(data));
        }
    }
}
