//! Temporary course exercises for authoritative creation and rejection.

use moirai_core_types::{DenseVector, ScalarValue, TensorValue};
use moirai_tensor_store::{KeyValueStore, MemoryStore};
use moirai_unified_engine::{EntityKey, Properties, UnifiedEngine, UnifiedError};
use moirai_vector_engine::{Embedding, MAX_VECTOR_DIMENSION};

fn key() -> EntityKey {
    EntityKey::new("user:ada").expect("canonical key")
}

#[test]
fn creation_publishes_one_record_with_all_views_and_canonical_bytes() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    let properties = Properties::from([("role".into(), ScalarValue::String("engineer".into()))]);
    let embedding = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding"));
    let entity = engine
        .create(
            key(),
            "person",
            properties.clone(),
            Some(embedding.clone()),
            Some("people".into()),
        )
        .expect("create");
    assert_eq!(entity.key(), &key());
    assert_eq!(entity.label(), "person");
    assert_eq!(entity.properties(), &properties);
    assert_eq!(entity.embedding(), Some(&embedding));
    assert_eq!(entity.table(), Some("people"));
    let records = store.scan_prefix("").expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0, "unified/entity/757365723a616461");
    let data = &records[0].1;
    assert_eq!(
        data.get("_key"),
        Some(&TensorValue::Pointer("user:ada".into()))
    );
    assert_eq!(
        data.get("_properties"),
        Some(&TensorValue::Scalar(ScalarValue::Bytes(
            br#"{"role":{"string":"engineer"}}"#.to_vec()
        )))
    );
    assert_eq!(data.get("_out"), Some(&TensorValue::Pointers(vec![])));
    assert_eq!(data.get("_in"), Some(&TensorValue::Pointers(vec![])));
}

#[test]
fn invalid_creation_leaves_the_store_empty() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    assert!(matches!(
        engine.create(key(), "", Properties::new(), None, None),
        Err(UnifiedError::EmptyLabel)
    ));
    assert!(
        matches!(engine.create(key(), "person", Properties::from([("_key".into(), ScalarValue::Bool(true))]), None, None), Err(UnifiedError::ReservedProperty(name)) if name == "_key")
    );
    assert!(matches!(
        engine.create(
            key(),
            "person",
            Properties::new(),
            None,
            Some(String::new())
        ),
        Err(UnifiedError::InvalidTable)
    ));
    let embedding = Embedding::Dense(
        DenseVector::new(vec![1.0; MAX_VECTOR_DIMENSION + 1]).expect("finite vector"),
    );
    assert!(
        matches!(engine.create(key(), "person", Properties::new(), Some(embedding), None), Err(UnifiedError::DimensionTooLarge { maximum: MAX_VECTOR_DIMENSION, actual }) if actual == MAX_VECTOR_DIMENSION + 1)
    );
    assert!(store.scan_prefix("").expect("unchanged").is_empty());
}

#[test]
fn duplicate_creation_and_cancellation_never_replace_existing_data() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    assert!(matches!(
        engine.create_with_cancellation(key(), "person", Properties::new(), None, None, || true),
        Err(UnifiedError::ExecutionInterrupted)
    ));
    assert!(store.scan_prefix("").expect("empty").is_empty());
    engine
        .create(key(), "person", Properties::new(), None, None)
        .expect("create");
    let before = store.scan_prefix("").expect("before");
    assert!(
        matches!(engine.create(key(), "other", Properties::new(), None, None), Err(UnifiedError::EntityExists(existing)) if existing == key())
    );
    assert_eq!(store.scan_prefix("").expect("after"), before);
}
