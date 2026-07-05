#![allow(missing_docs)]

use moirai_core_types::DenseVector;
use moirai_tensor_store::MemoryStore;
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine, VectorEngineError};

fn dense(values: &[f32]) -> Embedding {
    Embedding::Dense(DenseVector::new(values.to_vec()).expect("finite non-empty vector"))
}

#[test]
fn collection_crud_and_replacement_preserve_stable_keys() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 2, DistanceMetric::Cosine)
        .expect("create collection");
    assert_eq!(
        engine.list_collections().expect("list collections").len(),
        1
    );
    assert!(
        engine
            .upsert("items", "alpha", dense(&[1.0, 0.0]), Metadata::new())
            .expect("first upsert")
            .is_none()
    );
    let replaced = engine
        .upsert("items", "alpha", dense(&[0.0, 1.0]), Metadata::new())
        .expect("replacement")
        .expect("previous item");
    assert_eq!(replaced.embedding(), &dense(&[1.0, 0.0]));
    assert_eq!(
        engine
            .get("items", "alpha")
            .expect("get item")
            .expect("item")
            .key(),
        "alpha"
    );
    assert!(
        engine
            .delete("items", "alpha")
            .expect("delete item")
            .is_some()
    );
    assert!(
        engine
            .get("items", "alpha")
            .expect("get deleted item")
            .is_none()
    );
    engine.drop_collection("items").expect("drop collection");
    assert!(matches!(
        engine.collection("items"),
        Err(VectorEngineError::CollectionNotFound(_))
    ));
}
