#![allow(missing_docs)]

use moirai_core_types::{DenseVector, TensorData};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError};
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine, VectorEngineError};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn embedding() -> Embedding {
    Embedding::Dense(DenseVector::new(vec![1.0]).expect("finite vector"))
}

#[test]
fn collection_drop_rolls_back_at_every_mutation_and_preserves_other_namespaces() {
    for fail_at in 1..=4 {
        let inner = MemoryStore::new();
        let store = InjectedStore::new(inner.clone());
        let engine = VectorEngine::new(store.clone());
        for name in ["items", "items_extra"] {
            engine
                .create_collection(name, 1, DistanceMetric::Cosine)
                .expect("collection");
            for key in ["a", "b", "c"] {
                engine
                    .upsert(name, key, embedding(), Metadata::new())
                    .expect("insert");
            }
        }
        inner
            .put("unrelated/record".to_owned(), TensorData::new())
            .expect("unrelated record");
        let before = inner.scan_prefix("").expect("snapshot");
        store.arm(fail_at);
        assert!(matches!(
            engine.drop_collection("items"),
            Err(VectorEngineError::Store(StoreError::LockPoisoned))
        ));
        assert!(store.calls.load(Ordering::SeqCst) >= fail_at);
        assert_eq!(inner.scan_prefix("").expect("snapshot"), before);
        store.disarm();
        let reopened = VectorEngine::new(store);
        assert_eq!(reopened.items("items").expect("restored items").len(), 3);
        reopened.drop_collection("items").expect("successful drop");
        let expected = before
            .into_iter()
            .filter(|(key, _)| {
                key != "_meta:vector:items" && !key.starts_with("vector:items:item:")
            })
            .collect::<Vec<_>>();
        assert_eq!(inner.scan_prefix("").expect("snapshot"), expected);
        assert!(matches!(
            reopened.collection("items"),
            Err(VectorEngineError::CollectionNotFound(_))
        ));
        assert_eq!(
            reopened
                .items("items_extra")
                .expect("other collection")
                .len(),
            3
        );
    }
}

#[test]
fn delete_failure_and_missing_collection_rejection_preserve_state() {
    let inner = MemoryStore::new();
    let store = InjectedStore::new(inner.clone());
    let engine = VectorEngine::new(store.clone());
    engine
        .create_collection("items", 1, DistanceMetric::DotProduct)
        .expect("collection");
    engine
        .upsert("items", "kept", embedding(), Metadata::new())
        .expect("insert");
    let before = inner.scan_prefix("").expect("snapshot");
    store.arm(1);
    assert!(matches!(
        engine.delete("items", "kept"),
        Err(VectorEngineError::Store(StoreError::LockPoisoned))
    ));
    assert_eq!(inner.scan_prefix("").expect("snapshot"), before);
    store.disarm();
    assert!(matches!(
        engine.delete("items", ""),
        Err(VectorEngineError::EmptyItemKey)
    ));
    assert!(matches!(
        engine.drop_collection("absent"),
        Err(VectorEngineError::CollectionNotFound(_))
    ));
    assert_eq!(inner.scan_prefix("").expect("snapshot"), before);
    assert_eq!(
        engine
            .delete("items", "kept")
            .expect("delete")
            .expect("previous")
            .embedding(),
        &embedding()
    );
    assert_eq!(engine.delete("items", "kept").expect("absent"), None);
    assert!(engine.items("items").expect("empty collection").is_empty());
}

#[derive(Clone)]
struct InjectedStore {
    inner: MemoryStore,
    calls: Arc<AtomicUsize>,
    fail_at: Arc<AtomicUsize>,
}

impl InjectedStore {
    fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            calls: Arc::new(AtomicUsize::new(0)),
            fail_at: Arc::new(AtomicUsize::new(usize::MAX)),
        }
    }

    fn arm(&self, fail_at: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.fail_at.store(fail_at, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.fail_at.store(usize::MAX, Ordering::SeqCst);
        self.calls.store(0, Ordering::SeqCst);
    }

    fn maybe_fail(&self) -> Result<(), StoreError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at.load(Ordering::SeqCst) {
            Err(StoreError::LockPoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for InjectedStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}
