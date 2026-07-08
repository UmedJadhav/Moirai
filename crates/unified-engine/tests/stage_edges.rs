//! Temporary course exercises for atomic edge publication.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError};
use moirai_unified_engine::{
    EntityKey, Properties, UnifiedEdgeId, UnifiedEngine, UnifiedError, UnifiedInvariantCode,
};

#[test]
fn neighbors_merge_both_directions_sort_deduplicate_and_exclude_self() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    for name in ["z", "c", "isolated"] {
        engine
            .create(key(name), "person", Properties::new(), None, None)
            .expect("create");
    }
    for (from, to, directed) in [
        ("a", "z", true),
        ("c", "a", true),
        ("a", "b", false),
        ("a", "b", true),
        ("a", "a", false),
    ] {
        engine
            .connect(&key(from), &key(to), "x", directed)
            .expect("edge");
    }
    let before = store.scan_prefix("").expect("before");
    for reopened in [false, true] {
        let reader = if reopened {
            UnifiedEngine::new(store.clone())
        } else {
            engine.clone()
        };
        let neighbors = reader.neighbors(&key("a")).expect("neighbors");
        assert_eq!(
            neighbors
                .iter()
                .map(|entity| entity.key().clone())
                .collect::<Vec<_>>(),
            [key("b"), key("c"), key("z")]
        );
        assert_eq!(
            reader.neighbors(&key("z")).expect("incoming")[0].key(),
            &key("a")
        );
        assert!(
            reader
                .neighbors(&key("isolated"))
                .expect("isolated")
                .is_empty()
        );
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn neighbor_cancellation_returns_no_partial_result_at_every_checkpoint() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    engine
        .connect(&key("a"), &key("b"), "x", false)
        .expect("edge");
    let before = store.scan_prefix("").expect("before");
    for stop in 1..=4 {
        let mut checks = 0;
        let result = engine.neighbors_with_cancellation(&key("a"), || {
            checks += 1;
            checks == stop
        });
        if stop <= 3 {
            assert!(matches!(result, Err(UnifiedError::ExecutionInterrupted)));
            assert_eq!(checks, stop);
        } else {
            assert_eq!(result.expect("completed")[0].key(), &key("b"));
            assert_eq!(checks, 3);
        }
        assert_eq!(store.scan_prefix("").expect("after"), before);
    }
    assert!(matches!(
        engine.neighbors_with_cancellation(&key("missing"), || true),
        Err(UnifiedError::ExecutionInterrupted)
    ));
    assert!(matches!(engine.neighbors(&key("missing")),
        Err(UnifiedError::EntityNotFound(found)) if found == key("missing")));
}

#[test]
fn neighbors_reject_missing_edges_unrelated_edges_and_missing_opposite_entities() {
    for corruption in ["missing edge", "unrelated edge", "missing endpoint"] {
        let store = MemoryStore::new();
        let engine = setup(store.clone());
        let edge = engine
            .connect(&key("a"), &key("b"), "x", true)
            .expect("edge");
        let edge_key = "unified/edge/00000000000000000000";
        match corruption {
            "missing edge" => {
                store.delete(edge_key).expect("fixture");
            }
            "unrelated edge" => {
                engine.disconnect(edge.id()).expect("disconnect");
                engine
                    .connect(&key("b"), &key("b"), "self", true)
                    .expect("loop");
                let storage = "unified/entity/706572736f6e3a61";
                let mut entity = store.get(storage).expect("get").expect("entity");
                entity
                    .insert(
                        "_out",
                        TensorValue::Pointers(vec!["unified/edge/00000000000000000001".into()]),
                    )
                    .expect("pointer");
                store.put(storage.into(), entity).expect("fixture");
            }
            "missing endpoint" => {
                store
                    .delete("unified/entity/706572736f6e3a62")
                    .expect("fixture");
            }
            _ => unreachable!(),
        }
        let before = store.scan_prefix("").expect("before");
        match engine.neighbors(&key("a")).expect_err("reject corruption") {
            UnifiedError::InvariantViolation(violation) => {
                assert_ne!(corruption, "missing endpoint");
                assert_eq!(violation.code(), UnifiedInvariantCode::AdjacencyContents);
                assert_eq!(
                    violation.message(),
                    if corruption == "missing edge" {
                        "adjacent edge is missing"
                    } else {
                        "adjacency points to an unrelated edge"
                    }
                );
            }
            UnifiedError::EntityNotFound(found) => {
                assert_eq!(corruption, "missing endpoint");
                assert_eq!(found, key("b"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(store.scan_prefix("").expect("after"), before);
    }
}

fn key(name: &str) -> EntityKey {
    EntityKey::new(format!("person:{name}")).expect("key")
}

#[test]
fn deleting_entity_removes_incident_edges_and_preserves_unrelated_state() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    engine
        .create(key("c"), "person", Properties::new(), None, None)
        .expect("c");
    let mut incident = Vec::new();
    for (from, to, directed) in [
        ("a", "b", true),
        ("b", "a", true),
        ("a", "b", false),
        ("c", "a", false),
        ("a", "a", true),
        ("a", "a", false),
    ] {
        incident.push(
            engine
                .connect(&key(from), &key(to), "x", directed)
                .expect("edge"),
        );
    }
    let unrelated = engine
        .connect(&key("b"), &key("c"), "other", false)
        .expect("other");
    let metadata = store.get("unified/meta").expect("metadata");
    assert!(engine.delete(&key("a")).expect("delete"));
    assert_eq!(engine.entity(&key("a")).expect("read"), None);
    for edge in incident {
        assert_eq!(engine.edge(edge.id()).expect("removed"), None);
    }
    assert_eq!(
        engine.edge(unrelated.id()).expect("unrelated"),
        Some(unrelated)
    );
    assert_eq!(engine.neighbors(&key("b")).expect("b")[0].key(), &key("c"));
    assert_eq!(engine.neighbors(&key("c")).expect("c")[0].key(), &key("b"));
    assert_eq!(store.get("unified/meta").expect("metadata"), metadata);
    let before = store.scan_prefix("").expect("before");
    assert!(!engine.delete(&key("a")).expect("absent"));
    assert_eq!(store.scan_prefix("").expect("after"), before);
    let reopened = UnifiedEngine::new(store);
    reopened
        .create(key("a"), "person", Properties::new(), None, None)
        .expect("recreate");
    assert_eq!(
        reopened
            .connect(&key("a"), &key("b"), "new", true)
            .expect("new")
            .id()
            .get(),
        7
    );
}

#[test]
fn deleting_entity_rolls_back_all_incident_edges_on_each_survivor_write_failure() {
    for fail_at in 1..=2 {
        let store = FailingStore {
            inner: MemoryStore::new(),
            fail_at: Arc::new(AtomicUsize::new(0)),
            puts: Arc::new(AtomicUsize::new(0)),
        };
        let engine = setup(store.clone());
        engine
            .create(key("c"), "person", Properties::new(), None, None)
            .expect("c");
        for (from, to) in [("a", "b"), ("a", "b"), ("c", "a"), ("a", "a")] {
            engine
                .connect(&key(from), &key(to), "x", false)
                .expect("edge");
        }
        let before = store.scan_prefix("").expect("before");
        store.puts.store(0, Ordering::SeqCst);
        store.fail_at.store(fail_at, Ordering::SeqCst);
        assert!(matches!(
            engine.delete(&key("a")),
            Err(UnifiedError::Store(StoreError::LockPoisoned))
        ));
        assert_eq!(store.scan_prefix("").expect("rollback"), before);
        store.fail_at.store(0, Ordering::SeqCst);
        let reopened = UnifiedEngine::new(store);
        assert!(reopened.delete(&key("a")).expect("confirmed rollback"));
        assert!(reopened.neighbors(&key("b")).expect("b").is_empty());
        assert!(reopened.neighbors(&key("c")).expect("c").is_empty());
    }
}

#[test]
fn deleting_entity_rejects_missing_incident_records_before_mutation() {
    for missing in [
        "unified/edge/00000000000000000000",
        "unified/entity/706572736f6e3a62",
    ] {
        let store = MemoryStore::new();
        let engine = setup(store.clone());
        engine
            .connect(&key("a"), &key("b"), "x", true)
            .expect("edge");
        store.delete(missing).expect("corruption fixture");
        let before = store.scan_prefix("").expect("before");
        if missing.starts_with("unified/edge/") {
            assert!(
                matches!(engine.delete(&key("a")), Err(UnifiedError::InvariantViolation(v))
                if v.code() == UnifiedInvariantCode::AdjacencyContents)
            );
        } else {
            assert!(
                matches!(engine.delete(&key("a")), Err(UnifiedError::EntityNotFound(found)) if found == key("b"))
            );
        }
        assert_eq!(store.scan_prefix("").expect("after"), before);
    }
}

fn setup<S: KeyValueStore>(store: S) -> UnifiedEngine<S> {
    let engine = UnifiedEngine::new(store);
    for name in ["a", "b"] {
        engine
            .create(key(name), "person", Properties::new(), None, None)
            .expect("create");
    }
    engine
}

fn adjacency(store: &MemoryStore, name: &str, field: &str) -> Vec<String> {
    let storage = match name {
        "a" => "unified/entity/706572736f6e3a61",
        "b" => "unified/entity/706572736f6e3a62",
        _ => unreachable!(),
    };
    match store.get(storage).expect("get").expect("record").get(field) {
        Some(TensorValue::Pointers(values)) => values.clone(),
        _ => panic!("missing adjacency"),
    }
}

#[test]
fn directed_parallel_and_undirected_edges_preserve_sorted_endpoint_views() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    assert_eq!(engine.edge(UnifiedEdgeId::new(0)).expect("missing"), None);
    for (id, directed) in [(0, true), (1, true), (2, false)] {
        let edge = engine
            .connect(&key("a"), &key("b"), "knows", directed)
            .expect("connect");
        assert_eq!(edge.id().get(), id);
        assert_eq!(edge.from(), &key("a"));
        assert_eq!(edge.to(), &key("b"));
        assert_eq!(edge.label(), "knows");
        assert_eq!(edge.is_directed(), directed);
        assert_eq!(engine.edge(edge.id()).expect("read"), Some(edge));
    }
    let all = vec![
        "unified/edge/00000000000000000000".to_string(),
        "unified/edge/00000000000000000001".to_string(),
        "unified/edge/00000000000000000002".to_string(),
    ];
    assert_eq!(adjacency(&store, "a", "_out"), all);
    assert_eq!(adjacency(&store, "b", "_in"), all);
    assert_eq!(adjacency(&store, "a", "_in"), [all[2].clone()]);
    assert_eq!(adjacency(&store, "b", "_out"), [all[2].clone()]);
    let reopened = UnifiedEngine::new(store);
    assert_eq!(
        reopened
            .connect(&key("b"), &key("a"), "next", true)
            .expect("reopen")
            .id()
            .get(),
        3
    );
}

#[test]
fn self_loops_merge_both_views_without_duplicate_pointers() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    for directed in [true, false] {
        engine
            .connect(&key("a"), &key("a"), "self", directed)
            .expect("loop");
    }
    let expected = [
        "unified/edge/00000000000000000000",
        "unified/edge/00000000000000000001",
    ];
    assert_eq!(adjacency(&store, "a", "_in"), expected);
    assert_eq!(adjacency(&store, "a", "_out"), expected);
    assert!(adjacency(&store, "b", "_in").is_empty());
    assert!(adjacency(&store, "b", "_out").is_empty());
}

#[test]
fn rejection_and_every_cancellation_checkpoint_leave_allocator_and_entities_unchanged() {
    for target in ["a", "b"] {
        let store = MemoryStore::new();
        let engine = setup(store.clone());
        let before = store.scan_prefix("").expect("before");
        assert!(matches!(
            engine.connect(&key("a"), &key("b"), "", true),
            Err(UnifiedError::EmptyLabel)
        ));
        assert!(matches!(
            engine.connect(&key("a"), &key("missing"), "x", true),
            Err(UnifiedError::EntityNotFound(_))
        ));
        let mut completed = false;
        for stop in 1..100 {
            let mut checks = 0;
            let result =
                engine.connect_with_cancellation(&key("a"), &key(target), "x", false, || {
                    checks += 1;
                    checks == stop
                });
            if let Ok(edge) = result {
                assert_eq!(edge.id().get(), 0);
                assert!(checks < stop);
                completed = true;
                break;
            }
            assert!(matches!(result, Err(UnifiedError::ExecutionInterrupted)));
            assert_eq!(checks, stop);
            assert_eq!(store.scan_prefix("").expect("after"), before);
        }
        assert!(completed, "trace must reach publication");
    }
}

#[derive(Clone)]
struct FailingStore {
    inner: MemoryStore,
    fail_at: Arc<AtomicUsize>,
    puts: Arc<AtomicUsize>,
}

impl KeyValueStore for FailingStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }
    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        if self.puts.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_at.load(Ordering::SeqCst) {
            return Err(StoreError::LockPoisoned);
        }
        self.inner.put(key, value)
    }
    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.delete(key)
    }
    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}

#[test]
fn each_batch_write_failure_rolls_back_and_does_not_consume_identifier() {
    for (target, writes) in [("a", 3), ("b", 4)] {
        for fail_at in 1..=writes {
            let store = FailingStore {
                inner: MemoryStore::new(),
                fail_at: Arc::new(AtomicUsize::new(0)),
                puts: Arc::new(AtomicUsize::new(0)),
            };
            let engine = setup(store.clone());
            let before = store.scan_prefix("").expect("before");
            store.puts.store(0, Ordering::SeqCst);
            store.fail_at.store(fail_at, Ordering::SeqCst);
            assert!(matches!(
                engine.connect(&key("a"), &key(target), "x", false),
                Err(UnifiedError::Store(StoreError::LockPoisoned))
            ));
            assert_eq!(store.scan_prefix("").expect("rollback"), before);
            store.fail_at.store(0, Ordering::SeqCst);
            let reopened = UnifiedEngine::new(store);
            assert_eq!(
                reopened
                    .connect(&key("a"), &key(target), "x", false)
                    .expect("retry after confirmed rollback")
                    .id()
                    .get(),
                0
            );
        }
    }
}

#[test]
fn exhausted_identifier_rejects_without_wrapping_or_mutation() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    let mut metadata = TensorData::new();
    metadata
        .insert(
            "_metadata",
            TensorValue::Scalar(ScalarValue::Bytes(
                format!("{{\"next_edge_id\":{}}}", u64::MAX).into_bytes(),
            )),
        )
        .expect("metadata");
    store.put("unified/meta".into(), metadata).expect("fixture");
    let before = store.scan_prefix("").expect("before");
    assert!(matches!(
        engine.connect(&key("a"), &key("b"), "x", true),
        Err(UnifiedError::IdentifierExhausted)
    ));
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn disconnect_removes_only_selected_edge_and_never_rewinds_allocator() {
    for target in ["a", "b"] {
        for directed in [true, false] {
            let store = MemoryStore::new();
            let engine = setup(store.clone());
            let first = engine
                .connect(&key("a"), &key(target), "first", directed)
                .expect("first");
            let second = engine
                .connect(&key("a"), &key(target), "second", directed)
                .expect("second");
            let metadata = store.get("unified/meta").expect("metadata");
            assert!(engine.disconnect(first.id()).expect("disconnect"));
            assert_eq!(engine.edge(first.id()).expect("removed"), None);
            assert_eq!(
                engine.edge(second.id()).expect("retained"),
                Some(second.clone())
            );
            for name in ["a", "b"] {
                for field in ["_out", "_in"] {
                    assert!(
                        !adjacency(&store, name, field)
                            .contains(&"unified/edge/00000000000000000000".into())
                    );
                }
            }
            assert_eq!(
                adjacency(&store, "a", "_out"),
                ["unified/edge/00000000000000000001"]
            );
            assert_eq!(
                adjacency(&store, target, "_in"),
                ["unified/edge/00000000000000000001"]
            );
            assert_eq!(store.get("unified/meta").expect("metadata"), metadata);
            let before = store.scan_prefix("").expect("before");
            assert!(!engine.disconnect(first.id()).expect("absent"));
            assert_eq!(store.scan_prefix("").expect("after"), before);
            let reopened = UnifiedEngine::new(store);
            assert!(reopened.disconnect(second.id()).expect("second"));
            assert_eq!(
                reopened
                    .connect(&key("a"), &key(target), "next", directed)
                    .expect("next")
                    .id()
                    .get(),
                2
            );
        }
    }
}

#[test]
fn disconnect_endpoint_write_failures_restore_edge_and_both_views() {
    for (target, writes) in [("a", 1), ("b", 2)] {
        for fail_at in 1..=writes {
            let store = FailingStore {
                inner: MemoryStore::new(),
                fail_at: Arc::new(AtomicUsize::new(0)),
                puts: Arc::new(AtomicUsize::new(0)),
            };
            let engine = setup(store.clone());
            let edge = engine
                .connect(&key("a"), &key(target), "x", false)
                .expect("edge");
            let before = store.scan_prefix("").expect("before");
            store.puts.store(0, Ordering::SeqCst);
            store.fail_at.store(fail_at, Ordering::SeqCst);
            assert!(matches!(
                engine.disconnect(edge.id()),
                Err(UnifiedError::Store(StoreError::LockPoisoned))
            ));
            assert_eq!(store.scan_prefix("").expect("rollback"), before);
            assert_eq!(
                engine.edge(edge.id()).expect("edge restored"),
                Some(edge.clone())
            );
            store.fail_at.store(0, Ordering::SeqCst);
            assert!(
                UnifiedEngine::new(store)
                    .disconnect(edge.id())
                    .expect("confirmed rollback")
            );
        }
    }
}

#[test]
fn disconnect_rejects_missing_endpoints_without_deleting_edge() {
    let store = MemoryStore::new();
    let engine = setup(store.clone());
    let edge = engine
        .connect(&key("a"), &key("b"), "x", true)
        .expect("edge");
    store
        .delete("unified/entity/706572736f6e3a62")
        .expect("corruption fixture");
    let before = store.scan_prefix("").expect("before");
    assert!(
        matches!(engine.disconnect(edge.id()), Err(UnifiedError::EntityNotFound(found)) if found == key("b"))
    );
    assert_eq!(store.scan_prefix("").expect("after"), before);
}
