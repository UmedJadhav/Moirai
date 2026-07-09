#![allow(missing_docs)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use moirai_core_types::{
    DenseVector, ScalarValue, TensorData, TensorValue, VectorRef, cosine_similarity,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError};
use moirai_unified_engine::{
    CombinedOrder, CombinedQuery, EntityKey, PropertyFilter, Provenance, UnifiedEngine,
    UnifiedError,
};
use moirai_vector_engine::Embedding;

fn key(value: &str) -> EntityKey {
    EntityKey::new(value).expect("valid key")
}

fn dense(values: &[f32]) -> Embedding {
    Embedding::Dense(DenseVector::new(values.to_vec()).expect("valid embedding"))
}

fn properties(role: &str) -> BTreeMap<String, ScalarValue> {
    BTreeMap::from([("role".to_owned(), ScalarValue::String(role.to_owned()))])
}

#[test]
fn structured_graph_and_vector_views_share_one_authoritative_entity() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    let alice = key("user:alice");
    let query = key("user:query");
    let team = key("team:core");
    engine
        .create(
            alice.clone(),
            "person",
            properties("engineer"),
            Some(dense(&[1.0, 0.0])),
            Some("people".to_owned()),
        )
        .expect("alice");
    engine
        .create(
            query.clone(),
            "person",
            BTreeMap::new(),
            Some(dense(&[1.0, 0.0])),
            None,
        )
        .expect("query entity");
    engine
        .create(team.clone(), "team", BTreeMap::new(), None, None)
        .expect("team");
    engine
        .connect(&team, &alice, "member", true)
        .expect("membership");

    let structured = engine.entity(&alice).expect("read").expect("alice");
    let graph = engine.neighbors(&team).expect("neighbors");
    let vector = engine.find_similar(&query, 10).expect("search");
    assert_eq!(structured.table(), Some("people"));
    assert_eq!(structured.properties(), &properties("engineer"));
    assert_eq!(graph[0].properties(), structured.properties());
    assert_eq!(vector[0].entity().properties(), structured.properties());
    assert_eq!(vector[0].provenance(), Provenance::Vector);
    assert_eq!(
        engine
            .find_by_properties(
                "person",
                &PropertyFilter::Equal {
                    field: "role".to_owned(),
                    value: ScalarValue::String("engineer".to_owned()),
                },
                10,
            )
            .expect("structured search")[0]
            .provenance(),
        Provenance::Relational
    );
    assert_eq!(
        engine.find_connected(&team, 10).expect("graph search")[0].provenance(),
        Provenance::Graph
    );
    assert_eq!(store.scan_prefix("unified/entity/").expect("scan").len(), 3);
}

#[test]
fn replacing_an_embedding_changes_search_immediately() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let reference = key("user:reference");
    let first = key("user:first");
    let second = key("user:second");
    for (entity, embedding) in [
        (&reference, dense(&[1.0, 0.0])),
        (&first, dense(&[0.9, 0.1])),
        (&second, dense(&[0.1, 0.9])),
    ] {
        engine
            .create(
                entity.clone(),
                "person",
                BTreeMap::new(),
                Some(embedding),
                None,
            )
            .expect("entity");
    }
    assert_eq!(
        engine.find_similar(&reference, 2).expect("search")[0]
            .entity()
            .key(),
        &first
    );
    engine
        .set_embedding(&first, dense(&[0.0, 1.0]))
        .expect("replace");
    assert_eq!(
        engine.find_similar(&reference, 2).expect("search")[0]
            .entity()
            .key(),
        &second
    );
}

#[test]
fn deleting_an_entity_removes_graph_and_vector_visibility() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let reference = key("user:reference");
    let candidate = key("user:candidate");
    engine
        .create(
            reference.clone(),
            "person",
            BTreeMap::new(),
            Some(dense(&[1.0, 0.0])),
            None,
        )
        .expect("reference");
    engine
        .create(
            candidate.clone(),
            "person",
            BTreeMap::new(),
            Some(dense(&[0.9, 0.1])),
            None,
        )
        .expect("candidate");
    engine
        .connect(&reference, &candidate, "knows", false)
        .expect("edge");
    assert!(engine.delete(&candidate).expect("delete"));
    assert!(engine.neighbors(&reference).expect("neighbors").is_empty());
    assert!(
        engine
            .find_similar(&reference, 5)
            .expect("search")
            .is_empty()
    );
    engine.check_invariants().expect("valid state");
}

#[test]
#[allow(clippy::too_many_lines)]
fn combined_query_matches_a_slow_independent_composition() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let reference = key("user:alice");
    let connector = key("user:bob");
    engine
        .create(
            reference.clone(),
            "person",
            BTreeMap::new(),
            Some(dense(&[1.0, 0.0])),
            None,
        )
        .expect("reference");
    engine
        .create(
            connector.clone(),
            "person",
            BTreeMap::new(),
            Some(dense(&[0.0, 1.0])),
            None,
        )
        .expect("connector");
    for (name, role, vector, connected) in [
        ("user:c", "engineer", [0.9, 0.1], true),
        ("user:d", "designer", [1.0, 0.0], true),
        ("user:e", "engineer", [0.7, 0.3], false),
        ("user:f", "engineer", [0.8, 0.2], true),
    ] {
        let candidate = key(name);
        engine
            .create(
                candidate.clone(),
                "person",
                properties(role),
                Some(dense(&vector)),
                None,
            )
            .expect("candidate");
        if connected {
            engine
                .connect(&connector, &candidate, "knows", true)
                .expect("edge");
        }
    }
    let filter = PropertyFilter::Equal {
        field: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };
    let actual = engine
        .find_similar_connected(&CombinedQuery {
            label: "person",
            filter: &filter,
            similar_to: &reference,
            connected_to: &connector,
            limit: 10,
        })
        .expect("combined query");
    let vector_first = engine
        .execute_combined(
            &CombinedQuery {
                label: "person",
                filter: &filter,
                similar_to: &reference,
                connected_to: &connector,
                limit: 10,
            },
            CombinedOrder::VectorThenGraph,
        )
        .expect("vector-first execution");
    let graph_first = engine
        .execute_combined(
            &CombinedQuery {
                label: "person",
                filter: &filter,
                similar_to: &reference,
                connected_to: &connector,
                limit: 10,
            },
            CombinedOrder::GraphThenVector,
        )
        .expect("graph-first execution");
    assert_eq!(vector_first.results(), graph_first.results());
    assert_eq!(vector_first.cardinalities().len(), 5);
    assert_eq!(graph_first.cardinalities().len(), 5);

    let connected = engine
        .neighbors(&connector)
        .expect("neighbors")
        .into_iter()
        .map(|entity| entity.key().clone())
        .collect::<BTreeSet<_>>();
    let reference_embedding = engine
        .entity(&reference)
        .expect("read")
        .expect("reference")
        .embedding()
        .expect("embedding")
        .clone();
    let mut expected = engine
        .entities()
        .expect("entities")
        .into_iter()
        .filter(|entity| entity.label() == "person")
        .filter(|entity| entity.properties() == &properties("engineer"))
        .filter(|entity| connected.contains(entity.key()))
        .map(|entity| {
            let score = cosine(
                &reference_embedding,
                entity.embedding().expect("candidate embedding"),
            );
            (entity.key().clone(), score)
        })
        .collect::<Vec<_>>();
    expected.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.0.cmp(&right.0))
    });
    assert_eq!(
        actual
            .iter()
            .map(|result| result.entity().key().clone())
            .collect::<Vec<_>>(),
        expected.into_iter().map(|(key, _)| key).collect::<Vec<_>>()
    );
    assert!(
        actual
            .iter()
            .all(|result| result.provenance() == Provenance::Combined)
    );
}

fn cosine(left: &Embedding, right: &Embedding) -> f64 {
    let left = match left {
        Embedding::Dense(value) => VectorRef::from(value),
        Embedding::Sparse(value) => VectorRef::from(value),
    };
    let right = match right {
        Embedding::Dense(value) => VectorRef::from(value),
        Embedding::Sparse(value) => VectorRef::from(value),
    };
    cosine_similarity(left, right).expect("compatible vectors")
}

#[derive(Clone)]
struct FailingStore {
    inner: MemoryStore,
    mutation: Arc<AtomicUsize>,
    fail_at: Arc<AtomicUsize>,
}

impl FailingStore {
    fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            mutation: Arc::new(AtomicUsize::new(0)),
            fail_at: Arc::new(AtomicUsize::new(usize::MAX)),
        }
    }

    fn fail_on(&self, mutation: usize) {
        self.mutation.store(0, Ordering::SeqCst);
        self.fail_at.store(mutation, Ordering::SeqCst);
    }

    fn mutation(&self) -> Result<(), StoreError> {
        let current = self.mutation.fetch_add(1, Ordering::SeqCst) + 1;
        if current == self.fail_at.load(Ordering::SeqCst) {
            Err(StoreError::LockPoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for FailingStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.mutation()?;
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.mutation()?;
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}

#[test]
fn failed_creation_never_exposes_a_partial_entity() {
    let store = FailingStore::new(MemoryStore::new());
    let engine = UnifiedEngine::new(store.clone());
    let candidate = key("user:partial");
    store.fail_on(1);
    assert!(matches!(
        engine.create(
            candidate.clone(),
            "person",
            properties("engineer"),
            Some(dense(&[1.0, 0.0])),
            None,
        ),
        Err(UnifiedError::Store(_))
    ));
    assert!(
        engine
            .entity(&candidate)
            .expect("read after failure")
            .is_none()
    );
}

#[test]
fn each_failed_connection_write_rolls_back_edge_and_adjacency() {
    for failed_mutation in 1..=4 {
        let store = FailingStore::new(MemoryStore::new());
        let engine = UnifiedEngine::new(store.clone());
        let left = key("user:left");
        let right = key("user:right");
        engine
            .create(left.clone(), "person", BTreeMap::new(), None, None)
            .expect("left");
        engine
            .create(right.clone(), "person", BTreeMap::new(), None, None)
            .expect("right");
        store.fail_on(failed_mutation);
        assert!(engine.connect(&left, &right, "knows", true).is_err());
        assert!(engine.neighbors(&left).expect("left neighbors").is_empty());
        assert!(
            engine
                .neighbors(&right)
                .expect("right neighbors")
                .is_empty()
        );
        assert!(
            engine
                .edge(moirai_unified_engine::UnifiedEdgeId::new(0))
                .expect("edge read")
                .is_none()
        );
        engine.check_invariants().expect("rolled back state");
    }
}

#[test]
fn invariant_checker_rejects_dangling_reserved_adjacency() {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    engine
        .create(key("user:a"), "person", BTreeMap::new(), None, None)
        .expect("entity");
    let (storage_key, mut record) = store
        .scan_prefix("unified/entity/")
        .expect("scan")
        .into_iter()
        .next()
        .expect("stored entity");
    record
        .insert(
            "_out",
            TensorValue::Pointers(vec!["unified/edge/00000000000000000000".to_owned()]),
        )
        .expect("valid tensor field");
    store.put(storage_key, record).expect("corrupt record");
    assert!(matches!(
        engine.check_invariants(),
        Err(UnifiedError::InvariantViolation(_))
    ));
}
