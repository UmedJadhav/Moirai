//! Temporary course exercises for unified query views.

use moirai_core_types::{DenseVector, ScalarValue, SparseVector, TensorData, VectorError};
use moirai_tensor_store::{KeyValueStore, MemoryStore};
use moirai_unified_engine::{
    CombinedOrder, CombinedQuery, EntityKey, Properties, PropertyFilter, Provenance, UnifiedEngine,
    UnifiedError,
};
use moirai_vector_engine::{Embedding, RankedScore};

fn dense(values: Vec<f32>) -> Embedding {
    Embedding::Dense(DenseVector::new(values).expect("dense"))
}

fn ranked_setup() -> (MemoryStore, UnifiedEngine<MemoryStore>) {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    for (name, embedding) in [
        ("reference", Some(dense(vec![1.0, 0.0]))),
        ("z", Some(dense(vec![-1.0, 0.0]))),
        (
            "b",
            Some(Embedding::Sparse(
                SparseVector::new(2, vec![0], vec![1.0]).expect("sparse"),
            )),
        ),
        ("a", Some(dense(vec![1.0, 0.0]))),
        ("c", Some(dense(vec![0.0, 1.0]))),
        ("absent", None),
    ] {
        engine
            .create(key(name), "person", Properties::new(), embedding, None)
            .expect("create");
    }
    (store, engine)
}

#[test]
fn exact_similarity_ranks_mixed_vectors_by_score_then_key() {
    let (store, _) = ranked_setup();
    let before = store.scan_prefix("").expect("before");
    for limit in [0, 1, 2, 3, 100] {
        let results = UnifiedEngine::new(store.clone())
            .find_similar(&key("reference"), limit)
            .expect("rank");
        let actual = results
            .iter()
            .map(|result| {
                assert_eq!(result.provenance(), Provenance::Vector);
                let similarity = result.score().expect("score");
                assert!(matches!(similarity, RankedScore::Similarity(_)));
                (result.entity().key().clone(), similarity.value())
            })
            .collect::<Vec<_>>();
        let expected = [("a", 1.0), ("b", 1.0), ("c", 0.0), ("z", -1.0)]
            .into_iter()
            .take(limit)
            .map(|(name, score)| (key(name), score))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn neighbor_similarity_ranks_only_adjacent_embeddings_with_combined_provenance() {
    let (store, engine) = ranked_setup();
    for (from, to) in [
        ("reference", "z"),
        ("b", "reference"),
        ("reference", "absent"),
    ] {
        engine
            .connect(&key(from), &key(to), "x", true)
            .expect("connect");
    }
    let before = store.scan_prefix("").expect("before");
    for limit in [0, 1, 100] {
        let results = engine
            .find_neighbors_by_similarity(&key("reference"), &dense(vec![1.0, 0.0]), limit)
            .expect("rank");
        assert_eq!(
            results
                .iter()
                .map(|result| {
                    assert_eq!(result.provenance(), Provenance::Combined);
                    (
                        result.entity().key().clone(),
                        result.score().expect("score").value(),
                    )
                })
                .collect::<Vec<_>>(),
            [(key("b"), 1.0), (key("z"), -1.0)]
                .into_iter()
                .take(limit)
                .collect::<Vec<_>>()
        );
    }
    assert!(matches!(
        engine.find_neighbors_by_similarity(&key("missing"), &dense(vec![1.0, 0.0]), 0),
        Err(UnifiedError::EntityNotFound(_))
    ));
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn similarity_errors_and_zero_limit_preserve_source_contract() {
    let (store, engine) = ranked_setup();
    assert!(
        engine
            .find_similar(&key("missing"), 0)
            .expect("zero")
            .is_empty()
    );
    assert!(matches!(
        engine.find_similar(&key("missing"), 1),
        Err(UnifiedError::EntityNotFound(_))
    ));
    assert!(matches!(
        engine.find_similar(&key("absent"), 1),
        Err(UnifiedError::MissingEmbedding(_))
    ));
    for (values, expected_zero_norm) in [(vec![0.0, 0.0], true), (vec![1.0, 0.0, 0.0], false)] {
        engine
            .set_embedding(&key("z"), dense(values))
            .expect("replace");
        let before = store.scan_prefix("").expect("before");
        let error = engine
            .find_similar(&key("reference"), 1)
            .expect_err("reject");
        if expected_zero_norm {
            assert!(matches!(error, UnifiedError::Vector(VectorError::ZeroNorm)));
        } else {
            assert!(matches!(
                error,
                UnifiedError::Vector(VectorError::DimensionMismatch { .. })
            ));
        }
        assert_eq!(store.scan_prefix("").expect("after"), before);
    }
}

#[test]
fn similarity_cancellation_at_every_checkpoint_returns_no_partial_result() {
    let (store, engine) = ranked_setup();
    let before = store.scan_prefix("").expect("before");
    let mut total = 0;
    let expected = engine
        .find_similar_with_cancellation(&key("reference"), 100, || {
            total += 1;
            false
        })
        .expect("complete");
    assert_eq!(expected.len(), 4);
    assert!(
        total > 10,
        "includes materialization, scoring and merge sorting"
    );
    for stop in 1..=total {
        let mut checks = 0;
        assert!(
            matches!(
                engine.find_similar_with_cancellation(&key("reference"), 100, || {
                    checks += 1;
                    checks == stop
                }),
                Err(UnifiedError::ExecutionInterrupted)
            ),
            "checkpoint {stop}"
        );
        assert_eq!(checks, stop);
        assert_eq!(store.scan_prefix("").expect("after"), before);
    }
    assert!(matches!(
        engine.find_similar_with_cancellation(&key("missing"), 0, || true),
        Err(UnifiedError::ExecutionInterrupted)
    ));
}

fn key(name: &str) -> EntityKey {
    EntityKey::new(format!("person:{name}")).expect("key")
}

fn combined_setup() -> (MemoryStore, UnifiedEngine<MemoryStore>) {
    let (store, engine) = ranked_setup();
    for name in ["reference", "a", "b", "z", "absent"] {
        engine
            .update_properties(
                &key(name),
                Properties::from([("role".into(), ScalarValue::String("engineer".into()))]),
            )
            .expect("properties");
    }
    for name in ["z", "b", "absent", "a"] {
        engine
            .connect(&key("reference"), &key(name), "knows", true)
            .expect("edge");
    }
    engine
        .create(key("team"), "team", Properties::new(), None, None)
        .expect("other label");
    (store, engine)
}

#[test]
fn combined_orders_match_hand_calculated_results_and_five_stage_counts() {
    let (store, _) = combined_setup();
    let before = store.scan_prefix("").expect("before");
    let reference = key("reference");
    let filter = equal("engineer");
    for limit in [0, 1, 2, 100] {
        let query = CombinedQuery {
            label: "person",
            filter: &filter,
            similar_to: &reference,
            connected_to: &reference,
            limit,
        };
        let expected = [(key("a"), 1.0), (key("b"), 1.0), (key("z"), -1.0)]
            .into_iter()
            .take(limit)
            .collect::<Vec<_>>();
        let reader = UnifiedEngine::new(store.clone());
        for (order, stage_counts) in [
            (CombinedOrder::VectorThenGraph, [6, 5, 4, 3, limit.min(3)]),
            (CombinedOrder::GraphThenVector, [6, 5, 4, 3, limit.min(3)]),
        ] {
            let execution = reader.execute_combined(&query, order).expect("query");
            assert_eq!(execution.cardinalities(), stage_counts);
            assert_eq!(
                execution
                    .results()
                    .iter()
                    .map(|result| {
                        assert_eq!(result.provenance(), Provenance::Combined);
                        (
                            result.entity().key().clone(),
                            result.score().expect("score").value(),
                        )
                    })
                    .collect::<Vec<_>>(),
                expected
            );
            assert_eq!(execution.clone().into_results(), execution.results());
            assert_eq!(
                reader
                    .find_similar_connected(&query)
                    .expect("default order"),
                execution.results()
            );
        }
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn combined_cancellation_at_every_checkpoint_never_returns_partial_execution() {
    let (store, engine) = combined_setup();
    let before = store.scan_prefix("").expect("before");
    let reference = key("reference");
    let query = CombinedQuery {
        label: "person",
        filter: &PropertyFilter::True,
        similar_to: &reference,
        connected_to: &reference,
        limit: 100,
    };
    for (order, expected_counts) in [
        (CombinedOrder::VectorThenGraph, [6, 6, 5, 3, 3]),
        (CombinedOrder::GraphThenVector, [6, 6, 4, 3, 3]),
    ] {
        let mut total = 0;
        let complete = engine
            .execute_combined_with_cancellation(&query, order, || {
                total += 1;
                false
            })
            .expect("complete");
        assert_eq!(complete.cardinalities(), expected_counts);
        assert!(total > 20, "scanning, filtering, scoring and sorting");
        for stop in 1..=total {
            let mut checks = 0;
            assert!(
                matches!(
                    engine.execute_combined_with_cancellation(&query, order, || {
                        checks += 1;
                        checks == stop
                    }),
                    Err(UnifiedError::ExecutionInterrupted)
                ),
                "{order:?}, checkpoint {stop}"
            );
            assert_eq!(checks, stop);
            assert_eq!(store.scan_prefix("").expect("after"), before);
        }
    }
}

#[test]
fn combined_zero_limit_still_requires_both_references_and_an_embedding() {
    let (store, engine) = combined_setup();
    let before = store.scan_prefix("").expect("before");
    for order in [
        CombinedOrder::VectorThenGraph,
        CombinedOrder::GraphThenVector,
    ] {
        for (similar, connected, missing_embedding) in [
            ("missing", "reference", false),
            ("absent", "reference", true),
            ("reference", "missing", false),
        ] {
            let query = CombinedQuery {
                label: "person",
                filter: &PropertyFilter::True,
                similar_to: &key(similar),
                connected_to: &key(connected),
                limit: 0,
            };
            let error = engine.execute_combined(&query, order).expect_err("reject");
            if missing_embedding {
                assert!(matches!(error, UnifiedError::MissingEmbedding(_)));
            } else {
                assert!(matches!(error, UnifiedError::EntityNotFound(_)));
            }
            assert!(matches!(
                engine.execute_combined_with_cancellation(&query, order, || true),
                Err(UnifiedError::ExecutionInterrupted)
            ));
        }
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn combined_stage_order_preserves_non_neighbor_dimension_error_behavior() {
    let (store, engine) = combined_setup();
    engine
        .set_embedding(&key("c"), dense(vec![1.0, 0.0, 0.0]))
        .expect("incompatible non-neighbor");
    let before = store.scan_prefix("").expect("before");
    let query = CombinedQuery {
        label: "person",
        filter: &PropertyFilter::True,
        similar_to: &key("reference"),
        connected_to: &key("reference"),
        limit: 100,
    };
    assert!(matches!(
        engine.execute_combined(&query, CombinedOrder::VectorThenGraph),
        Err(UnifiedError::Vector(VectorError::DimensionMismatch { .. }))
    ));
    let execution = engine
        .execute_combined(&query, CombinedOrder::GraphThenVector)
        .expect("filter before scoring");
    assert_eq!(execution.cardinalities(), [6, 6, 4, 3, 3]);
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn combined_can_return_similarity_reference_when_it_is_a_graph_neighbor() {
    let (store, engine) = ranked_setup();
    engine
        .connect(&key("c"), &key("reference"), "knows", true)
        .expect("edge");
    let before = store.scan_prefix("").expect("before");
    let query = CombinedQuery {
        label: "person",
        filter: &PropertyFilter::True,
        similar_to: &key("reference"),
        connected_to: &key("c"),
        limit: 100,
    };
    for (order, counts) in [
        (CombinedOrder::VectorThenGraph, [6, 6, 5, 1, 1]),
        (CombinedOrder::GraphThenVector, [6, 6, 1, 1, 1]),
    ] {
        let execution = engine.execute_combined(&query, order).expect("query");
        assert_eq!(execution.cardinalities(), counts);
        assert_eq!(execution.results()[0].entity().key(), &key("reference"));
        assert!((execution.results()[0].score().expect("score").value() - 1.0).abs() < 1e-12);
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

fn setup() -> (MemoryStore, UnifiedEngine<MemoryStore>) {
    let store = MemoryStore::new();
    let engine = UnifiedEngine::new(store.clone());
    for (name, label, role) in [
        ("z", "person", Some("engineer")),
        ("b", "person", Some("writer")),
        ("a", "person", Some("engineer")),
        ("c", "team", Some("engineer")),
        ("d", "person", None),
    ] {
        let properties = role.map_or_else(Properties::new, |role| {
            Properties::from([("role".into(), ScalarValue::String(role.into()))])
        });
        engine
            .create(key(name), label, properties, None, None)
            .expect("create");
    }
    (store, engine)
}

fn equal(role: &str) -> PropertyFilter {
    PropertyFilter::Equal {
        field: "role".into(),
        value: ScalarValue::String(role.into()),
    }
}

#[test]
fn structured_predicates_preserve_boolean_identities_and_exact_scalar_types() {
    let (store, engine) = setup();
    let before = store.scan_prefix("").expect("before");
    for (filter, expected) in [
        (PropertyFilter::True, vec!["a", "b", "d", "z"]),
        (equal("engineer"), vec!["a", "z"]),
        (PropertyFilter::And(vec![]), vec!["a", "b", "d", "z"]),
        (PropertyFilter::Or(vec![]), vec![]),
        (
            PropertyFilter::And(vec![equal("engineer"), equal("writer")]),
            vec![],
        ),
        (
            PropertyFilter::Or(vec![equal("engineer"), equal("writer")]),
            vec!["a", "b", "z"],
        ),
        (
            PropertyFilter::Not(Box::new(equal("engineer"))),
            vec!["b", "d"],
        ),
        (
            PropertyFilter::Equal {
                field: "role".into(),
                value: ScalarValue::Bool(true),
            },
            vec![],
        ),
        (
            PropertyFilter::Equal {
                field: "absent".into(),
                value: ScalarValue::Null,
            },
            vec![],
        ),
    ] {
        for limit in [0, 1, 2, 100] {
            let results = engine
                .find_by_properties("person", &filter, limit)
                .expect("query");
            let keys = results
                .iter()
                .map(|result| result.entity().key().clone())
                .collect::<Vec<_>>();
            assert_eq!(
                keys,
                expected
                    .iter()
                    .take(limit)
                    .map(|name| key(name))
                    .collect::<Vec<_>>()
            );
            for result in results {
                assert_eq!(result.provenance(), Provenance::Relational);
                assert_eq!(result.score(), None);
                assert_eq!(
                    engine.entity(result.entity().key()).expect("read").as_ref(),
                    Some(result.entity())
                );
            }
        }
    }
    assert!(
        engine
            .find_by_properties("missing", &PropertyFilter::True, 100)
            .expect("label")
            .is_empty()
    );
    assert_eq!(store.scan_prefix("").expect("after"), before);
}

#[test]
fn connected_results_limit_canonical_neighbors_without_scores() {
    let (store, engine) = setup();
    for (from, to, directed) in [
        ("b", "z", true),
        ("a", "b", true),
        ("b", "a", false),
        ("b", "b", false),
    ] {
        engine
            .connect(&key(from), &key(to), "x", directed)
            .expect("edge");
    }
    let before = store.scan_prefix("").expect("before");
    for limit in [0, 1, 2, 100] {
        let results = UnifiedEngine::new(store.clone())
            .find_connected(&key("b"), limit)
            .expect("query");
        assert_eq!(
            results
                .iter()
                .map(|result| result.entity().key().clone())
                .collect::<Vec<_>>(),
            [key("a"), key("z")]
                .into_iter()
                .take(limit)
                .collect::<Vec<_>>()
        );
        for result in results {
            assert_eq!(result.provenance(), Provenance::Graph);
            assert_eq!(result.score(), None);
        }
    }
    assert_eq!(store.scan_prefix("").expect("after"), before);
    assert!(matches!(
        engine.find_connected(&key("missing"), 0),
        Err(UnifiedError::EntityNotFound(_))
    ));
}

#[test]
fn zero_result_limits_do_not_hide_malformed_scanned_records() {
    let (store, engine) = setup();
    store
        .put("unified/entity/706572736f6e3a7a".into(), TensorData::new())
        .expect("fixture");
    let before = store.scan_prefix("").expect("before");
    assert!(matches!(
        engine.find_by_properties("person", &PropertyFilter::True, 0),
        Err(UnifiedError::CorruptData(_))
    ));
    assert_eq!(store.scan_prefix("").expect("after"), before);
}
