//! Temporary course exercises for unified query views.

use moirai_core_types::{ScalarValue, TensorData};
use moirai_tensor_store::{KeyValueStore, MemoryStore};
use moirai_unified_engine::{
    EntityKey, Properties, PropertyFilter, Provenance, UnifiedEngine, UnifiedError,
};

fn key(name: &str) -> EntityKey {
    EntityKey::new(format!("person:{name}")).expect("key")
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
