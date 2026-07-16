#![allow(missing_docs)]

use std::collections::BTreeMap;

use moirai_core_types::{FiniteF64, ScalarValue};
use moirai_spatial_index::{BoundingBox, Point2, SpatialError, SpatialIndex};
use moirai_tensor_store::MemoryStore;
use moirai_unified_engine::{EntityKey, UnifiedEngine};

fn properties(x: f64, y: f64) -> BTreeMap<String, ScalarValue> {
    BTreeMap::from([
        (
            "x".to_owned(),
            ScalarValue::Float(FiniteF64::new(x).expect("finite test x")),
        ),
        (
            "y".to_owned(),
            ScalarValue::Float(FiniteF64::new(y).expect("finite test y")),
        ),
    ])
}

fn populated_engine() -> UnifiedEngine<MemoryStore> {
    let engine = UnifiedEngine::new(MemoryStore::new());
    for (key, x, y) in [
        ("place:a", 0.0, 0.0),
        ("place:b", 2.0, 0.0),
        ("place:c", 1.0, 1.0),
        ("place:d", -2.0, -2.0),
    ] {
        engine
            .create(
                EntityKey::new(key).expect("valid key"),
                "place",
                properties(x, y),
                None,
                None,
            )
            .expect("create entity");
    }
    engine
}

#[test]
fn rectangle_and_radius_match_brute_force() {
    let engine = populated_engine();
    let mut index = SpatialIndex::new("x", "y").expect("valid fields");
    index.rebuild(&engine, 7).expect("rebuild");

    let bounds = BoundingBox::new(-0.1, -0.1, 1.1, 1.1).expect("valid bounds");
    let indexed = index
        .within(bounds)
        .into_iter()
        .map(|(key, _)| key.as_str().to_owned())
        .collect::<Vec<_>>();
    let brute = engine
        .entities()
        .expect("entities")
        .into_iter()
        .filter(|entity| {
            let point = Point2::new(
                match entity.properties().get("x") {
                    Some(ScalarValue::Float(value)) => value.get(),
                    _ => unreachable!("fixture x"),
                },
                match entity.properties().get("y") {
                    Some(ScalarValue::Float(value)) => value.get(),
                    _ => unreachable!("fixture y"),
                },
            )
            .expect("fixture point");
            bounds.contains(point)
        })
        .map(|entity| entity.key().as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(indexed, brute);

    let nearby = index
        .within_radius(Point2::new(0.0, 0.0).expect("center"), 1.5)
        .expect("radius query");
    assert_eq!(
        nearby
            .iter()
            .map(|item| item.key().as_str())
            .collect::<Vec<_>>(),
        vec!["place:a", "place:c"]
    );
    assert_eq!(index.generation(), 7);
}

#[test]
fn nearest_is_stable_across_rebuilds_and_updates() {
    let engine = populated_engine();
    let mut index = SpatialIndex::new("x", "y").expect("valid fields");
    index.rebuild(&engine, 1).expect("rebuild");
    let center = Point2::new(1.0, 0.0).expect("center");
    let first = index
        .nearest(center, 3)
        .into_iter()
        .map(|item| item.key().as_str().to_owned())
        .collect::<Vec<_>>();
    index.rebuild(&engine, 2).expect("rebuild again");
    let second = index
        .nearest(center, 3)
        .into_iter()
        .map(|item| item.key().as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(first, second);
    assert_eq!(first, vec!["place:a", "place:b", "place:c"]);

    engine
        .update_properties(
            &EntityKey::new("place:d").expect("key"),
            properties(1.0, 0.0),
        )
        .expect("update");
    index.rebuild(&engine, 3).expect("rebuild after update");
    assert_eq!(index.nearest(center, 1)[0].key().as_str(), "place:d");
}

#[test]
fn malformed_geometry_is_rejected_without_replacing_index() {
    let engine = populated_engine();
    let mut index = SpatialIndex::new("x", "y").expect("valid fields");
    index.rebuild(&engine, 1).expect("initial rebuild");
    engine
        .create(
            EntityKey::new("place:bad").expect("key"),
            "place",
            BTreeMap::from([("x".to_owned(), ScalarValue::Int(3))]),
            None,
            None,
        )
        .expect("create malformed entity");
    assert!(matches!(
        index.rebuild(&engine, 2),
        Err(SpatialError::IncompleteCoordinates(_))
    ));
    assert_eq!(index.generation(), 1);
    assert_eq!(index.len(), 4);
}

#[test]
fn invalid_public_geometry_is_rejected() {
    assert!(Point2::new(f64::NAN, 0.0).is_err());
    assert!(BoundingBox::new(2.0, 0.0, 1.0, 1.0).is_err());
    let index = SpatialIndex::new("x", "y").expect("valid fields");
    assert!(
        index
            .within_radius(Point2::new(0.0, 0.0).expect("center"), -1.0)
            .is_err()
    );
}

#[test]
fn large_finite_distances_do_not_overflow_radius_comparisons() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    engine
        .create(
            EntityKey::new("place:far").expect("key"),
            "place",
            properties(8.0e307, 8.0e307),
            None,
            None,
        )
        .expect("create");
    let mut index = SpatialIndex::new("x", "y").expect("fields");
    index.rebuild(&engine, 1).expect("rebuild");
    let center = Point2::new(0.0, 0.0).expect("center");
    assert!(
        index
            .within_radius(center, 1.0e308)
            .expect("radius")
            .is_empty()
    );
    assert!(index.nearest(center, 1)[0].distance().is_finite());

    let near_limit = UnifiedEngine::new(MemoryStore::new());
    near_limit
        .create(
            EntityKey::new("place:center").expect("key"),
            "place",
            properties(1.0e308, 1.0e308),
            None,
            None,
        )
        .expect("create");
    let mut index = SpatialIndex::new("x", "y").expect("fields");
    index.rebuild(&near_limit, 1).expect("rebuild");
    assert_eq!(
        index
            .within_radius(Point2::new(1.0e308, 1.0e308).expect("center"), 1.0e308)
            .expect("overflow-aware radius")
            .len(),
        1
    );
}
