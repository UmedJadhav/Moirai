#![allow(missing_docs)]

use std::{collections::BTreeMap, sync::mpsc, thread};

use moirai_core_types::{FiniteF64, ScalarValue};
use moirai_spatial_index::{BoundingBox, Point2, SpatialError, SpatialGeometry, SpatialIndex};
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

fn bounds_properties(
    min_x: f64,
    min_y: f64,
    max_x: f64,
    max_y: f64,
) -> BTreeMap<String, ScalarValue> {
    [
        ("min_x", min_x),
        ("min_y", min_y),
        ("max_x", max_x),
        ("max_y", max_y),
    ]
    .into_iter()
    .map(|(name, value)| {
        (
            name.to_owned(),
            ScalarValue::Float(FiniteF64::new(value).expect("finite bound")),
        )
    })
    .collect()
}

fn geometry_index() -> SpatialIndex {
    SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")
        .expect("geometry fields")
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

#[test]
fn mixed_geometry_intersection_is_inclusive_and_distance_is_minimum() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    for (key, properties) in [
        ("shape:point", properties(1.0, 1.0)),
        ("shape:inside", bounds_properties(0.25, 0.25, 0.75, 0.75)),
        ("shape:touch", bounds_properties(2.0, 0.0, 3.0, 1.0)),
        ("shape:outside", bounds_properties(2.1, 2.1, 3.0, 3.0)),
    ] {
        engine
            .create(
                EntityKey::new(key).expect("key"),
                "shape",
                properties,
                None,
                None,
            )
            .expect("geometry");
    }
    let mut index = geometry_index();
    index.rebuild(&engine, 1).expect("rebuild");
    let query = BoundingBox::new(0.0, 0.0, 2.0, 2.0).expect("query");
    assert_eq!(
        index
            .intersecting(query)
            .into_iter()
            .map(|(key, _)| key.as_str().to_owned())
            .collect::<Vec<_>>(),
        vec!["shape:inside", "shape:point", "shape:touch"]
    );

    let center = Point2::new(0.5, 0.5).expect("center");
    let nearby = index
        .geometries_within_radius(center, 0.75)
        .expect("radius");
    assert_eq!(
        nearby
            .iter()
            .map(|item| (item.key().as_str(), item.distance()))
            .collect::<Vec<_>>(),
        vec![("shape:inside", 0.0), ("shape:point", 0.5_f64.hypot(0.5))]
    );
    assert!(matches!(nearby[0].geometry(), SpatialGeometry::Bounds(_)));
}

#[test]
fn malformed_bounding_geometry_preserves_the_published_generation() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    engine
        .create(
            EntityKey::new("shape:valid").expect("key"),
            "shape",
            bounds_properties(-1.0, -1.0, 1.0, 1.0),
            None,
            None,
        )
        .expect("valid geometry");
    let mut index = geometry_index();
    index.rebuild(&engine, 4).expect("initial rebuild");
    engine
        .create(
            EntityKey::new("shape:partial").expect("key"),
            "shape",
            BTreeMap::from([("min_x".to_owned(), ScalarValue::Int(0))]),
            None,
            None,
        )
        .expect("partial source geometry");
    assert!(matches!(
        index.rebuild(&engine, 5),
        Err(SpatialError::IncompleteBounds(_))
    ));
    assert_eq!(index.generation(), 4);
    assert_eq!(index.len(), 1);
}

#[test]
fn generated_mixed_geometry_queries_match_exhaustive_evaluation() {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let mut source = Vec::new();
    for ordinal in 0_i32..257 {
        let x = f64::from((ordinal * 37) % 101 - 50) / 3.0;
        let y = f64::from((ordinal * 53) % 97 - 48) / 4.0;
        let key = format!("shape:{ordinal:03}");
        let (properties, geometry) = if ordinal % 3 == 0 {
            let bounds = BoundingBox::new(x, y, x + 1.0, y + 2.0).expect("bounds");
            (
                bounds_properties(x, y, x + 1.0, y + 2.0),
                SpatialGeometry::Bounds(bounds),
            )
        } else {
            let point = Point2::new(x, y).expect("point");
            (properties(x, y), SpatialGeometry::Point(point))
        };
        engine
            .create(
                EntityKey::new(key.clone()).expect("key"),
                "shape",
                properties,
                None,
                None,
            )
            .expect("geometry");
        source.push((key, geometry));
    }
    let mut index = geometry_index();
    index.rebuild(&engine, 9).expect("rebuild");

    for ordinal in 0_i32..64 {
        let low_x = f64::from((ordinal * 19) % 61 - 30) / 2.0;
        let low_y = f64::from((ordinal * 23) % 59 - 29) / 2.0;
        let query = BoundingBox::new(low_x, low_y, low_x + 5.0, low_y + 7.0).expect("query bounds");
        let actual = index
            .intersecting(query)
            .into_iter()
            .map(|(key, _)| key.as_str().to_owned())
            .collect::<Vec<_>>();
        let mut expected = source
            .iter()
            .filter(|(_, geometry)| match geometry {
                SpatialGeometry::Point(point) => query.contains(*point),
                SpatialGeometry::Bounds(bounds) => query.intersects(*bounds),
                _ => false,
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(actual, expected, "query {ordinal}");
    }
}

#[test]
fn cancellation_preserves_rebuild_and_bounds_query_memory() {
    let engine = populated_engine();
    let mut index = SpatialIndex::new("x", "y").expect("fields");
    index.rebuild(&engine, 1).expect("initial rebuild");
    let baseline_results =
        index.within(BoundingBox::new(-10.0, -10.0, 10.0, 10.0).expect("bounds"));
    let mut checks = 0_usize;
    assert!(matches!(
        index.rebuild_with_cancellation(&engine, 2, || {
            checks += 1;
            checks > 1
        }),
        Err(SpatialError::ExecutionInterrupted)
    ));
    assert_eq!(index.generation(), 1);
    assert_eq!(
        index.within(BoundingBox::new(-10.0, -10.0, 10.0, 10.0).expect("bounds")),
        baseline_results
    );

    let mut checks = 0_usize;
    assert!(matches!(
        index.intersecting_limited_with_cancellation(
            BoundingBox::new(-10.0, -10.0, 10.0, 10.0).expect("bounds"),
            1,
            || {
                checks += 1;
                checks > 1
            },
        ),
        Err(SpatialError::ExecutionInterrupted)
    ));
    assert_eq!(
        index
            .intersecting_limited(
                BoundingBox::new(-10.0, -10.0, 10.0, 10.0).expect("bounds"),
                1,
            )
            .len(),
        1
    );
}

fn assert_mutation_during_rebuild_is_rejected(
    mutated_key: &str,
    replacement: BTreeMap<String, ScalarValue>,
) {
    let engine = UnifiedEngine::new(MemoryStore::new());
    engine
        .create(
            EntityKey::new("shape:box").expect("box key"),
            "shape",
            bounds_properties(-1.0, -1.0, 1.0, 1.0),
            None,
            None,
        )
        .expect("box");
    engine
        .create(
            EntityKey::new("shape:point").expect("point key"),
            "shape",
            properties(0.0, 0.0),
            None,
            None,
        )
        .expect("point");
    let mut index = geometry_index();
    index.rebuild(&engine, 1).expect("baseline rebuild");
    let query = BoundingBox::new(-2.0, -2.0, 2.0, 2.0).expect("query");
    let baseline = index.intersecting(query);

    let (staged_tx, staged_rx) = mpsc::sync_channel(0);
    let (resume_tx, resume_rx) = mpsc::sync_channel(0);
    thread::scope(|scope| {
        let rebuild_engine = &engine;
        let rebuild_index = &mut index;
        let rebuild = scope.spawn(move || {
            let mut checks = 0_usize;
            rebuild_index.rebuild_with_cancellation(rebuild_engine, 2, || {
                checks += 1;
                if checks == 5 {
                    staged_tx.send(()).expect("signal staged source view");
                    resume_rx.recv().expect("resume rebuild");
                }
                false
            })
        });
        staged_rx.recv().expect("rebuild reached staging boundary");
        engine
            .update_properties(
                &EntityKey::new(mutated_key).expect("mutated key"),
                replacement,
            )
            .expect("concurrent geometry mutation");
        resume_tx.send(()).expect("release rebuild");
        assert!(matches!(
            rebuild.join().expect("rebuild thread"),
            Err(SpatialError::SourceChangedDuringRebuild)
        ));
    });

    assert_eq!(index.generation(), 1);
    assert_eq!(index.intersecting(query), baseline);
}

#[test]
fn deterministic_point_and_box_mutation_schedules_preserve_published_index() {
    assert_mutation_during_rebuild_is_rejected("shape:point", properties(50.0, 50.0));
    assert_mutation_during_rebuild_is_rejected(
        "shape:box",
        bounds_properties(40.0, 40.0, 45.0, 45.0),
    );
}

#[test]
fn large_mixed_scan_cancellation_is_bounded_and_preserves_publication() {
    const GEOMETRIES: i32 = 2_048;
    const CANCEL_AFTER: usize = 1_024;

    let engine = UnifiedEngine::new(MemoryStore::new());
    for ordinal in 0..GEOMETRIES {
        let key = EntityKey::new(format!("shape:{ordinal:04}")).expect("key");
        let coordinates = f64::from(ordinal);
        let geometry = if ordinal % 2 == 0 {
            properties(coordinates, coordinates)
        } else {
            bounds_properties(
                coordinates,
                coordinates,
                coordinates + 0.5,
                coordinates + 0.5,
            )
        };
        engine
            .create(key, "shape", geometry, None, None)
            .expect("geometry");
    }
    let mut index = geometry_index();
    index.rebuild(&engine, 1).expect("baseline rebuild");
    let all = BoundingBox::new(-1.0, -1.0, f64::from(GEOMETRIES), f64::from(GEOMETRIES))
        .expect("full bounds");

    let mut rebuild_checks = 0_usize;
    assert!(matches!(
        index.rebuild_with_cancellation(&engine, 2, || {
            rebuild_checks += 1;
            rebuild_checks >= CANCEL_AFTER
        }),
        Err(SpatialError::ExecutionInterrupted)
    ));
    assert_eq!(rebuild_checks, CANCEL_AFTER);
    assert_eq!(index.generation(), 1);

    let mut query_checks = 0_usize;
    assert!(matches!(
        index.intersecting_limited_with_cancellation(all, usize::MAX, || {
            query_checks += 1;
            query_checks >= CANCEL_AFTER
        }),
        Err(SpatialError::ExecutionInterrupted)
    ));
    assert_eq!(query_checks, CANCEL_AFTER);
    assert_eq!(index.intersecting_limited(all, 3).len(), 3);
}
