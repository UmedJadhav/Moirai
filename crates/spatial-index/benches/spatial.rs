#![allow(missing_docs)]

use std::{collections::BTreeMap, hint::black_box};

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::ScalarValue;
use moirai_spatial_index::{BoundingBox, SpatialIndex};
use moirai_tensor_store::MemoryStore;
use moirai_unified_engine::{EntityKey, UnifiedEngine};

fn bench_spatial_query(criterion: &mut Criterion) {
    let engine = UnifiedEngine::new(MemoryStore::new());
    for value in 0_i64..10_000 {
        engine
            .create(
                EntityKey::new(format!("point:{value:05}")).expect("key"),
                "point",
                BTreeMap::from([
                    ("x".to_owned(), ScalarValue::Int(value % 100)),
                    ("y".to_owned(), ScalarValue::Int(value / 100)),
                ]),
                None,
                None,
            )
            .expect("create");
    }
    let mut index = SpatialIndex::new("x", "y").expect("fields");
    index.rebuild(&engine, 1).expect("rebuild");
    let bounds = BoundingBox::new(20.0, 20.0, 30.0, 30.0).expect("bounds");
    criterion.bench_function("spatial rectangle index", |bencher| {
        bencher.iter(|| black_box(index.within(black_box(bounds))));
    });
}

criterion_group!(benches, bench_spatial_query);
criterion_main!(benches);
