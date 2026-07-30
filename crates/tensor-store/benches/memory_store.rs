#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("field name is valid");
    data
}

fn benchmark_store(criterion: &mut Criterion) {
    criterion.bench_function("put_replace", |bencher| {
        bencher.iter_batched(
            MemoryStore::new,
            |store| {
                store
                    .put(black_box("entity:1".to_owned()), black_box(record(1)))
                    .expect("in-memory write succeeds")
            },
            BatchSize::SmallInput,
        );
    });

    let store = MemoryStore::new();
    for index in 0..1_000 {
        store
            .put(format!("entity:{index:04}"), record(index))
            .expect("in-memory write succeeds");
    }
    criterion.bench_function("scan_prefix_1000", |bencher| {
        bencher.iter(|| {
            store
                .scan_prefix(black_box("entity:"))
                .expect("in-memory scan succeeds")
        });
    });
}

criterion_group!(benches, benchmark_store);
criterion_main!(benches);
