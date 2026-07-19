#![allow(missing_docs)]

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableStore};

fn commit_latency(criterion: &mut Criterion) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let (store, _) =
        DurableStore::open(directory.path(), DurabilityLevel::Memory).expect("open durable store");
    let mut sequence = 0_u64;
    criterion.bench_function("single_record_commit_os_cache", |bencher| {
        bencher.iter(|| {
            let mut transaction = store.begin().expect("begin transaction");
            let mut data = TensorData::new();
            data.insert(
                "sequence",
                TensorValue::Scalar(ScalarValue::Int(
                    i64::try_from(sequence).expect("benchmark sequence is bounded"),
                )),
            )
            .expect("valid field");
            transaction
                .put(format!("bench/{sequence}"), data)
                .expect("buffer write");
            transaction.commit().expect("commit");
            sequence = sequence.checked_add(1).expect("bounded benchmark");
        });
    });
}

criterion_group!(benches, commit_latency);
criterion_main!(benches);
