#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::DenseVector;
use moirai_tensor_store::MemoryStore;
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine};

fn benchmark_exact_search(criterion: &mut Criterion) {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 64, DistanceMetric::Cosine)
        .expect("create collection");
    for index in 0_u16..1_000 {
        let vector = (0_u16..64)
            .map(|dimension| f32::from((index + dimension) % 97) / 97.0)
            .collect();
        engine
            .upsert(
                "items",
                format!("item:{index:04}"),
                Embedding::Dense(DenseVector::new(vector).expect("finite vector")),
                Metadata::new(),
            )
            .expect("upsert embedding");
    }
    let query = Embedding::Dense(
        DenseVector::new((0_u16..64).map(|value| f32::from(value) / 64.0).collect())
            .expect("finite query"),
    );

    criterion.bench_function("cosine_top_10_from_1000", |bencher| {
        bencher.iter(|| {
            engine
                .search(black_box("items"), black_box(&query), black_box(10), None)
                .expect("search succeeds")
        });
    });
}

criterion_group!(benches, benchmark_exact_search);
criterion_main!(benches);
