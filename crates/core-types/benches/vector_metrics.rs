#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::{DenseVector, dot_product};

fn benchmark_dot_product(criterion: &mut Criterion) {
    let left = DenseVector::new((0_u16..768).map(|value| f32::from(value) / 768.0).collect())
        .expect("benchmark input is finite and non-empty");
    let right = DenseVector::new(
        (0_u16..768)
            .rev()
            .map(|value| f32::from(value) / 768.0)
            .collect(),
    )
    .expect("benchmark input is finite and non-empty");

    criterion.bench_function("dense_dot_768", |bencher| {
        bencher.iter(|| {
            dot_product(black_box((&left).into()), black_box((&right).into()))
                .expect("dimensions match")
        });
    });
}

criterion_group!(benches, benchmark_dot_product);
criterion_main!(benches);
