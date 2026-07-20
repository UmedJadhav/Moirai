#![allow(missing_docs)]

use std::{collections::BTreeMap, hint::black_box};

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::{DenseVector, ScalarValue};
use moirai_performance_index::{
    HnswConfig, HnswIndex, IndexGeneration, RangeQuery, RelationalRangeIndex, recall_at_k,
};
use moirai_relational_engine::{Column, ColumnType, Condition, RelationalEngine, Row, Schema};
use moirai_tensor_store::MemoryStore;
use moirai_vector_engine::{DistanceMetric, Embedding, VectorEngine};

fn derived_indexes(criterion: &mut Criterion) {
    let relational = RelationalEngine::new(MemoryStore::new());
    relational
        .create_table(
            "numbers",
            Schema::new(vec![
                Column::new("value", ColumnType::Integer, false).expect("column"),
            ])
            .expect("schema"),
        )
        .expect("table");
    for value in 0_i64..10_000 {
        let mut row = Row::new();
        row.insert("value", ScalarValue::Int(value)).expect("field");
        relational.insert("numbers", row).expect("row");
    }
    let range =
        RelationalRangeIndex::rebuild(&relational, "numbers", "value", IndexGeneration::new(1))
            .expect("range index");
    let query = RangeQuery {
        lower: Some((ScalarValue::Int(4_900), true)),
        upper: Some((ScalarValue::Int(5_100), false)),
    };
    criterion.bench_function("range_index_10000", |bencher| {
        bencher.iter(|| black_box(range.search(black_box(&query)).expect("range")));
    });
    let condition = Condition::And(vec![
        Condition::GreaterThanOrEqual {
            column: "value".to_owned(),
            value: ScalarValue::Int(4_900),
        },
        Condition::LessThan {
            column: "value".to_owned(),
            value: ScalarValue::Int(5_100),
        },
    ]);
    criterion.bench_function("range_scan_10000", |bencher| {
        bencher.iter(|| {
            black_box(
                relational
                    .select("numbers", black_box(&condition))
                    .expect("scan"),
            )
        });
    });

    let vectors = VectorEngine::new(MemoryStore::new());
    vectors
        .create_collection("vectors", 16, DistanceMetric::Cosine)
        .expect("collection");
    for index in 0_u16..2_000 {
        let values = (0_u16..16)
            .map(|dimension| {
                let raw = (u32::from(index) * 31 + u32::from(dimension) * 17) % 101;
                f32::from(u16::try_from(raw).expect("bounded")) / 100.0 + 0.01
            })
            .collect::<Vec<_>>();
        vectors
            .upsert(
                "vectors",
                format!("v{index:04}"),
                Embedding::Dense(DenseVector::new(values).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("item");
    }
    let hnsw = HnswIndex::rebuild(
        &vectors,
        "vectors",
        IndexGeneration::new(1),
        HnswConfig::default(),
    )
    .expect("HNSW");
    let query = Embedding::Dense(DenseVector::new(vec![0.5; 16]).expect("query"));
    let exact_keys = vectors
        .search("vectors", &query, 10, None)
        .expect("exact")
        .into_iter()
        .map(|result| result.key().to_owned())
        .collect::<Vec<_>>();
    let approximate = hnsw.search(&query, 10, 128).expect("approximate");
    assert!(recall_at_k(&approximate, &exact_keys) >= 0.5);
    criterion.bench_function("hnsw_top10_2000", |bencher| {
        bencher.iter(|| black_box(hnsw.search(black_box(&query), 10, 128).expect("search")));
    });
    criterion.bench_function("exact_top10_2000", |bencher| {
        bencher.iter(|| {
            black_box(
                vectors
                    .search("vectors", black_box(&query), 10, None)
                    .expect("search"),
            )
        });
    });
}

criterion_group!(benches, derived_indexes);
criterion_main!(benches);
