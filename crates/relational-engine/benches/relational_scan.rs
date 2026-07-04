#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::ScalarValue;
use moirai_relational_engine::{Column, ColumnType, Condition, RelationalEngine, Row, Schema};
use moirai_tensor_store::MemoryStore;

fn benchmark_scan(criterion: &mut Criterion) {
    let engine = RelationalEngine::new(MemoryStore::new());
    let schema = Schema::new(vec![
        Column::new("role", ColumnType::String, false).expect("valid column"),
        Column::new("active", ColumnType::Bool, false).expect("valid column"),
    ])
    .expect("valid schema");
    engine.create_table("users", schema).expect("create table");
    let rows = (0..1_000)
        .map(|index| {
            let mut row = Row::new();
            row.insert(
                "role",
                ScalarValue::String(if index % 4 == 0 {
                    "engineer".to_owned()
                } else {
                    "analyst".to_owned()
                }),
            )
            .expect("valid column");
            row.insert("active", ScalarValue::Bool(index % 2 == 0))
                .expect("valid column");
            row
        })
        .collect();
    engine.insert_batch("users", rows).expect("insert rows");
    let condition = Condition::Equal {
        column: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };

    criterion.bench_function("full_scan_1000", |bencher| {
        bencher.iter(|| {
            engine
                .select(black_box("users"), black_box(&condition))
                .expect("select succeeds")
        });
    });
}

criterion_group!(benches, benchmark_scan);
criterion_main!(benches);
