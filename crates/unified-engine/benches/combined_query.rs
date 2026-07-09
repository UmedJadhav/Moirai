#![allow(missing_docs)]

use std::{collections::BTreeMap, hint::black_box};

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_core_types::{DenseVector, ScalarValue};
use moirai_tensor_store::MemoryStore;
use moirai_unified_engine::{CombinedQuery, EntityKey, PropertyFilter, UnifiedEngine};
use moirai_vector_engine::Embedding;

fn combined_query(criterion: &mut Criterion) {
    let engine = UnifiedEngine::new(MemoryStore::new());
    let reference = EntityKey::new("user:reference").expect("valid key");
    let connector = EntityKey::new("team:connector").expect("valid key");
    engine
        .create(
            reference.clone(),
            "person",
            BTreeMap::new(),
            Some(Embedding::Dense(
                DenseVector::new(vec![1.0, 0.0, 0.0]).expect("valid embedding"),
            )),
            None,
        )
        .expect("reference entity");
    engine
        .create(connector.clone(), "team", BTreeMap::new(), None, None)
        .expect("connector entity");
    for index in 0_u16..1_000 {
        let key = EntityKey::new(format!("user:{index:04}")).expect("valid key");
        let properties = BTreeMap::from([(
            "role".to_owned(),
            ScalarValue::String("engineer".to_owned()),
        )]);
        engine
            .create(
                key.clone(),
                "person",
                properties,
                Some(Embedding::Dense(
                    DenseVector::new(vec![1.0, f32::from(index) / 1_000.0, 0.0])
                        .expect("valid embedding"),
                )),
                None,
            )
            .expect("candidate entity");
        engine
            .connect(&connector, &key, "member", true)
            .expect("candidate edge");
    }
    let filter = PropertyFilter::Equal {
        field: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };
    criterion.bench_function("combined_top_10_from_1000", |bencher| {
        bencher.iter(|| {
            black_box(
                engine
                    .find_similar_connected(&CombinedQuery {
                        label: "person",
                        filter: &filter,
                        similar_to: &reference,
                        connected_to: &connector,
                        limit: 10,
                    })
                    .expect("combined query"),
            )
        });
    });
}

criterion_group!(benches, combined_query);
criterion_main!(benches);
