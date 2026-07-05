#![allow(missing_docs)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use moirai_graph_engine::{GraphEngine, MAX_GRAPH_TRAVERSAL_DEPTH, Properties};
use moirai_tensor_store::MemoryStore;

fn benchmark_traversal(criterion: &mut Criterion) {
    let engine = GraphEngine::new(MemoryStore::new());
    let nodes = (0..1_000)
        .map(|_| {
            engine
                .create_node("item", Properties::new())
                .expect("create node")
                .id()
        })
        .collect::<Vec<_>>();
    for pair in nodes.windows(2) {
        engine
            .create_edge(pair[0], pair[1], "next", true, Properties::new())
            .expect("create edge");
    }

    criterion.bench_function("breadth_first_supported_boundary", |bencher| {
        bencher.iter(|| {
            engine
                .breadth_first(black_box(nodes[0]), black_box(MAX_GRAPH_TRAVERSAL_DEPTH))
                .expect("traversal succeeds")
        });
    });
}

criterion_group!(benches, benchmark_traversal);
criterion_main!(benches);
