#![allow(missing_docs)]

use std::collections::BTreeMap;

use moirai_core_types::{DenseVector, ScalarValue};
use moirai_graph_engine::{Direction, GraphEngine, Properties};
use moirai_performance_index::{
    ColumnarSnapshot, CsrGraph, HnswConfig, HnswIndex, IndexGeneration, RangeQuery,
    RelationalRangeIndex, recall_at_k,
};
use moirai_relational_engine::{Column, ColumnType, Condition, RelationalEngine, Row, Schema};
use moirai_tensor_store::MemoryStore;
use moirai_vector_engine::{DistanceMetric, Embedding, VectorEngine};

fn integer_row(value: i64, group: &str) -> Row {
    let mut row = Row::new();
    row.insert("value", ScalarValue::Int(value)).expect("value");
    row.insert("group", ScalarValue::String(group.to_owned()))
        .expect("group");
    row
}

#[test]
fn range_and_columnar_indexes_match_authoritative_scans() {
    let engine = RelationalEngine::new(MemoryStore::new());
    engine
        .create_table(
            "numbers",
            Schema::new(vec![
                Column::new("value", ColumnType::Integer, false).expect("value column"),
                Column::new("group", ColumnType::String, false).expect("group column"),
            ])
            .expect("schema"),
        )
        .expect("table");
    for value in -500_i64..500 {
        engine
            .insert(
                "numbers",
                integer_row(value, if value % 3 == 0 { "a" } else { "b" }),
            )
            .expect("row");
    }
    let generation = IndexGeneration::new(7);
    let range = RelationalRangeIndex::rebuild(&engine, "numbers", "value", generation)
        .expect("range index");
    let query = RangeQuery {
        lower: Some((ScalarValue::Int(-25), true)),
        upper: Some((ScalarValue::Int(40), false)),
    };
    let indexed = range.search(&query).expect("range search");
    let condition = Condition::And(vec![
        Condition::GreaterThanOrEqual {
            column: "value".to_owned(),
            value: ScalarValue::Int(-25),
        },
        Condition::LessThan {
            column: "value".to_owned(),
            value: ScalarValue::Int(40),
        },
    ]);
    let scanned = engine
        .select("numbers", &condition)
        .expect("scan")
        .into_iter()
        .map(|row| row.id())
        .collect::<Vec<_>>();
    assert_eq!(indexed, scanned);
    assert_eq!(range.generation(), generation);

    let columnar =
        ColumnarSnapshot::rebuild(&engine, "numbers", generation).expect("columnar snapshot");
    for condition in [
        condition,
        Condition::Equal {
            column: "group".to_owned(),
            value: ScalarValue::String("a".to_owned()),
        },
        Condition::Not(Box::new(Condition::LessThan {
            column: "value".to_owned(),
            value: ScalarValue::Int(0),
        })),
    ] {
        let expected = engine
            .select("numbers", &condition)
            .expect("row scan")
            .into_iter()
            .map(|row| row.id())
            .collect::<Vec<_>>();
        assert_eq!(columnar.select(&condition).expect("column scan"), expected);
    }
}

#[test]
fn range_index_validates_empty_and_nullable_sources() {
    let empty = RelationalEngine::new(MemoryStore::new());
    empty
        .create_table(
            "empty",
            Schema::new(vec![
                Column::new("value", ColumnType::Integer, false).expect("column"),
            ])
            .expect("schema"),
        )
        .expect("table");
    let index = RelationalRangeIndex::rebuild(&empty, "empty", "value", IndexGeneration::new(1))
        .expect("empty index");
    assert!(
        index
            .search(&RangeQuery {
                lower: Some((ScalarValue::String("wrong".to_owned()), true)),
                upper: None,
            })
            .is_err()
    );

    let nullable = RelationalEngine::new(MemoryStore::new());
    nullable
        .create_table(
            "nullable",
            Schema::new(vec![
                Column::new("value", ColumnType::Integer, true).expect("column"),
            ])
            .expect("schema"),
        )
        .expect("table");
    nullable.insert("nullable", Row::new()).expect("null row");
    assert!(
        RelationalRangeIndex::rebuild(&nullable, "nullable", "value", IndexGeneration::new(1))
            .is_err()
    );
}

#[test]
fn csr_neighbors_and_traversal_match_graph_engine() {
    let engine = GraphEngine::new(MemoryStore::new());
    let nodes = (0..50)
        .map(|index| {
            engine
                .create_node(format!("n{index}"), Properties::new())
                .expect("node")
        })
        .collect::<Vec<_>>();
    for index in 0..49 {
        engine
            .create_edge(
                nodes[index].id(),
                nodes[index + 1].id(),
                "next",
                true,
                Properties::new(),
            )
            .expect("edge");
    }
    let csr = CsrGraph::rebuild(&engine, IndexGeneration::new(3)).expect("CSR");
    for node in &nodes {
        let expected = engine
            .neighbors(node.id(), Direction::Outgoing)
            .expect("neighbors")
            .into_iter()
            .map(|neighbor| neighbor.id())
            .collect::<Vec<_>>();
        assert_eq!(csr.neighbors(node.id()).expect("CSR neighbors"), expected);
    }
    let expected = engine
        .breadth_first(nodes[0].id(), 20)
        .expect("graph traversal")
        .into_iter()
        .map(|visit| visit.node().id())
        .collect::<Vec<_>>();
    assert_eq!(
        csr.breadth_first(nodes[0].id(), 20).expect("CSR traversal"),
        expected
    );
}

#[test]
fn deterministic_small_world_rebuild_has_measured_recall_and_tombstones() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("vectors", 8, DistanceMetric::Cosine)
        .expect("collection");
    for index in 0_u16..256 {
        let values = (0_u16..8)
            .map(|dimension| {
                let raw = (u32::from(index) * 31 + u32::from(dimension) * 17) % 101;
                f32::from(u16::try_from(raw).expect("bounded value")) / 100.0 + 0.01
            })
            .collect::<Vec<_>>();
        engine
            .upsert(
                "vectors",
                format!("v{index:03}"),
                Embedding::Dense(DenseVector::new(values).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("item");
    }
    let config = HnswConfig {
        max_neighbors: 12,
        max_level: 6,
    };
    let mut first = HnswIndex::rebuild(&engine, "vectors", IndexGeneration::new(11), config)
        .expect("first rebuild");
    let second = HnswIndex::rebuild(&engine, "vectors", IndexGeneration::new(11), config)
        .expect("second rebuild");
    let query = Embedding::Dense(
        DenseVector::new(vec![0.2, 0.4, 0.6, 0.8, 0.3, 0.5, 0.7, 0.9]).expect("query"),
    );
    let exact = engine
        .search("vectors", &query, 10, None)
        .expect("exact")
        .into_iter()
        .map(|result| result.key().to_owned())
        .collect::<Vec<_>>();
    let approximate = first.search(&query, 10, 256).expect("approximate");
    assert!(recall_at_k(&approximate, &exact) >= 0.9);
    assert_eq!(approximate, second.search(&query, 10, 256).expect("repeat"));
    assert!(first.estimated_heap_bytes() > 0);
    let bounded = first
        .search_with_stats(&query, 1, 2)
        .expect("bounded search");
    assert!(bounded.visited <= 2);

    let deleted = approximate[0].key.clone();
    assert!(first.delete(&deleted));
    assert!(
        first
            .search(&query, 10, 256)
            .expect("after delete")
            .iter()
            .all(|result| result.key != deleted)
    );
    assert!(
        first
            .search_filtered(&query, 10, 256, |key| key.ends_with('0'))
            .expect("filtered")
            .iter()
            .all(|result| result.key.ends_with('0'))
    );
}

#[test]
fn adaptive_embedding_preserves_dense_values_and_chooses_by_density() {
    let sparse =
        Embedding::from_dense_auto(vec![0.0, 0.0, 2.0, 0.0, 0.0]).expect("adaptive sparse");
    let dense = Embedding::from_dense_auto(vec![1.0, 2.0, 3.0, 4.0, 5.0]).expect("adaptive dense");
    assert!(matches!(sparse, Embedding::Sparse(_)));
    assert!(matches!(dense, Embedding::Dense(_)));
    assert_eq!(sparse.dimension(), 5);
    match sparse {
        Embedding::Sparse(vector) => {
            assert_eq!(vector.indices(), &[2]);
            assert_eq!(vector.values(), &[2.0]);
        }
        Embedding::Dense(_) => unreachable!("one fifth density is sparse"),
    }
    match dense {
        Embedding::Dense(vector) => assert_eq!(vector.as_slice(), &[1.0, 2.0, 3.0, 4.0, 5.0]),
        Embedding::Sparse(_) => unreachable!("dense values remain dense"),
    }
}
