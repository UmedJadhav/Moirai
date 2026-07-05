#![allow(missing_docs)]

use moirai_core_types::ScalarValue;
use moirai_graph_engine::{
    Direction, GraphEngine, GraphError, GraphInvariantCode, NodeId, Properties,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

#[test]
fn neighbors_obey_direction_and_deduplicate_in_identifier_order() {
    let engine = GraphEngine::new(MemoryStore::new());
    let a = engine.create_node("node", Properties::new()).unwrap().id();
    let b = engine.create_node("node", Properties::new()).unwrap().id();
    let c = engine.create_node("node", Properties::new()).unwrap().id();
    engine
        .create_edge(a, c, "next", true, Properties::new())
        .unwrap();
    engine
        .create_edge(a, b, "next", true, Properties::new())
        .unwrap();
    engine
        .create_edge(a, b, "parallel", true, Properties::new())
        .unwrap();
    engine
        .create_edge(c, a, "back", true, Properties::new())
        .unwrap();
    engine
        .create_edge(a, a, "loop", true, Properties::new())
        .unwrap();
    assert_eq!(
        ids(engine.neighbors(a, Direction::Outgoing).unwrap()),
        [a, b, c]
    );
    assert_eq!(
        ids(engine.neighbors(a, Direction::Incoming).unwrap()),
        [a, c]
    );
    assert_eq!(ids(engine.neighbors(b, Direction::Outgoing).unwrap()), []);
    assert_eq!(ids(engine.neighbors(b, Direction::Incoming).unwrap()), [a]);
    engine
        .create_edge(a, b, "peer", false, Properties::new())
        .unwrap();
    assert_eq!(ids(engine.neighbors(b, Direction::Outgoing).unwrap()), [a]);
    assert_eq!(
        ids(engine.neighbors(a, Direction::Incoming).unwrap()),
        [a, b, c]
    );
    assert_eq!(
        ids(engine.neighbors(a, Direction::Both).unwrap()),
        [a, b, c]
    );
    assert!(matches!(
        engine.neighbors(NodeId::new(99), Direction::Both),
        Err(GraphError::NodeNotFound(_))
    ));
}

#[test]
fn neighbors_reject_missing_edges_and_missing_endpoints_without_writes() {
    for remove_edge in [true, false] {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let a = engine.create_node("node", Properties::new()).unwrap().id();
        let b = engine.create_node("node", Properties::new()).unwrap().id();
        let edge = engine
            .create_edge(a, b, "next", true, Properties::new())
            .unwrap();
        let (key, expected) = if remove_edge {
            (
                format!("graph:edge:{:020}", edge.id().get()),
                GraphInvariantCode::AdjacencyContents,
            )
        } else {
            (
                format!("graph:node:{:020}", b.get()),
                GraphInvariantCode::MissingEndpoint,
            )
        };
        store.delete(&key).unwrap();
        let before = store.scan_prefix("").unwrap();
        assert!(
            matches!(engine.neighbors(a, Direction::Outgoing), Err(GraphError::InvariantViolation(violation)) if violation.code() == expected)
        );
        assert_eq!(store.scan_prefix("").unwrap(), before);
    }
}

fn props(entries: &[(&str, ScalarValue)]) -> Properties {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect()
}

#[test]
fn property_filtering_is_exact_and_ordered() {
    let engine = GraphEngine::new(MemoryStore::new());
    let first = engine
        .create_node(
            "person",
            props(&[("role", ScalarValue::String("engineer".to_owned()))]),
        )
        .expect("create node");
    engine
        .create_node(
            "person",
            props(&[("role", ScalarValue::String("analyst".to_owned()))]),
        )
        .expect("create node");
    let found = engine
        .find_nodes(
            Some("person"),
            &props(&[("role", ScalarValue::String("engineer".to_owned()))]),
        )
        .expect("find nodes");
    assert_eq!(ids(found), [first.id()]);
}
fn ids(nodes: Vec<moirai_graph_engine::Node>) -> Vec<NodeId> {
    nodes.into_iter().map(|node| node.id()).collect()
}
