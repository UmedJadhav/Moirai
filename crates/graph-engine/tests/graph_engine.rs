#![allow(missing_docs)]

use moirai_core_types::ScalarValue;
use moirai_graph_engine::{GraphEngine, NodeId, Properties};
use moirai_tensor_store::MemoryStore;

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
