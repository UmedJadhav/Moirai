#![allow(missing_docs)]

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use moirai_core_types::{ScalarValue, TensorData};
use moirai_graph_engine::{Direction, GraphEngine, GraphError, NodeId, Properties};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError};

fn props(entries: &[(&str, ScalarValue)]) -> Properties {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect()
}

#[test]
fn missing_endpoints_are_rejected_without_mutation() {
    let engine = GraphEngine::new(MemoryStore::new());
    let existing = engine
        .create_node("person", Properties::new())
        .expect("create node");
    assert!(matches!(
        engine.create_edge(
            existing.id(),
            NodeId::new(99),
            "knows",
            true,
            Properties::new()
        ),
        Err(GraphError::NodeNotFound(id)) if id == NodeId::new(99)
    ));
    assert_eq!(
        engine.check_invariants().expect("graph is valid").edges(),
        0
    );
}

#[test]
fn directed_undirected_self_loop_and_parallel_policies_are_explicit() {
    let engine = GraphEngine::new(MemoryStore::new());
    let alice = engine
        .create_node("person", Properties::new())
        .expect("create alice");
    let bob = engine
        .create_node("person", Properties::new())
        .expect("create bob");
    let carol = engine
        .create_node("person", Properties::new())
        .expect("create carol");

    engine
        .create_edge(alice.id(), bob.id(), "follows", true, Properties::new())
        .expect("create directed edge");
    engine
        .create_edge(alice.id(), bob.id(), "follows", true, Properties::new())
        .expect("parallel edges are allowed");
    engine
        .create_edge(bob.id(), carol.id(), "knows", false, Properties::new())
        .expect("create undirected edge");
    engine
        .create_edge(alice.id(), alice.id(), "self", false, Properties::new())
        .expect("self-loop is allowed");

    assert_eq!(
        ids(engine
            .neighbors(alice.id(), Direction::Outgoing)
            .expect("neighbors")),
        [alice.id(), bob.id()]
    );
    assert_eq!(
        ids(engine
            .neighbors(bob.id(), Direction::Incoming)
            .expect("neighbors")),
        [alice.id(), carol.id()]
    );
    assert_eq!(
        ids(engine
            .neighbors(carol.id(), Direction::Outgoing)
            .expect("neighbors")),
        [bob.id()]
    );
    assert_eq!(
        engine.check_invariants().expect("graph is valid").edges(),
        4
    );
}

#[test]
fn breadth_first_respects_depth_and_cycles_terminate() {
    let engine = GraphEngine::new(MemoryStore::new());
    let nodes = (0..5)
        .map(|_| {
            engine
                .create_node("item", Properties::new())
                .expect("create node")
                .id()
        })
        .collect::<Vec<_>>();
    for (from, to) in [(0, 1), (1, 2), (2, 0), (2, 3), (3, 4)] {
        engine
            .create_edge(nodes[from], nodes[to], "next", true, Properties::new())
            .expect("create edge");
    }

    let shallow = engine.breadth_first(nodes[0], 2).expect("traversal");
    assert_eq!(
        shallow
            .iter()
            .map(|visit| (visit.node().id(), visit.depth()))
            .collect::<Vec<_>>(),
        [(nodes[0], 0), (nodes[1], 1), (nodes[2], 2)]
    );
    assert_eq!(
        engine.breadth_first(nodes[0], 10).expect("traversal").len(),
        5
    );
}

#[test]
fn shortest_paths_match_a_reference_breadth_first_search() {
    let engine = GraphEngine::new(MemoryStore::new());
    let nodes = (0..32)
        .map(|_| {
            engine
                .create_node("item", Properties::new())
                .expect("create node")
                .id()
        })
        .collect::<Vec<_>>();
    let mut reference = BTreeMap::<NodeId, BTreeSet<NodeId>>::new();
    for index in 0..nodes.len() {
        for offset in [1, 3, 7] {
            let target = index + offset;
            if target < nodes.len() {
                engine
                    .create_edge(nodes[index], nodes[target], "link", true, Properties::new())
                    .expect("create edge");
                reference
                    .entry(nodes[index])
                    .or_default()
                    .insert(nodes[target]);
            }
        }
    }
    for goal in &nodes {
        assert_eq!(
            engine.shortest_path(nodes[0], *goal).expect("engine path"),
            reference_shortest_path(&reference, nodes[0], *goal)
        );
    }
}

#[test]
fn deleting_edges_and_high_degree_nodes_leaves_no_dangling_adjacency() {
    let store = MemoryStore::new();
    let engine = GraphEngine::new(store.clone());
    let hub = engine
        .create_node("hub", Properties::new())
        .expect("create hub");
    let leaves = (0..20)
        .map(|index| {
            engine
                .create_node("leaf", props(&[("index", ScalarValue::Int(index))]))
                .expect("create leaf")
        })
        .collect::<Vec<_>>();
    let edges = leaves
        .iter()
        .map(|leaf| {
            engine
                .create_edge(hub.id(), leaf.id(), "connects", true, Properties::new())
                .expect("create edge")
        })
        .collect::<Vec<_>>();
    engine.delete_edge(edges[0].id()).expect("delete one edge");
    assert_eq!(
        engine.check_invariants().expect("graph is valid").edges(),
        19
    );
    engine.delete_node(hub.id()).expect("delete hub");
    let report = engine.check_invariants().expect("graph is valid");
    assert_eq!(report.nodes(), 20);
    assert_eq!(report.edges(), 0);
    assert!(
        store
            .scan_prefix("graph:edge:")
            .expect("scan edges")
            .is_empty()
    );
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

#[test]
fn failure_after_each_edge_mutation_step_restores_graph_consistency() {
    for fail_at in 1..=4 {
        let store = InjectedStore::new(MemoryStore::new());
        let engine = GraphEngine::new(store.clone());
        let left = engine
            .create_node("person", Properties::new())
            .expect("create left node");
        let right = engine
            .create_node("person", Properties::new())
            .expect("create right node");
        store.arm(fail_at);
        assert!(matches!(
            engine.create_edge(left.id(), right.id(), "knows", true, Properties::new()),
            Err(GraphError::Store(StoreError::LockPoisoned))
        ));
        store.disarm();
        let report = engine.check_invariants().expect("rollback restored graph");
        assert_eq!(report.nodes(), 2);
        assert_eq!(report.edges(), 0);
    }
}

fn ids(nodes: Vec<moirai_graph_engine::Node>) -> Vec<NodeId> {
    nodes.into_iter().map(|node| node.id()).collect()
}

fn reference_shortest_path(
    adjacency: &BTreeMap<NodeId, BTreeSet<NodeId>>,
    start: NodeId,
    goal: NodeId,
) -> Option<Vec<NodeId>> {
    let mut queue = VecDeque::from([start]);
    let mut parents = BTreeMap::from([(start, None)]);
    while let Some(node) = queue.pop_front() {
        if node == goal {
            let mut path = Vec::new();
            let mut cursor = Some(goal);
            while let Some(id) = cursor {
                path.push(id);
                cursor = parents.get(&id).copied().flatten();
            }
            path.reverse();
            return Some(path);
        }
        for neighbor in adjacency.get(&node).into_iter().flatten() {
            if let std::collections::btree_map::Entry::Vacant(entry) = parents.entry(*neighbor) {
                entry.insert(Some(node));
                queue.push_back(*neighbor);
            }
        }
    }
    None
}

#[derive(Clone)]
struct InjectedStore {
    inner: MemoryStore,
    calls: Arc<AtomicUsize>,
    fail_at: Arc<AtomicUsize>,
}

impl InjectedStore {
    fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            calls: Arc::new(AtomicUsize::new(0)),
            fail_at: Arc::new(AtomicUsize::new(usize::MAX)),
        }
    }

    fn arm(&self, fail_at: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.fail_at.store(fail_at, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.fail_at.store(usize::MAX, Ordering::SeqCst);
        self.calls.store(0, Ordering::SeqCst);
    }

    fn maybe_fail(&self) -> Result<(), StoreError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at.load(Ordering::SeqCst) {
            Err(StoreError::LockPoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for InjectedStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}
