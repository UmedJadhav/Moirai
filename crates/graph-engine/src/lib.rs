//! A labeled property graph over the shared tensor store.

use std::collections::BTreeMap;

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, StoreError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ordered scalar properties attached to a graph element.
pub type Properties = BTreeMap<String, ScalarValue>;

/// A stable graph node identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(u64);

impl NodeId {
    /// Creates an identifier from its integer representation.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the integer representation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A stable graph edge identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EdgeId(u64);

impl EdgeId {
    /// Creates an identifier from its integer representation.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the integer representation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

macro_rules! define_invariant_codes {
    (
        $(
            $(#[$attribute:meta])*
            $variant:ident = $discriminant:literal => $label:literal
        ),+ $(,)?
    ) => {
        /// Stable categories reported by the graph invariant auditor.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum GraphInvariantCode {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl GraphInvariantCode {
            /// Number of graph invariant categories.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every graph invariant category in deterministic audit order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            /// Returns the stable machine-readable label for this category.
            #[must_use]
            pub const fn machine_label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }

        const _: () = {
            let mut seen = [false; GraphInvariantCode::COUNT];
            let mut index = 0;
            while index < GraphInvariantCode::COUNT {
                let discriminant = GraphInvariantCode::ALL[index] as usize;
                assert!(discriminant < GraphInvariantCode::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
        };
    };
}

define_invariant_codes! {
    /// A node storage key does not match its embedded identifier.
    NodeIdentifier = 0 => "node_identifier",
    /// A stored node record is malformed or contains invalid logical data.
    NodeRecord = 1 => "node_record",
    /// An edge storage key does not match its embedded identifier.
    EdgeIdentifier = 2 => "edge_identifier",
    /// A stored edge record is malformed or contains invalid logical data.
    EdgeRecord = 3 => "edge_record",
    /// An edge refers to a node that is not present.
    MissingEndpoint = 4 => "missing_endpoint",
    /// An adjacency record is malformed or differs from authoritative edges.
    AdjacencyContents = 5 => "adjacency_contents",
    /// A graph identifier allocator could reuse a visible identifier.
    IdentifierAllocator = 6 => "identifier_allocator",
    /// A graph storage key is not owned by a known graph structure.
    UnexpectedRecord = 7 => "unexpected_record",
    /// Stored graph resources exceed the supported database envelope.
    ResourceLimit = 8 => "resource_limit",
}

/// Structured context for one graph invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{engine} invariant {code:?} at `{identifier}`: {message}")]
pub struct GraphInvariantViolation {
    engine: &'static str,
    code: GraphInvariantCode,
    identifier: String,
    message: String,
}

impl GraphInvariantViolation {
    fn new(
        code: GraphInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine: "graph",
            code,
            identifier: identifier.into(),
            message: message.into(),
        }
    }

    /// Returns the engine that detected the violation.
    #[must_use]
    pub const fn engine(&self) -> &'static str {
        self.engine
    }

    /// Returns the stable machine-readable invariant code.
    #[must_use]
    pub const fn code(&self) -> GraphInvariantCode {
        self.code
    }

    /// Returns a safe storage key or logical identifier for the failing record.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Deterministic results from a complete graph invariant audit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphInvariantReport {
    nodes: usize,
    edges: usize,
    adjacency_records: usize,
    violations: Vec<GraphInvariantViolation>,
}

impl GraphInvariantReport {
    /// Returns the number of checked nodes.
    #[must_use]
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// Returns the number of checked edges.
    #[must_use]
    pub const fn edges(&self) -> usize {
        self.edges
    }

    /// Returns the number of checked adjacency records.
    #[must_use]
    pub const fn adjacency_records(&self) -> usize {
        self.adjacency_records
    }

    /// Returns violations in deterministic storage-key and invariant order.
    #[must_use]
    pub fn violations(&self) -> &[GraphInvariantViolation] {
        &self.violations
    }

    /// Reports whether the audited graph satisfies every checked invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Compatibility name for the graph invariant report.
pub type InvariantReport = GraphInvariantReport;

/// A labeled property graph node.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    id: NodeId,
    label: String,
    properties: Properties,
}

impl Node {
    /// Returns the node identifier.
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.id
    }

    /// Returns the node label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns node properties.
    #[must_use]
    pub const fn properties(&self) -> &Properties {
        &self.properties
    }
}

/// A graph engine backed entirely by a key-value store.
#[derive(Debug, Clone)]
pub struct GraphEngine<S> {
    store: S,
}

impl<S: KeyValueStore> GraphEngine<S> {
    /// Creates an engine over `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Fetches a node by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn node(&self, id: NodeId) -> Result<Option<Node>, GraphError> {
        self.store
            .get(&node_key(id))?
            .map(|data| decode_node(&data))
            .transpose()
    }
}

const NODE_PREFIX: &str = "graph:node:";

#[derive(Serialize, Deserialize)]
struct NodeRecord {
    id: u64,
    label: String,
    properties: Properties,
}

fn node_key(id: NodeId) -> String {
    format!("{NODE_PREFIX}{:020}", id.get())
}

fn decode_node(data: &TensorData) -> Result<Node, GraphError> {
    let record: NodeRecord = decode_json_field(data, "node")?;
    Ok(Node {
        id: NodeId(record.id),
        label: record.label,
        properties: record.properties,
    })
}

fn decode_json_field<T: for<'de> Deserialize<'de>>(
    data: &TensorData,
    name: &str,
) -> Result<T, GraphError> {
    let Some(TensorValue::Scalar(ScalarValue::Bytes(bytes))) = data.get(name) else {
        let code = match name {
            "node" => GraphInvariantCode::NodeRecord,
            "edge" => GraphInvariantCode::EdgeRecord,
            _ => GraphInvariantCode::IdentifierAllocator,
        };
        return Err(GraphInvariantViolation::new(
            code,
            name,
            format!("record field `{name}` is missing"),
        )
        .into());
    };
    serde_json::from_slice(bytes).map_err(|error| codec_error(&error))
}

fn codec_error(error: &serde_json::Error) -> GraphError {
    GraphError::Codec(error.to_string())
}

/// Errors raised by graph operations.
#[derive(Debug, Error)]
pub enum GraphError {
    /// Stored graph state violates an invariant.
    #[error(transparent)]
    InvariantViolation(#[from] GraphInvariantViolation),
    /// Encoding or decoding failed.
    #[error("graph codec failed: {0}")]
    Codec(String),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod invariant_tests {
    use super::*;

    #[test]
    fn node_reads_decode_canonical_bytes_and_preserve_missing_state() {
        let store = moirai_tensor_store::MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        assert_eq!(engine.node(NodeId::new(1)).unwrap(), None);
        let mut data = TensorData::new();
        data.insert(
            "node",
            TensorValue::Scalar(ScalarValue::Bytes(
                br#"{"id":1,"label":"person","properties":{"name":{"string":"Ada"}}}"#.to_vec(),
            )),
        )
        .unwrap();
        store
            .put("graph:node:00000000000000000001".into(), data)
            .unwrap();
        let node = engine.node(NodeId::new(1)).unwrap().unwrap();
        assert_eq!(node.id(), NodeId::new(1));
        assert_eq!(node.label(), "person");
        assert_eq!(
            node.properties().get("name"),
            Some(&ScalarValue::String("Ada".into()))
        );
    }

    #[test]
    fn malformed_node_payloads_return_typed_errors() {
        let store = moirai_tensor_store::MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let key = "graph:node:00000000000000000001";
        store.put(key.into(), TensorData::new()).unwrap();
        assert!(matches!(engine.node(NodeId::new(1)),
            Err(GraphError::InvariantViolation(error)) if error.code() == GraphInvariantCode::NodeRecord));
        let mut data = TensorData::new();
        data.insert(
            "node",
            TensorValue::Scalar(ScalarValue::Bytes(b"{".to_vec())),
        )
        .unwrap();
        store.put(key.into(), data).unwrap();
        assert!(matches!(
            engine.node(NodeId::new(1)),
            Err(GraphError::Codec(_))
        ));
    }

    #[test]
    fn invariant_code_catalog_has_stable_inventory_and_labels() {
        assert_eq!(
            GraphInvariantCode::ALL,
            [
                GraphInvariantCode::NodeIdentifier,
                GraphInvariantCode::NodeRecord,
                GraphInvariantCode::EdgeIdentifier,
                GraphInvariantCode::EdgeRecord,
                GraphInvariantCode::MissingEndpoint,
                GraphInvariantCode::AdjacencyContents,
                GraphInvariantCode::IdentifierAllocator,
                GraphInvariantCode::UnexpectedRecord,
                GraphInvariantCode::ResourceLimit,
            ]
        );
        assert_eq!(
            GraphInvariantCode::ALL.map(GraphInvariantCode::machine_label),
            [
                "node_identifier",
                "node_record",
                "edge_identifier",
                "edge_record",
                "missing_endpoint",
                "adjacency_contents",
                "identifier_allocator",
                "unexpected_record",
                "resource_limit",
            ]
        );
    }

    #[test]
    fn identifiers_and_structured_diagnostics_preserve_context() {
        assert_eq!(NodeId::new(7).get(), 7);
        assert_eq!(EdgeId::new(9).get(), 9);
        assert!(NodeId::new(7) < NodeId::new(8));
        let violation = GraphInvariantViolation {
            engine: "graph",
            code: GraphInvariantCode::NodeRecord,
            identifier: "graph:node:00000000000000000007".into(),
            message: "missing node field".into(),
        };
        assert_eq!(violation.engine(), "graph");
        assert_eq!(violation.code(), GraphInvariantCode::NodeRecord);
        assert_eq!(violation.identifier(), "graph:node:00000000000000000007");
        assert_eq!(violation.message(), "missing node field");
        assert!(violation.to_string().contains("graph invariant NodeRecord"));
        let report = GraphInvariantReport::default();
        assert!(report.is_valid());
        assert_eq!(
            (report.nodes(), report.edges(), report.adjacency_records()),
            (0, 0, 0)
        );
        assert!(report.violations().is_empty());
    }
}
