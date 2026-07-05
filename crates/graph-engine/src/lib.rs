//! A labeled property graph over the shared tensor store.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ordered scalar properties attached to a graph element.
pub type Properties = BTreeMap<String, ScalarValue>;

/// Maximum number of graph entities stored in one database.
pub const MAX_GRAPH_ENTITIES: usize = 250_000;

/// Maximum number of graph edges stored in one database.
pub const MAX_GRAPH_EDGES: usize = 1_000_000;

/// Maximum supported graph traversal depth in edges.
pub const MAX_GRAPH_TRAVERSAL_DEPTH: usize = 32;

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

/// A labeled edge between two nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct Edge {
    id: EdgeId,
    from: NodeId,
    to: NodeId,
    label: String,
    directed: bool,
    properties: Properties,
}

impl Edge {
    /// Returns the edge identifier.
    #[must_use]
    pub const fn id(&self) -> EdgeId {
        self.id
    }

    /// Returns the source endpoint.
    #[must_use]
    pub const fn from(&self) -> NodeId {
        self.from
    }

    /// Returns the destination endpoint.
    #[must_use]
    pub const fn to(&self) -> NodeId {
        self.to
    }

    /// Returns the edge label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Reports whether the edge has a direction.
    #[must_use]
    pub const fn is_directed(&self) -> bool {
        self.directed
    }

    /// Returns edge properties.
    #[must_use]
    pub const fn properties(&self) -> &Properties {
        &self.properties
    }
}

/// Direction used by neighbor queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Follow edges away from the node.
    Outgoing,
    /// Follow edges toward the node.
    Incoming,
    /// Follow edges in either direction.
    Both,
}

/// A node discovered during breadth-first traversal.
#[derive(Debug, Clone, PartialEq)]
pub struct Visit {
    node: Node,
    depth: usize,
}

impl Visit {
    /// Returns the visited node.
    #[must_use]
    pub const fn node(&self) -> &Node {
        &self.node
    }

    /// Returns the shortest discovered depth from the start node.
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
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

    /// Creates a node and atomically initializes both adjacency lists.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty label, invalid property name, exhausted
    /// entity capacity or identifiers, or a storage failure.
    pub fn create_node(
        &self,
        label: impl Into<String>,
        properties: Properties,
    ) -> Result<Node, GraphError> {
        let label = label.into();
        validate_label(&label)?;
        validate_properties(&properties)?;
        ensure_graph_capacity(
            count_graph_entities(&self.store)?,
            MAX_GRAPH_ENTITIES,
            GraphResource::Entities,
        )?;
        let mut metadata = self.metadata()?;
        let id = NodeId(metadata.next_node_id);
        metadata.next_node_id = metadata
            .next_node_id
            .checked_add(1)
            .ok_or(GraphError::IdentifierExhausted)?;
        let node = Node {
            id,
            label,
            properties,
        };
        self.store.apply_batch(&[
            StoreMutation::Put {
                key: node_key(id),
                value: encode_node(&node)?,
            },
            StoreMutation::Put {
                key: outgoing_key(id),
                value: encode_adjacency(&[]),
            },
            StoreMutation::Put {
                key: incoming_key(id),
                value: encode_adjacency(&[]),
            },
            StoreMutation::Put {
                key: METADATA_KEY.to_owned(),
                value: encode_metadata(&metadata)?,
            },
        ])?;
        Ok(node)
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

impl<S: KeyValueStore> GraphEngine<S> {
    fn metadata(&self) -> Result<GraphMetadata, GraphError> {
        self.store.get(METADATA_KEY)?.map_or_else(
            || Ok(GraphMetadata::default()),
            |data| decode_metadata(&data),
        )
    }

    /// Replaces all properties on a node.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is missing, properties are invalid, or
    /// storage fails.
    pub fn update_node_properties(
        &self,
        id: NodeId,
        properties: Properties,
    ) -> Result<Node, GraphError> {
        validate_properties(&properties)?;
        let mut node = self.node(id)?.ok_or(GraphError::NodeNotFound(id))?;
        node.properties = properties;
        self.store.put(node_key(id), encode_node(&node)?)?;
        Ok(node)
    }

    /// Returns every node in ascending identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn all_nodes(&self) -> Result<Vec<Node>, GraphError> {
        self.store
            .scan_prefix(NODE_PREFIX)?
            .into_iter()
            .map(|(_, data)| decode_node(&data))
            .collect()
    }

    /// Finds nodes by optional label and an exact property subset.
    ///
    /// Results are ordered by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn find_nodes(
        &self,
        label: Option<&str>,
        properties: &Properties,
    ) -> Result<Vec<Node>, GraphError> {
        validate_properties(properties)?;
        self.all_nodes().map(|nodes| {
            nodes
                .into_iter()
                .filter(|node| label.is_none_or(|expected| node.label == expected))
                .filter(|node| {
                    properties
                        .iter()
                        .all(|(name, value)| node.properties.get(name) == Some(value))
                })
                .collect()
        })
    }
}

const METADATA_KEY: &str = "_meta:graph";
const EDGE_PREFIX: &str = "graph:edge:";

#[derive(Serialize, Deserialize)]
struct EdgeRecord {
    id: u64,
    from: u64,
    to: u64,
    label: String,
    directed: bool,
    properties: Properties,
}

impl<S: KeyValueStore> GraphEngine<S> {
    /// Creates an edge after verifying both endpoints.
    ///
    /// Parallel edges and self-loops are allowed. Adjacency lists contain an
    /// edge identifier at most once.
    ///
    /// # Errors
    ///
    /// Returns an error for missing endpoints, an empty label, invalid
    /// properties, exhausted edge capacity or identifiers, or a storage
    /// failure.
    pub fn create_edge(
        &self,
        from: NodeId,
        to: NodeId,
        label: impl Into<String>,
        directed: bool,
        properties: Properties,
    ) -> Result<Edge, GraphError> {
        if self.node(from)?.is_none() {
            return Err(GraphError::NodeNotFound(from));
        }
        if self.node(to)?.is_none() {
            return Err(GraphError::NodeNotFound(to));
        }
        let label = label.into();
        validate_label(&label)?;
        validate_properties(&properties)?;
        ensure_graph_capacity(
            count_graph_edges(&self.store)?,
            MAX_GRAPH_EDGES,
            GraphResource::Edges,
        )?;
        let mut metadata = self.metadata()?;
        let id = EdgeId(metadata.next_edge_id);
        metadata.next_edge_id = metadata
            .next_edge_id
            .checked_add(1)
            .ok_or(GraphError::IdentifierExhausted)?;
        let edge = Edge {
            id,
            from,
            to,
            label,
            directed,
            properties,
        };
        let edge_key = edge_key(id);
        let mut adjacency = BTreeMap::new();
        for key in adjacency_keys(&edge) {
            let pointers = self.adjacency_by_key(&key)?;
            adjacency.insert(key, pointers);
        }
        for pointers in adjacency.values_mut() {
            insert_sorted_unique(pointers, edge_key.clone());
        }
        let mut mutations = vec![StoreMutation::Put {
            key: edge_key,
            value: encode_edge(&edge)?,
        }];
        mutations.extend(
            adjacency
                .into_iter()
                .map(|(key, pointers)| StoreMutation::Put {
                    key,
                    value: encode_adjacency(&pointers),
                }),
        );
        mutations.push(StoreMutation::Put {
            key: METADATA_KEY.to_owned(),
            value: encode_metadata(&metadata)?,
        });
        self.store.apply_batch(&mutations)?;
        Ok(edge)
    }

    /// Fetches an edge by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn edge(&self, id: EdgeId) -> Result<Option<Edge>, GraphError> {
        self.store
            .get(&edge_key(id))?
            .map(|data| decode_edge(&data))
            .transpose()
    }

    /// Deletes a node and every incident edge without leaving adjacency behind.
    ///
    /// Returns `false` when the node does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed graph state or storage failure.
    pub fn delete_node(&self, id: NodeId) -> Result<bool, GraphError> {
        if self.node(id)?.is_none() {
            return Ok(false);
        }
        let incident = self
            .all_edges()?
            .into_iter()
            .filter(|edge| edge.from == id || edge.to == id)
            .collect::<Vec<_>>();
        let mut adjacency = BTreeMap::new();
        let mut mutations = Vec::with_capacity(incident.len() + 4);
        for edge in &incident {
            self.load_edge_adjacency(edge, &mut adjacency)?;
            let key = edge_key(edge.id);
            for pointers in adjacency.values_mut() {
                remove_sorted(pointers, &key);
            }
            mutations.push(StoreMutation::Delete { key });
        }
        for (key, pointers) in adjacency {
            if key != outgoing_key(id) && key != incoming_key(id) {
                mutations.push(StoreMutation::Put {
                    key,
                    value: encode_adjacency(&pointers),
                });
            }
        }
        mutations.extend([
            StoreMutation::Delete { key: node_key(id) },
            StoreMutation::Delete {
                key: outgoing_key(id),
            },
            StoreMutation::Delete {
                key: incoming_key(id),
            },
        ]);
        self.store.apply_batch(&mutations)?;
        Ok(true)
    }

    /// Deletes an edge and removes it from every associated adjacency list.
    ///
    /// Returns `false` when the edge does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed graph state or storage failure.
    pub fn delete_edge(&self, id: EdgeId) -> Result<bool, GraphError> {
        let Some(edge) = self.edge(id)? else {
            return Ok(false);
        };
        let edge_key = edge_key(id);
        let mut mutations = vec![StoreMutation::Delete {
            key: edge_key.clone(),
        }];
        for key in adjacency_keys(&edge) {
            let mut pointers = self.adjacency_by_key(&key)?;
            remove_sorted(&mut pointers, &edge_key);
            mutations.push(StoreMutation::Put {
                key,
                value: encode_adjacency(&pointers),
            });
        }
        self.store.apply_batch(&mutations)?;
        Ok(true)
    }

    /// Returns every edge in ascending identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn all_edges(&self) -> Result<Vec<Edge>, GraphError> {
        self.store
            .scan_prefix(EDGE_PREFIX)?
            .into_iter()
            .map(|(_, data)| decode_edge(&data))
            .collect()
    }

    fn load_edge_adjacency(
        &self,
        edge: &Edge,
        adjacency: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<(), GraphError> {
        for key in adjacency_keys(edge) {
            if !adjacency.contains_key(&key) {
                adjacency.insert(key.clone(), self.adjacency_by_key(&key)?);
            }
        }
        Ok(())
    }

    /// Returns unique neighboring nodes in ascending identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is missing, adjacency is malformed, or
    /// storage fails.
    pub fn neighbors(&self, id: NodeId, direction: Direction) -> Result<Vec<Node>, GraphError> {
        if self.node(id)?.is_none() {
            return Err(GraphError::NodeNotFound(id));
        }
        let mut edge_keys = BTreeSet::new();
        if matches!(direction, Direction::Outgoing | Direction::Both) {
            edge_keys.extend(self.adjacency_by_key(&outgoing_key(id))?);
        }
        if matches!(direction, Direction::Incoming | Direction::Both) {
            edge_keys.extend(self.adjacency_by_key(&incoming_key(id))?);
        }
        let mut neighbor_ids = BTreeSet::new();
        for key in edge_keys {
            let edge = self.edge_by_key(&key)?;
            match direction {
                Direction::Outgoing if edge.directed && edge.from == id => {
                    neighbor_ids.insert(edge.to);
                }
                Direction::Incoming if edge.directed && edge.to == id => {
                    neighbor_ids.insert(edge.from);
                }
                Direction::Both if edge.directed => {
                    if edge.from == id {
                        neighbor_ids.insert(edge.to);
                    }
                    if edge.to == id {
                        neighbor_ids.insert(edge.from);
                    }
                }
                _ if !edge.directed => {
                    neighbor_ids.insert(if edge.from == id { edge.to } else { edge.from });
                }
                _ => {}
            }
        }
        neighbor_ids
            .into_iter()
            .map(|neighbor| {
                self.node(neighbor)?.ok_or_else(|| {
                    GraphInvariantViolation::new(
                        GraphInvariantCode::MissingEndpoint,
                        neighbor.get().to_string(),
                        "adjacency names a missing node",
                    )
                    .into()
                })
            })
            .collect()
    }

    /// Traverses outgoing edges breadth-first through `max_depth` hops.
    ///
    /// The start node is returned at depth zero, and each node appears once.
    ///
    /// # Errors
    ///
    /// Returns an error when graph state is missing or malformed, or when
    /// `max_depth` exceeds [`MAX_GRAPH_TRAVERSAL_DEPTH`].
    pub fn breadth_first(&self, start: NodeId, max_depth: usize) -> Result<Vec<Visit>, GraphError> {
        if max_depth > MAX_GRAPH_TRAVERSAL_DEPTH {
            return Err(GraphError::TraversalDepthExceeded {
                maximum: MAX_GRAPH_TRAVERSAL_DEPTH,
                requested: max_depth,
            });
        }
        let start_node = self.node(start)?.ok_or(GraphError::NodeNotFound(start))?;
        let mut visited = BTreeSet::from([start]);
        let mut queue = VecDeque::from([(start_node, 0)]);
        let mut result = Vec::new();
        while let Some((node, depth)) = queue.pop_front() {
            result.push(Visit {
                node: node.clone(),
                depth,
            });
            if depth == max_depth {
                continue;
            }
            for neighbor in self.neighbors(node.id, Direction::Outgoing)? {
                if visited.insert(neighbor.id) {
                    queue.push_back((neighbor, depth + 1));
                }
            }
        }
        Ok(result)
    }

    /// Finds an unweighted shortest path by following outgoing edges.
    ///
    /// # Errors
    ///
    /// Returns an error when either endpoint is missing, graph state is
    /// malformed, or determining the result would cross the supported depth.
    pub fn shortest_path(
        &self,
        start: NodeId,
        goal: NodeId,
    ) -> Result<Option<Vec<NodeId>>, GraphError> {
        if self.node(start)?.is_none() {
            return Err(GraphError::NodeNotFound(start));
        }
        if self.node(goal)?.is_none() {
            return Err(GraphError::NodeNotFound(goal));
        }
        let mut queue = VecDeque::from([(start, 0_usize)]);
        let mut parents = BTreeMap::from([(start, None)]);
        let mut depth_exceeded = false;
        while let Some((node, depth)) = queue.pop_front() {
            if node == goal {
                let mut path = Vec::new();
                let mut cursor = Some(goal);
                while let Some(id) = cursor {
                    path.push(id);
                    cursor = parents.get(&id).copied().flatten();
                }
                path.reverse();
                return Ok(Some(path));
            }
            let neighbors = self.neighbors(node, Direction::Outgoing)?;
            if depth == MAX_GRAPH_TRAVERSAL_DEPTH {
                depth_exceeded |= neighbors
                    .iter()
                    .any(|neighbor| !parents.contains_key(&neighbor.id));
                continue;
            }
            for neighbor in neighbors {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    parents.entry(neighbor.id)
                {
                    entry.insert(Some(node));
                    queue.push_back((neighbor.id, depth.saturating_add(1)));
                }
            }
        }
        if depth_exceeded {
            Err(GraphError::TraversalDepthExceeded {
                maximum: MAX_GRAPH_TRAVERSAL_DEPTH,
                requested: MAX_GRAPH_TRAVERSAL_DEPTH.saturating_add(1),
            })
        } else {
            Ok(None)
        }
    }

    /// Audits every graph record, endpoint, adjacency list, and identifier allocator.
    ///
    /// The audit continues after independent record failures and returns violations
    /// in deterministic storage-key order. Callers must prevent concurrent writes
    /// or provide a store backed by one stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error only when storage cannot be inspected.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered routine makes audit continuation and violation ordering explicit"
    )]
    pub fn audit_invariants(&self) -> Result<GraphInvariantReport, GraphError> {
        let node_records = self.store.scan_prefix(NODE_PREFIX)?;
        let edge_records = self.store.scan_prefix(EDGE_PREFIX)?;
        let outgoing_records = self.store.scan_prefix("graph:out:")?;
        let incoming_records = self.store.scan_prefix("graph:in:")?;
        let mut report = GraphInvariantReport {
            nodes: node_records.len(),
            edges: edge_records.len(),
            adjacency_records: outgoing_records
                .len()
                .saturating_add(incoming_records.len()),
            violations: Vec::new(),
        };
        let graph_entities = count_graph_entities(&self.store)?;
        if graph_entities > MAX_GRAPH_ENTITIES {
            report.violations.push(GraphInvariantViolation::new(
                GraphInvariantCode::ResourceLimit,
                "entities",
                format!(
                    "stored graph entity count {graph_entities} exceeds maximum {MAX_GRAPH_ENTITIES}"
                ),
            ));
        }
        let graph_edges = count_graph_edges(&self.store)?;
        if graph_edges > MAX_GRAPH_EDGES {
            report.violations.push(GraphInvariantViolation::new(
                GraphInvariantCode::ResourceLimit,
                "edges",
                format!("stored graph edge count {graph_edges} exceeds maximum {MAX_GRAPH_EDGES}"),
            ));
        }
        let mut owned_keys = BTreeSet::new();
        let mut nodes = BTreeMap::<NodeId, Node>::new();
        let mut maximum_node_id = None::<u64>;

        for (storage_key, data) in node_records {
            owned_keys.insert(storage_key.clone());
            match decode_node(&data) {
                Ok(node) => {
                    if node.id.get() == 0 || node_key(node.id) != storage_key {
                        report.violations.push(GraphInvariantViolation::new(
                            GraphInvariantCode::NodeIdentifier,
                            &storage_key,
                            "node key is not the canonical non-zero identifier encoding",
                        ));
                    }
                    if let Err(error) = validate_label(&node.label)
                        .and_then(|()| validate_properties(&node.properties))
                    {
                        report.violations.push(GraphInvariantViolation::new(
                            GraphInvariantCode::NodeRecord,
                            &storage_key,
                            error.to_string(),
                        ));
                    }
                    maximum_node_id = Some(
                        maximum_node_id.map_or(node.id.get(), |value| value.max(node.id.get())),
                    );
                    nodes.insert(node.id, node);
                }
                Err(error) => report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::NodeRecord,
                    &storage_key,
                    error.to_string(),
                )),
            }
        }

        let mut edges = Vec::new();
        let mut maximum_edge_id = None::<u64>;
        for (storage_key, data) in edge_records {
            owned_keys.insert(storage_key.clone());
            match decode_edge(&data) {
                Ok(edge) => {
                    if edge.id.get() == 0 || edge_key(edge.id) != storage_key {
                        report.violations.push(GraphInvariantViolation::new(
                            GraphInvariantCode::EdgeIdentifier,
                            &storage_key,
                            "edge key is not the canonical non-zero identifier encoding",
                        ));
                    }
                    if let Err(error) = validate_label(&edge.label)
                        .and_then(|()| validate_properties(&edge.properties))
                    {
                        report.violations.push(GraphInvariantViolation::new(
                            GraphInvariantCode::EdgeRecord,
                            &storage_key,
                            error.to_string(),
                        ));
                    }
                    maximum_edge_id = Some(
                        maximum_edge_id.map_or(edge.id.get(), |value| value.max(edge.id.get())),
                    );
                    edges.push(edge);
                }
                Err(error) => report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::EdgeRecord,
                    &storage_key,
                    error.to_string(),
                )),
            }
        }

        let mut expected = BTreeMap::<String, Vec<String>>::new();
        for id in nodes.keys() {
            expected.insert(outgoing_key(*id), Vec::new());
            expected.insert(incoming_key(*id), Vec::new());
        }
        for edge in &edges {
            let storage_key = edge_key(edge.id);
            if !nodes.contains_key(&edge.from) || !nodes.contains_key(&edge.to) {
                report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::MissingEndpoint,
                    &storage_key,
                    "edge has a missing endpoint",
                ));
            }
            for adjacency_key in adjacency_keys(edge) {
                if let Some(pointers) = expected.get_mut(&adjacency_key) {
                    insert_sorted_unique(pointers, storage_key.clone());
                }
            }
        }

        for (storage_key, data) in outgoing_records.into_iter().chain(incoming_records) {
            owned_keys.insert(storage_key.clone());
            match decode_adjacency(&data) {
                Ok(actual) => match expected.remove(&storage_key) {
                    Some(required) if actual == required => {}
                    Some(_) => report.violations.push(GraphInvariantViolation::new(
                        GraphInvariantCode::AdjacencyContents,
                        &storage_key,
                        "adjacency pointers do not match authoritative edges",
                    )),
                    None => report.violations.push(GraphInvariantViolation::new(
                        GraphInvariantCode::AdjacencyContents,
                        &storage_key,
                        "adjacency record has no matching node",
                    )),
                },
                Err(error) => {
                    expected.remove(&storage_key);
                    report.violations.push(GraphInvariantViolation::new(
                        GraphInvariantCode::AdjacencyContents,
                        &storage_key,
                        error.to_string(),
                    ));
                }
            }
        }
        for (storage_key, _) in expected {
            report.violations.push(GraphInvariantViolation::new(
                GraphInvariantCode::AdjacencyContents,
                storage_key,
                "required adjacency record is missing",
            ));
        }

        let metadata = match self.store.get(METADATA_KEY)? {
            Some(data) => {
                owned_keys.insert(METADATA_KEY.to_owned());
                match decode_metadata(&data) {
                    Ok(metadata) => Some(metadata),
                    Err(error) => {
                        report.violations.push(GraphInvariantViolation::new(
                            GraphInvariantCode::IdentifierAllocator,
                            METADATA_KEY,
                            error.to_string(),
                        ));
                        None
                    }
                }
            }
            None => Some(GraphMetadata::default()),
        };
        if let Some(metadata) = metadata {
            if metadata.next_node_id == 0
                || maximum_node_id.is_some_and(|maximum| metadata.next_node_id <= maximum)
            {
                report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::IdentifierAllocator,
                    METADATA_KEY,
                    "next node identifier does not exceed every stored node identifier",
                ));
            }
            if metadata.next_edge_id == 0
                || maximum_edge_id.is_some_and(|maximum| metadata.next_edge_id <= maximum)
            {
                report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::IdentifierAllocator,
                    METADATA_KEY,
                    "next edge identifier does not exceed every stored edge identifier",
                ));
            }
        }

        for (storage_key, _) in self.store.scan_prefix("graph:")? {
            if !owned_keys.contains(&storage_key) {
                report.violations.push(GraphInvariantViolation::new(
                    GraphInvariantCode::UnexpectedRecord,
                    storage_key,
                    "record is not owned by a known graph structure",
                ));
            }
        }
        Ok(report)
    }

    /// Verifies endpoint and bidirectional adjacency invariants across the graph.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvariantViolation`] for the first deterministic
    /// violation, or a storage error if state cannot be inspected. Use
    /// [`Self::audit_invariants`] to collect every safe-to-continue violation.
    pub fn check_invariants(&self) -> Result<InvariantReport, GraphError> {
        let report = self.audit_invariants()?;
        if let Some(violation) = report.violations.first() {
            Err(GraphError::InvariantViolation(violation.clone()))
        } else {
            Ok(report)
        }
    }

    fn edge_by_key(&self, key: &str) -> Result<Edge, GraphError> {
        self.store
            .get(key)?
            .ok_or_else(|| {
                GraphInvariantViolation::new(
                    GraphInvariantCode::AdjacencyContents,
                    key,
                    "adjacency names a missing edge",
                )
                .into()
            })
            .and_then(|data| decode_edge(&data))
    }

    fn adjacency_by_key(&self, key: &str) -> Result<Vec<String>, GraphError> {
        self.store
            .get(key)?
            .map_or_else(|| Ok(Vec::new()), |data| decode_adjacency(&data))
    }
}

fn edge_key(id: EdgeId) -> String {
    format!("{EDGE_PREFIX}{:020}", id.get())
}

fn adjacency_keys(edge: &Edge) -> BTreeSet<String> {
    let mut keys = BTreeSet::from([outgoing_key(edge.from), incoming_key(edge.to)]);
    if !edge.directed {
        keys.insert(outgoing_key(edge.to));
        keys.insert(incoming_key(edge.from));
    }
    keys
}

fn count_graph_edges<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let edges = store.scan_prefix(EDGE_PREFIX)?.len();
    let unified = store.scan_prefix("unified/edge/")?.len();
    Ok(edges.saturating_add(unified))
}

fn encode_edge(edge: &Edge) -> Result<TensorData, GraphError> {
    encode_json_field(
        "edge",
        &EdgeRecord {
            id: edge.id.get(),
            from: edge.from.get(),
            to: edge.to.get(),
            label: edge.label.clone(),
            directed: edge.directed,
            properties: edge.properties.clone(),
        },
    )
}

fn decode_edge(data: &TensorData) -> Result<Edge, GraphError> {
    let record: EdgeRecord = decode_json_field(data, "edge")?;
    Ok(Edge {
        id: EdgeId(record.id),
        from: NodeId(record.from),
        to: NodeId(record.to),
        label: record.label,
        directed: record.directed,
        properties: record.properties,
    })
}

fn decode_adjacency(data: &TensorData) -> Result<Vec<String>, GraphError> {
    let Some(TensorValue::Pointers(pointers)) = data.get("edges") else {
        return Err(GraphInvariantViolation::new(
            GraphInvariantCode::AdjacencyContents,
            "edges",
            "adjacency edge list is missing",
        )
        .into());
    };
    if pointers.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(GraphInvariantViolation::new(
            GraphInvariantCode::AdjacencyContents,
            "edges",
            "adjacency edge list is not sorted and unique",
        )
        .into());
    }
    Ok(pointers.clone())
}

fn insert_sorted_unique(values: &mut Vec<String>, value: String) {
    if let Err(position) = values.binary_search(&value) {
        values.insert(position, value);
    }
}
const NODE_PREFIX: &str = "graph:node:";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GraphMetadata {
    next_node_id: u64,
    next_edge_id: u64,
}

impl Default for GraphMetadata {
    fn default() -> Self {
        Self {
            next_node_id: 1,
            next_edge_id: 1,
        }
    }
}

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

fn validate_label(label: &str) -> Result<(), GraphError> {
    if label.is_empty() {
        Err(GraphError::EmptyLabel)
    } else {
        Ok(())
    }
}

fn validate_properties(properties: &Properties) -> Result<(), GraphError> {
    if let Some((name, _)) = properties.iter().find(|(name, _)| name.is_empty()) {
        Err(GraphError::InvalidPropertyName(name.clone()))
    } else {
        Ok(())
    }
}

fn count_graph_entities<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let nodes = store.scan_prefix(NODE_PREFIX)?.len();
    let unified = store.scan_prefix("unified/entity/")?.len();
    Ok(nodes.saturating_add(unified))
}

fn ensure_graph_capacity(
    current: usize,
    maximum: usize,
    resource: GraphResource,
) -> Result<(), GraphError> {
    if current >= maximum {
        Err(GraphError::ResourceLimitExceeded { resource, maximum })
    } else {
        Ok(())
    }
}

fn encode_json_field<T: Serialize>(name: &str, value: &T) -> Result<TensorData, GraphError> {
    let bytes = serde_json::to_vec(value).map_err(|error| codec_error(&error))?;
    let mut data = TensorData::new();
    data.insert(
        name.to_owned(),
        TensorValue::Scalar(ScalarValue::Bytes(bytes)),
    )?;
    Ok(data)
}

fn encode_node(node: &Node) -> Result<TensorData, GraphError> {
    encode_json_field(
        "node",
        &NodeRecord {
            id: node.id.get(),
            label: node.label.clone(),
            properties: node.properties.clone(),
        },
    )
}

fn encode_metadata(metadata: &GraphMetadata) -> Result<TensorData, GraphError> {
    encode_json_field("metadata", metadata)
}

fn decode_metadata(data: &TensorData) -> Result<GraphMetadata, GraphError> {
    decode_json_field(data, "metadata")
}

fn encode_adjacency(pointers: &[String]) -> TensorData {
    let mut data = TensorData::new();
    data.insert("edges", TensorValue::Pointers(pointers.to_vec()))
        .expect("constant field name is valid");
    data
}

fn outgoing_key(id: NodeId) -> String {
    format!("graph:out:{:020}", id.get())
}

fn incoming_key(id: NodeId) -> String {
    format!("graph:in:{:020}", id.get())
}

fn remove_sorted(values: &mut Vec<String>, value: &str) {
    if let Ok(position) = values.binary_search_by(|probe| probe.as_str().cmp(value)) {
        values.remove(position);
    }
}

fn codec_error(error: &serde_json::Error) -> GraphError {
    GraphError::Codec(error.to_string())
}

/// Errors raised by graph operations.
#[derive(Debug, Error)]
pub enum GraphError {
    /// Labels must be non-empty.
    #[error("graph label must not be empty")]
    EmptyLabel,
    /// Property names must be non-empty.
    #[error("invalid property name `{0}`")]
    InvalidPropertyName(String),
    /// The requested node does not exist.
    #[error("node {} does not exist", .0.get())]
    NodeNotFound(NodeId),
    /// No additional graph identifier can be allocated.
    #[error("graph identifier space is exhausted")]
    IdentifierExhausted,
    /// A database-level graph resource has reached its supported maximum.
    #[error("{resource} limit of {maximum} has been reached")]
    ResourceLimitExceeded {
        /// Exhausted resource.
        resource: GraphResource,
        /// Supported maximum count.
        maximum: usize,
    },
    /// A traversal requested or required more edges than supported.
    #[error("graph traversal depth {requested} exceeds maximum {maximum}")]
    TraversalDepthExceeded {
        /// Supported maximum depth.
        maximum: usize,
        /// Requested or required depth.
        requested: usize,
    },
    /// Stored graph state violates an invariant.
    #[error(transparent)]
    InvariantViolation(#[from] GraphInvariantViolation),
    /// Encoding or decoding failed.
    #[error("graph codec failed: {0}")]
    Codec(String),
    /// Tensor field validation failed.
    #[error(transparent)]
    Tensor(#[from] moirai_core_types::TensorDataError),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Database-level graph resources with fixed capacity limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GraphResource {
    /// Graph entities across graph and unified records.
    Entities,
    /// Graph edges across graph and unified records.
    Edges,
}

impl std::fmt::Display for GraphResource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Entities => "graph entity",
            Self::Edges => "graph edge",
        })
    }
}

#[cfg(test)]
mod invariant_tests {
    use super::*;
    fn codes(report: &GraphInvariantReport) -> Vec<GraphInvariantCode> {
        report
            .violations()
            .iter()
            .map(GraphInvariantViolation::code)
            .collect()
    }

    fn populated_graph() -> (MemoryStore, GraphEngine<MemoryStore>, Node, Node, Edge) {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let left = engine
            .create_node("person", Properties::new())
            .expect("create left node");
        let right = engine
            .create_node("person", Properties::new())
            .expect("create right node");
        let edge = engine
            .create_edge(left.id(), right.id(), "knows", true, Properties::new())
            .expect("create edge");
        (store, engine, left, right, edge)
    }

    #[test]
    fn valid_audit_reports_repeatable_counts() {
        let (_, engine, _, _, _) = populated_graph();
        let first = engine.audit_invariants().expect("audit graph");
        let second = engine.audit_invariants().expect("repeat audit");
        assert_eq!(first, second);
        assert!(first.is_valid());
        assert_eq!(first.nodes(), 2);
        assert_eq!(first.edges(), 1);
        assert_eq!(first.adjacency_records(), 4);
    }

    #[test]
    fn audit_codes_noncanonical_node_storage_key() {
        let (store, engine, left, _, _) = populated_graph();
        let record = store
            .get(&node_key(left.id()))
            .expect("read node")
            .expect("stored node");
        store
            .put(format!("{NODE_PREFIX}{:020}", 99), record)
            .expect("inject node key mismatch");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::NodeIdentifier)
        );
    }

    #[test]
    fn audit_codes_malformed_node_record() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        store
            .put(format!("{NODE_PREFIX}{:020}", 1), TensorData::new())
            .expect("inject malformed node");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::NodeRecord)
        );
    }

    #[test]
    fn audit_codes_noncanonical_edge_storage_key() {
        let (store, engine, _, _, edge) = populated_graph();
        let record = store
            .get(&edge_key(edge.id()))
            .expect("read edge")
            .expect("stored edge");
        store
            .put(format!("{EDGE_PREFIX}{:020}", 99), record)
            .expect("inject edge key mismatch");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::EdgeIdentifier)
        );
    }

    #[test]
    fn audit_codes_malformed_edge_record() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        store
            .put(format!("{EDGE_PREFIX}{:020}", 1), TensorData::new())
            .expect("inject malformed edge");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::EdgeRecord)
        );
    }

    #[test]
    fn audit_collects_independent_violations_in_one_run() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        store
            .put(format!("{NODE_PREFIX}{:020}", 1), TensorData::new())
            .expect("inject malformed node");
        store
            .put("graph:mystery".to_owned(), TensorData::new())
            .expect("inject unknown record");
        let found = codes(&engine.audit_invariants().expect("audit"));
        assert!(found.contains(&GraphInvariantCode::NodeRecord));
        assert!(found.contains(&GraphInvariantCode::UnexpectedRecord));
    }

    #[test]
    fn graph_resource_capacity_boundaries_are_exact() {
        assert!(
            ensure_graph_capacity(
                MAX_GRAPH_ENTITIES - 1,
                MAX_GRAPH_ENTITIES,
                GraphResource::Entities,
            )
            .is_ok()
        );
        assert!(matches!(
            ensure_graph_capacity(
                MAX_GRAPH_ENTITIES,
                MAX_GRAPH_ENTITIES,
                GraphResource::Entities,
            ),
            Err(GraphError::ResourceLimitExceeded {
                resource: GraphResource::Entities,
                maximum: MAX_GRAPH_ENTITIES,
            })
        ));
        assert!(
            ensure_graph_capacity(MAX_GRAPH_EDGES - 1, MAX_GRAPH_EDGES, GraphResource::Edges,)
                .is_ok()
        );
        assert!(matches!(
            ensure_graph_capacity(MAX_GRAPH_EDGES, MAX_GRAPH_EDGES, GraphResource::Edges,),
            Err(GraphError::ResourceLimitExceeded {
                resource: GraphResource::Edges,
                maximum: MAX_GRAPH_EDGES,
            })
        ));
    }

    #[test]
    fn audit_codes_missing_edge_endpoint() {
        let (store, engine, _, right, _) = populated_graph();
        store
            .delete(&node_key(right.id()))
            .expect("remove endpoint");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::MissingEndpoint)
        );
    }

    #[test]
    fn audit_codes_missing_adjacency_record() {
        let (store, engine, left, _, _) = populated_graph();
        store
            .delete(&outgoing_key(left.id()))
            .expect("remove adjacency");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::AdjacencyContents)
        );
    }

    #[test]
    fn audit_codes_allocator_regression() {
        let (store, engine, _, _, _) = populated_graph();
        store
            .put(
                METADATA_KEY.to_owned(),
                encode_metadata(&GraphMetadata::default()).expect("metadata"),
            )
            .expect("regress allocator");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::IdentifierAllocator)
        );
    }

    #[test]
    fn audit_codes_unknown_graph_record() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        store
            .put("graph:mystery".to_owned(), TensorData::new())
            .expect("inject unknown record");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&GraphInvariantCode::UnexpectedRecord)
        );
    }

    #[test]
    fn traversal_depth_boundary_is_exact() {
        let engine = GraphEngine::new(MemoryStore::new());
        let mut nodes = Vec::with_capacity(MAX_GRAPH_TRAVERSAL_DEPTH + 2);
        for _ in 0..MAX_GRAPH_TRAVERSAL_DEPTH + 2 {
            nodes.push(
                engine
                    .create_node("node", Properties::new())
                    .expect("create chain node"),
            );
        }
        for pair in nodes.windows(2) {
            engine
                .create_edge(pair[0].id(), pair[1].id(), "next", true, Properties::new())
                .expect("create chain edge");
        }

        let visits = engine
            .breadth_first(nodes[0].id(), MAX_GRAPH_TRAVERSAL_DEPTH)
            .expect("boundary traversal");
        assert_eq!(visits.len(), MAX_GRAPH_TRAVERSAL_DEPTH + 1);
        assert!(matches!(
            engine.breadth_first(nodes[0].id(), MAX_GRAPH_TRAVERSAL_DEPTH + 1),
            Err(GraphError::TraversalDepthExceeded {
                maximum: MAX_GRAPH_TRAVERSAL_DEPTH,
                requested,
            }) if requested == MAX_GRAPH_TRAVERSAL_DEPTH + 1
        ));
        assert!(
            engine
                .shortest_path(nodes[0].id(), nodes[MAX_GRAPH_TRAVERSAL_DEPTH].id())
                .expect("boundary shortest path")
                .is_some()
        );
        assert!(matches!(
            engine.shortest_path(nodes[0].id(), nodes[MAX_GRAPH_TRAVERSAL_DEPTH + 1].id()),
            Err(GraphError::TraversalDepthExceeded {
                maximum: MAX_GRAPH_TRAVERSAL_DEPTH,
                requested,
            }) if requested == MAX_GRAPH_TRAVERSAL_DEPTH + 1
        ));
    }

    #[test]
    fn edge_creation_persists_direction_parallel_edges_and_self_loops() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let a = engine.create_node("node", Properties::new()).unwrap().id();
        let b = engine.create_node("node", Properties::new()).unwrap().id();
        let directed = engine
            .create_edge(a, b, "next", true, Properties::new())
            .unwrap();
        assert_eq!(
            (directed.id(), directed.from(), directed.to()),
            (EdgeId::new(1), a, b)
        );
        assert_eq!(directed.label(), "next");
        assert!(directed.is_directed());
        assert!(directed.properties().is_empty());
        let raw = store
            .get("graph:edge:00000000000000000001")
            .unwrap()
            .unwrap();
        assert_eq!(
            raw.get("edge"),
            Some(&TensorValue::Scalar(ScalarValue::Bytes(
                br#"{"id":1,"from":1,"to":2,"label":"next","directed":true,"properties":{}}"#
                    .to_vec()
            )))
        );
        assert_eq!(
            engine.adjacency_by_key(&outgoing_key(a)).unwrap(),
            vec![edge_key(directed.id())]
        );
        assert!(
            engine
                .adjacency_by_key(&incoming_key(a))
                .unwrap()
                .is_empty()
        );
        assert!(
            engine
                .adjacency_by_key(&outgoing_key(b))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            engine.adjacency_by_key(&incoming_key(b)).unwrap(),
            vec![edge_key(directed.id())]
        );
        let parallel = engine
            .create_edge(a, b, "peer", false, Properties::new())
            .unwrap();
        let loop_edge = engine
            .create_edge(a, a, "self", false, Properties::new())
            .unwrap();
        assert!(!parallel.is_directed());
        assert_eq!(
            engine.adjacency_by_key(&outgoing_key(a)).unwrap(),
            vec![
                edge_key(directed.id()),
                edge_key(parallel.id()),
                edge_key(loop_edge.id())
            ]
        );
        assert_eq!(
            engine.adjacency_by_key(&incoming_key(a)).unwrap(),
            vec![edge_key(parallel.id()), edge_key(loop_edge.id())]
        );
        assert_eq!(
            engine.adjacency_by_key(&outgoing_key(b)).unwrap(),
            vec![edge_key(parallel.id())]
        );
        assert_eq!(
            engine.adjacency_by_key(&incoming_key(b)).unwrap(),
            vec![edge_key(directed.id()), edge_key(parallel.id())]
        );
        let reopened = GraphEngine::new(store);
        assert_eq!(reopened.edge(parallel.id()).unwrap(), Some(parallel));
        assert!(reopened.edge(EdgeId::new(99)).unwrap().is_none());
        assert_eq!(
            reopened
                .create_edge(b, a, "back", true, Properties::new())
                .unwrap()
                .id(),
            EdgeId::new(4)
        );
    }

    #[test]
    fn edge_creation_rolls_back_every_batch_step_and_reuses_the_identifier() {
        for (directed, steps) in [(true, 4), (false, 6)] {
            for fail_at in 1..=steps {
                let store = InjectedStore::new(MemoryStore::new());
                let engine = GraphEngine::new(store.clone());
                let a = engine.create_node("node", Properties::new()).unwrap().id();
                let b = engine.create_node("node", Properties::new()).unwrap().id();
                let before = store.scan_prefix("").unwrap();
                store.arm(fail_at);
                assert!(matches!(
                    engine.create_edge(a, b, "edge", directed, Properties::new()),
                    Err(GraphError::Store(StoreError::LockPoisoned))
                ));
                store.disarm();
                assert_eq!(store.scan_prefix("").unwrap(), before);
                assert_eq!(
                    engine
                        .create_edge(a, b, "edge", directed, Properties::new())
                        .unwrap()
                        .id(),
                    EdgeId::new(1)
                );
            }
        }
    }

    #[test]
    fn edge_creation_rejects_bad_endpoints_labels_properties_and_adjacency() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let a = engine.create_node("node", Properties::new()).unwrap().id();
        let before = store.scan_prefix("").unwrap();
        for (from, to) in [(a, NodeId::new(99)), (NodeId::new(99), a)] {
            assert!(matches!(
                engine.create_edge(from, to, "edge", true, Properties::new()),
                Err(GraphError::NodeNotFound(_))
            ));
        }
        assert!(matches!(
            engine.create_edge(a, a, "", true, Properties::new()),
            Err(GraphError::EmptyLabel)
        ));
        assert!(matches!(
            engine.create_edge(
                a,
                a,
                "edge",
                true,
                BTreeMap::from([(String::new(), ScalarValue::Null)])
            ),
            Err(GraphError::InvalidPropertyName(_))
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
        store
            .put(outgoing_key(a), encode_adjacency(&["z".into(), "a".into()]))
            .unwrap();
        let corrupt = store.scan_prefix("").unwrap();
        assert!(
            matches!(engine.create_edge(a, a, "edge", true, Properties::new()), Err(GraphError::InvariantViolation(violation)) if violation.code() == GraphInvariantCode::AdjacencyContents)
        );
        assert_eq!(store.scan_prefix("").unwrap(), corrupt);
        assert_eq!(count_graph_edges(&store).unwrap(), 0);
        store
            .put("unified/edge/reserved".into(), TensorData::new())
            .unwrap();
        assert_eq!(count_graph_edges(&store).unwrap(), 1);
        assert!(
            ensure_graph_capacity(MAX_GRAPH_EDGES - 1, MAX_GRAPH_EDGES, GraphResource::Edges)
                .is_ok()
        );
        assert!(matches!(
            ensure_graph_capacity(MAX_GRAPH_EDGES, MAX_GRAPH_EDGES, GraphResource::Edges),
            Err(GraphError::ResourceLimitExceeded {
                resource: GraphResource::Edges,
                maximum: MAX_GRAPH_EDGES
            })
        ));
    }

    #[test]
    fn node_replacement_is_exact_and_rejections_preserve_state() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let first = engine
            .create_node(
                "person",
                BTreeMap::from([("old".into(), ScalarValue::Bool(true))]),
            )
            .unwrap();
        let second = engine.create_node("person", Properties::new()).unwrap();
        let properties = BTreeMap::from([("role".into(), ScalarValue::String("engineer".into()))]);
        let changed = engine
            .update_node_properties(first.id(), properties.clone())
            .unwrap();
        assert_eq!(changed.id(), first.id());
        assert_eq!(changed.label(), "person");
        assert_eq!(changed.properties(), &properties);
        assert_eq!(engine.node(first.id()).unwrap(), Some(changed.clone()));
        assert_eq!(engine.all_nodes().unwrap(), vec![changed, second]);
        let before = store.scan_prefix("").unwrap();
        assert!(
            matches!(engine.update_node_properties(NodeId::new(99), Properties::new()), Err(GraphError::NodeNotFound(id)) if id == NodeId::new(99))
        );
        assert!(matches!(
            engine.update_node_properties(
                first.id(),
                BTreeMap::from([(String::new(), ScalarValue::Null)])
            ),
            Err(GraphError::InvalidPropertyName(_))
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
        assert_eq!(
            GraphEngine::new(store)
                .find_nodes(None, &properties)
                .unwrap()
                .iter()
                .map(Node::id)
                .collect::<Vec<_>>(),
            vec![first.id()]
        );
    }

    #[test]
    fn failed_node_replacement_preserves_the_original_record() {
        let store = InjectedStore::new(MemoryStore::new());
        let engine = GraphEngine::new(store.clone());
        let node = engine.create_node("person", Properties::new()).unwrap();
        let before = store.scan_prefix("").unwrap();
        store.arm(1);
        assert!(matches!(
            engine.update_node_properties(
                node.id(),
                BTreeMap::from([("value".into(), ScalarValue::Int(7))])
            ),
            Err(GraphError::Store(StoreError::LockPoisoned))
        ));
        store.disarm();
        assert_eq!(store.scan_prefix("").unwrap(), before);
    }
    use moirai_tensor_store::MemoryStore;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn node_creation_rolls_back_every_batch_step_without_consuming_an_id() {
        for fail_at in 1..=4 {
            let store = InjectedStore::new(MemoryStore::new());
            let engine = GraphEngine::new(store.clone());
            store.arm(fail_at);
            assert!(matches!(
                engine.create_node("person", Properties::new()),
                Err(GraphError::Store(StoreError::LockPoisoned))
            ));
            store.disarm();
            assert!(store.scan_prefix("").unwrap().is_empty());
            assert_eq!(
                engine
                    .create_node("person", Properties::new())
                    .unwrap()
                    .id(),
                NodeId::new(1)
            );
        }
    }

    #[test]
    fn deletions_remove_only_incident_records_and_survive_reopening() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let a = engine.create_node("node", Properties::new()).unwrap().id();
        let b = engine.create_node("node", Properties::new()).unwrap().id();
        let c = engine.create_node("node", Properties::new()).unwrap().id();
        let directed = engine
            .create_edge(a, b, "edge", true, Properties::new())
            .unwrap();
        let parallel = engine
            .create_edge(a, b, "edge", false, Properties::new())
            .unwrap();
        let self_loop = engine
            .create_edge(a, a, "edge", false, Properties::new())
            .unwrap();
        let survivor = engine
            .create_edge(b, c, "edge", true, Properties::new())
            .unwrap();
        assert_eq!(
            engine.all_edges().unwrap(),
            vec![
                directed.clone(),
                parallel.clone(),
                self_loop,
                survivor.clone()
            ]
        );
        assert!(engine.delete_edge(directed.id()).unwrap());
        assert_eq!(
            engine.adjacency_by_key(&incoming_key(b)).unwrap(),
            vec![edge_key(parallel.id())]
        );
        assert_eq!(
            engine
                .neighbors(a, Direction::Outgoing)
                .unwrap()
                .iter()
                .map(Node::id)
                .collect::<Vec<_>>(),
            vec![a, b]
        );
        assert!(engine.delete_node(a).unwrap());
        let reopened = GraphEngine::new(store.clone());
        assert!(reopened.node(a).unwrap().is_none());
        assert_eq!(reopened.all_edges().unwrap(), vec![survivor.clone()]);
        assert_eq!(
            reopened.adjacency_by_key(&outgoing_key(b)).unwrap(),
            vec![edge_key(survivor.id())]
        );
        assert!(
            reopened
                .adjacency_by_key(&incoming_key(b))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            reopened.adjacency_by_key(&incoming_key(c)).unwrap(),
            vec![edge_key(survivor.id())]
        );
        assert!(store.get(&outgoing_key(a)).unwrap().is_none());
        assert!(store.get(&incoming_key(a)).unwrap().is_none());
        let before = store.scan_prefix("").unwrap();
        assert!(!reopened.delete_node(a).unwrap());
        assert!(!reopened.delete_edge(directed.id()).unwrap());
        assert!(!reopened.delete_edge(EdgeId::new(99)).unwrap());
        assert_eq!(store.scan_prefix("").unwrap(), before);
    }

    #[test]
    fn edge_deletion_rolls_back_every_distinct_adjacency_update() {
        for (directed, self_loop, steps) in [(true, false, 3), (false, false, 5), (false, true, 3)]
        {
            for fail_at in 1..=steps {
                let store = InjectedStore::new(MemoryStore::new());
                let engine = GraphEngine::new(store.clone());
                let a = engine.create_node("node", Properties::new()).unwrap().id();
                let b = if self_loop {
                    a
                } else {
                    engine.create_node("node", Properties::new()).unwrap().id()
                };
                let edge = engine
                    .create_edge(a, b, "edge", directed, Properties::new())
                    .unwrap();
                let before = store.scan_prefix("").unwrap();
                store.arm(fail_at);
                assert!(matches!(
                    engine.delete_edge(edge.id()),
                    Err(GraphError::Store(StoreError::LockPoisoned))
                ));
                store.disarm();
                assert_eq!(store.scan_prefix("").unwrap(), before);
                let reopened = GraphEngine::new(store.clone());
                assert_eq!(reopened.edge(edge.id()).unwrap(), Some(edge.clone()));
                assert!(reopened.delete_edge(edge.id()).unwrap());
                for id in [a, b] {
                    for key in [outgoing_key(id), incoming_key(id)] {
                        assert!(reopened.adjacency_by_key(&key).unwrap().is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn node_deletion_rolls_back_edges_surviving_adjacency_and_node_keys() {
        // Four incident edges, two surviving lists, and three node keys.
        for fail_at in 1..=9 {
            let store = InjectedStore::new(MemoryStore::new());
            let engine = GraphEngine::new(store.clone());
            let a = engine.create_node("node", Properties::new()).unwrap().id();
            let b = engine.create_node("node", Properties::new()).unwrap().id();
            for (from, to, directed) in [(a, b, true), (b, a, true), (a, b, false), (a, a, false)] {
                engine
                    .create_edge(from, to, "edge", directed, Properties::new())
                    .unwrap();
            }
            let before = store.scan_prefix("").unwrap();
            store.arm(fail_at);
            assert!(matches!(
                engine.delete_node(a),
                Err(GraphError::Store(StoreError::LockPoisoned))
            ));
            store.disarm();
            assert_eq!(store.scan_prefix("").unwrap(), before);
            let reopened = GraphEngine::new(store.clone());
            assert_eq!(reopened.all_edges().unwrap().len(), 4);
            assert!(reopened.delete_node(a).unwrap());
            assert!(reopened.all_edges().unwrap().is_empty());
            assert_eq!(
                reopened
                    .all_nodes()
                    .unwrap()
                    .iter()
                    .map(Node::id)
                    .collect::<Vec<_>>(),
                vec![b]
            );
            assert!(reopened.neighbors(b, Direction::Both).unwrap().is_empty());
        }
    }

    #[test]
    fn deletion_rejects_malformed_adjacency_before_any_mutation() {
        let store = MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let a = engine.create_node("node", Properties::new()).unwrap().id();
        let edge = engine
            .create_edge(a, a, "edge", false, Properties::new())
            .unwrap();
        store
            .put(outgoing_key(a), encode_adjacency(&["z".into(), "a".into()]))
            .unwrap();
        let before = store.scan_prefix("").unwrap();
        assert!(matches!(
            engine.delete_edge(edge.id()),
            Err(GraphError::InvariantViolation(_))
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
        assert!(matches!(
            engine.delete_node(a),
            Err(GraphError::InvariantViolation(_))
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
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

    #[test]
    fn node_creation_publishes_canonical_records_and_resumes_allocator() {
        let store = moirai_tensor_store::MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        let node = engine.create_node("person", Properties::new()).unwrap();
        assert_eq!(node.id(), NodeId::new(1));
        let records = store.scan_prefix("").unwrap();
        assert_eq!(
            records
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            vec![
                "_meta:graph",
                "graph:in:00000000000000000001",
                "graph:node:00000000000000000001",
                "graph:out:00000000000000000001",
            ]
        );
        assert_eq!(
            records[0].1.get("metadata"),
            Some(&TensorValue::Scalar(ScalarValue::Bytes(
                br#"{"next_node_id":2,"next_edge_id":1}"#.to_vec(),
            )))
        );
        assert_eq!(
            records[2].1.get("node"),
            Some(&TensorValue::Scalar(ScalarValue::Bytes(
                br#"{"id":1,"label":"person","properties":{}}"#.to_vec(),
            )))
        );
        for index in [1, 3] {
            assert_eq!(
                records[index].1.get("edges"),
                Some(&TensorValue::Pointers(vec![]))
            );
        }
        let reopened = GraphEngine::new(store);
        assert_eq!(reopened.node(node.id()).unwrap(), Some(node));
        assert_eq!(
            reopened
                .create_node("person", Properties::new())
                .unwrap()
                .id(),
            NodeId::new(2)
        );
    }

    #[test]
    fn node_creation_rejects_invalid_input_and_allocator_overflow_without_writes() {
        let store = moirai_tensor_store::MemoryStore::new();
        let engine = GraphEngine::new(store.clone());
        assert!(matches!(
            engine.create_node("", Properties::new()),
            Err(GraphError::EmptyLabel)
        ));
        assert!(matches!(
            engine.create_node(
                "person",
                BTreeMap::from([(String::new(), ScalarValue::Null)])
            ),
            Err(GraphError::InvalidPropertyName(_))
        ));
        assert!(store.scan_prefix("").unwrap().is_empty());
        store
            .put(
                METADATA_KEY.into(),
                encode_metadata(&GraphMetadata {
                    next_node_id: u64::MAX,
                    next_edge_id: 1,
                })
                .unwrap(),
            )
            .unwrap();
        let before = store.scan_prefix("").unwrap();
        assert!(matches!(
            engine.create_node("person", Properties::new()),
            Err(GraphError::IdentifierExhausted)
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
        assert!(
            ensure_graph_capacity(
                MAX_GRAPH_ENTITIES - 1,
                MAX_GRAPH_ENTITIES,
                GraphResource::Entities
            )
            .is_ok()
        );
        assert!(matches!(
            ensure_graph_capacity(
                MAX_GRAPH_ENTITIES,
                MAX_GRAPH_ENTITIES,
                GraphResource::Entities
            ),
            Err(GraphError::ResourceLimitExceeded {
                resource: GraphResource::Entities,
                maximum: MAX_GRAPH_ENTITIES
            })
        ));
        store
            .put("unified/entity/reserved".into(), TensorData::new())
            .unwrap();
        assert_eq!(count_graph_entities(&store).unwrap(), 1);
    }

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
