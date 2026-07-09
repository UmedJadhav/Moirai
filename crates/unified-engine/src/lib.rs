//! Authoritative entities exposed through structured, graph, and vector views.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use moirai_core_types::{
    FiniteF64, ScalarValue, TensorData, TensorValue, VectorRef, cosine_similarity,
};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
use moirai_vector_engine::{Embedding, MAX_STORED_EMBEDDINGS, MAX_VECTOR_DIMENSION, RankedScore};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const ENTITY_PREFIX: &str = "unified/entity/";
const EDGE_PREFIX: &str = "unified/edge/";
const METADATA_KEY: &str = "unified/meta";
const KEY_FIELD: &str = "_key";
const LABEL_FIELD: &str = "_label";
const PROPERTIES_FIELD: &str = "_properties";
const EMBEDDING_FIELD: &str = "_embedding";
const OUT_FIELD: &str = "_out";
const IN_FIELD: &str = "_in";
const TABLE_FIELD: &str = "_table";
const EDGE_FIELD: &str = "_edge";
const METADATA_FIELD: &str = "_metadata";

/// Maximum number of graph entities stored in one database.
pub const MAX_GRAPH_ENTITIES: usize = 250_000;

/// Maximum number of graph edges stored in one database.
pub const MAX_GRAPH_EDGES: usize = 1_000_000;

/// Ordered scalar properties belonging to an entity.
pub type Properties = BTreeMap<String, ScalarValue>;

/// A validated canonical entity identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityKey(String);

impl EntityKey {
    /// Creates a canonical key.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::InvalidEntityKey`] for an empty key, a key
    /// without a namespace separator, or a key containing control characters.
    pub fn new(value: impl Into<String>) -> Result<Self, UnifiedError> {
        let value = value.into();
        if value.is_empty()
            || !value.contains(':')
            || value.chars().any(char::is_control)
            || value.starts_with('_')
        {
            return Err(UnifiedError::InvalidEntityKey(value));
        }
        Ok(Self(value))
    }

    /// Returns the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An authoritative entity record.
#[derive(Debug, Clone, PartialEq)]
pub struct Entity {
    key: EntityKey,
    label: String,
    properties: Properties,
    embedding: Option<Embedding>,
    table: Option<String>,
    outgoing: Vec<String>,
    incoming: Vec<String>,
}

impl Entity {
    /// Returns the canonical key.
    #[must_use]
    pub const fn key(&self) -> &EntityKey {
        &self.key
    }

    /// Returns the entity label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns structured properties.
    #[must_use]
    pub const fn properties(&self) -> &Properties {
        &self.properties
    }

    /// Returns the attached embedding, if present.
    #[must_use]
    pub const fn embedding(&self) -> Option<&Embedding> {
        self.embedding.as_ref()
    }

    /// Returns optional relational membership.
    #[must_use]
    pub fn table(&self) -> Option<&str> {
        self.table.as_deref()
    }
}

/// A stable edge identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnifiedEdgeId(u64);

impl UnifiedEdgeId {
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

/// An edge between canonical entities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedEdge {
    id: UnifiedEdgeId,
    from: EntityKey,
    to: EntityKey,
    label: String,
    directed: bool,
}

impl UnifiedEdge {
    /// Returns the edge identifier.
    #[must_use]
    pub const fn id(&self) -> UnifiedEdgeId {
        self.id
    }

    /// Returns the source endpoint.
    #[must_use]
    pub const fn from(&self) -> &EntityKey {
        &self.from
    }

    /// Returns the destination endpoint.
    #[must_use]
    pub const fn to(&self) -> &EntityKey {
        &self.to
    }

    /// Returns the edge label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Reports whether traversal is directional.
    #[must_use]
    pub const fn is_directed(&self) -> bool {
        self.directed
    }
}

/// Origin of the evidence used to produce a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provenance {
    /// Structured properties selected the result.
    Relational,
    /// Graph connectivity selected the result.
    Graph,
    /// Vector ranking selected the result.
    Vector,
    /// More than one view selected and ranked the result.
    Combined,
}

/// A deterministic result from a unified query.
#[derive(Debug, Clone, PartialEq)]
pub struct UnifiedResult {
    entity: Entity,
    score: Option<RankedScore>,
    provenance: Provenance,
}

impl UnifiedResult {
    /// Returns the matching entity.
    #[must_use]
    pub const fn entity(&self) -> &Entity {
        &self.entity
    }

    /// Returns the optional vector score.
    #[must_use]
    pub const fn score(&self) -> Option<RankedScore> {
        self.score
    }

    /// Returns the stable result provenance.
    #[must_use]
    pub const fn provenance(&self) -> Provenance {
        self.provenance
    }
}

/// A structured predicate used by combined queries.
#[derive(Debug, Clone, PartialEq)]
pub enum PropertyFilter {
    /// Accepts every entity.
    True,
    /// Matches one property exactly.
    Equal {
        /// Property name.
        field: String,
        /// Required value.
        value: ScalarValue,
    },
    /// Requires every nested predicate to match.
    And(Vec<Self>),
    /// Requires at least one nested predicate to match.
    Or(Vec<Self>),
    /// Negates a nested predicate.
    Not(Box<Self>),
}

impl PropertyFilter {
    fn matches(&self, properties: &Properties) -> bool {
        match self {
            Self::True => true,
            Self::Equal { field, value } => properties.get(field) == Some(value),
            Self::And(filters) => filters.iter().all(|filter| filter.matches(properties)),
            Self::Or(filters) => filters.iter().any(|filter| filter.matches(properties)),
            Self::Not(filter) => !filter.matches(properties),
        }
    }
}

/// Parameters for a combined structured, vector, and graph query.
#[derive(Debug, Clone)]
pub struct CombinedQuery<'a> {
    /// Required entity label.
    pub label: &'a str,
    /// Structured property predicate.
    pub filter: &'a PropertyFilter,
    /// Entity whose embedding is the ranking reference.
    pub similar_to: &'a EntityKey,
    /// Entity to which every result must be adjacent.
    pub connected_to: &'a EntityKey,
    /// Maximum number of returned entities.
    pub limit: usize,
}

/// Execution order for the two selective combined-query stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombinedOrder {
    /// Rank structured candidates before applying graph connectivity.
    VectorThenGraph,
    /// Apply graph connectivity before vector ranking.
    GraphThenVector,
}

/// Combined results plus observed cardinality after every stage.
#[derive(Debug, Clone, PartialEq)]
pub struct CombinedExecution {
    results: Vec<UnifiedResult>,
    cardinalities: Vec<usize>,
}

impl CombinedExecution {
    /// Returns ranked results.
    #[must_use]
    pub fn results(&self) -> &[UnifiedResult] {
        &self.results
    }

    /// Returns observed stage cardinalities in execution order.
    #[must_use]
    pub fn cardinalities(&self) -> &[usize] {
        &self.cardinalities
    }

    /// Consumes the trace and returns its ranked results.
    #[must_use]
    pub fn into_results(self) -> Vec<UnifiedResult> {
        self.results
    }
}

macro_rules! define_invariant_codes {
    (
        $(
            $(#[$attribute:meta])*
            $variant:ident = $discriminant:literal => $label:literal
        ),+ $(,)?
    ) => {
        /// Stable categories reported by the unified invariant auditor.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum UnifiedInvariantCode {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl UnifiedInvariantCode {
            /// Number of unified invariant categories.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every unified invariant category in deterministic audit order.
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
            let mut seen = [false; UnifiedInvariantCode::COUNT];
            let mut index = 0;
            while index < UnifiedInvariantCode::COUNT {
                let discriminant = UnifiedInvariantCode::ALL[index] as usize;
                assert!(discriminant < UnifiedInvariantCode::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
        };
    };
}

define_invariant_codes! {
    /// An entity storage key does not match its embedded canonical key.
    EntityIdentifier = 0 => "entity_identifier",
    /// A stored entity is malformed or contains invalid logical data.
    EntityRecord = 1 => "entity_record",
    /// An edge storage key does not match its embedded identifier.
    EdgeIdentifier = 2 => "edge_identifier",
    /// A stored edge is malformed or contains invalid logical data.
    EdgeRecord = 3 => "edge_record",
    /// A stored entity contains an unknown reserved field.
    ReservedField = 4 => "reserved_field",
    /// An edge refers to an entity that is not present.
    MissingEndpoint = 5 => "missing_endpoint",
    /// An entity adjacency list is not sorted and unique.
    AdjacencyOrdering = 6 => "adjacency_ordering",
    /// Entity adjacency does not exactly match authoritative edges.
    AdjacencyContents = 7 => "adjacency_contents",
    /// The next edge identifier could reuse an existing identifier.
    IdentifierAllocator = 8 => "identifier_allocator",
    /// A unified storage key is not owned by a known unified structure.
    UnexpectedRecord = 9 => "unexpected_record",
    /// Stored resources exceed the supported database envelope.
    ResourceLimit = 10 => "resource_limit",
}

/// Structured context for one unified invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{engine} invariant {code:?} at `{identifier}`: {message}")]
pub struct UnifiedInvariantViolation {
    engine: &'static str,
    code: UnifiedInvariantCode,
    identifier: String,
    message: String,
}

impl UnifiedInvariantViolation {
    fn new(
        code: UnifiedInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine: "unified",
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
    pub const fn code(&self) -> UnifiedInvariantCode {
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

/// Deterministic results from a complete unified invariant audit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnifiedInvariantReport {
    entities: usize,
    edges: usize,
    embeddings: usize,
    table_memberships: usize,
    violations: Vec<UnifiedInvariantViolation>,
}

impl UnifiedInvariantReport {
    /// Returns the number of checked entity records.
    #[must_use]
    pub const fn entities(&self) -> usize {
        self.entities
    }

    /// Returns the number of checked edge records.
    #[must_use]
    pub const fn edges(&self) -> usize {
        self.edges
    }

    /// Returns the number of valid entity embeddings encountered.
    #[must_use]
    pub const fn embeddings(&self) -> usize {
        self.embeddings
    }

    /// Returns the number of valid relational memberships encountered.
    #[must_use]
    pub const fn table_memberships(&self) -> usize {
        self.table_memberships
    }

    /// Returns violations in deterministic storage-key and invariant order.
    #[must_use]
    pub fn violations(&self) -> &[UnifiedInvariantViolation] {
        &self.violations
    }

    /// Reports whether the audited unified state satisfies every checked invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }
}

/// One authoritative entity service over a key-value store.
#[derive(Debug, Clone)]
pub struct UnifiedEngine<S> {
    store: S,
}

impl<S: KeyValueStore> UnifiedEngine<S> {
    /// Creates a service over `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Creates an entity as one authoritative record.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, duplicate keys, malformed values,
    /// an oversized embedding, exhausted entity or embedding capacity, or a
    /// storage failure.
    pub fn create(
        &self,
        key: EntityKey,
        label: impl Into<String>,
        properties: Properties,
        embedding: Option<Embedding>,
        table: Option<String>,
    ) -> Result<Entity, UnifiedError> {
        self.create_with_cancellation(key, label, properties, embedding, table, || false)
    }

    /// Creates an entity while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::create`].
    pub fn create_with_cancellation(
        &self,
        key: EntityKey,
        label: impl Into<String>,
        properties: Properties,
        embedding: Option<Embedding>,
        table: Option<String>,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Entity, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        let label = label.into();
        validate_label(&label)?;
        validate_properties(&properties)?;
        if table.as_deref().is_some_and(str::is_empty) {
            return Err(UnifiedError::InvalidTable);
        }
        let storage_key = entity_storage_key(&key);
        if self.store.get(&storage_key)?.is_some() {
            return Err(UnifiedError::EntityExists(key));
        }
        ensure_resource_capacity(
            count_graph_entities_with_cancellation(&self.store, &mut should_cancel)?,
            MAX_GRAPH_ENTITIES,
            UnifiedResource::GraphEntities,
        )?;
        if let Some(embedding) = &embedding {
            validate_embedding_dimension(embedding)?;
            ensure_resource_capacity(
                count_stored_embeddings_with_cancellation(&self.store, &mut should_cancel)?,
                MAX_STORED_EMBEDDINGS,
                UnifiedResource::Embeddings,
            )?;
        }
        let entity = Entity {
            key,
            label,
            properties,
            embedding,
            table,
            outgoing: Vec::new(),
            incoming: Vec::new(),
        };
        let encoded = encode_entity(&entity)?;
        check_cancellation(&mut should_cancel)?;
        self.store.put(storage_key, encoded)?;
        Ok(entity)
    }

    /// Retrieves an entity by canonical key.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn entity(&self, key: &EntityKey) -> Result<Option<Entity>, UnifiedError> {
        self.store
            .get(&entity_storage_key(key))?
            .map(|data| decode_entity(&data))
            .transpose()
    }

    /// Lists entities in canonical-key order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn entities(&self) -> Result<Vec<Entity>, UnifiedError> {
        self.entities_with_cancellation(|| false)
    }

    /// Lists entities while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::entities`].
    pub fn entities_with_cancellation(
        &self,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<Entity>, UnifiedError> {
        let records = self
            .store
            .scan_prefix_with_cancellation(ENTITY_PREFIX, &mut should_cancel)?
            .ok_or(UnifiedError::ExecutionInterrupted)?;
        let mut entities = Vec::with_capacity(records.len());
        for (_, data) in records {
            check_cancellation(&mut should_cancel)?;
            entities.push(decode_entity(&data)?);
        }
        Ok(entities)
    }

    /// Replaces structured properties without changing graph or vector state.
    ///
    /// # Errors
    ///
    /// Returns an error when the entity is missing, properties are invalid, or
    /// storage fails.
    pub fn update_properties(
        &self,
        key: &EntityKey,
        properties: Properties,
    ) -> Result<Entity, UnifiedError> {
        validate_properties(&properties)?;
        let mut entity = self.required_entity(key)?;
        entity.properties = properties;
        self.store
            .put(entity_storage_key(key), encode_entity(&entity)?)?;
        Ok(entity)
    }

    /// Attaches or replaces an embedding on the authoritative record.
    ///
    /// # Errors
    ///
    /// Returns an error when the entity is missing, the embedding is oversized,
    /// embedding capacity is exhausted, or storage fails.
    pub fn set_embedding(
        &self,
        key: &EntityKey,
        embedding: Embedding,
    ) -> Result<Entity, UnifiedError> {
        self.set_embedding_with_cancellation(key, embedding, || false)
    }

    /// Sets an embedding while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::set_embedding`].
    pub fn set_embedding_with_cancellation(
        &self,
        key: &EntityKey,
        embedding: Embedding,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Entity, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        validate_embedding_dimension(&embedding)?;
        let mut entity = self.required_entity(key)?;
        if entity.embedding.is_none() {
            ensure_resource_capacity(
                count_stored_embeddings_with_cancellation(&self.store, &mut should_cancel)?,
                MAX_STORED_EMBEDDINGS,
                UnifiedResource::Embeddings,
            )?;
        }
        entity.embedding = Some(embedding);
        let encoded = encode_entity(&entity)?;
        check_cancellation(&mut should_cancel)?;
        self.store.put(entity_storage_key(key), encoded)?;
        Ok(entity)
    }

    /// Removes an attached embedding.
    ///
    /// # Errors
    ///
    /// Returns an error when the entity is missing or storage fails.
    pub fn clear_embedding(&self, key: &EntityKey) -> Result<Entity, UnifiedError> {
        let mut entity = self.required_entity(key)?;
        entity.embedding = None;
        self.store
            .put(entity_storage_key(key), encode_entity(&entity)?)?;
        Ok(entity)
    }

    /// Atomically connects two existing entities.
    ///
    /// # Errors
    ///
    /// Returns an error for missing endpoints, invalid labels, exhausted edge
    /// capacity or identifiers, malformed data, or storage failure.
    pub fn connect(
        &self,
        from: &EntityKey,
        to: &EntityKey,
        label: impl Into<String>,
        directed: bool,
    ) -> Result<UnifiedEdge, UnifiedError> {
        self.connect_with_cancellation(from, to, label, directed, || false)
    }

    /// Connects two entities atomically while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::connect`].
    pub fn connect_with_cancellation(
        &self,
        from: &EntityKey,
        to: &EntityKey,
        label: impl Into<String>,
        directed: bool,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<UnifiedEdge, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        let label = label.into();
        validate_label(&label)?;
        let mut source = self.required_entity(from)?;
        let mut target = if from == to {
            source.clone()
        } else {
            self.required_entity(to)?
        };
        ensure_resource_capacity(
            count_graph_edges_with_cancellation(&self.store, &mut should_cancel)?,
            MAX_GRAPH_EDGES,
            UnifiedResource::GraphEdges,
        )?;
        let mut metadata = self.metadata()?;
        let id = UnifiedEdgeId(metadata.next_edge_id);
        metadata.next_edge_id = metadata
            .next_edge_id
            .checked_add(1)
            .ok_or(UnifiedError::IdentifierExhausted)?;
        let edge = UnifiedEdge {
            id,
            from: from.clone(),
            to: to.clone(),
            label,
            directed,
        };
        let edge_key = edge_storage_key(id);
        insert_sorted_unique(&mut source.outgoing, edge_key.clone());
        insert_sorted_unique(&mut target.incoming, edge_key.clone());
        if !directed {
            insert_sorted_unique(&mut source.incoming, edge_key.clone());
            insert_sorted_unique(&mut target.outgoing, edge_key.clone());
        }
        if from == to {
            for value in &target.incoming {
                check_cancellation(&mut should_cancel)?;
                insert_sorted_unique(&mut source.incoming, value.clone());
            }
            for value in &target.outgoing {
                check_cancellation(&mut should_cancel)?;
                insert_sorted_unique(&mut source.outgoing, value.clone());
            }
        }
        let mut mutations = vec![
            StoreMutation::Put {
                key: edge_key,
                value: encode_edge(&edge)?,
            },
            StoreMutation::Put {
                key: entity_storage_key(from),
                value: encode_entity(&source)?,
            },
        ];
        if from != to {
            mutations.push(StoreMutation::Put {
                key: entity_storage_key(to),
                value: encode_entity(&target)?,
            });
        }
        mutations.push(StoreMutation::Put {
            key: METADATA_KEY.to_owned(),
            value: encode_metadata(metadata)?,
        });
        check_cancellation(&mut should_cancel)?;
        self.store.apply_batch(&mutations)?;
        Ok(edge)
    }

    /// Disconnects an edge and repairs both endpoint adjacency lists.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed state or storage failure.
    pub fn disconnect(&self, id: UnifiedEdgeId) -> Result<bool, UnifiedError> {
        let Some(edge) = self.edge(id)? else {
            return Ok(false);
        };
        let mut source = self.required_entity(&edge.from)?;
        let mut target = if edge.from == edge.to {
            source.clone()
        } else {
            self.required_entity(&edge.to)?
        };
        let key = edge_storage_key(id);
        source.outgoing.retain(|value| value != &key);
        source.incoming.retain(|value| value != &key);
        target.outgoing.retain(|value| value != &key);
        target.incoming.retain(|value| value != &key);
        if edge.from == edge.to {
            source = target.clone();
        }
        let mut mutations = vec![
            StoreMutation::Delete { key },
            StoreMutation::Put {
                key: entity_storage_key(&edge.from),
                value: encode_entity(&source)?,
            },
        ];
        if edge.from != edge.to {
            mutations.push(StoreMutation::Put {
                key: entity_storage_key(&edge.to),
                value: encode_entity(&target)?,
            });
        }
        self.store.apply_batch(&mutations)?;
        Ok(true)
    }

    /// Retrieves an edge by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn edge(&self, id: UnifiedEdgeId) -> Result<Option<UnifiedEdge>, UnifiedError> {
        self.store
            .get(&edge_storage_key(id))?
            .map(|data| decode_edge(&data))
            .transpose()
    }

    /// Returns adjacent entities in canonical-key order without duplicates.
    ///
    /// # Errors
    ///
    /// Returns an error for missing entities, malformed graph state, or storage
    /// failure.
    pub fn neighbors(&self, key: &EntityKey) -> Result<Vec<Entity>, UnifiedError> {
        self.neighbors_with_cancellation(key, || false)
    }

    /// Returns adjacent entities while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::neighbors`].
    pub fn neighbors_with_cancellation(
        &self,
        key: &EntityKey,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<Entity>, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        let entity = self.required_entity(key)?;
        let mut neighbors = BTreeMap::new();
        for edge_key in entity.outgoing.iter().chain(&entity.incoming) {
            check_cancellation(&mut should_cancel)?;
            let edge = self.edge_from_storage_key(edge_key)?;
            let other = if edge.from == *key {
                &edge.to
            } else if edge.to == *key {
                &edge.from
            } else {
                return Err(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyContents,
                    edge_key,
                    "adjacency points to an unrelated edge",
                )
                .into());
            };
            if other != key {
                neighbors.insert(other.clone(), self.required_entity(other)?);
            }
        }
        Ok(neighbors.into_values().collect())
    }

    /// Deletes an entity and all incident edges atomically.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed graph state or storage failure.
    pub fn delete(&self, key: &EntityKey) -> Result<bool, UnifiedError> {
        let Some(entity) = self.entity(key)? else {
            return Ok(false);
        };
        let mut changed = BTreeMap::<EntityKey, Entity>::new();
        let mut mutations = Vec::new();
        for edge_key in entity.outgoing.iter().chain(&entity.incoming) {
            let edge = self.edge_from_storage_key(edge_key)?;
            let other_key = if edge.from == *key {
                &edge.to
            } else {
                &edge.from
            };
            if other_key != key {
                let other = if let Some(current) = changed.get_mut(other_key) {
                    current
                } else {
                    changed.insert(other_key.clone(), self.required_entity(other_key)?);
                    changed.get_mut(other_key).ok_or_else(|| {
                        UnifiedError::InvariantViolation(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::AdjacencyContents,
                            other_key.as_str(),
                            "failed to stage adjacent entity",
                        ))
                    })?
                };
                other.outgoing.retain(|value| value != edge_key);
                other.incoming.retain(|value| value != edge_key);
            }
            if !mutations.iter().any(|mutation: &StoreMutation| {
                matches!(mutation, StoreMutation::Delete { key } if key == edge_key)
            }) {
                mutations.push(StoreMutation::Delete {
                    key: edge_key.clone(),
                });
            }
        }
        mutations.extend(
            changed
                .into_iter()
                .map(|(key, value)| -> Result<StoreMutation, UnifiedError> {
                    Ok(StoreMutation::Put {
                        key: entity_storage_key(&key),
                        value: encode_entity(&value)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        mutations.push(StoreMutation::Delete {
            key: entity_storage_key(key),
        });
        self.store.apply_batch(&mutations)?;
        Ok(true)
    }

    /// Ranks entities adjacent to `key` by similarity to `query`.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing entity, dimension mismatch, invalid
    /// metric result, malformed state, or storage failure.
    pub fn find_neighbors_by_similarity(
        &self,
        key: &EntityKey,
        query: &Embedding,
        limit: usize,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        validate_embedding_dimension(query)?;
        let mut ranked = self
            .neighbors(key)?
            .into_iter()
            .filter_map(|entity| {
                entity
                    .embedding
                    .clone()
                    .map(|embedding| (entity, embedding))
            })
            .map(|(entity, embedding)| {
                similarity(query, &embedding).map(|score| UnifiedResult {
                    entity,
                    score: Some(score),
                    provenance: Provenance::Combined,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        sort_ranked(&mut ranked);
        ranked.truncate(limit);
        Ok(ranked)
    }

    /// Ranks every embedded entity by similarity to a reference entity.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing reference, absent embedding, incompatible
    /// dimensions, malformed state, or storage failure.
    pub fn find_similar(
        &self,
        reference: &EntityKey,
        limit: usize,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        self.find_similar_with_cancellation(reference, limit, || false)
    }

    /// Ranks entities while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::find_similar`].
    pub fn find_similar_with_cancellation(
        &self,
        reference: &EntityKey,
        limit: usize,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let source = self.required_entity(reference)?;
        let query = source
            .embedding
            .as_ref()
            .ok_or_else(|| UnifiedError::MissingEmbedding(reference.clone()))?;
        let mut ranked = Vec::new();
        for entity in self.entities_with_cancellation(&mut should_cancel)? {
            check_cancellation(&mut should_cancel)?;
            if entity.key != *reference {
                if let Some(embedding) = entity.embedding.clone() {
                    let score = similarity(query, &embedding)?;
                    ranked.push(UnifiedResult {
                        entity,
                        score: Some(score),
                        provenance: Provenance::Vector,
                    });
                }
            }
        }
        sort_ranked_with_cancellation(&mut ranked, &mut should_cancel)?;
        ranked.truncate(limit);
        Ok(ranked)
    }

    /// Filters entities through the structured view in canonical-key order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed state or storage failure.
    pub fn find_by_properties(
        &self,
        label: &str,
        filter: &PropertyFilter,
        limit: usize,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        Ok(self
            .entities()?
            .into_iter()
            .filter(|entity| entity.label == label)
            .filter(|entity| filter.matches(&entity.properties))
            .take(limit)
            .map(|entity| UnifiedResult {
                entity,
                score: None,
                provenance: Provenance::Relational,
            })
            .collect())
    }

    /// Returns adjacent entities with graph provenance.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing entity, malformed state, or storage
    /// failure.
    pub fn find_connected(
        &self,
        key: &EntityKey,
        limit: usize,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        Ok(self
            .neighbors(key)?
            .into_iter()
            .take(limit)
            .map(|entity| UnifiedResult {
                entity,
                score: None,
                provenance: Provenance::Graph,
            })
            .collect())
    }

    /// Executes a structured filter followed by vector ranking and a graph
    /// connectivity filter.
    ///
    /// # Errors
    ///
    /// Returns an error for missing reference entities, absent embeddings,
    /// incompatible dimensions, malformed state, or storage failure.
    pub fn find_similar_connected(
        &self,
        query: &CombinedQuery<'_>,
    ) -> Result<Vec<UnifiedResult>, UnifiedError> {
        self.execute_combined(query, CombinedOrder::VectorThenGraph)
            .map(CombinedExecution::into_results)
    }

    /// Executes a combined query in an explicit stage order and records the
    /// observed cardinality after scan, filter, ranking/connectivity,
    /// connectivity/ranking, and limit.
    ///
    /// # Errors
    ///
    /// Returns an error for missing reference entities, absent embeddings,
    /// incompatible dimensions, malformed state, or storage failure.
    pub fn execute_combined(
        &self,
        query: &CombinedQuery<'_>,
        order: CombinedOrder,
    ) -> Result<CombinedExecution, UnifiedError> {
        self.execute_combined_with_cancellation(query, order, || false)
    }

    /// Executes a combined query while cooperatively observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::execute_combined`].
    pub fn execute_combined_with_cancellation(
        &self,
        query: &CombinedQuery<'_>,
        order: CombinedOrder,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<CombinedExecution, UnifiedError> {
        check_cancellation(&mut should_cancel)?;
        let reference = self.required_entity(query.similar_to)?;
        let embedding = reference
            .embedding
            .as_ref()
            .ok_or_else(|| UnifiedError::MissingEmbedding(query.similar_to.clone()))?;
        let connected = self
            .neighbors_with_cancellation(query.connected_to, &mut should_cancel)?
            .into_iter()
            .map(|entity| entity.key)
            .collect::<std::collections::BTreeSet<_>>();
        let mut candidates = self
            .entities_with_cancellation(&mut should_cancel)?
            .into_iter()
            .filter(|entity| entity.label == query.label)
            .collect::<Vec<_>>();
        let mut cardinalities = vec![candidates.len()];
        check_cancellation(&mut should_cancel)?;
        let mut filtered = Vec::with_capacity(candidates.len());
        for entity in candidates {
            check_cancellation(&mut should_cancel)?;
            if query.filter.matches(&entity.properties) {
                filtered.push(entity);
            }
        }
        candidates = filtered;
        cardinalities.push(candidates.len());
        let mut ranked = match order {
            CombinedOrder::VectorThenGraph => {
                let mut ranked = score_entities_with_cancellation(
                    candidates,
                    embedding,
                    Provenance::Combined,
                    &mut should_cancel,
                )?;
                cardinalities.push(ranked.len());
                let mut connected_ranked = Vec::with_capacity(ranked.len());
                for result in ranked {
                    check_cancellation(&mut should_cancel)?;
                    if connected.contains(&result.entity.key) {
                        connected_ranked.push(result);
                    }
                }
                ranked = connected_ranked;
                cardinalities.push(ranked.len());
                ranked
            }
            CombinedOrder::GraphThenVector => {
                check_cancellation(&mut should_cancel)?;
                let mut connected_candidates = Vec::with_capacity(candidates.len());
                for entity in candidates {
                    check_cancellation(&mut should_cancel)?;
                    if connected.contains(&entity.key) {
                        connected_candidates.push(entity);
                    }
                }
                candidates = connected_candidates;
                cardinalities.push(candidates.len());
                let ranked = score_entities_with_cancellation(
                    candidates,
                    embedding,
                    Provenance::Combined,
                    &mut should_cancel,
                )?;
                cardinalities.push(ranked.len());
                ranked
            }
        };
        sort_ranked_with_cancellation(&mut ranked, &mut should_cancel)?;
        ranked.truncate(query.limit);
        cardinalities.push(ranked.len());
        Ok(CombinedExecution {
            results: ranked,
            cardinalities,
        })
    }

    /// Audits every unified record, endpoint, adjacency list, and allocator.
    ///
    /// Independent record failures do not stop the audit. Violations are returned
    /// in a deterministic order. Callers must prevent concurrent writes or provide
    /// a store backed by one stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error only when storage cannot be inspected.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered routine makes audit continuation and violation ordering explicit"
    )]
    pub fn audit_invariants(&self) -> Result<UnifiedInvariantReport, UnifiedError> {
        let entity_records = self.store.scan_prefix(ENTITY_PREFIX)?;
        let edge_records = self.store.scan_prefix(EDGE_PREFIX)?;
        let mut report = UnifiedInvariantReport {
            entities: entity_records.len(),
            edges: edge_records.len(),
            ..UnifiedInvariantReport::default()
        };
        let graph_entities = count_graph_entities(&self.store)?;
        if graph_entities > MAX_GRAPH_ENTITIES {
            report.violations.push(UnifiedInvariantViolation::new(
                UnifiedInvariantCode::ResourceLimit,
                "entities",
                format!(
                    "stored graph entity count {graph_entities} exceeds maximum {MAX_GRAPH_ENTITIES}"
                ),
            ));
        }
        let graph_edges = count_graph_edges(&self.store)?;
        if graph_edges > MAX_GRAPH_EDGES {
            report.violations.push(UnifiedInvariantViolation::new(
                UnifiedInvariantCode::ResourceLimit,
                "edges",
                format!("stored graph edge count {graph_edges} exceeds maximum {MAX_GRAPH_EDGES}"),
            ));
        }
        let stored_embeddings = count_stored_embeddings(&self.store)?;
        if stored_embeddings > MAX_STORED_EMBEDDINGS {
            report.violations.push(UnifiedInvariantViolation::new(
                UnifiedInvariantCode::ResourceLimit,
                "embeddings",
                format!(
                    "stored embedding count {stored_embeddings} exceeds maximum {MAX_STORED_EMBEDDINGS}"
                ),
            ));
        }
        let mut owned_keys = BTreeSet::<String>::new();
        let mut entities = BTreeMap::<EntityKey, Entity>::new();

        for (storage_key, data) in entity_records {
            owned_keys.insert(storage_key.clone());
            for (name, _) in data.iter() {
                if name.starts_with('_') && !is_known_entity_field(name) {
                    report.violations.push(UnifiedInvariantViolation::new(
                        UnifiedInvariantCode::ReservedField,
                        format!("{storage_key}:{name}"),
                        "entity contains an unknown reserved field",
                    ));
                }
            }
            let outgoing_is_ordered = adjacency_is_sorted_unique(data.get(OUT_FIELD));
            let incoming_is_ordered = adjacency_is_sorted_unique(data.get(IN_FIELD));
            if !outgoing_is_ordered {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyOrdering,
                    format!("{storage_key}:{OUT_FIELD}"),
                    "outgoing adjacency must be sorted and unique",
                ));
            }
            if !incoming_is_ordered {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyOrdering,
                    format!("{storage_key}:{IN_FIELD}"),
                    "incoming adjacency must be sorted and unique",
                ));
            }
            match decode_entity_record(&data, false) {
                Ok(entity) => {
                    if entity_storage_key(&entity.key) != storage_key {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::EntityIdentifier,
                            &storage_key,
                            "entity storage key does not match its embedded canonical key",
                        ));
                    }
                    if let Err(error) = validate_label(&entity.label)
                        .and_then(|()| validate_properties(&entity.properties))
                    {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::EntityRecord,
                            &storage_key,
                            error.to_string(),
                        ));
                    }
                    if entity.table.as_deref().is_some_and(str::is_empty) {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::EntityRecord,
                            &storage_key,
                            "table membership must not be empty",
                        ));
                    }
                    if let Some(embedding) = &entity.embedding {
                        if let Err(error) = validate_embedding_dimension(embedding) {
                            report.violations.push(UnifiedInvariantViolation::new(
                                UnifiedInvariantCode::EntityRecord,
                                &storage_key,
                                error.to_string(),
                            ));
                        }
                    }
                    report.embeddings = report
                        .embeddings
                        .saturating_add(usize::from(entity.embedding.is_some()));
                    report.table_memberships = report
                        .table_memberships
                        .saturating_add(usize::from(entity.table.is_some()));
                    entities.insert(entity.key.clone(), entity);
                }
                Err(error) => report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::EntityRecord,
                    &storage_key,
                    error.to_string(),
                )),
            }
        }

        let mut edges = BTreeMap::<String, UnifiedEdge>::new();
        let mut maximum_edge_id = None::<u64>;
        for (storage_key, data) in edge_records {
            owned_keys.insert(storage_key.clone());
            match decode_edge(&data) {
                Ok(edge) => {
                    if edge_storage_key(edge.id) != storage_key {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::EdgeIdentifier,
                            &storage_key,
                            "edge storage key does not match its embedded identifier",
                        ));
                    }
                    let endpoints_are_valid = EntityKey::new(edge.from.0.clone()).is_ok()
                        && EntityKey::new(edge.to.0.clone()).is_ok();
                    if validate_label(&edge.label).is_err() || !endpoints_are_valid {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::EdgeRecord,
                            &storage_key,
                            "edge contains an invalid label or endpoint key",
                        ));
                    }
                    maximum_edge_id =
                        Some(maximum_edge_id.map_or(edge.id.0, |value| value.max(edge.id.0)));
                    edges.insert(storage_key, edge);
                }
                Err(error) => report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::EdgeRecord,
                    &storage_key,
                    error.to_string(),
                )),
            }
        }

        let mut expected = entities
            .keys()
            .map(|key| (key.clone(), (Vec::<String>::new(), Vec::<String>::new())))
            .collect::<BTreeMap<_, _>>();
        for (storage_key, edge) in &edges {
            let source_exists = entities.contains_key(&edge.from);
            let target_exists = entities.contains_key(&edge.to);
            if !source_exists || !target_exists {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::MissingEndpoint,
                    storage_key,
                    "edge has a missing endpoint",
                ));
            }
            if let Some((outgoing, incoming)) = expected.get_mut(&edge.from) {
                insert_sorted_unique(outgoing, storage_key.clone());
                if !edge.directed {
                    insert_sorted_unique(incoming, storage_key.clone());
                }
            }
            if let Some((outgoing, incoming)) = expected.get_mut(&edge.to) {
                insert_sorted_unique(incoming, storage_key.clone());
                if !edge.directed {
                    insert_sorted_unique(outgoing, storage_key.clone());
                }
            }
        }
        for (key, entity) in &entities {
            let Some((required_outgoing, required_incoming)) = expected.get(key) else {
                continue;
            };
            let identifier = entity_storage_key(key);
            if entity.outgoing != *required_outgoing {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyContents,
                    format!("{identifier}:{OUT_FIELD}"),
                    "outgoing adjacency does not match authoritative edges",
                ));
            }
            if entity.incoming != *required_incoming {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyContents,
                    format!("{identifier}:{IN_FIELD}"),
                    "incoming adjacency does not match authoritative edges",
                ));
            }
        }

        let metadata = match self.store.get(METADATA_KEY)? {
            Some(data) => {
                owned_keys.insert(METADATA_KEY.to_owned());
                match decode_metadata(&data) {
                    Ok(metadata) => Some(metadata),
                    Err(error) => {
                        report.violations.push(UnifiedInvariantViolation::new(
                            UnifiedInvariantCode::IdentifierAllocator,
                            METADATA_KEY,
                            error.to_string(),
                        ));
                        None
                    }
                }
            }
            None => Some(Metadata::default()),
        };
        if let Some(metadata) = metadata {
            if maximum_edge_id.is_some_and(|maximum| metadata.next_edge_id <= maximum) {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::IdentifierAllocator,
                    METADATA_KEY,
                    "next edge identifier does not exceed every stored edge identifier",
                ));
            }
        }

        for (storage_key, _) in self.store.scan_prefix("unified/")? {
            if !owned_keys.contains(&storage_key) {
                report.violations.push(UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::UnexpectedRecord,
                    storage_key,
                    "record is not owned by a known unified structure",
                ));
            }
        }
        Ok(report)
    }

    /// Verifies endpoint, adjacency, and ordering invariants for every record.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::InvariantViolation`] for the first deterministic
    /// violation, or a storage error if state cannot be inspected. Use
    /// [`Self::audit_invariants`] to collect every safe-to-continue violation.
    pub fn check_invariants(&self) -> Result<(), UnifiedError> {
        let report = self.audit_invariants()?;
        if let Some(violation) = report.violations.first() {
            Err(UnifiedError::InvariantViolation(violation.clone()))
        } else {
            Ok(())
        }
    }

    fn required_entity(&self, key: &EntityKey) -> Result<Entity, UnifiedError> {
        self.entity(key)?
            .ok_or_else(|| UnifiedError::EntityNotFound(key.clone()))
    }

    fn edge_from_storage_key(&self, key: &str) -> Result<UnifiedEdge, UnifiedError> {
        self.store
            .get(key)?
            .ok_or_else(|| {
                UnifiedInvariantViolation::new(
                    UnifiedInvariantCode::AdjacencyContents,
                    key,
                    "adjacent edge is missing",
                )
                .into()
            })
            .and_then(|data| decode_edge(&data))
    }

    fn metadata(&self) -> Result<Metadata, UnifiedError> {
        self.store
            .get(METADATA_KEY)?
            .map(|data| decode_metadata(&data))
            .transpose()
            .map(Option::unwrap_or_default)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Metadata {
    next_edge_id: u64,
}

fn validate_label(label: &str) -> Result<(), UnifiedError> {
    if label.is_empty() {
        Err(UnifiedError::EmptyLabel)
    } else {
        Ok(())
    }
}

fn validate_properties(properties: &Properties) -> Result<(), UnifiedError> {
    if let Some(name) = properties
        .keys()
        .find(|name| name.is_empty() || name.starts_with('_'))
    {
        Err(UnifiedError::ReservedProperty(name.clone()))
    } else {
        Ok(())
    }
}

fn validate_embedding_dimension(embedding: &Embedding) -> Result<(), UnifiedError> {
    let dimension = embedding.dimension();
    if dimension > MAX_VECTOR_DIMENSION {
        Err(UnifiedError::DimensionTooLarge {
            maximum: MAX_VECTOR_DIMENSION,
            actual: dimension,
        })
    } else {
        Ok(())
    }
}

fn ensure_resource_capacity(
    current: usize,
    maximum: usize,
    resource: UnifiedResource,
) -> Result<(), UnifiedError> {
    if current >= maximum {
        Err(UnifiedError::ResourceLimitExceeded { resource, maximum })
    } else {
        Ok(())
    }
}

fn count_graph_entities<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let graph = store.scan_prefix("graph:node:")?.len();
    let unified = store.scan_prefix(ENTITY_PREFIX)?.len();
    Ok(graph.saturating_add(unified))
}

fn count_graph_edges<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let graph = store.scan_prefix("graph:edge:")?.len();
    let unified = store.scan_prefix(EDGE_PREFIX)?.len();
    Ok(graph.saturating_add(unified))
}

fn count_stored_embeddings<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let vector = store
        .scan_prefix("vector:")?
        .into_iter()
        .filter(|(_, data)| data.get("embedding").is_some())
        .count();
    let unified = store
        .scan_prefix(ENTITY_PREFIX)?
        .into_iter()
        .filter(|(_, data)| data.get(EMBEDDING_FIELD).is_some())
        .count();
    Ok(vector.saturating_add(unified))
}

fn cancellable_scan_count<S: KeyValueStore>(
    store: &S,
    prefix: &str,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<usize, UnifiedError> {
    store
        .scan_prefix_with_cancellation(prefix, should_cancel)?
        .map(|records| records.len())
        .ok_or(UnifiedError::ExecutionInterrupted)
}

fn count_graph_entities_with_cancellation<S: KeyValueStore>(
    store: &S,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<usize, UnifiedError> {
    let graph = cancellable_scan_count(store, "graph:node:", should_cancel)?;
    let unified = cancellable_scan_count(store, ENTITY_PREFIX, should_cancel)?;
    Ok(graph.saturating_add(unified))
}

fn count_graph_edges_with_cancellation<S: KeyValueStore>(
    store: &S,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<usize, UnifiedError> {
    let graph = cancellable_scan_count(store, "graph:edge:", should_cancel)?;
    let unified = cancellable_scan_count(store, EDGE_PREFIX, should_cancel)?;
    Ok(graph.saturating_add(unified))
}

fn count_stored_embeddings_with_cancellation<S: KeyValueStore>(
    store: &S,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<usize, UnifiedError> {
    let mut count = 0_usize;
    for (prefix, field) in [("vector:", "embedding"), (ENTITY_PREFIX, EMBEDDING_FIELD)] {
        let records = store
            .scan_prefix_with_cancellation(prefix, should_cancel)?
            .ok_or(UnifiedError::ExecutionInterrupted)?;
        for (_, data) in records {
            check_cancellation(should_cancel)?;
            if data.get(field).is_some() {
                count = count.saturating_add(1);
            }
        }
    }
    Ok(count)
}

fn is_known_entity_field(name: &str) -> bool {
    matches!(
        name,
        KEY_FIELD
            | LABEL_FIELD
            | PROPERTIES_FIELD
            | EMBEDDING_FIELD
            | OUT_FIELD
            | IN_FIELD
            | TABLE_FIELD
    )
}

fn adjacency_is_sorted_unique(value: Option<&TensorValue>) -> bool {
    matches!(
        value,
        Some(TensorValue::Pointers(values))
            if !values.windows(2).any(|window| window[0] >= window[1])
    )
}

fn entity_storage_key(key: &EntityKey) -> String {
    let mut encoded = String::with_capacity(key.0.len() * 2);
    for byte in key.0.bytes() {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    format!("{ENTITY_PREFIX}{encoded}")
}

fn edge_storage_key(id: UnifiedEdgeId) -> String {
    format!("{EDGE_PREFIX}{:020}", id.0)
}

fn insert_sorted_unique(values: &mut Vec<String>, value: String) {
    if let Err(index) = values.binary_search(&value) {
        values.insert(index, value);
    }
}

fn ensure_sorted_unique(values: &[String]) -> Result<(), UnifiedError> {
    if values.windows(2).any(|window| window[0] >= window[1]) {
        Err(UnifiedInvariantViolation::new(
            UnifiedInvariantCode::AdjacencyOrdering,
            "adjacency",
            "adjacency must be sorted and unique",
        )
        .into())
    } else {
        Ok(())
    }
}

fn encode_entity(entity: &Entity) -> Result<TensorData, UnifiedError> {
    let mut data = TensorData::new();
    data.insert(KEY_FIELD, TensorValue::Pointer(entity.key.0.clone()))?;
    data.insert(
        LABEL_FIELD,
        TensorValue::Scalar(ScalarValue::String(entity.label.clone())),
    )?;
    data.insert(
        PROPERTIES_FIELD,
        TensorValue::Scalar(ScalarValue::Bytes(serde_json::to_vec(&entity.properties)?)),
    )?;
    if let Some(embedding) = &entity.embedding {
        let value = match embedding {
            Embedding::Dense(vector) => TensorValue::DenseVector(vector.clone()),
            Embedding::Sparse(vector) => TensorValue::SparseVector(vector.clone()),
        };
        data.insert(EMBEDDING_FIELD, value)?;
    }
    data.insert(OUT_FIELD, TensorValue::Pointers(entity.outgoing.clone()))?;
    data.insert(IN_FIELD, TensorValue::Pointers(entity.incoming.clone()))?;
    if let Some(table) = &entity.table {
        data.insert(
            TABLE_FIELD,
            TensorValue::Scalar(ScalarValue::String(table.clone())),
        )?;
    }
    Ok(data)
}

fn decode_entity(data: &TensorData) -> Result<Entity, UnifiedError> {
    decode_entity_record(data, true)
}

fn decode_entity_record(
    data: &TensorData,
    validate_adjacency_order: bool,
) -> Result<Entity, UnifiedError> {
    let key = match data.get(KEY_FIELD) {
        Some(TensorValue::Pointer(value)) => EntityKey::new(value.clone())?,
        _ => return Err(UnifiedError::CorruptData("entity key is missing".into())),
    };
    let label = match data.get(LABEL_FIELD) {
        Some(TensorValue::Scalar(ScalarValue::String(value))) => value.clone(),
        _ => return Err(UnifiedError::CorruptData("entity label is missing".into())),
    };
    let properties = match data.get(PROPERTIES_FIELD) {
        Some(TensorValue::Scalar(ScalarValue::Bytes(value))) => serde_json::from_slice(value)?,
        _ => {
            return Err(UnifiedError::CorruptData(
                "entity properties are missing".into(),
            ));
        }
    };
    let embedding = match data.get(EMBEDDING_FIELD) {
        Some(TensorValue::DenseVector(value)) => Some(Embedding::Dense(value.clone())),
        Some(TensorValue::SparseVector(value)) => Some(Embedding::Sparse(value.clone())),
        None => None,
        _ => return Err(UnifiedError::CorruptData("invalid entity embedding".into())),
    };
    if let Some(embedding) = &embedding {
        validate_embedding_dimension(embedding)?;
    }
    let outgoing = match data.get(OUT_FIELD) {
        Some(TensorValue::Pointers(value)) => value.clone(),
        _ => {
            return Err(UnifiedError::CorruptData(
                "outgoing adjacency is missing".into(),
            ));
        }
    };
    let incoming = match data.get(IN_FIELD) {
        Some(TensorValue::Pointers(value)) => value.clone(),
        _ => {
            return Err(UnifiedError::CorruptData(
                "incoming adjacency is missing".into(),
            ));
        }
    };
    if validate_adjacency_order {
        ensure_sorted_unique(&outgoing)?;
        ensure_sorted_unique(&incoming)?;
    }
    let table = match data.get(TABLE_FIELD) {
        Some(TensorValue::Scalar(ScalarValue::String(value))) => Some(value.clone()),
        None => None,
        _ => return Err(UnifiedError::CorruptData("invalid table membership".into())),
    };
    Ok(Entity {
        key,
        label,
        properties,
        embedding,
        table,
        outgoing,
        incoming,
    })
}

fn encode_edge(edge: &UnifiedEdge) -> Result<TensorData, UnifiedError> {
    let mut data = TensorData::new();
    data.insert(
        EDGE_FIELD,
        TensorValue::Scalar(ScalarValue::Bytes(serde_json::to_vec(edge)?)),
    )?;
    Ok(data)
}

fn decode_edge(data: &TensorData) -> Result<UnifiedEdge, UnifiedError> {
    match data.get(EDGE_FIELD) {
        Some(TensorValue::Scalar(ScalarValue::Bytes(value))) => Ok(serde_json::from_slice(value)?),
        _ => Err(UnifiedError::CorruptData("edge payload is missing".into())),
    }
}

fn encode_metadata(metadata: Metadata) -> Result<TensorData, UnifiedError> {
    let mut data = TensorData::new();
    data.insert(
        METADATA_FIELD,
        TensorValue::Scalar(ScalarValue::Bytes(serde_json::to_vec(&metadata)?)),
    )?;
    Ok(data)
}

fn decode_metadata(data: &TensorData) -> Result<Metadata, UnifiedError> {
    match data.get(METADATA_FIELD) {
        Some(TensorValue::Scalar(ScalarValue::Bytes(value))) => Ok(serde_json::from_slice(value)?),
        _ => Err(UnifiedError::CorruptData(
            "metadata payload is missing".into(),
        )),
    }
}

fn similarity(left: &Embedding, right: &Embedding) -> Result<RankedScore, UnifiedError> {
    validate_embedding_dimension(left)?;
    validate_embedding_dimension(right)?;
    let left_ref: VectorRef<'_> = match left {
        Embedding::Dense(value) => value.into(),
        Embedding::Sparse(value) => value.into(),
    };
    let right_ref: VectorRef<'_> = match right {
        Embedding::Dense(value) => value.into(),
        Embedding::Sparse(value) => value.into(),
    };
    let score = cosine_similarity(left_ref, right_ref)?;
    Ok(RankedScore::Similarity(FiniteF64::new(score)?))
}

fn score_entities_with_cancellation(
    entities: Vec<Entity>,
    query: &Embedding,
    provenance: Provenance,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<Vec<UnifiedResult>, UnifiedError> {
    let mut results = Vec::new();
    for entity in entities {
        check_cancellation(should_cancel)?;
        if let Some(embedding) = entity.embedding.clone() {
            results.push(UnifiedResult {
                score: Some(similarity(query, &embedding)?),
                entity,
                provenance,
            });
        }
    }
    Ok(results)
}

fn check_cancellation(should_cancel: &mut impl FnMut() -> bool) -> Result<(), UnifiedError> {
    if should_cancel() {
        Err(UnifiedError::ExecutionInterrupted)
    } else {
        Ok(())
    }
}

fn sort_ranked(results: &mut [UnifiedResult]) {
    results.sort_by(ranked_order);
}

fn ranked_order(left: &UnifiedResult, right: &UnifiedResult) -> Ordering {
    let left_score = left.score.map_or(f64::NEG_INFINITY, RankedScore::value);
    let right_score = right.score.map_or(f64::NEG_INFINITY, RankedScore::value);
    right_score
        .total_cmp(&left_score)
        .then_with(|| left.entity.key.cmp(&right.entity.key))
        .then(Ordering::Equal)
}

fn sort_ranked_with_cancellation(
    results: &mut Vec<UnifiedResult>,
    should_cancel: &mut impl FnMut() -> bool,
) -> Result<(), UnifiedError> {
    let length = results.len();
    if length < 2 {
        return check_cancellation(should_cancel);
    }
    let mut source = results.clone();
    let mut destination = Vec::with_capacity(length);
    let mut width = 1_usize;
    while width < length {
        destination.clear();
        let span = width.checked_mul(2).unwrap_or(length);
        let mut start = 0_usize;
        while start < length {
            let middle = start.saturating_add(width).min(length);
            let end = start.saturating_add(span).min(length);
            let (mut left, mut right) = (start, middle);
            while left < middle || right < end {
                check_cancellation(should_cancel)?;
                if right == end
                    || (left < middle
                        && ranked_order(&source[left], &source[right]) != Ordering::Greater)
                {
                    destination.push(source[left].clone());
                    left = left.saturating_add(1);
                } else {
                    destination.push(source[right].clone());
                    right = right.saturating_add(1);
                }
            }
            start = start.saturating_add(span);
        }
        std::mem::swap(&mut source, &mut destination);
        width = width.checked_mul(2).unwrap_or(length);
    }
    *results = source;
    Ok(())
}

/// Errors raised by authoritative entity operations.
#[derive(Debug, Error)]
pub enum UnifiedError {
    /// Cooperative query execution was interrupted before publishing a result or mutation.
    #[error("unified execution was interrupted")]
    ExecutionInterrupted,
    /// A canonical key is malformed.
    #[error("invalid entity key: {0}")]
    InvalidEntityKey(String),
    /// An entity already exists.
    #[error("entity already exists: {0:?}")]
    EntityExists(EntityKey),
    /// An entity does not exist.
    #[error("entity not found: {0:?}")]
    EntityNotFound(EntityKey),
    /// An entity has no embedding.
    #[error("entity has no embedding: {0:?}")]
    MissingEmbedding(EntityKey),
    /// An embedding dimension exceeds the supported maximum.
    #[error("vector dimension {actual} exceeds maximum {maximum}")]
    DimensionTooLarge {
        /// Supported maximum dimension.
        maximum: usize,
        /// Supplied dimension.
        actual: usize,
    },
    /// Labels must not be empty.
    #[error("label must not be empty")]
    EmptyLabel,
    /// Table membership must not be empty.
    #[error("table membership must not be empty")]
    InvalidTable,
    /// Property names beginning with an underscore are reserved.
    #[error("property name is empty or reserved: {0}")]
    ReservedProperty(String),
    /// The edge identifier space is exhausted.
    #[error("edge identifier space is exhausted")]
    IdentifierExhausted,
    /// A database-level resource has reached its supported maximum.
    #[error("{resource} limit of {maximum} has been reached")]
    ResourceLimitExceeded {
        /// Exhausted resource.
        resource: UnifiedResource,
        /// Supported maximum count.
        maximum: usize,
    },
    /// Stored data is malformed.
    #[error("corrupt unified data: {0}")]
    CorruptData(String),
    /// A cross-record invariant is violated.
    #[error(transparent)]
    InvariantViolation(#[from] UnifiedInvariantViolation),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Tensor construction failed.
    #[error(transparent)]
    Tensor(#[from] moirai_core_types::TensorDataError),
    /// Serialization failed.
    #[error(transparent)]
    Codec(#[from] serde_json::Error),
    /// Vector mathematics failed.
    #[error(transparent)]
    Vector(#[from] moirai_core_types::VectorError),
}

/// Database-level resources managed through unified records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnifiedResource {
    /// Graph entities across graph and unified records.
    GraphEntities,
    /// Graph edges across graph and unified records.
    GraphEdges,
    /// Embeddings across vector and unified records.
    Embeddings,
}

impl std::fmt::Display for UnifiedResource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::GraphEntities => "graph entity",
            Self::GraphEdges => "graph edge",
            Self::Embeddings => "stored embedding",
        })
    }
}

#[cfg(test)]
mod invariant_tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn cancellation_interrupts_entity_materialization() {
        let engine = UnifiedEngine::new(MemoryStore::new());
        for name in ["one", "two", "three"] {
            engine
                .create(
                    EntityKey::new(format!("item:{name}")).expect("key"),
                    "item",
                    Properties::new(),
                    None,
                    None,
                )
                .expect("entity");
        }
        let checks = Cell::new(0_usize);

        let error = engine
            .entities_with_cancellation(|| {
                let next = checks.get() + 1;
                checks.set(next);
                next >= 3
            })
            .expect_err("materialization must be interrupted");

        assert!(matches!(error, UnifiedError::ExecutionInterrupted));
        assert!(checks.get() >= 3);
    }
    use moirai_tensor_store::MemoryStore;

    #[test]
    fn invariant_code_catalog_has_stable_inventory_and_labels() {
        assert_eq!(
            UnifiedInvariantCode::ALL,
            [
                UnifiedInvariantCode::EntityIdentifier,
                UnifiedInvariantCode::EntityRecord,
                UnifiedInvariantCode::EdgeIdentifier,
                UnifiedInvariantCode::EdgeRecord,
                UnifiedInvariantCode::ReservedField,
                UnifiedInvariantCode::MissingEndpoint,
                UnifiedInvariantCode::AdjacencyOrdering,
                UnifiedInvariantCode::AdjacencyContents,
                UnifiedInvariantCode::IdentifierAllocator,
                UnifiedInvariantCode::UnexpectedRecord,
                UnifiedInvariantCode::ResourceLimit,
            ]
        );
        assert_eq!(
            UnifiedInvariantCode::ALL.map(UnifiedInvariantCode::machine_label),
            [
                "entity_identifier",
                "entity_record",
                "edge_identifier",
                "edge_record",
                "reserved_field",
                "missing_endpoint",
                "adjacency_ordering",
                "adjacency_contents",
                "identifier_allocator",
                "unexpected_record",
                "resource_limit",
            ]
        );
    }

    #[test]
    fn unified_resource_capacity_boundaries_are_exact() {
        for (current, maximum, resource) in [
            (
                MAX_GRAPH_ENTITIES - 1,
                MAX_GRAPH_ENTITIES,
                UnifiedResource::GraphEntities,
            ),
            (
                MAX_GRAPH_EDGES - 1,
                MAX_GRAPH_EDGES,
                UnifiedResource::GraphEdges,
            ),
            (
                MAX_STORED_EMBEDDINGS - 1,
                MAX_STORED_EMBEDDINGS,
                UnifiedResource::Embeddings,
            ),
        ] {
            assert!(ensure_resource_capacity(current, maximum, resource).is_ok());
            assert!(matches!(
                ensure_resource_capacity(maximum, maximum, resource),
                Err(UnifiedError::ResourceLimitExceeded {
                    resource: actual_resource,
                    maximum: actual_maximum,
                }) if actual_resource == resource && actual_maximum == maximum
            ));
        }
    }

    #[test]
    fn embedding_dimension_limit_is_atomic_and_applies_to_recovered_records() {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        let boundary_key = key("item:boundary");
        let boundary = Embedding::Dense(
            moirai_core_types::DenseVector::new(vec![0.0; MAX_VECTOR_DIMENSION])
                .expect("boundary vector"),
        );
        engine
            .create(
                boundary_key,
                "item",
                Properties::new(),
                Some(boundary),
                None,
            )
            .expect("boundary embedding");

        let oversized_key = key("item:oversized");
        let oversized = Embedding::Dense(
            moirai_core_types::DenseVector::new(vec![0.0; MAX_VECTOR_DIMENSION + 1])
                .expect("oversized vector"),
        );
        assert!(matches!(
            engine.create(
                oversized_key.clone(),
                "item",
                Properties::new(),
                Some(oversized.clone()),
                None,
            ),
            Err(UnifiedError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual,
            }) if actual == MAX_VECTOR_DIMENSION + 1
        ));
        assert_eq!(engine.entity(&oversized_key).expect("read entity"), None);

        let injected = Entity {
            key: oversized_key.clone(),
            label: "item".to_owned(),
            properties: Properties::new(),
            embedding: Some(oversized),
            table: None,
            outgoing: Vec::new(),
            incoming: Vec::new(),
        };
        store
            .put(
                entity_storage_key(&oversized_key),
                encode_entity(&injected).expect("encode injected entity"),
            )
            .expect("inject entity");
        assert!(matches!(
            engine.entity(&oversized_key),
            Err(UnifiedError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual,
            }) if actual == MAX_VECTOR_DIMENSION + 1
        ));
    }

    fn key(value: &str) -> EntityKey {
        EntityKey::new(value).expect("valid entity key")
    }

    fn codes(report: &UnifiedInvariantReport) -> Vec<UnifiedInvariantCode> {
        report
            .violations()
            .iter()
            .map(UnifiedInvariantViolation::code)
            .collect()
    }

    fn populated_state() -> (
        MemoryStore,
        UnifiedEngine<MemoryStore>,
        EntityKey,
        EntityKey,
        UnifiedEdge,
    ) {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        let left = key("person:left");
        let right = key("person:right");
        engine
            .create(
                left.clone(),
                "person",
                Properties::new(),
                None,
                Some("people".to_owned()),
            )
            .expect("create left entity");
        engine
            .create(right.clone(), "person", Properties::new(), None, None)
            .expect("create right entity");
        let edge = engine
            .connect(&left, &right, "knows", true)
            .expect("connect entities");
        (store, engine, left, right, edge)
    }

    #[test]
    fn valid_audit_reports_repeatable_counts() {
        let (_, engine, _, _, _) = populated_state();
        let first = engine.audit_invariants().expect("audit state");
        let second = engine.audit_invariants().expect("repeat audit");
        assert_eq!(first, second);
        assert!(first.is_valid());
        assert_eq!(first.entities(), 2);
        assert_eq!(first.edges(), 1);
        assert_eq!(first.embeddings(), 0);
        assert_eq!(first.table_memberships(), 1);
    }

    #[test]
    fn audit_codes_noncanonical_entity_storage_key() {
        let (store, engine, left, _, _) = populated_state();
        let record = store
            .get(&entity_storage_key(&left))
            .expect("read entity")
            .expect("stored entity");
        store
            .put(format!("{ENTITY_PREFIX}00"), record)
            .expect("inject entity key mismatch");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::EntityIdentifier)
        );
    }

    #[test]
    fn audit_codes_malformed_entity_record() {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        store
            .put(format!("{ENTITY_PREFIX}00"), TensorData::new())
            .expect("inject malformed entity");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::EntityRecord)
        );
    }

    #[test]
    fn audit_codes_noncanonical_edge_storage_key() {
        let (store, engine, _, _, edge) = populated_state();
        let record = store
            .get(&edge_storage_key(edge.id()))
            .expect("read edge")
            .expect("stored edge");
        store
            .put(format!("{EDGE_PREFIX}{:020}", 99), record)
            .expect("inject edge key mismatch");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::EdgeIdentifier)
        );
    }

    #[test]
    fn audit_codes_malformed_edge_record() {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        store
            .put(format!("{EDGE_PREFIX}{:020}", 0), TensorData::new())
            .expect("inject malformed edge");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::EdgeRecord)
        );
    }

    #[test]
    fn audit_codes_unknown_reserved_entity_field() {
        let (store, engine, left, _, _) = populated_state();
        let storage_key = entity_storage_key(&left);
        let mut record = store
            .get(&storage_key)
            .expect("read entity")
            .expect("stored entity");
        record
            .insert("_future", TensorValue::Pointer("value".to_owned()))
            .expect("insert reserved field");
        store.put(storage_key, record).expect("inject field");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::ReservedField)
        );
    }

    #[test]
    fn audit_codes_missing_edge_endpoint() {
        let (store, engine, _, right, _) = populated_state();
        store
            .delete(&entity_storage_key(&right))
            .expect("remove endpoint");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::MissingEndpoint)
        );
    }

    #[test]
    fn audit_codes_unsorted_adjacency() {
        let (store, engine, left, _, edge) = populated_state();
        let storage_key = entity_storage_key(&left);
        let mut record = store
            .get(&storage_key)
            .expect("read entity")
            .expect("stored entity");
        let edge_key = edge_storage_key(edge.id());
        record
            .insert(
                OUT_FIELD,
                TensorValue::Pointers(vec![edge_key.clone(), edge_key]),
            )
            .expect("replace adjacency");
        store.put(storage_key, record).expect("inject adjacency");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::AdjacencyOrdering)
        );
    }

    #[test]
    fn audit_codes_incomplete_adjacency() {
        let (store, engine, left, _, _) = populated_state();
        let storage_key = entity_storage_key(&left);
        let mut record = store
            .get(&storage_key)
            .expect("read entity")
            .expect("stored entity");
        record
            .insert(OUT_FIELD, TensorValue::Pointers(Vec::new()))
            .expect("replace adjacency");
        store.put(storage_key, record).expect("inject adjacency");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::AdjacencyContents)
        );
    }

    #[test]
    fn audit_codes_allocator_regression() {
        let (store, engine, _, _, _) = populated_state();
        store
            .put(
                METADATA_KEY.to_owned(),
                encode_metadata(Metadata::default()).expect("metadata"),
            )
            .expect("regress allocator");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::IdentifierAllocator)
        );
    }

    #[test]
    fn audit_codes_unknown_unified_record() {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        store
            .put("unified/mystery".to_owned(), TensorData::new())
            .expect("inject unknown record");
        assert!(
            codes(&engine.audit_invariants().expect("audit"))
                .contains(&UnifiedInvariantCode::UnexpectedRecord)
        );
    }

    #[test]
    fn audit_collects_independent_violations_in_one_run() {
        let store = MemoryStore::new();
        let engine = UnifiedEngine::new(store.clone());
        store
            .put(format!("{ENTITY_PREFIX}00"), TensorData::new())
            .expect("inject malformed entity");
        store
            .put("unified/mystery".to_owned(), TensorData::new())
            .expect("inject unknown record");
        let found = codes(&engine.audit_invariants().expect("audit"));
        assert!(found.contains(&UnifiedInvariantCode::EntityRecord));
        assert!(found.contains(&UnifiedInvariantCode::UnexpectedRecord));
    }
}
