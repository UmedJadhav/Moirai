//! Authoritative entities exposed through structured, graph, and vector views.

use std::collections::BTreeMap;

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, StoreError};
use moirai_vector_engine::{Embedding, MAX_STORED_EMBEDDINGS, MAX_VECTOR_DIMENSION};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const ENTITY_PREFIX: &str = "unified/entity/";
const KEY_FIELD: &str = "_key";
const LABEL_FIELD: &str = "_label";
const PROPERTIES_FIELD: &str = "_properties";
const EMBEDDING_FIELD: &str = "_embedding";
const OUT_FIELD: &str = "_out";
const IN_FIELD: &str = "_in";
const TABLE_FIELD: &str = "_table";

/// Maximum number of graph entities stored in one database.
pub const MAX_GRAPH_ENTITIES: usize = 250_000;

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

fn entity_storage_key(key: &EntityKey) -> String {
    let mut encoded = String::with_capacity(key.0.len() * 2);
    for byte in key.0.bytes() {
        use std::fmt::Write as _;
        let _ = write!(encoded, "{byte:02x}");
    }
    format!("{ENTITY_PREFIX}{encoded}")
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

fn check_cancellation(should_cancel: &mut impl FnMut() -> bool) -> Result<(), UnifiedError> {
    if should_cancel() {
        Err(UnifiedError::ExecutionInterrupted)
    } else {
        Ok(())
    }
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
    /// A database-level resource has reached its supported maximum.
    #[error("{resource} limit of {maximum} has been reached")]
    ResourceLimitExceeded {
        /// Exhausted resource.
        resource: UnifiedResource,
        /// Supported maximum count.
        maximum: usize,
    },
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Tensor construction failed.
    #[error(transparent)]
    Tensor(#[from] moirai_core_types::TensorDataError),
    /// Serialization failed.
    #[error(transparent)]
    Codec(#[from] serde_json::Error),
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
