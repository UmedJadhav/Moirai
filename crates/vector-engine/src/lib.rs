//! Deterministic exact search for dense and sparse embeddings.

use std::{cmp::Ordering, collections::BTreeMap, collections::BinaryHeap};

use moirai_core_types::{
    DenseVector, FiniteF64, ScalarValue, SparseVector, TensorData, TensorValue, VectorError,
    VectorRef, cosine_similarity, dot_product, euclidean_distance,
};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ordered scalar metadata attached to an embedding.
pub type Metadata = BTreeMap<String, ScalarValue>;

/// Maximum number of embeddings stored in one database.
pub const MAX_STORED_EMBEDDINGS: usize = 250_000;

/// A validated dense or sparse embedding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Embedding {
    /// Dense representation.
    Dense(DenseVector),
    /// Sparse representation.
    Sparse(SparseVector),
}

impl Embedding {
    /// Chooses sparse storage when at most one fifth of elements are non-zero.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty vector or a non-finite element.
    pub fn from_dense_auto(values: Vec<f32>) -> Result<Self, VectorError> {
        let dense = DenseVector::new(values)?;
        let non_zero = dense
            .as_slice()
            .iter()
            .filter(|value| **value != 0.0)
            .count();
        if non_zero.saturating_mul(5) <= dense.dimension()
            && u32::try_from(dense.dimension()).is_ok()
        {
            let mut indices = Vec::with_capacity(non_zero);
            let mut sparse_values = Vec::with_capacity(non_zero);
            for (index, value) in dense.as_slice().iter().copied().enumerate() {
                if value != 0.0 {
                    let Ok(index) = u32::try_from(index) else {
                        return Ok(Self::Dense(dense));
                    };
                    indices.push(index);
                    sparse_values.push(value);
                }
            }
            Ok(Self::Sparse(SparseVector::new(
                dense.dimension(),
                indices,
                sparse_values,
            )?))
        } else {
            Ok(Self::Dense(dense))
        }
    }

    /// Returns the logical dimension.
    #[must_use]
    pub fn dimension(&self) -> usize {
        match self {
            Self::Dense(vector) => vector.dimension(),
            Self::Sparse(vector) => vector.dimension(),
        }
    }
}

impl Embedding {
    fn as_ref(&self) -> VectorRef<'_> {
        match self {
            Self::Dense(vector) => vector.into(),
            Self::Sparse(vector) => vector.into(),
        }
    }
}

/// Maximum number of vector collections stored in one database.
pub const MAX_VECTOR_COLLECTIONS: usize = 64;

/// Maximum logical dimension of a stored or queried embedding.
pub const MAX_VECTOR_DIMENSION: usize = 4_096;

/// Exact metric used by a collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistanceMetric {
    /// Cosine similarity, ranked from high to low.
    Cosine,
    /// Dot-product similarity, ranked from high to low.
    DotProduct,
    /// Euclidean distance, ranked from low to high.
    Euclidean,
}

impl DistanceMetric {
    const fn ascending(self) -> bool {
        matches!(self, Self::Euclidean)
    }
}

/// Store-resident collection configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInfo {
    name: String,
    dimension: usize,
    metric: DistanceMetric,
}

impl CollectionInfo {
    /// Returns the collection name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the required embedding dimension.
    #[must_use]
    pub const fn dimension(&self) -> usize {
        self.dimension
    }

    /// Returns the ranking metric.
    #[must_use]
    pub const fn metric(&self) -> DistanceMetric {
        self.metric
    }
}

/// A stored embedding and its metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorItem {
    key: String,
    embedding: Embedding,
    metadata: Metadata,
}

impl VectorItem {
    /// Returns the stable item key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the embedding.
    #[must_use]
    pub const fn embedding(&self) -> &Embedding {
        &self.embedding
    }

    /// Returns item metadata.
    #[must_use]
    pub const fn metadata(&self) -> &Metadata {
        &self.metadata
    }
}

/// An exact vector engine backed entirely by a key-value store.
#[derive(Debug, Clone)]
pub struct VectorEngine<S> {
    store: S,
}

impl<S: KeyValueStore> VectorEngine<S> {
    /// Creates an engine over `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Creates an empty collection.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name, a dimension outside the supported
    /// range, an existing collection, exhausted collection capacity, or a
    /// storage failure.
    pub fn create_collection(
        &self,
        name: &str,
        dimension: usize,
        metric: DistanceMetric,
    ) -> Result<CollectionInfo, VectorEngineError> {
        validate_collection_name(name)?;
        if dimension == 0 {
            return Err(VectorEngineError::ZeroDimension);
        }
        if dimension > MAX_VECTOR_DIMENSION {
            return Err(VectorEngineError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual: dimension,
            });
        }
        let key = collection_key(name);
        if self.store.get(&key)?.is_some() {
            return Err(VectorEngineError::CollectionExists(name.to_owned()));
        }
        ensure_capacity(
            self.store.scan_prefix(COLLECTION_PREFIX)?.len(),
            MAX_VECTOR_COLLECTIONS,
            VectorResource::Collections,
        )?;
        let info = CollectionInfo {
            name: name.to_owned(),
            dimension,
            metric,
        };
        self.store.put(key, encode_collection(&info)?)?;
        Ok(info)
    }

    /// Returns collection information.
    ///
    /// # Errors
    ///
    /// Returns an error when the collection is missing or malformed.
    pub fn collection(&self, name: &str) -> Result<CollectionInfo, VectorEngineError> {
        validate_collection_name(name)?;
        self.store
            .get(&collection_key(name))?
            .ok_or_else(|| VectorEngineError::CollectionNotFound(name.to_owned()))
            .and_then(|data| decode_collection_checked(&data))
    }

    /// Lists collections in lexical name order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed metadata or storage failure.
    pub fn list_collections(&self) -> Result<Vec<CollectionInfo>, VectorEngineError> {
        self.store
            .scan_prefix(COLLECTION_PREFIX)?
            .into_iter()
            .map(|(_, data)| decode_collection_checked(&data))
            .collect()
    }
}

impl<S: KeyValueStore> VectorEngine<S> {
    /// Inserts or replaces an embedding under a stable key.
    ///
    /// Returns the previous item when replacing one.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty key, a mismatched or oversized dimension,
    /// malformed metadata, a missing collection, exhausted embedding capacity,
    /// or a storage failure.
    pub fn upsert(
        &self,
        collection: &str,
        key: impl Into<String>,
        embedding: Embedding,
        metadata: Metadata,
    ) -> Result<Option<VectorItem>, VectorEngineError> {
        let info = self.collection(collection)?;
        let key = key.into();
        validate_item_key(&key)?;
        validate_metadata(&metadata)?;
        ensure_dimension(info.dimension, &embedding)?;
        let store_key = item_key(collection, &key);
        if self.store.get(&store_key)?.is_none() {
            ensure_capacity(
                count_stored_embeddings(&self.store)?,
                MAX_STORED_EMBEDDINGS,
                VectorResource::Embeddings,
            )?;
        }
        let previous = self
            .store
            .put(
                store_key,
                encode_item(&VectorItem {
                    key,
                    embedding,
                    metadata,
                })?,
            )?
            .map(|data| decode_item_checked(&data))
            .transpose()?;
        Ok(previous)
    }

    /// Fetches an embedding by stable key.
    ///
    /// # Errors
    ///
    /// Returns an error when the collection is missing, the key is invalid, or
    /// stored data is malformed.
    pub fn get(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Option<VectorItem>, VectorEngineError> {
        self.collection(collection)?;
        validate_item_key(key)?;
        self.store
            .get(&item_key(collection, key))?
            .map(|data| decode_item_checked(&data))
            .transpose()
    }

    /// Lists every item in stable key order.
    ///
    /// # Errors
    ///
    /// Returns an error when the collection is missing, stored data is
    /// malformed, or storage fails.
    pub fn items(&self, collection: &str) -> Result<Vec<VectorItem>, VectorEngineError> {
        self.collection(collection)?;
        self.store
            .scan_prefix(&item_prefix(collection))?
            .into_iter()
            .map(|(_, data)| decode_item_checked(&data))
            .collect()
    }
}

fn item_prefix(collection: &str) -> String {
    format!("vector:{collection}:item:")
}

fn item_key(collection: &str, key: &str) -> String {
    format!("{}{}", item_prefix(collection), encode_hex(key.as_bytes()))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn validate_item_key(key: &str) -> Result<(), VectorEngineError> {
    if key.is_empty() {
        Err(VectorEngineError::EmptyItemKey)
    } else {
        Ok(())
    }
}

fn validate_metadata(metadata: &Metadata) -> Result<(), VectorEngineError> {
    if metadata.keys().any(String::is_empty) {
        Err(VectorEngineError::EmptyMetadataField)
    } else {
        Ok(())
    }
}

fn ensure_dimension(expected: usize, embedding: &Embedding) -> Result<(), VectorEngineError> {
    validate_embedding_dimension(embedding.dimension())?;
    if embedding.dimension() == expected {
        Ok(())
    } else {
        Err(VectorEngineError::DimensionMismatch {
            expected,
            actual: embedding.dimension(),
        })
    }
}

fn count_stored_embeddings<S: KeyValueStore>(store: &S) -> Result<usize, StoreError> {
    let vector_embeddings = store
        .scan_prefix("vector:")?
        .into_iter()
        .filter(|(_, data)| data.get("embedding").is_some())
        .count();
    let unified_embeddings = store
        .scan_prefix("unified/entity/")?
        .into_iter()
        .filter(|(_, data)| data.get("_embedding").is_some())
        .count();
    Ok(vector_embeddings.saturating_add(unified_embeddings))
}

fn embedding_is_finite(embedding: &Embedding) -> bool {
    match embedding {
        Embedding::Dense(vector) => vector.as_slice().iter().all(|value| value.is_finite()),
        Embedding::Sparse(vector) => vector.values().iter().all(|value| value.is_finite()),
    }
}

fn encode_item(item: &VectorItem) -> Result<TensorData, VectorEngineError> {
    let mut data = TensorData::new();
    data.insert(
        "key",
        TensorValue::Scalar(ScalarValue::String(item.key.clone())),
    )?;
    data.insert(
        "embedding",
        match &item.embedding {
            Embedding::Dense(vector) => TensorValue::DenseVector(vector.clone()),
            Embedding::Sparse(vector) => TensorValue::SparseVector(vector.clone()),
        },
    )?;
    data.insert(
        "metadata",
        TensorValue::Scalar(ScalarValue::Bytes(
            serde_json::to_vec(&item.metadata).map_err(|error| codec_error(&error))?,
        )),
    )?;
    Ok(data)
}

fn decode_item(data: &TensorData) -> Result<VectorItem, VectorEngineError> {
    let Some(TensorValue::Scalar(ScalarValue::String(key))) = data.get("key") else {
        return Err(VectorEngineError::CorruptData("item key is missing".into()));
    };
    let embedding = match data.get("embedding") {
        Some(TensorValue::DenseVector(vector)) => Embedding::Dense(vector.clone()),
        Some(TensorValue::SparseVector(vector)) => Embedding::Sparse(vector.clone()),
        _ => {
            return Err(VectorEngineError::CorruptData(
                "item embedding is missing".into(),
            ));
        }
    };
    let Some(TensorValue::Scalar(ScalarValue::Bytes(metadata))) = data.get("metadata") else {
        return Err(VectorEngineError::CorruptData(
            "item metadata is missing".into(),
        ));
    };
    Ok(VectorItem {
        key: key.clone(),
        embedding,
        metadata: serde_json::from_slice(metadata).map_err(|error| codec_error(&error))?,
    })
}

fn decode_item_checked(data: &TensorData) -> Result<VectorItem, VectorEngineError> {
    let item = decode_item(data)?;
    validate_item_key(&item.key)?;
    validate_metadata(&item.metadata)?;
    validate_embedding_dimension(item.embedding.dimension())?;
    if !embedding_is_finite(&item.embedding) {
        return Err(VectorEngineError::CorruptData(
            "item embedding contains a non-finite value".into(),
        ));
    }
    Ok(item)
}

const COLLECTION_PREFIX: &str = "_meta:vector:";

impl<S: KeyValueStore> VectorEngine<S> {
    /// Audits every collection and item identifier, metadata record, dimension,
    /// and embedding value.
    ///
    /// The audit continues after independent record failures and returns
    /// violations in deterministic collection, item, and unexpected-record
    /// order. Storage keys are lexical within each group. Callers must prevent
    /// concurrent writes or provide a store backed by one stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error only when storage cannot be inspected.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered routine makes audit continuation and violation ordering explicit"
    )]
    pub fn audit_invariants(&self) -> Result<VectorInvariantReport, VectorEngineError> {
        let collection_records = self.store.scan_prefix(COLLECTION_PREFIX)?;
        let mut report = VectorInvariantReport {
            collections: collection_records.len(),
            items: 0,
            violations: Vec::new(),
        };
        if report.collections > MAX_VECTOR_COLLECTIONS {
            report.violations.push(VectorInvariantViolation::new(
                VectorInvariantCode::ResourceLimit,
                "collections",
                format!(
                    "stored collection count {} exceeds maximum {MAX_VECTOR_COLLECTIONS}",
                    report.collections
                ),
            ));
        }
        let stored_embeddings = count_stored_embeddings(&self.store)?;
        if stored_embeddings > MAX_STORED_EMBEDDINGS {
            report.violations.push(VectorInvariantViolation::new(
                VectorInvariantCode::ResourceLimit,
                "embeddings",
                format!(
                    "stored embedding count {stored_embeddings} exceeds maximum {MAX_STORED_EMBEDDINGS}"
                ),
            ));
        }
        let mut owned_keys = std::collections::BTreeSet::new();
        let mut collections = Vec::with_capacity(collection_records.len());
        for (metadata_key, data) in collection_records {
            owned_keys.insert(metadata_key.clone());
            let collection = metadata_key
                .strip_prefix(COLLECTION_PREFIX)
                .unwrap_or_default()
                .to_owned();
            if let Err(error) = validate_collection_name(&collection) {
                report.violations.push(VectorInvariantViolation::new(
                    VectorInvariantCode::CollectionIdentifier,
                    &metadata_key,
                    error.to_string(),
                ));
            }
            let info = match decode_collection(&data) {
                Ok(info) => Some(info),
                Err(error) => {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::CollectionMetadata,
                        &metadata_key,
                        error.to_string(),
                    ));
                    None
                }
            };
            if let Some(info) = &info {
                if info.name != collection {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::CollectionIdentifier,
                        &metadata_key,
                        "embedded collection name does not match its storage key",
                    ));
                }
                if info.dimension == 0 || info.dimension > MAX_VECTOR_DIMENSION {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::CollectionMetadata,
                        &metadata_key,
                        format!(
                            "collection dimension must be between 1 and {MAX_VECTOR_DIMENSION}"
                        ),
                    ));
                }
            }
            collections.push((collection, info));
        }

        for (collection, info) in collections {
            let item_records = self.store.scan_prefix(&item_prefix(&collection))?;
            report.items = report.items.saturating_add(item_records.len());
            for (key, item_data) in item_records {
                owned_keys.insert(key.clone());
                let item = match decode_item(&item_data) {
                    Ok(item) => item,
                    Err(error) => {
                        report.violations.push(VectorInvariantViolation::new(
                            VectorInvariantCode::ItemMetadata,
                            &key,
                            error.to_string(),
                        ));
                        continue;
                    }
                };
                if let Err(error) = validate_item_key(&item.key) {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::ItemIdentifier,
                        &key,
                        error.to_string(),
                    ));
                }
                if item_key(&collection, &item.key) != key {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::ItemIdentifier,
                        &key,
                        "embedded item key does not match its storage key",
                    ));
                }
                if let Err(error) = validate_metadata(&item.metadata) {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::ItemMetadata,
                        &key,
                        error.to_string(),
                    ));
                }
                if info
                    .as_ref()
                    .is_some_and(|info| item.embedding.dimension() != info.dimension)
                {
                    let expected = info
                        .as_ref()
                        .map_or(0, |collection_info| collection_info.dimension);
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::EmbeddingDimension,
                        &key,
                        format!(
                            "embedding dimension is {}, expected {}",
                            item.embedding.dimension(),
                            expected
                        ),
                    ));
                }
                if !embedding_is_finite(&item.embedding) {
                    report.violations.push(VectorInvariantViolation::new(
                        VectorInvariantCode::NonFiniteEmbedding,
                        &key,
                        "embedding contains a non-finite value",
                    ));
                }
            }
        }

        for (key, _) in self.store.scan_prefix("vector:")? {
            if !owned_keys.contains(&key) {
                report.violations.push(VectorInvariantViolation::new(
                    VectorInvariantCode::UnexpectedRecord,
                    key,
                    "record is not owned by a declared collection",
                ));
            }
        }
        Ok(report)
    }

    /// Checks every collection and item identifier, metadata record, dimension,
    /// and embedding value.
    ///
    /// # Errors
    ///
    /// Returns [`VectorEngineError::InvariantViolation`] for the first
    /// deterministic violation, or a storage error when the store cannot be
    /// inspected. Use [`Self::audit_invariants`] to collect every
    /// safe-to-continue violation.
    pub fn check_invariants(&self) -> Result<VectorInvariantReport, VectorEngineError> {
        let report = self.audit_invariants()?;
        if let Some(violation) = report.violations.first() {
            Err(VectorEngineError::InvariantViolation(violation.clone()))
        } else {
            Ok(report)
        }
    }

    #[cfg(test)]
    fn search_full_sort(
        &self,
        collection: &str,
        query: &Embedding,
        k: usize,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<SearchResult>, VectorEngineError> {
        let info = self.collection(collection)?;
        ensure_dimension(info.dimension, query)?;
        let mut candidates = self
            .store
            .scan_prefix(&item_prefix(collection))?
            .into_iter()
            .map(|(_, data)| decode_item_checked(&data))
            .filter_map(|item| match item {
                Ok(item) if filter.is_none_or(|predicate| predicate.matches(&item.metadata)) => {
                    Some(score_candidate(info.metric, query, item))
                }
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        candidates.sort_by(Candidate::best_order);
        candidates.truncate(k);
        Ok(candidates.into_iter().map(Candidate::into_result).collect())
    }
}

#[cfg(test)]
mod ranking_tests {
    use super::*;
    use moirai_tensor_store::MemoryStore;

    fn violation_code(error: VectorEngineError) -> VectorInvariantCode {
        match error {
            VectorEngineError::InvariantViolation(violation) => violation.code(),
            other => panic!("expected invariant violation, got {other}"),
        }
    }

    #[test]
    fn deserialized_embedding_cannot_bypass_dimension_limit() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        engine
            .create_collection("items", MAX_VECTOR_DIMENSION, DistanceMetric::Cosine)
            .expect("create collection");
        let item = VectorItem {
            key: "oversized".to_owned(),
            embedding: Embedding::Dense(
                DenseVector::new(vec![0.0; MAX_VECTOR_DIMENSION + 1]).expect("oversized vector"),
            ),
            metadata: Metadata::new(),
        };
        store
            .put(
                item_key("items", "oversized"),
                encode_item(&item).expect("encode item"),
            )
            .expect("inject item");

        assert!(matches!(
            engine.get("items", "oversized"),
            Err(VectorEngineError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual,
            }) if actual == MAX_VECTOR_DIMENSION + 1
        ));
        assert_eq!(
            violation_code(
                engine
                    .check_invariants()
                    .expect_err("audit must reject item")
            ),
            VectorInvariantCode::EmbeddingDimension
        );
    }

    #[test]
    fn invariant_audit_aggregates_independent_violations_in_stable_order() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        let invalid_collection = CollectionInfo {
            name: "other".to_owned(),
            dimension: 0,
            metric: DistanceMetric::Cosine,
        };
        store
            .put(
                collection_key("bad-name"),
                encode_collection(&invalid_collection).expect("encode collection"),
            )
            .expect("inject collection");
        store
            .put(collection_key("broken"), TensorData::new())
            .expect("inject malformed collection");
        store
            .put("vector:bad-name:item:00".to_owned(), TensorData::new())
            .expect("inject malformed item");

        let mut metadata = Metadata::new();
        metadata.insert(String::new(), ScalarValue::Bool(true));
        let invalid_item = VectorItem {
            key: String::new(),
            embedding: dense(&[1.0, 2.0]),
            metadata,
        };
        store
            .put(
                "vector:bad-name:item:01".to_owned(),
                encode_item(&invalid_item).expect("encode item"),
            )
            .expect("inject invalid item");
        store
            .put("vector:ghost:item:00".to_owned(), TensorData::new())
            .expect("inject orphan item");

        let first = engine.audit_invariants().expect("audit invalid state");
        let second = engine.audit_invariants().expect("repeat audit");
        assert_eq!(first, second);
        assert_eq!(first.collections(), 2);
        assert_eq!(first.items(), 2);
        assert!(!first.is_valid());
        assert_eq!(
            first
                .violations()
                .iter()
                .map(VectorInvariantViolation::code)
                .collect::<Vec<_>>(),
            [
                VectorInvariantCode::CollectionIdentifier,
                VectorInvariantCode::CollectionIdentifier,
                VectorInvariantCode::CollectionMetadata,
                VectorInvariantCode::CollectionMetadata,
                VectorInvariantCode::ItemMetadata,
                VectorInvariantCode::ItemIdentifier,
                VectorInvariantCode::ItemIdentifier,
                VectorInvariantCode::ItemMetadata,
                VectorInvariantCode::EmbeddingDimension,
                VectorInvariantCode::UnexpectedRecord,
            ]
        );
        assert_eq!(
            first
                .violations()
                .iter()
                .map(VectorInvariantViolation::identifier)
                .collect::<Vec<_>>(),
            [
                "_meta:vector:bad-name",
                "_meta:vector:bad-name",
                "_meta:vector:bad-name",
                "_meta:vector:broken",
                "vector:bad-name:item:00",
                "vector:bad-name:item:01",
                "vector:bad-name:item:01",
                "vector:bad-name:item:01",
                "vector:bad-name:item:01",
                "vector:ghost:item:00",
            ]
        );
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("state must fail")),
            VectorInvariantCode::CollectionIdentifier
        );
    }

    #[test]
    fn invariant_checker_classifies_collection_and_item_identifiers() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        engine
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("create collection");
        let mismatched = CollectionInfo {
            name: "other".to_owned(),
            dimension: 2,
            metric: DistanceMetric::Cosine,
        };
        store
            .put(
                collection_key("items"),
                encode_collection(&mismatched).expect("encode collection"),
            )
            .expect("inject collection name");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("name must fail")),
            VectorInvariantCode::CollectionIdentifier
        );

        let valid = CollectionInfo {
            name: "items".to_owned(),
            dimension: 2,
            metric: DistanceMetric::Cosine,
        };
        store
            .put(
                collection_key("items"),
                encode_collection(&valid).expect("encode collection"),
            )
            .expect("restore collection");
        let item = VectorItem {
            key: "embedded".to_owned(),
            embedding: dense(&[1.0, 0.0]),
            metadata: Metadata::new(),
        };
        store
            .put(
                item_key("items", "storage"),
                encode_item(&item).expect("encode item"),
            )
            .expect("inject item name");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("item key must fail")),
            VectorInvariantCode::ItemIdentifier
        );
    }

    #[test]
    fn invariant_checker_classifies_metadata_dimension_and_orphan_records() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        let zero_dimension = CollectionInfo {
            name: "items".to_owned(),
            dimension: 0,
            metric: DistanceMetric::Euclidean,
        };
        store
            .put(
                collection_key("items"),
                encode_collection(&zero_dimension).expect("encode collection"),
            )
            .expect("inject metadata");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("dimension must fail")),
            VectorInvariantCode::CollectionMetadata
        );

        engine.drop_collection("items").expect("drop collection");
        engine
            .create_collection("items", 3, DistanceMetric::Euclidean)
            .expect("create collection");
        let item = VectorItem {
            key: "point".to_owned(),
            embedding: dense(&[1.0, 2.0]),
            metadata: Metadata::new(),
        };
        store
            .put(
                item_key("items", "point"),
                encode_item(&item).expect("encode item"),
            )
            .expect("inject item");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("dimension must fail")),
            VectorInvariantCode::EmbeddingDimension
        );

        store
            .delete(&item_key("items", "point"))
            .expect("remove item");
        let mut malformed_item = TensorData::new();
        malformed_item
            .insert(
                "key".to_owned(),
                TensorValue::Scalar(ScalarValue::String("point".to_owned())),
            )
            .expect("valid key field");
        malformed_item
            .insert(
                "embedding".to_owned(),
                TensorValue::DenseVector(
                    DenseVector::new(vec![1.0, 2.0, 3.0]).expect("valid vector"),
                ),
            )
            .expect("valid embedding field");
        store
            .put(item_key("items", "point"), malformed_item)
            .expect("inject malformed item");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("metadata must fail")),
            VectorInvariantCode::ItemMetadata
        );

        store
            .delete(&item_key("items", "point"))
            .expect("remove malformed item");
        store
            .put("vector:ghost:item:00".to_owned(), TensorData::new())
            .expect("inject orphan");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("orphan must fail")),
            VectorInvariantCode::UnexpectedRecord
        );
    }

    fn dense(values: &[f32]) -> Embedding {
        Embedding::Dense(DenseVector::new(values.to_vec()).expect("valid dense vector"))
    }

    #[test]
    fn invariant_report_is_deterministic_for_valid_state() {
        let engine = VectorEngine::new(MemoryStore::new());
        let empty = engine.audit_invariants().expect("audit empty state");
        assert_eq!(empty, VectorInvariantReport::default());
        assert!(empty.is_valid());
        assert!(empty.violations().is_empty());

        engine
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("create collection");
        let minimal = engine.audit_invariants().expect("audit minimal state");
        assert_eq!(minimal.collections(), 1);
        assert_eq!(minimal.items(), 0);
        assert!(minimal.is_valid());

        engine
            .upsert("items", "a", dense(&[1.0, 0.0]), Metadata::new())
            .expect("insert item");
        engine
            .upsert("items", "b", dense(&[0.0, 1.0]), Metadata::new())
            .expect("insert item");

        let report = engine.audit_invariants().expect("audit populated state");
        assert_eq!(report.collections(), 1);
        assert_eq!(report.items(), 2);
        assert!(report.is_valid());
        assert_eq!(engine.audit_invariants().expect("repeat audit"), report);
        assert_eq!(
            engine.check_invariants().expect("compatibility check"),
            report
        );
    }

    #[test]
    fn invariant_code_catalog_has_exact_order_and_labels() {
        assert_eq!(VectorInvariantCode::COUNT, 8);
        assert_eq!(
            VectorInvariantCode::ALL,
            [
                VectorInvariantCode::CollectionIdentifier,
                VectorInvariantCode::CollectionMetadata,
                VectorInvariantCode::ItemIdentifier,
                VectorInvariantCode::ItemMetadata,
                VectorInvariantCode::EmbeddingDimension,
                VectorInvariantCode::NonFiniteEmbedding,
                VectorInvariantCode::UnexpectedRecord,
                VectorInvariantCode::ResourceLimit,
            ]
        );
        assert_eq!(
            VectorInvariantCode::ALL.map(VectorInvariantCode::machine_label),
            [
                "collection_identifier",
                "collection_metadata",
                "item_identifier",
                "item_metadata",
                "embedding_dimension",
                "non_finite_embedding",
                "unexpected_record",
                "resource_limit",
            ]
        );
    }

    #[test]
    fn bounded_heap_matches_full_sort_for_all_metrics_and_k_values() {
        for metric in [
            DistanceMetric::Cosine,
            DistanceMetric::DotProduct,
            DistanceMetric::Euclidean,
        ] {
            let engine = VectorEngine::new(MemoryStore::new());
            engine
                .create_collection("items", 3, metric)
                .expect("collection is valid");
            for index in 0_u16..100 {
                let value = f32::from(index) / 10.0;
                engine
                    .upsert(
                        "items",
                        format!("item:{index:03}"),
                        Embedding::Dense(
                            DenseVector::new(vec![value, 1.0 - value, value / 2.0])
                                .expect("finite vector"),
                        ),
                        Metadata::new(),
                    )
                    .expect("upsert succeeds");
            }
            let query =
                Embedding::Dense(DenseVector::new(vec![0.25, 0.75, 0.5]).expect("finite vector"));
            for k in [0, 1, 3, 10, 100, 200] {
                assert_eq!(
                    engine
                        .search("items", &query, k, None)
                        .expect("search succeeds"),
                    engine
                        .search_full_sort("items", &query, k, None)
                        .expect("reference search succeeds")
                );
            }
        }
    }
}

macro_rules! define_vector_invariant_codes {
    ($($(#[$attribute:meta])* $variant:ident = $discriminant:literal => $label:literal),+ $(,)?) => {
        /// Stable categories reported by the vector invariant checker.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum VectorInvariantCode {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl VectorInvariantCode {
            /// Number of vector invariant categories.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every vector invariant category in deterministic audit order.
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
            let mut seen = [false; VectorInvariantCode::COUNT];
            let mut index = 0;
            while index < VectorInvariantCode::COUNT {
                let discriminant = VectorInvariantCode::ALL[index] as usize;
                assert!(discriminant < VectorInvariantCode::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
            index = 0;
            while index < VectorInvariantCode::COUNT {
                assert!(seen[index]);
                index += 1;
            }
        };
    };
}

define_vector_invariant_codes! {
    /// A collection storage key or embedded name is invalid.
    CollectionIdentifier = 0 => "collection_identifier",
    /// Stored collection metadata is malformed or declares an invalid dimension.
    CollectionMetadata = 1 => "collection_metadata",
    /// An item storage key does not match its embedded stable key.
    ItemIdentifier = 2 => "item_identifier",
    /// An item record or its metadata is malformed.
    ItemMetadata = 3 => "item_metadata",
    /// An embedding does not have the collection's declared dimension.
    EmbeddingDimension = 4 => "embedding_dimension",
    /// An embedding contains a non-finite numeric value.
    NonFiniteEmbedding = 5 => "non_finite_embedding",
    /// A vector storage key is not owned by a declared collection.
    UnexpectedRecord = 6 => "unexpected_record",
    /// Stored vector resources exceed the supported database envelope.
    ResourceLimit = 7 => "resource_limit",
}

/// Structured context for one vector invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{engine} invariant {code:?} at `{identifier}`: {message}")]
pub struct VectorInvariantViolation {
    engine: &'static str,
    code: VectorInvariantCode,
    identifier: String,
    message: String,
}

impl VectorInvariantViolation {
    fn new(
        code: VectorInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine: "vector",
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
    pub const fn code(&self) -> VectorInvariantCode {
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

/// Deterministic results from a complete vector invariant audit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VectorInvariantReport {
    collections: usize,
    items: usize,
    violations: Vec<VectorInvariantViolation>,
}

impl VectorInvariantReport {
    /// Returns the number of checked collections.
    #[must_use]
    pub const fn collections(&self) -> usize {
        self.collections
    }

    /// Returns the number of checked items.
    #[must_use]
    pub const fn items(&self) -> usize {
        self.items
    }

    /// Returns violations in collection, item, and unexpected-record order.
    /// Storage keys are lexical within each group.
    #[must_use]
    pub fn violations(&self) -> &[VectorInvariantViolation] {
        &self.violations
    }

    /// Reports whether the audited vector state satisfies every checked invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }
}

/// A metric score whose variant states its ordering semantics.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RankedScore {
    /// Similarity where larger values rank first.
    Similarity(FiniteF64),
    /// Distance where smaller values rank first.
    Distance(FiniteF64),
}

impl RankedScore {
    /// Returns the raw exact metric value.
    #[must_use]
    pub const fn value(self) -> f64 {
        match self {
            Self::Similarity(value) | Self::Distance(value) => value.get(),
        }
    }

    /// Reports whether smaller values rank first.
    #[must_use]
    pub const fn is_distance(self) -> bool {
        matches!(self, Self::Distance(_))
    }
}

/// One ranked exact-search result.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    key: String,
    score: RankedScore,
    metadata: Metadata,
}

impl SearchResult {
    /// Returns the item key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the exact metric score and its direction.
    #[must_use]
    pub const fn score(&self) -> RankedScore {
        self.score
    }

    /// Returns item metadata.
    #[must_use]
    pub const fn metadata(&self) -> &Metadata {
        &self.metadata
    }
}

/// An exact metadata predicate applied before ranking.
#[derive(Debug, Clone, PartialEq)]
pub enum MetadataFilter {
    /// Always matches.
    True,
    /// Matches one exact scalar value.
    Equal {
        /// Metadata field name.
        field: String,
        /// Required value.
        value: ScalarValue,
    },
    /// Requires every nested filter to match.
    And(Vec<Self>),
    /// Requires at least one nested filter to match.
    Or(Vec<Self>),
}

impl MetadataFilter {
    fn matches(&self, metadata: &Metadata) -> bool {
        match self {
            Self::True => true,
            Self::Equal { field, value } => metadata.get(field) == Some(value),
            Self::And(filters) => filters.iter().all(|filter| filter.matches(metadata)),
            Self::Or(filters) => filters.iter().any(|filter| filter.matches(metadata)),
        }
    }
}

impl<S: KeyValueStore> VectorEngine<S> {
    /// Searches the exact top `k` with deterministic key-based tie-breaking.
    ///
    /// Metadata is filtered before scoring. Cosine and dot-product results use
    /// [`RankedScore::Similarity`] in descending order; Euclidean results use
    /// [`RankedScore::Distance`] in ascending order.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched or oversized query dimension,
    /// malformed stored data, invalid metric output, a missing collection, or
    /// a storage failure.
    pub fn search(
        &self,
        collection: &str,
        query: &Embedding,
        k: usize,
        filter: Option<&MetadataFilter>,
    ) -> Result<Vec<SearchResult>, VectorEngineError> {
        let info = self.collection(collection)?;
        ensure_dimension(info.dimension, query)?;
        if k == 0 {
            return Ok(Vec::new());
        }
        let mut heap = BinaryHeap::with_capacity(k.saturating_add(1));
        for (_, data) in self.store.scan_prefix(&item_prefix(collection))? {
            let item = decode_item_checked(&data)?;
            if filter.is_some_and(|predicate| !predicate.matches(&item.metadata)) {
                continue;
            }
            let candidate = score_candidate(info.metric, query, item)?;
            if heap.len() < k {
                heap.push(candidate);
            } else if heap
                .peek()
                .is_some_and(|worst| candidate.is_better_than(worst))
            {
                heap.pop();
                heap.push(candidate);
            }
        }
        let mut candidates = heap.into_vec();
        candidates.sort_by(Candidate::best_order);
        Ok(candidates.into_iter().map(Candidate::into_result).collect())
    }
}

#[derive(Debug)]
struct Candidate {
    item: VectorItem,
    score: f64,
    ascending: bool,
}

impl Candidate {
    fn is_better_than(&self, other: &Self) -> bool {
        match self.best_order(other) {
            Ordering::Less => true,
            Ordering::Equal | Ordering::Greater => false,
        }
    }

    fn best_order(&self, other: &Self) -> Ordering {
        let score_order = if self.ascending {
            self.score.total_cmp(&other.score)
        } else {
            other.score.total_cmp(&self.score)
        };
        score_order.then_with(|| self.item.key.cmp(&other.item.key))
    }

    fn into_result(self) -> SearchResult {
        let value = FiniteF64::new(self.score).expect("validated metric output is finite");
        SearchResult {
            key: self.item.key,
            score: if self.ascending {
                RankedScore::Distance(value)
            } else {
                RankedScore::Similarity(value)
            },
            metadata: self.item.metadata,
        }
    }
}

impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.item.key == other.item.key
            && self.score.to_bits() == other.score.to_bits()
            && self.ascending == other.ascending
    }
}

impl Eq for Candidate {}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        let worst_order = if self.ascending {
            self.score.total_cmp(&other.score)
        } else {
            other.score.total_cmp(&self.score)
        };
        worst_order.then_with(|| self.item.key.cmp(&other.item.key))
    }
}

fn score_candidate(
    metric: DistanceMetric,
    query: &Embedding,
    item: VectorItem,
) -> Result<Candidate, VectorEngineError> {
    let score = match metric {
        DistanceMetric::Cosine => cosine_similarity(query.as_ref(), item.embedding.as_ref())?,
        DistanceMetric::DotProduct => dot_product(query.as_ref(), item.embedding.as_ref())?,
        DistanceMetric::Euclidean => euclidean_distance(query.as_ref(), item.embedding.as_ref())?,
    };
    if !score.is_finite() {
        return Err(VectorEngineError::NonFiniteScore);
    }
    Ok(Candidate {
        item,
        score,
        ascending: metric.ascending(),
    })
}

impl<S: KeyValueStore> VectorEngine<S> {
    /// Deletes an embedding by stable key.
    ///
    /// # Errors
    ///
    /// Returns an error when the collection is missing, the key is invalid, or
    /// stored data is malformed.
    pub fn delete(
        &self,
        collection: &str,
        key: &str,
    ) -> Result<Option<VectorItem>, VectorEngineError> {
        self.collection(collection)?;
        validate_item_key(key)?;
        self.store
            .delete(&item_key(collection, key))?
            .map(|data| decode_item_checked(&data))
            .transpose()
    }

    /// Drops a collection and every embedding it contains.
    ///
    /// # Errors
    ///
    /// Returns an error when the collection is missing or storage fails.
    pub fn drop_collection(&self, name: &str) -> Result<(), VectorEngineError> {
        validate_collection_name(name)?;
        if self.store.get(&collection_key(name))?.is_none() {
            return Err(VectorEngineError::CollectionNotFound(name.to_owned()));
        }
        let mut mutations = self
            .store
            .scan_prefix(&item_prefix(name))?
            .into_iter()
            .map(|(key, _)| StoreMutation::Delete { key })
            .collect::<Vec<_>>();
        mutations.push(StoreMutation::Delete {
            key: collection_key(name),
        });
        self.store.apply_batch(&mutations)?;
        Ok(())
    }
}

fn collection_key(name: &str) -> String {
    format!("{COLLECTION_PREFIX}{name}")
}

fn validate_collection_name(name: &str) -> Result<(), VectorEngineError> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(())
    } else {
        Err(VectorEngineError::InvalidCollectionName(name.to_owned()))
    }
}

fn validate_embedding_dimension(dimension: usize) -> Result<(), VectorEngineError> {
    if dimension > MAX_VECTOR_DIMENSION {
        Err(VectorEngineError::DimensionTooLarge {
            maximum: MAX_VECTOR_DIMENSION,
            actual: dimension,
        })
    } else {
        Ok(())
    }
}

fn ensure_capacity(
    current: usize,
    maximum: usize,
    resource: VectorResource,
) -> Result<(), VectorEngineError> {
    if current >= maximum {
        Err(VectorEngineError::ResourceLimitExceeded { resource, maximum })
    } else {
        Ok(())
    }
}

fn encode_collection(info: &CollectionInfo) -> Result<TensorData, VectorEngineError> {
    encode_json_field("collection", info)
}

fn decode_collection(data: &TensorData) -> Result<CollectionInfo, VectorEngineError> {
    decode_json_field(data, "collection")
}

fn decode_collection_checked(data: &TensorData) -> Result<CollectionInfo, VectorEngineError> {
    let info = decode_collection(data)?;
    validate_collection_name(&info.name)?;
    if info.dimension == 0 {
        return Err(VectorEngineError::ZeroDimension);
    }
    validate_embedding_dimension(info.dimension)?;
    Ok(info)
}

fn encode_json_field<T: Serialize>(name: &str, value: &T) -> Result<TensorData, VectorEngineError> {
    let mut data = TensorData::new();
    data.insert(
        name.to_owned(),
        TensorValue::Scalar(ScalarValue::Bytes(
            serde_json::to_vec(value).map_err(|error| codec_error(&error))?,
        )),
    )?;
    Ok(data)
}

fn decode_json_field<T: for<'de> Deserialize<'de>>(
    data: &TensorData,
    name: &str,
) -> Result<T, VectorEngineError> {
    let Some(TensorValue::Scalar(ScalarValue::Bytes(bytes))) = data.get(name) else {
        return Err(VectorEngineError::CorruptData(format!(
            "record field `{name}` is missing"
        )));
    };
    serde_json::from_slice(bytes).map_err(|error| codec_error(&error))
}

fn codec_error(error: &serde_json::Error) -> VectorEngineError {
    VectorEngineError::Codec(error.to_string())
}

/// Errors raised by exact vector operations.
#[derive(Debug, Error)]
pub enum VectorEngineError {
    /// A metric unexpectedly produced NaN or infinity.
    #[error("exact metric produced a non-finite score")]
    NonFiniteScore,
    /// A complete vector audit found inconsistent stored state.
    #[error(transparent)]
    InvariantViolation(#[from] VectorInvariantViolation),
    /// Vector validation or metric evaluation failed.
    #[error(transparent)]
    Vector(#[from] VectorError),
    /// Collection names use only ASCII letters, digits, and underscores.
    #[error("invalid collection name `{0}`")]
    InvalidCollectionName(String),
    /// Collection dimensions must be positive.
    #[error("collection dimension must be greater than zero")]
    ZeroDimension,
    /// Stable item keys must be non-empty.
    #[error("item key must not be empty")]
    EmptyItemKey,
    /// Metadata field names must be non-empty.
    #[error("metadata field name must not be empty")]
    EmptyMetadataField,
    /// An embedding has the wrong dimension.
    #[error("embedding dimension is {actual}, expected {expected}")]
    DimensionMismatch {
        /// Required dimension.
        expected: usize,
        /// Supplied dimension.
        actual: usize,
    },
    /// An embedding or collection dimension exceeds the supported maximum.
    #[error("vector dimension {actual} exceeds maximum {maximum}")]
    DimensionTooLarge {
        /// Supported maximum dimension.
        maximum: usize,
        /// Supplied dimension.
        actual: usize,
    },
    /// A database-level vector resource has reached its supported maximum.
    #[error("{resource} limit of {maximum} has been reached")]
    ResourceLimitExceeded {
        /// Exhausted resource.
        resource: VectorResource,
        /// Supported maximum count.
        maximum: usize,
    },
    /// The requested collection already exists.
    #[error("collection `{0}` already exists")]
    CollectionExists(String),
    /// The requested collection does not exist.
    #[error("collection `{0}` does not exist")]
    CollectionNotFound(String),
    /// Stored vector state violates an invariant.
    #[error("corrupt vector data: {0}")]
    CorruptData(String),
    /// Encoding or decoding failed.
    #[error("vector codec failed: {0}")]
    Codec(String),
    /// Tensor field validation failed.
    #[error(transparent)]
    Tensor(#[from] moirai_core_types::TensorDataError),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Database-level vector resources with fixed capacity limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VectorResource {
    /// Vector collections.
    Collections,
    /// Stored embeddings across vector and unified records.
    Embeddings,
}

impl std::fmt::Display for VectorResource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Collections => "vector collection",
            Self::Embeddings => "stored embedding",
        })
    }
}

#[cfg(test)]
mod collection_tests {
    #[test]
    fn collection_and_dimension_limits_reject_without_side_effects() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        for index in 0..MAX_VECTOR_COLLECTIONS {
            engine
                .create_collection(
                    &format!("c{index}"),
                    if index == 0 { MAX_VECTOR_DIMENSION } else { 1 },
                    DistanceMetric::Cosine,
                )
                .expect("collection within limit");
        }
        assert!(matches!(
            engine.create_collection("overflow", 1, DistanceMetric::Cosine),
            Err(VectorEngineError::ResourceLimitExceeded {
                resource: VectorResource::Collections,
                maximum: MAX_VECTOR_COLLECTIONS,
            })
        ));
        assert!(engine.collection("overflow").is_err());
        assert_eq!(
            engine.list_collections().expect("list collections").len(),
            MAX_VECTOR_COLLECTIONS
        );

        let boundary = Embedding::Dense(
            DenseVector::new(vec![0.0; MAX_VECTOR_DIMENSION]).expect("boundary vector"),
        );
        engine
            .upsert("c0", "boundary", boundary, Metadata::new())
            .expect("boundary dimension");
        let oversized = Embedding::Dense(
            DenseVector::new(vec![0.0; MAX_VECTOR_DIMENSION + 1]).expect("oversized vector"),
        );
        assert!(matches!(
            engine.upsert("c0", "oversized", oversized, Metadata::new()),
            Err(VectorEngineError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual,
            }) if actual == MAX_VECTOR_DIMENSION + 1
        ));
        assert_eq!(engine.get("c0", "oversized").expect("read item"), None);
    }
    use moirai_tensor_store::MemoryStore;

    use super::*;

    #[test]
    fn deserialized_collection_cannot_bypass_dimension_limit() {
        let store = MemoryStore::new();
        let info = CollectionInfo {
            name: "oversized".to_owned(),
            dimension: MAX_VECTOR_DIMENSION + 1,
            metric: DistanceMetric::Cosine,
        };
        store
            .put(
                collection_key("oversized"),
                encode_collection(&info).expect("encode metadata"),
            )
            .expect("inject metadata");
        let engine = VectorEngine::new(store);
        assert!(matches!(
            engine.collection("oversized"),
            Err(VectorEngineError::DimensionTooLarge {
                maximum: MAX_VECTOR_DIMENSION,
                actual,
            }) if actual == MAX_VECTOR_DIMENSION + 1
        ));
    }

    #[test]
    fn collection_rejection_preserves_records_and_reopen_order() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        for name in ["z", "a", "middle_2"] {
            let info = engine
                .create_collection(name, 2, DistanceMetric::DotProduct)
                .expect("create collection");
            assert_eq!(info.name(), name);
            assert_eq!(info.dimension(), 2);
            assert_eq!(info.metric(), DistanceMetric::DotProduct);
        }
        let before = store.scan_prefix("").expect("snapshot");
        for name in ["", "bad-name", "has:colon", "é"] {
            assert!(matches!(
                engine.create_collection(name, 2, DistanceMetric::Cosine),
                Err(VectorEngineError::InvalidCollectionName(_))
            ));
        }
        assert!(matches!(
            engine.create_collection("zero", 0, DistanceMetric::Cosine),
            Err(VectorEngineError::ZeroDimension)
        ));
        assert!(matches!(
            engine.create_collection("large", MAX_VECTOR_DIMENSION + 1, DistanceMetric::Cosine),
            Err(VectorEngineError::DimensionTooLarge { .. })
        ));
        assert!(matches!(
            engine.create_collection("a", 1, DistanceMetric::Cosine),
            Err(VectorEngineError::CollectionExists(_))
        ));
        assert_eq!(store.scan_prefix("").expect("snapshot"), before);
        let reopened = VectorEngine::new(store);
        assert_eq!(
            reopened
                .list_collections()
                .expect("list")
                .iter()
                .map(CollectionInfo::name)
                .collect::<Vec<_>>(),
            ["a", "middle_2", "z"]
        );
    }

    #[test]
    fn collection_capacity_accepts_the_boundary_and_rejects_growth() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        for index in 0..MAX_VECTOR_COLLECTIONS {
            engine
                .create_collection(
                    &format!("c{index}"),
                    MAX_VECTOR_DIMENSION,
                    DistanceMetric::Euclidean,
                )
                .expect("within capacity");
        }
        let before = store.scan_prefix("").expect("snapshot");
        assert!(matches!(
            engine.create_collection("overflow", 1, DistanceMetric::Cosine),
            Err(VectorEngineError::ResourceLimitExceeded {
                resource: VectorResource::Collections,
                maximum: MAX_VECTOR_COLLECTIONS,
            })
        ));
        assert_eq!(store.scan_prefix("").expect("snapshot"), before);
    }
}

#[cfg(test)]
mod item_tests {
    use moirai_tensor_store::MemoryStore;

    use super::*;

    fn dense(values: &[f32]) -> Embedding {
        Embedding::Dense(DenseVector::new(values.to_vec()).expect("finite vector"))
    }

    #[test]
    fn replacement_and_reopen_preserve_metadata_and_lexical_keys() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        engine
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        let metadata =
            Metadata::from([("label".to_owned(), ScalarValue::String("first".to_owned()))]);
        for key in ["é", "a:z", "a", "a/", "z"] {
            assert_eq!(
                engine
                    .upsert("items", key, dense(&[1.0, 0.0]), metadata.clone())
                    .expect("insert"),
                None
            );
        }
        let previous = engine
            .upsert("items", "a", dense(&[0.0, 1.0]), Metadata::new())
            .expect("replace")
            .expect("previous");
        assert_eq!(previous.key(), "a");
        assert_eq!(previous.embedding(), &dense(&[1.0, 0.0]));
        assert_eq!(previous.metadata(), &metadata);
        assert!(
            store
                .get("vector:items:item:613a7a")
                .expect("encoded key")
                .is_some()
        );
        let reopened = VectorEngine::new(store);
        assert_eq!(
            reopened
                .items("items")
                .expect("items")
                .iter()
                .map(VectorItem::key)
                .collect::<Vec<_>>(),
            ["a", "a/", "a:z", "z", "é"]
        );
        let current = reopened.get("items", "a").expect("get").expect("present");
        assert_eq!(current.embedding(), &dense(&[0.0, 1.0]));
        assert!(current.metadata().is_empty());
        assert_eq!(reopened.get("items", "missing").expect("absent"), None);
    }

    #[test]
    fn invalid_insertions_leave_the_complete_store_unchanged() {
        let store = MemoryStore::new();
        let engine = VectorEngine::new(store.clone());
        engine
            .create_collection("items", 2, DistanceMetric::Euclidean)
            .expect("collection");
        engine
            .upsert("items", "kept", dense(&[1.0, 2.0]), Metadata::new())
            .expect("insert");
        let before = store.scan_prefix("").expect("snapshot");
        assert!(matches!(
            engine.upsert("items", "", dense(&[1.0, 2.0]), Metadata::new()),
            Err(VectorEngineError::EmptyItemKey)
        ));
        assert!(matches!(
            engine.upsert("items", "kept", dense(&[1.0]), Metadata::new()),
            Err(VectorEngineError::DimensionMismatch {
                expected: 2,
                actual: 1
            })
        ));
        assert!(matches!(
            engine.upsert(
                "items",
                "kept",
                dense(&[1.0, 2.0]),
                Metadata::from([(String::new(), ScalarValue::String("invalid".to_owned()))])
            ),
            Err(VectorEngineError::EmptyMetadataField)
        ));
        assert!(matches!(
            engine.upsert("absent", "key", dense(&[1.0, 2.0]), Metadata::new()),
            Err(VectorEngineError::CollectionNotFound(_))
        ));
        assert_eq!(store.scan_prefix("").expect("snapshot"), before);
    }
}

#[cfg(test)]
mod representation_tests {
    use super::*;

    #[test]
    fn automatic_storage_uses_the_exact_one_fifth_boundary() {
        let embedding =
            Embedding::from_dense_auto(vec![0.0, -0.0, 3.0, 0.0, 0.0]).expect("finite vector");
        assert_eq!(embedding.dimension(), 5);
        assert_eq!(
            embedding,
            Embedding::Sparse(SparseVector::new(5, vec![2], vec![3.0]).expect("sparse oracle"))
        );
        assert!(matches!(
            Embedding::from_dense_auto(vec![3.0, 0.0, 0.0, 0.0]).expect("finite vector"),
            Embedding::Dense(_)
        ));
        assert!(matches!(
            Embedding::from_dense_auto(vec![3.0, 1.0, 0.0, 0.0, 0.0]).expect("finite vector"),
            Embedding::Dense(_)
        ));
    }

    #[test]
    fn all_zero_vectors_retain_dimension_with_no_sparse_entries() {
        let embedding = Embedding::from_dense_auto(vec![0.0; 7]).expect("zero vector");
        assert_eq!(embedding.dimension(), 7);
        assert_eq!(
            embedding,
            Embedding::Sparse(SparseVector::new(7, vec![], vec![]).expect("empty sparse entries"))
        );
    }

    #[test]
    fn conversion_rejects_empty_and_nonfinite_input() {
        assert!(Embedding::from_dense_auto(vec![]).is_err());
        for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(Embedding::from_dense_auto(vec![0.0, invalid]).is_err());
        }
    }

    #[test]
    fn representations_round_trip_and_reject_invalid_wire_values() {
        for values in [vec![2.0, 1.0], vec![0.0, 0.0, 0.0, 2.0, 0.0]] {
            let embedding = Embedding::from_dense_auto(values).expect("finite vector");
            let encoded = serde_json::to_string(&embedding).expect("encode embedding");
            assert_eq!(
                serde_json::from_str::<Embedding>(&encoded).expect("decode embedding"),
                embedding
            );
        }
        assert!(serde_json::from_str::<Embedding>(r#"{"dense":[]}"#).is_err());
    }
}
