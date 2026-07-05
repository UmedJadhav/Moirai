//! Deterministic exact search for dense and sparse embeddings.

use moirai_core_types::{
    DenseVector, ScalarValue, SparseVector, TensorData, TensorValue, VectorError,
};
use moirai_tensor_store::{KeyValueStore, StoreError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

const COLLECTION_PREFIX: &str = "_meta:vector:";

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
    /// Collection names use only ASCII letters, digits, and underscores.
    #[error("invalid collection name `{0}`")]
    InvalidCollectionName(String),
    /// Collection dimensions must be positive.
    #[error("collection dimension must be greater than zero")]
    ZeroDimension,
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
}

impl std::fmt::Display for VectorResource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Collections => "vector collection",
        })
    }
}

#[cfg(test)]
mod collection_tests {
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
