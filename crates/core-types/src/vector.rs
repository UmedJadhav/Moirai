use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thiserror::Error;

/// A non-empty dense vector containing only finite values.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DenseVector(Vec<f32>);

impl DenseVector {
    /// Validates and creates a dense vector.
    ///
    /// # Errors
    ///
    /// Returns an error when `values` is empty or contains a non-finite value.
    pub fn new(values: Vec<f32>) -> Result<Self, VectorError> {
        if values.is_empty() {
            return Err(VectorError::EmptyDenseVector);
        }
        if values.iter().any(|value| !value.is_finite()) {
            return Err(VectorError::NonFiniteValue);
        }
        Ok(Self(values))
    }

    /// Returns the vector dimension.
    #[must_use]
    pub fn dimension(&self) -> usize {
        self.0.len()
    }

    /// Returns the number of stored values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether no values are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrows the dense values.
    #[must_use]
    pub fn as_slice(&self) -> &[f32] {
        &self.0
    }
}

impl TryFrom<Vec<f32>> for DenseVector {
    type Error = VectorError;

    fn try_from(values: Vec<f32>) -> Result<Self, Self::Error> {
        Self::new(values)
    }
}

impl From<DenseVector> for Vec<f32> {
    fn from(vector: DenseVector) -> Self {
        vector.0
    }
}

impl<'de> Deserialize<'de> for DenseVector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = Vec::<f32>::deserialize(deserializer)?;
        Self::new(values).map_err(D::Error::custom)
    }
}

/// A sparse vector with sorted, unique indices.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SparseVector {
    dimension: usize,
    indices: Vec<u32>,
    values: Vec<f32>,
}

impl SparseVector {
    /// Validates and creates a sparse vector.
    ///
    /// Empty values are allowed and represent the zero vector.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero dimension, mismatched lengths, non-finite
    /// values, unsorted or duplicate indices, or indices outside the dimension.
    pub fn new(dimension: usize, indices: Vec<u32>, values: Vec<f32>) -> Result<Self, VectorError> {
        if dimension == 0 {
            return Err(VectorError::ZeroDimension);
        }
        if indices.len() != values.len() {
            return Err(VectorError::SparseLengthMismatch {
                indices: indices.len(),
                values: values.len(),
            });
        }
        if values.iter().any(|value| !value.is_finite()) {
            return Err(VectorError::NonFiniteValue);
        }
        for window in indices.windows(2) {
            if window[0] >= window[1] {
                return Err(VectorError::SparseIndicesNotStrictlyIncreasing);
            }
        }
        let dimension_u64 = u64::try_from(dimension).unwrap_or(u64::MAX);
        if indices
            .last()
            .is_some_and(|index| u64::from(*index) >= dimension_u64)
        {
            return Err(VectorError::SparseIndexOutOfBounds { dimension });
        }
        Ok(Self {
            dimension,
            indices,
            values,
        })
    }

    /// Returns the logical vector dimension.
    #[must_use]
    pub const fn dimension(&self) -> usize {
        self.dimension
    }

    /// Returns the number of explicitly stored values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Reports whether the vector stores no non-default positions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Borrows the sorted indices.
    #[must_use]
    pub fn indices(&self) -> &[u32] {
        &self.indices
    }

    /// Borrows the values corresponding to [`Self::indices`].
    #[must_use]
    pub fn values(&self) -> &[f32] {
        &self.values
    }
}

#[derive(Deserialize)]
struct RawSparseVector {
    dimension: usize,
    indices: Vec<u32>,
    values: Vec<f32>,
}

impl<'de> Deserialize<'de> for SparseVector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawSparseVector::deserialize(deserializer)?;
        Self::new(raw.dimension, raw.indices, raw.values).map_err(D::Error::custom)
    }
}

/// A borrowed dense or sparse vector used by exact metrics.
#[derive(Debug, Clone, Copy)]
pub enum VectorRef<'a> {
    /// A dense vector.
    Dense(&'a DenseVector),
    /// A sparse vector.
    Sparse(&'a SparseVector),
}

impl VectorRef<'_> {
    fn dimension(self) -> usize {
        match self {
            Self::Dense(vector) => vector.dimension(),
            Self::Sparse(vector) => vector.dimension(),
        }
    }

    fn squared_norm(self) -> f64 {
        match self {
            Self::Dense(vector) => vector
                .as_slice()
                .iter()
                .map(|value| f64::from(*value).powi(2))
                .sum(),
            Self::Sparse(vector) => vector
                .values()
                .iter()
                .map(|value| f64::from(*value).powi(2))
                .sum(),
        }
    }
}

impl<'a> From<&'a DenseVector> for VectorRef<'a> {
    fn from(value: &'a DenseVector) -> Self {
        Self::Dense(value)
    }
}

impl<'a> From<&'a SparseVector> for VectorRef<'a> {
    fn from(value: &'a SparseVector) -> Self {
        Self::Sparse(value)
    }
}

/// Computes an exact dot product using `f64` accumulation.
///
/// # Errors
///
/// Returns [`VectorError::DimensionMismatch`] when dimensions differ.
pub fn dot_product(lhs: VectorRef<'_>, rhs: VectorRef<'_>) -> Result<f64, VectorError> {
    ensure_matching_dimensions(lhs, rhs)?;
    let product = match (lhs, rhs) {
        (VectorRef::Dense(lhs), VectorRef::Dense(rhs)) => lhs
            .as_slice()
            .iter()
            .zip(rhs.as_slice())
            .map(|(left, right)| f64::from(*left) * f64::from(*right))
            .sum(),
        (VectorRef::Sparse(lhs), VectorRef::Sparse(rhs)) => sparse_dot(lhs, rhs),
        (VectorRef::Dense(dense), VectorRef::Sparse(sparse))
        | (VectorRef::Sparse(sparse), VectorRef::Dense(dense)) => sparse
            .indices()
            .iter()
            .zip(sparse.values())
            .map(|(index, value)| {
                let dense_value = usize::try_from(*index)
                    .ok()
                    .and_then(|index| dense.as_slice().get(index))
                    .copied()
                    .unwrap_or_default();
                f64::from(dense_value) * f64::from(*value)
            })
            .sum(),
    };
    Ok(product)
}

/// Computes exact Euclidean distance using `f64` accumulation.
///
/// # Errors
///
/// Returns [`VectorError::DimensionMismatch`] when dimensions differ.
pub fn euclidean_distance(lhs: VectorRef<'_>, rhs: VectorRef<'_>) -> Result<f64, VectorError> {
    ensure_matching_dimensions(lhs, rhs)?;
    let squared = lhs.squared_norm() + rhs.squared_norm() - 2.0 * dot_product(lhs, rhs)?;
    Ok(squared.max(0.0).sqrt())
}

/// Computes exact cosine similarity using `f64` accumulation.
///
/// # Errors
///
/// Returns an error when dimensions differ or either vector has zero norm.
pub fn cosine_similarity(lhs: VectorRef<'_>, rhs: VectorRef<'_>) -> Result<f64, VectorError> {
    ensure_matching_dimensions(lhs, rhs)?;
    let lhs_norm = lhs.squared_norm();
    let rhs_norm = rhs.squared_norm();
    if lhs_norm == 0.0 || rhs_norm == 0.0 {
        return Err(VectorError::ZeroNorm);
    }
    Ok(dot_product(lhs, rhs)? / (lhs_norm * rhs_norm).sqrt())
}

fn ensure_matching_dimensions(lhs: VectorRef<'_>, rhs: VectorRef<'_>) -> Result<(), VectorError> {
    if lhs.dimension() == rhs.dimension() {
        Ok(())
    } else {
        Err(VectorError::DimensionMismatch {
            left: lhs.dimension(),
            right: rhs.dimension(),
        })
    }
}

fn sparse_dot(lhs: &SparseVector, rhs: &SparseVector) -> f64 {
    let (mut left, mut right, mut product) = (0, 0, 0.0);
    while left < lhs.len() && right < rhs.len() {
        match lhs.indices()[left].cmp(&rhs.indices()[right]) {
            std::cmp::Ordering::Less => left += 1,
            std::cmp::Ordering::Greater => right += 1,
            std::cmp::Ordering::Equal => {
                product += f64::from(lhs.values()[left]) * f64::from(rhs.values()[right]);
                left += 1;
                right += 1;
            }
        }
    }
    product
}

/// Errors raised while constructing vectors or computing metrics.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VectorError {
    /// Dense vectors must contain at least one element.
    #[error("dense vector must not be empty")]
    EmptyDenseVector,
    /// Sparse vectors require a positive logical dimension.
    #[error("vector dimension must be greater than zero")]
    ZeroDimension,
    /// Vector elements must be finite.
    #[error("vector values must be finite")]
    NonFiniteValue,
    /// Sparse indices and values must have equal lengths.
    #[error("sparse vector has {indices} indices but {values} values")]
    SparseLengthMismatch {
        /// Number of indices.
        indices: usize,
        /// Number of values.
        values: usize,
    },
    /// Sparse indices must be sorted and unique.
    #[error("sparse indices must be strictly increasing")]
    SparseIndicesNotStrictlyIncreasing,
    /// A sparse index lies outside the logical vector dimension.
    #[error("sparse index must be less than dimension {dimension}")]
    SparseIndexOutOfBounds {
        /// Logical vector dimension.
        dimension: usize,
    },
    /// Metric inputs have different dimensions.
    #[error("vector dimensions differ: {left} and {right}")]
    DimensionMismatch {
        /// Left vector dimension.
        left: usize,
        /// Right vector dimension.
        right: usize,
    },
    /// Cosine similarity is undefined for a zero vector.
    #[error("cosine similarity is undefined for a zero-norm vector")]
    ZeroNorm,
}
