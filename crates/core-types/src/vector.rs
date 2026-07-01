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

/// Errors raised while constructing vectors or computing metrics.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VectorError {
    /// Dense vectors must contain at least one element.
    #[error("dense vector must not be empty")]
    EmptyDenseVector,
    /// Vector elements must be finite.
    #[error("vector values must be finite")]
    NonFiniteValue,
}
