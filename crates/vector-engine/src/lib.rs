//! Deterministic exact search for dense and sparse embeddings.

use moirai_core_types::{DenseVector, SparseVector, VectorError};
use serde::{Deserialize, Serialize};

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
