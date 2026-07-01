#![allow(missing_docs)]

use moirai_core_types::{DenseVector, SparseVector, VectorError};

#[test]
fn sparse_layout_is_canonical_and_zero_vectors_keep_their_dimension() {
    let zero = SparseVector::new(4, vec![], vec![]).expect("zero sparse vector");
    assert_eq!(zero.dimension(), 4);
    assert!(zero.is_empty());
    let vector = SparseVector::new(4, vec![0, 3], vec![1.0, -2.0]).expect("valid layout");
    assert_eq!(vector.len(), 2);
    assert_eq!(vector.indices(), &[0, 3]);
    assert_eq!(vector.values(), &[1.0, -2.0]);
    let json = serde_json::to_string(&vector).expect("serialize vector");
    assert_eq!(serde_json::from_str::<SparseVector>(&json).unwrap(), vector);
    assert_eq!(
        SparseVector::new(0, vec![], vec![]),
        Err(VectorError::ZeroDimension)
    );
    assert_eq!(
        SparseVector::new(4, vec![0], vec![]),
        Err(VectorError::SparseLengthMismatch {
            indices: 1,
            values: 0
        })
    );
    assert_eq!(
        SparseVector::new(4, vec![0], vec![f32::NAN]),
        Err(VectorError::NonFiniteValue)
    );
    for indices in [vec![2, 1], vec![1, 1]] {
        assert_eq!(
            SparseVector::new(4, indices, vec![1.0, 2.0]),
            Err(VectorError::SparseIndicesNotStrictlyIncreasing)
        );
    }
    assert_eq!(
        SparseVector::new(4, vec![4], vec![1.0]),
        Err(VectorError::SparseIndexOutOfBounds { dimension: 4 })
    );
    assert!(
        serde_json::from_str::<SparseVector>(
            r#"{"dimension":4,"indices":[2,1],"values":[1.0,2.0]}"#
        )
        .is_err()
    );
}

#[test]
fn dense_construction_preserves_values_and_rejects_invalid_input() {
    let vector = DenseVector::try_from(vec![1.0, -2.0, 0.0]).expect("finite vector");
    assert_eq!(vector.dimension(), 3);
    assert_eq!(vector.len(), 3);
    assert!(!vector.is_empty());
    assert_eq!(vector.as_slice(), &[1.0, -2.0, 0.0]);
    assert_eq!(Vec::<f32>::from(vector), vec![1.0, -2.0, 0.0]);
    assert_eq!(DenseVector::new(vec![]), Err(VectorError::EmptyDenseVector));
    for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert_eq!(
            DenseVector::new(vec![value]),
            Err(VectorError::NonFiniteValue)
        );
    }
}

#[test]
fn dense_deserialization_uses_the_same_validation_boundary() {
    let vector = DenseVector::new(vec![1.0, -2.0]).expect("finite vector");
    let encoded = serde_json::to_string(&vector).expect("serialize vector");
    assert_eq!(encoded, "[1.0,-2.0]");
    assert_eq!(
        serde_json::from_str::<DenseVector>(&encoded).unwrap(),
        vector
    );
    for input in ["[]", "[null]", "[1e1000]"] {
        assert!(serde_json::from_str::<DenseVector>(input).is_err());
    }
}
