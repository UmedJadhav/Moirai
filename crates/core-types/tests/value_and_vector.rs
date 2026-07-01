#![allow(missing_docs)]

use moirai_core_types::{DenseVector, VectorError};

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
