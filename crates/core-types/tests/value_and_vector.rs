#![allow(missing_docs)]

use moirai_core_types::{
    DenseVector, SparseVector, VectorError, cosine_similarity, dot_product, euclidean_distance,
};
use proptest::{prelude::*, test_runner::RngSeed};

fn dense(values: Vec<f32>) -> DenseVector {
    DenseVector::new(values).expect("test vectors are valid")
}

#[test]
fn dense_sparse_and_mixed_metrics_agree() {
    let left_dense = dense(vec![1.0, 0.0, -2.0, 0.0]);
    let right_dense = dense(vec![3.0, 0.0, 4.0, 0.0]);
    let left_sparse = SparseVector::new(4, vec![0, 2], vec![1.0, -2.0]).expect("valid vector");
    let right_sparse = SparseVector::new(4, vec![0, 2], vec![3.0, 4.0]).expect("valid vector");

    let dense_dot =
        dot_product((&left_dense).into(), (&right_dense).into()).expect("same dimensions");
    let sparse_dot =
        dot_product((&left_sparse).into(), (&right_sparse).into()).expect("same dimensions");
    let mixed_dot =
        dot_product((&left_dense).into(), (&right_sparse).into()).expect("same dimensions");
    assert!((dense_dot + 5.0).abs() < 1e-12);
    assert!((dense_dot - sparse_dot).abs() < 1e-12);
    assert!((dense_dot - mixed_dot).abs() < 1e-12);

    let dense_l2 =
        euclidean_distance((&left_dense).into(), (&right_dense).into()).expect("same dimensions");
    let sparse_l2 =
        euclidean_distance((&left_sparse).into(), (&right_sparse).into()).expect("same dimensions");
    assert!((dense_l2 - sparse_l2).abs() < 1e-12);

    let dense_cosine =
        cosine_similarity((&left_dense).into(), (&right_dense).into()).expect("non-zero vectors");
    let sparse_cosine =
        cosine_similarity((&left_sparse).into(), (&right_sparse).into()).expect("non-zero vectors");
    assert!((dense_cosine - sparse_cosine).abs() < 1e-12);
}

#[test]
fn cosine_rejects_zero_norm_and_metrics_reject_dimension_mismatch() {
    let zero = SparseVector::new(3, Vec::new(), Vec::new()).expect("zero sparse vector is valid");
    let non_zero = dense(vec![1.0, 2.0, 3.0]);
    assert_eq!(
        cosine_similarity((&zero).into(), (&non_zero).into()),
        Err(VectorError::ZeroNorm)
    );

    let short = dense(vec![1.0]);
    assert_eq!(
        dot_product((&short).into(), (&non_zero).into()),
        Err(VectorError::DimensionMismatch { left: 1, right: 3 })
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x4d4f_4952_4149),
        .. ProptestConfig::default()
    })]

    #[test]
    fn dot_product_is_commutative(
        left in prop::collection::vec(-1000.0f32..1000.0, 1..128),
        right_seed in prop::collection::vec(-1000.0f32..1000.0, 1..128),
    ) {
        let right = (0..left.len())
            .map(|index| right_seed[index % right_seed.len()])
            .collect::<Vec<_>>();
        let left = dense(left);
        let right = dense(right);
        let forward = dot_product((&left).into(), (&right).into()).expect("equal dimensions");
        let reverse = dot_product((&right).into(), (&left).into()).expect("equal dimensions");
        prop_assert!((forward - reverse).abs() < 1e-9);
    }

    #[test]
    fn non_zero_vector_has_unit_self_cosine(
        values in prop::collection::vec(-1000.0f32..1000.0, 1..128)
            .prop_filter("vector must be non-zero", |values| values.iter().any(|value| *value != 0.0)),
    ) {
        let vector = dense(values);
        let similarity = cosine_similarity((&vector).into(), (&vector).into())
            .expect("vector is non-zero");
        prop_assert!((similarity - 1.0).abs() < 1e-12);
    }
}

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
