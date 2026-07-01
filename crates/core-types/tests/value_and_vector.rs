#![allow(missing_docs)]

use moirai_core_types::{
    DenseVector, FiniteF64, MAX_TENSOR_FIELDS, ScalarValue, SparseVector, TensorData,
    TensorDataError, TensorValue, VectorError, cosine_similarity, dot_product, euclidean_distance,
};
use proptest::{prelude::*, test_runner::RngSeed};

fn dense(values: Vec<f32>) -> DenseVector {
    DenseVector::new(values).expect("test vectors are valid")
}

#[test]
fn every_value_variant_round_trips_through_json() {
    let mut data = TensorData::new();
    let values = [
        ("null", TensorValue::Scalar(ScalarValue::Null)),
        ("bool", TensorValue::Scalar(ScalarValue::Bool(true))),
        ("int", TensorValue::Scalar(ScalarValue::Int(-7))),
        (
            "float",
            TensorValue::Scalar(ScalarValue::Float(
                FiniteF64::new(2.5).expect("finite literal"),
            )),
        ),
        (
            "string",
            TensorValue::Scalar(ScalarValue::String("hello".to_owned())),
        ),
        (
            "bytes",
            TensorValue::Scalar(ScalarValue::Bytes(vec![0, 1, 255])),
        ),
        (
            "dense",
            TensorValue::DenseVector(dense(vec![1.0, 2.0, 3.0])),
        ),
        (
            "sparse",
            TensorValue::SparseVector(
                SparseVector::new(3, vec![0, 2], vec![1.0, 3.0]).expect("valid sparse vector"),
            ),
        ),
        ("pointer", TensorValue::Pointer("user:bob".to_owned())),
        (
            "pointers",
            TensorValue::Pointers(vec!["user:bob".to_owned(), "user:carol".to_owned()]),
        ),
    ];
    for (name, value) in values {
        data.insert(name, value).expect("field name is valid");
    }

    let encoded = serde_json::to_string(&data).expect("serialize record");
    let decoded: TensorData = serde_json::from_str(&encoded).expect("deserialize record");

    assert_eq!(decoded, data);
    assert_eq!(
        serde_json::to_string(&decoded).expect("serialize again"),
        encoded
    );
}

#[test]
fn field_count_limit_allows_replacement_but_rejects_growth() {
    let mut data = TensorData::new();
    for index in 0..MAX_TENSOR_FIELDS {
        data.insert(
            format!("field-{index}"),
            TensorValue::Scalar(ScalarValue::Null),
        )
        .expect("field is within the supported count");
    }

    assert!(
        data.insert("field-0", TensorValue::Scalar(ScalarValue::Bool(true)))
            .expect("replacing a field does not grow the record")
            .is_some()
    );
    assert_eq!(
        data.insert("one-too-many", TensorValue::Scalar(ScalarValue::Null)),
        Err(TensorDataError::TooManyFields {
            maximum: MAX_TENSOR_FIELDS,
        })
    );
}

#[test]
fn constructors_reject_invalid_floating_point_and_sparse_layouts() {
    assert!(FiniteF64::new(f64::NAN).is_err());
    assert_eq!(
        FiniteF64::new(-0.0).expect("finite zero").get().to_bits(),
        0.0_f64.to_bits()
    );
    assert_eq!(
        DenseVector::new(vec![f32::INFINITY]),
        Err(VectorError::NonFiniteValue)
    );
    assert_eq!(
        SparseVector::new(4, vec![2, 1], vec![1.0, 2.0]),
        Err(VectorError::SparseIndicesNotStrictlyIncreasing)
    );
    assert_eq!(
        SparseVector::new(2, vec![2], vec![1.0]),
        Err(VectorError::SparseIndexOutOfBounds { dimension: 2 })
    );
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
