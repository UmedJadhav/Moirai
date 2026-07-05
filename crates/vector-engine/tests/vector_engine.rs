#![allow(missing_docs)]

use moirai_core_types::{DenseVector, ScalarValue, SparseVector};
use moirai_tensor_store::MemoryStore;
use moirai_vector_engine::{
    DistanceMetric, Embedding, Metadata, MetadataFilter, RankedScore, VectorEngine,
    VectorEngineError,
};

fn dense(values: &[f32]) -> Embedding {
    Embedding::Dense(DenseVector::new(values.to_vec()).expect("finite non-empty vector"))
}

#[test]
fn collection_crud_and_replacement_preserve_stable_keys() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 2, DistanceMetric::Cosine)
        .expect("create collection");
    assert_eq!(
        engine.list_collections().expect("list collections").len(),
        1
    );
    assert!(
        engine
            .upsert("items", "alpha", dense(&[1.0, 0.0]), Metadata::new())
            .expect("first upsert")
            .is_none()
    );
    let replaced = engine
        .upsert("items", "alpha", dense(&[0.0, 1.0]), Metadata::new())
        .expect("replacement")
        .expect("previous item");
    assert_eq!(replaced.embedding(), &dense(&[1.0, 0.0]));
    assert_eq!(
        engine
            .get("items", "alpha")
            .expect("get item")
            .expect("item")
            .key(),
        "alpha"
    );
    assert!(
        engine
            .delete("items", "alpha")
            .expect("delete item")
            .is_some()
    );
    assert!(
        engine
            .get("items", "alpha")
            .expect("get deleted item")
            .is_none()
    );
    engine.drop_collection("items").expect("drop collection");
    assert!(matches!(
        engine.collection("items"),
        Err(VectorEngineError::CollectionNotFound(_))
    ));
}

#[test]
fn hand_calculated_metrics_use_their_documented_sort_direction() {
    for (metric, expected, scores) in [
        (
            DistanceMetric::Cosine,
            vec!["same", "orthogonal", "opposite"],
            vec![1.0, 0.0, -1.0],
        ),
        (
            DistanceMetric::DotProduct,
            vec!["same", "orthogonal", "opposite"],
            vec![1.0, 0.0, -1.0],
        ),
        (
            DistanceMetric::Euclidean,
            vec!["same", "orthogonal", "opposite"],
            vec![0.0, 2.0_f64.sqrt(), 2.0],
        ),
    ] {
        let engine = VectorEngine::new(MemoryStore::new());
        engine
            .create_collection("items", 2, metric)
            .expect("create collection");
        for (key, vector) in [
            ("same", dense(&[1.0, 0.0])),
            ("orthogonal", dense(&[0.0, 1.0])),
            ("opposite", dense(&[-1.0, 0.0])),
        ] {
            engine
                .upsert("items", key, vector, Metadata::new())
                .expect("upsert");
        }
        let results = engine
            .search("items", &dense(&[1.0, 0.0]), 3, None)
            .expect("search");
        assert_eq!(
            results
                .iter()
                .map(moirai_vector_engine::SearchResult::key)
                .collect::<Vec<_>>(),
            expected
        );
        for (result, expected_score) in results.iter().zip(scores) {
            assert!((result.score().value() - expected_score).abs() < 1e-12);
            assert_eq!(
                result.score().is_distance(),
                metric == DistanceMetric::Euclidean
            );
        }
    }
}

#[test]
fn insertion_and_query_dimensions_are_validated() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 3, DistanceMetric::DotProduct)
        .expect("create collection");
    assert!(matches!(
        engine.upsert("items", "bad", dense(&[1.0, 2.0]), Metadata::new()),
        Err(VectorEngineError::DimensionMismatch {
            expected: 3,
            actual: 2
        })
    ));
    assert!(matches!(
        engine.search("items", &dense(&[1.0, 2.0]), 10, None),
        Err(VectorEngineError::DimensionMismatch {
            expected: 3,
            actual: 2
        })
    ));
}

#[test]
fn metadata_filter_matches_post_filtered_brute_force() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 2, DistanceMetric::DotProduct)
        .expect("create collection");
    for index in 0_u16..50 {
        let mut metadata = Metadata::new();
        metadata.insert(
            "group".to_owned(),
            ScalarValue::String(if index % 3 == 0 { "a" } else { "b" }.to_owned()),
        );
        engine
            .upsert(
                "items",
                format!("item:{index:02}"),
                dense(&[f32::from(index), 1.0]),
                metadata,
            )
            .expect("upsert");
    }
    let filter = MetadataFilter::Equal {
        field: "group".to_owned(),
        value: ScalarValue::String("a".to_owned()),
    };
    let filtered = engine
        .search("items", &dense(&[1.0, 0.0]), 100, Some(&filter))
        .expect("filtered search");
    let brute_force = engine
        .search("items", &dense(&[1.0, 0.0]), 100, None)
        .expect("unfiltered search")
        .into_iter()
        .filter(|result| {
            result.metadata().get("group") == Some(&ScalarValue::String("a".to_owned()))
        })
        .collect::<Vec<_>>();
    assert_eq!(filtered, brute_force);
}

#[test]
fn ties_are_resolved_by_key_and_dense_sparse_scores_are_equivalent() {
    let engine = VectorEngine::new(MemoryStore::new());
    engine
        .create_collection("items", 4, DistanceMetric::Cosine)
        .expect("create collection");
    engine
        .upsert("items", "b", dense(&[1.0, 0.0, 2.0, 0.0]), Metadata::new())
        .expect("upsert dense");
    engine
        .upsert(
            "items",
            "a",
            Embedding::Sparse(
                SparseVector::new(4, vec![0, 2], vec![1.0, 2.0]).expect("valid sparse vector"),
            ),
            Metadata::new(),
        )
        .expect("upsert sparse");
    engine
        .upsert("items", "c", dense(&[0.0, 1.0, 0.0, 0.0]), Metadata::new())
        .expect("upsert orthogonal");
    let results = engine
        .search(
            "items",
            &Embedding::Sparse(
                SparseVector::new(4, vec![0, 2], vec![1.0, 2.0]).expect("valid sparse query"),
            ),
            3,
            None,
        )
        .expect("search");
    assert_eq!(
        results
            .iter()
            .map(moirai_vector_engine::SearchResult::key)
            .collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    assert!((results[0].score().value() - results[1].score().value()).abs() < 1e-12);
    assert!(matches!(results[0].score(), RankedScore::Similarity(_)));
}
