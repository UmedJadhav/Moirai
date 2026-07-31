#![no_main]

use std::num::NonZeroUsize;

use libfuzzer_sys::fuzz_target;
use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_store_validator::{ValidationPolicy, validate_store};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

mod support;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > support::MAX_TEXT_BYTES {
        return;
    }

    let selector = data[0] % 9;
    let payload = data[1..].to_vec();
    let (key, field) = match selector {
        0 => ("_meta:table:fuzz", "metadata"),
        1 => ("table:fuzz:row:00000000000000000001", "row"),
        2 => ("_meta:graph", "metadata"),
        3 => ("graph:node:00000000000000000001", "node"),
        4 => ("graph:edge:00000000000000000001", "edge"),
        5 => ("_meta:vector:fuzz", "collection"),
        6 => ("vector:fuzz:item:item", "item"),
        7 => ("unified/edge/00000000000000000001", "edge"),
        _ => ("unified/entity/fuzz", "properties"),
    };
    let mut record = TensorData::new();
    record
        .insert(
            field,
            TensorValue::Scalar(ScalarValue::Bytes(payload.clone())),
        )
        .expect("fixed field name is valid");
    record
        .insert(
            "key",
            TensorValue::Pointer("unified/entity/fuzz".to_owned()),
        )
        .expect("fixed field name is valid");
    record
        .insert(
            "label",
            TensorValue::Scalar(ScalarValue::String("fuzz".to_owned())),
        )
        .expect("fixed field name is valid");
    record
        .insert("out", TensorValue::Pointers(Vec::new()))
        .expect("fixed field name is valid");
    record
        .insert("in", TensorValue::Pointers(Vec::new()))
        .expect("fixed field name is valid");

    let store = MemoryStore::new();
    store
        .put(key.to_owned(), record)
        .expect("fixed storage key is valid");
    let policy = ValidationPolicy::all()
        .with_issue_limit(NonZeroUsize::new(16).expect("fixed issue limit is non-zero"));
    let result = validate_store(&store, &policy);
    if let Err(error) = result {
        assert!(error.report().issues().len() <= policy.issue_limit());
    }
    assert_eq!(store.len().expect("memory store remains available"), 1);
});
