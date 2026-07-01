#![allow(missing_docs)]

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, MAX_KEY_BYTES, MemoryStore, StoreError};

#[test]
fn oversized_replacement_is_rejected_without_changing_the_record() {
    let store = MemoryStore::new();
    store
        .put("stable".to_owned(), record(1))
        .expect("seed record");
    let mut oversized = TensorData::new();
    oversized
        .insert(
            "payload",
            TensorValue::Scalar(ScalarValue::String(
                "x".repeat(moirai_tensor_store::MAX_RECORD_BYTES),
            )),
        )
        .expect("valid field");
    assert_eq!(
        store.put("stable".to_owned(), oversized),
        Err(StoreError::RecordTooLarge {
            maximum: moirai_tensor_store::MAX_RECORD_BYTES,
        })
    );
    assert_eq!(store.get("stable"), Ok(Some(record(1))));
}

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("field name is valid");
    data
}

#[test]
fn crud_returns_previous_values() {
    let store = MemoryStore::new();
    assert_eq!(store.get("user:alice"), Ok(None));
    assert_eq!(store.put("user:alice".to_owned(), record(1)), Ok(None));
    assert_eq!(
        store.put("user:alice".to_owned(), record(2)),
        Ok(Some(record(1)))
    );
    assert_eq!(store.get("user:alice"), Ok(Some(record(2))));
    assert_eq!(store.delete("user:alice"), Ok(Some(record(2))));
    assert_eq!(store.delete("user:alice"), Ok(None));
}

#[test]
fn empty_keys_are_rejected_but_empty_prefix_scans_everything() {
    let store = MemoryStore::new();
    assert_eq!(store.get(""), Err(StoreError::EmptyKey));
    assert_eq!(
        store.put(String::new(), record(1)),
        Err(StoreError::EmptyKey)
    );
    assert_eq!(store.delete(""), Err(StoreError::EmptyKey));
    store.put("a".to_owned(), record(1)).expect("valid key");
    assert_eq!(store.scan_prefix("").expect("scan succeeds").len(), 1);
}

#[test]
fn key_byte_limit_is_enforced_before_access() {
    let store = MemoryStore::new();
    let maximum = "k".repeat(MAX_KEY_BYTES);
    let oversized = "k".repeat(MAX_KEY_BYTES + 1);

    store
        .put(maximum.clone(), record(1))
        .expect("boundary key is accepted");
    assert_eq!(store.get(&maximum), Ok(Some(record(1))));
    assert_eq!(
        store.put(oversized.clone(), record(2)),
        Err(StoreError::KeyTooLong {
            maximum: MAX_KEY_BYTES,
        })
    );
    assert_eq!(
        store.get(&oversized),
        Err(StoreError::KeyTooLong {
            maximum: MAX_KEY_BYTES,
        })
    );
    assert_eq!(
        store.delete(&oversized),
        Err(StoreError::KeyTooLong {
            maximum: MAX_KEY_BYTES,
        })
    );
}

#[test]
fn prefix_scan_is_lexicographically_ordered() {
    let store = MemoryStore::new();
    for (key, value) in [("user:z", 3), ("other:a", 0), ("user:a", 1), ("user:m", 2)] {
        store.put(key.to_owned(), record(value)).expect("valid key");
    }
    let keys = store
        .scan_prefix("user:")
        .expect("scan succeeds")
        .into_iter()
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    assert_eq!(keys, ["user:a", "user:m", "user:z"]);
}

#[test]
fn clones_share_state_and_new_stores_are_independent() {
    let store = MemoryStore::new();
    let clone = store.clone();
    let independent = MemoryStore::new();
    clone
        .put("shared".to_owned(), record(1))
        .expect("valid key");
    assert_eq!(store.get("shared"), Ok(Some(record(1))));
    assert_eq!(independent.get("shared"), Ok(None));
}
