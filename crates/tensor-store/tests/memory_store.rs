#![allow(missing_docs)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{
    KeyValueStore, MAX_KEY_BYTES, MAX_RECORD_BYTES, MemoryStore, StoreError, StoreMutation,
};

mod support;

use support::ReferenceStore;

const TEST_SEED: u64 = 0x4d4f_4952_4149;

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

fn string_record_with_serialized_size(target: usize) -> TensorData {
    let mut baseline = TensorData::new();
    baseline
        .insert(
            "payload",
            TensorValue::Scalar(ScalarValue::String(String::new())),
        )
        .expect("field is valid");
    let overhead = serde_json::to_vec(&baseline)
        .expect("record serializes")
        .len();
    let mut result = TensorData::new();
    result
        .insert(
            "payload",
            TensorValue::Scalar(ScalarValue::String("x".repeat(target - overhead))),
        )
        .expect("field is valid");
    assert_eq!(
        serde_json::to_vec(&result)
            .expect("record serializes")
            .len(),
        target
    );
    result
}

#[test]
fn serialized_record_limit_is_enforced_atomically() {
    let store = MemoryStore::new();
    let boundary = string_record_with_serialized_size(MAX_RECORD_BYTES);
    let oversized = string_record_with_serialized_size(MAX_RECORD_BYTES + 1);

    store
        .put("boundary".to_owned(), boundary.clone())
        .expect("boundary record is accepted");
    assert_eq!(
        store.apply_batch(&[
            StoreMutation::Put {
                key: "would-be-visible".to_owned(),
                value: record(3),
            },
            StoreMutation::Put {
                key: "oversized".to_owned(),
                value: oversized,
            },
        ]),
        Err(StoreError::RecordTooLarge {
            maximum: MAX_RECORD_BYTES,
        })
    );
    assert_eq!(store.get("boundary"), Ok(Some(boundary)));
    assert_eq!(store.get("would-be-visible"), Ok(None));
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

#[test]
fn acknowledged_concurrent_writes_remain_visible() {
    let store = Arc::new(MemoryStore::new());
    let workers = (0..8)
        .map(|worker| {
            let store = Arc::clone(&store);
            thread::spawn(move || {
                for item in 0..2_000 {
                    let key = format!("worker:{worker:02}:{item:04}");
                    store.put(key, record(item)).expect("write is acknowledged");
                }
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().expect("worker did not panic");
    }
    assert_eq!(store.len(), Ok(16_000));
    for worker in 0..8 {
        assert_eq!(
            store
                .scan_prefix(&format!("worker:{worker:02}:"))
                .expect("scan succeeds")
                .len(),
            2_000
        );
    }
}

#[test]
fn generated_operation_trace_matches_reference_map() {
    let store = MemoryStore::new();
    let mut model = ReferenceStore::default();
    let mut rng = XorShift64::new(TEST_SEED);

    for _ in 0..100_000 {
        let key = format!("bucket:{:03}", rng.next() % 128);
        match rng.next() % 4 {
            0 | 1 => {
                let value = record(i64::try_from(rng.next() % 10_000).expect("bounded value"));
                assert_eq!(
                    store.put(key.clone(), value.clone()),
                    Ok(model.put(key, value))
                );
            }
            2 => assert_eq!(store.delete(&key), Ok(model.delete(&key))),
            _ => assert_eq!(store.get(&key), Ok(model.get(&key))),
        }
        let expected = model.scan_prefix("bucket:0");
        assert_eq!(store.scan_prefix("bucket:0"), Ok(expected));
    }
}

#[test]
fn native_batch_is_atomic_and_returns_previous_values() {
    let store = MemoryStore::new();
    store.put("a".to_owned(), record(1)).expect("seed value");
    let previous = store
        .apply_batch(&[
            StoreMutation::Put {
                key: "a".to_owned(),
                value: record(2),
            },
            StoreMutation::Put {
                key: "b".to_owned(),
                value: record(3),
            },
            StoreMutation::Delete {
                key: "missing".to_owned(),
            },
        ])
        .expect("batch succeeds");
    assert_eq!(previous, [Some(record(1)), None, None]);
    assert_eq!(store.get("a"), Ok(Some(record(2))));
    assert_eq!(store.get("b"), Ok(Some(record(3))));
}

#[test]
fn default_batch_rolls_back_after_an_injected_failure() {
    let inner = MemoryStore::new();
    inner
        .put("stable".to_owned(), record(7))
        .expect("seed value");
    let store = FailingStore::new(inner.clone(), 2);

    assert_eq!(
        store.apply_batch(&[
            StoreMutation::Put {
                key: "temporary".to_owned(),
                value: record(1),
            },
            StoreMutation::Delete {
                key: "stable".to_owned(),
            },
        ]),
        Err(StoreError::LockPoisoned)
    );
    assert_eq!(inner.get("temporary"), Ok(None));
    assert_eq!(inner.get("stable"), Ok(Some(record(7))));
}

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

#[derive(Clone)]
struct FailingStore {
    inner: MemoryStore,
    calls: Arc<AtomicUsize>,
    fail_at: usize,
}

impl FailingStore {
    fn new(inner: MemoryStore, fail_at: usize) -> Self {
        Self {
            inner,
            calls: Arc::new(AtomicUsize::new(0)),
            fail_at,
        }
    }

    fn maybe_fail(&self) -> Result<(), StoreError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at {
            Err(StoreError::LockPoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for FailingStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}
