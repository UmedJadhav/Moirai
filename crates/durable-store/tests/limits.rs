#![allow(missing_docs)]

use std::fs;

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, MAX_TRANSACTION_BYTES,
    MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
};
use moirai_tensor_store::{KeyValueStore, MAX_KEY_BYTES, MAX_RECORD_BYTES, StoreError};
use tempfile::tempdir;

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
    let mut record = TensorData::new();
    record
        .insert(
            "payload",
            TensorValue::Scalar(ScalarValue::String("x".repeat(target - overhead))),
        )
        .expect("field is valid");
    assert_eq!(
        serde_json::to_vec(&record)
            .expect("record serializes")
            .len(),
        target
    );
    record
}

#[test]
fn rejected_key_and_record_leave_transaction_usable() {
    let directory = tempdir().expect("temporary directory");
    let (store, _) =
        DurableStore::open(directory.path(), DurabilityLevel::Memory).expect("open durable store");
    let mut transaction = store.begin().expect("begin transaction");

    assert!(matches!(
        transaction.put("k".repeat(MAX_KEY_BYTES + 1), TensorData::new()),
        Err(DurableError::Store(StoreError::KeyTooLong {
            maximum: MAX_KEY_BYTES,
        }))
    ));
    assert!(matches!(
        transaction.put(
            "oversized".to_owned(),
            string_record_with_serialized_size(MAX_RECORD_BYTES + 1),
        ),
        Err(DurableError::Store(StoreError::RecordTooLarge {
            maximum: MAX_RECORD_BYTES,
        }))
    ));

    transaction
        .put("accepted".to_owned(), TensorData::new())
        .expect("valid write remains possible");
    transaction.commit().expect("commit valid write");
    assert!(store.get("accepted").expect("read valid write").is_some());
}

#[test]
fn rejected_transaction_does_not_append_or_poison_store() {
    let directory = tempdir().expect("temporary directory");
    let (store, _) =
        DurableStore::open(directory.path(), DurabilityLevel::Memory).expect("open durable store");
    let wal = directory.path().join("store.wal");
    let initial_wal_bytes = fs::metadata(&wal).expect("WAL metadata").len();
    let record = string_record_with_serialized_size(MAX_RECORD_BYTES - 1_024);
    let records_needed = MAX_TRANSACTION_BYTES / (MAX_RECORD_BYTES - 1_024) + 2;
    let mut transaction = store.begin().expect("begin oversized transaction");
    for index in 0..records_needed {
        transaction
            .put(format!("record-{index:03}"), record.clone())
            .expect("individual record is supported");
    }

    assert!(matches!(
        transaction.commit(),
        Err(DurableError::FrameTooLarge(size)) if size > MAX_TRANSACTION_BYTES
    ));
    assert_eq!(
        fs::metadata(&wal)
            .expect("WAL metadata after rejection")
            .len(),
        initial_wal_bytes
    );

    let mut follow_up = store.begin().expect("store remains usable");
    follow_up
        .put("after-rejection".to_owned(), TensorData::new())
        .expect("buffer follow-up write");
    follow_up.commit().expect("commit follow-up write");
}

#[test]
fn oversized_wal_extent_is_rejected_before_recovery_rewrites_it() {
    let directory = tempdir().expect("temporary directory");
    let wal = directory.path().join("store.wal");
    let oversized = MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR + 1;
    fs::File::create(&wal)
        .expect("create sparse WAL")
        .set_len(oversized)
        .expect("size sparse WAL");

    let error = DurableStore::open(directory.path(), DurabilityLevel::Memory)
        .expect_err("oversized WAL must be rejected");
    assert!(matches!(error, DurableError::WalLimitExceeded));
    assert_eq!(
        fs::metadata(&wal)
            .expect("WAL metadata after rejected recovery")
            .len(),
        oversized
    );
}
