#![allow(missing_docs)]

use std::{collections::BTreeMap, fs};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
#[cfg(feature = "durability-qualification")]
use moirai_durable_store::CommitFault;
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, RecoveryStop, inspect_wal,
};
use moirai_graph_engine::{GraphEngine, Properties};
use moirai_relational_engine::{Column, ColumnType, Condition, RelationalEngine, Row, Schema};
use moirai_tensor_store::KeyValueStore;
use proptest::prelude::*;
use tempfile::TempDir;

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid record");
    data
}

fn value(data: &TensorData) -> i64 {
    match data.get("value") {
        Some(TensorValue::Scalar(ScalarValue::Int(value))) => *value,
        other => panic!("unexpected value: {other:?}"),
    }
}

fn open(directory: &TempDir) -> DurableStore {
    DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store")
        .0
}

#[test]
fn commit_abort_read_your_writes_and_isolation_are_explicit() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(1)).expect("seed");

    let mut transaction = store.begin().expect("begin");
    assert_eq!(
        value(&transaction.get("key").expect("read").expect("value")),
        1
    );
    transaction
        .put("key".to_owned(), record(2))
        .expect("buffer update");
    assert_eq!(
        value(&transaction.get("key").expect("read").expect("value")),
        2
    );
    assert_eq!(value(&store.get("key").expect("read").expect("value")), 1);
    assert!(matches!(store.begin(), Err(DurableError::TransactionBusy)));
    transaction.abort();
    assert_eq!(value(&store.get("key").expect("read").expect("value")), 1);

    let mut committed = store.begin().expect("begin");
    committed
        .put("key".to_owned(), record(3))
        .expect("buffer update");
    committed.commit().expect("commit");
    assert_eq!(value(&store.get("key").expect("read").expect("value")), 3);
}

#[test]
fn validation_rejects_the_complete_visible_state_before_wal_append() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let initial_position = store.wal_position();
    let mut transaction = store.begin().expect("begin");
    transaction
        .put("invalid".to_owned(), record(4))
        .expect("buffer write");
    let error = transaction
        .commit_validated(|visible| {
            if visible.contains_key("invalid") {
                Err("rejected key".to_owned())
            } else {
                Ok(())
            }
        })
        .expect_err("validation must fail");
    assert!(matches!(error, DurableError::Validation(_)));
    assert_eq!(store.wal_position(), initial_position);
    assert!(store.get("invalid").expect("read").is_none());
}

#[test]
fn every_wal_truncation_offset_recovers_only_complete_batches() {
    let source = TempDir::new().expect("source directory");
    let store = open(&source);
    let mut transaction = store.begin().expect("begin");
    transaction
        .put("a".to_owned(), record(1))
        .expect("first write");
    transaction
        .put("b".to_owned(), record(2))
        .expect("second write");
    transaction.commit().expect("commit");
    drop(store);
    let bytes = fs::read(source.path().join("store.wal")).expect("read WAL");

    for offset in 0..=bytes.len() {
        let directory = TempDir::new().expect("truncated directory");
        fs::write(directory.path().join("store.wal"), &bytes[..offset]).expect("write prefix");
        let (recovered, report) =
            DurableStore::open(directory.path(), DurabilityLevel::Memory).expect("recover prefix");
        if offset == bytes.len() {
            assert_eq!(report.stop, RecoveryStop::Clean);
            assert_eq!(recovered.len().expect("length"), 2);
        } else {
            assert!(
                offset == 0
                    || matches!(report.stop, RecoveryStop::Truncated | RecoveryStop::Corrupt)
            );
            assert_eq!(recovered.len().expect("length"), 0);
        }
    }
}

#[test]
fn corruption_in_each_frame_region_is_detected() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(7)).expect("commit");
    drop(store);
    let bytes = fs::read(directory.path().join("store.wal")).expect("read WAL");
    for offset in [0, 4, 10, 18, 19, bytes.len() - 1] {
        let mut corrupt = bytes.clone();
        corrupt[offset] ^= 0x5a;
        let inspection = inspect_wal(&corrupt);
        assert_eq!(inspection.stop, RecoveryStop::Corrupt, "offset {offset}");
        assert_eq!(inspection.valid_bytes, 0);
    }
    let mut corrupt_length = bytes;
    corrupt_length[6..10].copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(inspect_wal(&corrupt_length).stop, RecoveryStop::Corrupt);
}

#[test]
fn repeated_recovery_is_idempotent() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("a".to_owned(), record(1)).expect("first");
    store.put("b".to_owned(), record(2)).expect("second");
    drop(store);

    let first = open(&directory);
    let first_state = first.scan_prefix("").expect("first state");
    drop(first);
    let second = open(&directory);
    assert_eq!(second.scan_prefix("").expect("second state"), first_state);
}

#[test]
fn snapshot_recovery_preserves_monotonic_transaction_identifiers() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let mut first = store.begin().expect("first transaction");
    let first_id = first.id();
    first.put("a".to_owned(), record(1)).expect("put");
    first.commit().expect("commit");
    store.create_snapshot().expect("snapshot");
    drop(store);

    let recovered = open(&directory);
    let after_snapshot = recovered.begin().expect("transaction after snapshot");
    assert!(after_snapshot.id() > first_id);
}

#[test]
fn snapshot_plus_wal_matches_uninterrupted_execution() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("a".to_owned(), record(1)).expect("first");
    store.create_snapshot().expect("snapshot");
    store.put("b".to_owned(), record(2)).expect("second");
    store.delete("a").expect("delete");
    let uninterrupted = store.scan_prefix("").expect("state");
    drop(store);

    let (recovered, report) =
        DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("recover");
    assert_eq!(report.snapshot_records, 1);
    assert_eq!(
        recovered.scan_prefix("").expect("recovered state"),
        uninterrupted
    );
}

#[test]
#[cfg(feature = "durability-qualification")]
fn crash_boundaries_have_deterministic_recovery_visibility() {
    for fault in [
        CommitFault::BeforeAppend,
        CommitFault::AfterAppend,
        CommitFault::AfterFlush,
        CommitFault::AfterPublish,
    ] {
        let directory = TempDir::new().expect("temporary directory");
        let store = open(&directory);
        let mut transaction = store.begin().expect("begin");
        transaction
            .put("key".to_owned(), record(9))
            .expect("buffer write");
        assert!(matches!(
            transaction.commit_with_fault(fault),
            Err(DurableError::InjectedCrash(actual)) if actual == fault
        ));
        drop(store);
        let recovered = open(&directory);
        let visible = recovered.get("key").expect("read").is_some();
        assert_eq!(visible, fault != CommitFault::BeforeAppend, "{fault:?}");
    }
}

#[test]
#[cfg(feature = "durability-qualification")]
fn failed_commit_requires_recovery_before_snapshot_or_reuse() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let mut transaction = store.begin().expect("begin");
    transaction
        .put("key".to_owned(), record(9))
        .expect("buffer write");
    assert!(matches!(
        transaction.commit_with_fault(CommitFault::AfterAppend),
        Err(DurableError::InjectedCrash(CommitFault::AfterAppend))
    ));
    assert!(matches!(store.begin(), Err(DurableError::StorePoisoned)));
    assert!(store.len().is_err());
    assert!(store.get("key").is_err());
    assert!(matches!(
        store.create_snapshot(),
        Err(DurableError::StorePoisoned)
    ));
    drop(store);

    let recovered = open(&directory);
    assert_eq!(
        value(&recovered.get("key").expect("read").expect("value")),
        9
    );
}

#[test]
fn only_one_live_store_can_own_a_directory() {
    let directory = TempDir::new().expect("temporary directory");
    let first = open(&directory);
    assert!(matches!(
        DurableStore::open(directory.path(), DurabilityLevel::Memory),
        Err(DurableError::DirectoryAlreadyOpen(_))
    ));
    drop(first);
    let reopened = open(&directory);
    assert!(reopened.is_empty().expect("empty"));
}

#[test]
fn graph_and_relational_indexes_remain_consistent_after_recovery() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let graph = GraphEngine::new(store.clone());
    let left = graph
        .create_node("person", Properties::new())
        .expect("left node");
    let right = graph
        .create_node("person", Properties::new())
        .expect("right node");
    graph
        .create_edge(left.id(), right.id(), "knows", true, Properties::new())
        .expect("edge");

    let relational = RelationalEngine::new(store.clone());
    relational
        .create_table(
            "people",
            Schema::new(vec![
                Column::new("role", ColumnType::String, false).expect("column"),
            ])
            .expect("schema"),
        )
        .expect("table");
    let mut row = Row::new();
    row.insert("role", ScalarValue::String("engineer".to_owned()))
        .expect("field");
    relational.insert("people", row).expect("row");
    relational.create_index("people", "role").expect("index");
    drop(relational);
    drop(graph);
    drop(store);

    let recovered = open(&directory);
    let graph = GraphEngine::new(recovered.clone());
    assert_eq!(
        graph.check_invariants().expect("graph invariants").edges(),
        1
    );
    let relational = RelationalEngine::new(recovered);
    let indexed = relational
        .select(
            "people",
            &Condition::Equal {
                column: "role".to_owned(),
                value: ScalarValue::String("engineer".to_owned()),
            },
        )
        .expect("indexed query");
    relational.rebuild_index("people", "role").expect("rebuild");
    let rebuilt = relational
        .select(
            "people",
            &Condition::Equal {
                column: "role".to_owned(),
                value: ScalarValue::String("engineer".to_owned()),
            },
        )
        .expect("rebuilt query");
    assert_eq!(indexed, rebuilt);
}

proptest! {
    #[test]
    fn arbitrary_wal_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = inspect_wal(&bytes);
    }
}

#[test]
fn transaction_scan_merges_buffered_puts_and_deletes() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("p/a".to_owned(), record(1)).expect("seed a");
    store.put("p/b".to_owned(), record(2)).expect("seed b");
    let mut transaction = store.begin().expect("begin");
    transaction.delete("p/a").expect("delete a");
    transaction.put("p/c".to_owned(), record(3)).expect("put c");
    let visible = transaction.scan_prefix("p/").expect("scan");
    assert_eq!(
        visible.into_iter().map(|(key, _)| key).collect::<Vec<_>>(),
        vec!["p/b", "p/c"]
    );
}

#[test]
fn present_invalid_snapshot_is_rejected_without_mutation() {
    let directory = TempDir::new().expect("temporary directory");
    let snapshot = serde_json::to_vec(&BTreeMap::from([("not", "a snapshot")])).expect("json");
    let snapshot_path = directory.path().join("snapshot.bin");
    fs::write(&snapshot_path, &snapshot).expect("write invalid snapshot");

    assert!(matches!(
        DurableStore::open(directory.path(), DurabilityLevel::Memory),
        Err(DurableError::InvalidSnapshot(_))
    ));
    assert_eq!(
        fs::read(snapshot_path).expect("snapshot preserved"),
        snapshot
    );
}

#[test]
fn absent_snapshot_opens_an_empty_store() {
    let directory = TempDir::new().expect("temporary directory");
    let (store, report) = DurableStore::open(directory.path(), DurabilityLevel::Memory)
        .expect("open without snapshot");
    assert_eq!(report.snapshot_records, 0);
    assert_eq!(store.len().expect("length"), 0);
}

#[test]
fn recovery_validation_rejects_before_returning_a_handle() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(1)).expect("put");
    drop(store);
    assert!(matches!(
        DurableStore::open_validated(directory.path(), DurabilityLevel::Memory, |_| {
            Err("application invariant".to_owned())
        }),
        Err(DurableError::RecoveryValidation(_))
    ));
    assert_eq!(open(&directory).len().expect("length"), 1);
}
