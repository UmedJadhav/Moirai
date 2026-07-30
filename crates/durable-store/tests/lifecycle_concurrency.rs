#![allow(missing_docs)]

use std::{fs, sync::mpsc, thread, time::Duration};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

const COORDINATION_TIMEOUT: Duration = Duration::from_secs(5);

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
        .expect("open durable store")
        .0
}

#[derive(Clone, Copy)]
enum Completion {
    Commit,
    Abort,
}

#[test]
fn writer_slot_visibility_and_handoff_follow_commit_and_abort() {
    for (completion, expected) in [(Completion::Commit, 2), (Completion::Abort, 1)] {
        let directory = TempDir::new().expect("temporary directory");
        let store = open(&directory);
        store.put("key".to_owned(), record(1)).expect("seed record");
        let writer_store = store.clone();
        let (held_sender, held_receiver) = mpsc::sync_channel(1);
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            let mut transaction = writer_store.begin().expect("acquire writer slot");
            transaction
                .put("key".to_owned(), record(2))
                .expect("write replacement in transaction");
            held_sender.send(()).expect("report held writer slot");
            release_receiver
                .recv_timeout(COORDINATION_TIMEOUT)
                .expect("receive writer completion");
            match completion {
                Completion::Commit => transaction.commit().map(|_| ()),
                Completion::Abort => {
                    transaction.abort();
                    Ok(())
                }
            }
        });

        held_receiver
            .recv_timeout(COORDINATION_TIMEOUT)
            .expect("writer holds slot");
        assert_eq!(
            value(
                &store
                    .get("key")
                    .expect("read committed view")
                    .expect("record")
            ),
            1
        );
        assert!(matches!(store.begin(), Err(DurableError::TransactionBusy)));
        assert!(matches!(
            store.create_snapshot(),
            Err(DurableError::TransactionBusy)
        ));

        release_sender.send(()).expect("complete writer");
        writer
            .join()
            .expect("join writer")
            .expect("writer completion succeeds");
        assert_eq!(
            value(&store.get("key").expect("read final view").expect("record")),
            expected
        );
        store
            .create_snapshot()
            .expect("writer slot is reusable after completion");
        drop(store);

        let reopened = open(&directory);
        assert_eq!(
            value(
                &reopened
                    .get("key")
                    .expect("read reopened view")
                    .expect("record"),
            ),
            expected
        );
    }
}

#[test]
fn directory_lease_transfers_only_after_the_last_owner_exits() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let lease_owner = store.clone();
    let canonical = fs::canonicalize(directory.path()).expect("canonical directory");
    let (held_sender, held_receiver) = mpsc::sync_channel(1);
    let (release_sender, release_receiver) = mpsc::sync_channel(1);
    let owner = thread::spawn(move || {
        held_sender.send(()).expect("report held lease");
        release_receiver
            .recv_timeout(COORDINATION_TIMEOUT)
            .expect("receive lease release");
        drop(lease_owner);
    });

    held_receiver
        .recv_timeout(COORDINATION_TIMEOUT)
        .expect("clone holds directory lease");
    drop(store);
    assert!(matches!(
        DurableStore::open(directory.path(), DurabilityLevel::Sync),
        Err(DurableError::DirectoryAlreadyOpen(path)) if path == canonical
    ));

    release_sender.send(()).expect("release final lease owner");
    owner.join().expect("join lease owner");
    let reopened = open(&directory);
    assert!(reopened.is_empty().expect("reopened store is usable"));
}
