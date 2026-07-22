#![allow(missing_docs)]

use std::{collections::BTreeSet, fs, num::NonZeroU64};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableStore, LifecycleOutcome, LifecyclePolicy, SnapshotTrigger,
};
use moirai_store_validator::{ValidationPolicy, validate_store};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid lifecycle record");
    data
}

fn open(directory: &TempDir) -> DurableStore {
    DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open durable store")
        .0
}

fn directory_files(directory: &TempDir) -> BTreeSet<String> {
    fs::read_dir(directory.path())
        .expect("read store directory")
        .map(|entry| {
            entry
                .expect("read directory entry")
                .file_name()
                .into_string()
                .expect("store filename is UTF-8")
        })
        .collect()
}

#[test]
fn lifecycle_threshold_snapshot_and_reclamation_are_observable() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(1)).expect("commit");
    let before = store
        .lifecycle_diagnostics()
        .expect("read lifecycle diagnostics");
    assert!(before.wal_bytes > 0);
    assert_eq!(before.recovery_floor, 0);
    assert_eq!(before.reclaimable_wal_bytes, 0);
    assert_eq!(before.last_successful_snapshot, None);

    let threshold = NonZeroU64::new(before.wal_bytes.checked_add(1).expect("threshold fits"))
        .expect("threshold is non-zero");
    let skipped = store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::WalBytes(
            threshold,
        )))
        .expect("skip lifecycle below threshold");
    assert_eq!(
        skipped,
        LifecycleOutcome::Skipped {
            wal_bytes: before.wal_bytes,
            threshold_bytes: threshold,
        }
    );
    assert_eq!(
        store
            .lifecycle_diagnostics()
            .expect("diagnostics after skip"),
        before
    );

    let snapshot_only = store
        .run_lifecycle(&LifecyclePolicy::snapshot_only(SnapshotTrigger::Always))
        .expect("publish snapshot without reclamation");
    let LifecycleOutcome::SnapshotCreated {
        snapshot,
        reclaimed_wal_bytes,
    } = snapshot_only
    else {
        panic!("always trigger must publish a snapshot");
    };
    assert_eq!(reclaimed_wal_bytes, 0);
    assert_eq!(snapshot.wal_position, before.wal_bytes);
    assert_eq!(snapshot.record_count, 1);
    let after_snapshot = store
        .lifecycle_diagnostics()
        .expect("diagnostics after snapshot");
    assert_eq!(after_snapshot.wal_bytes, before.wal_bytes);
    assert_eq!(after_snapshot.recovery_floor, before.wal_bytes);
    assert_eq!(after_snapshot.reclaimable_wal_bytes, before.wal_bytes);
    assert_eq!(after_snapshot.last_successful_snapshot, Some(snapshot));

    let reclaimed = store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("publish snapshot and reclaim WAL");
    let LifecycleOutcome::SnapshotCreated {
        snapshot: reclaimed_snapshot,
        reclaimed_wal_bytes,
    } = reclaimed
    else {
        panic!("always trigger must publish a snapshot");
    };
    assert_eq!(reclaimed_wal_bytes, before.wal_bytes);
    assert_eq!(reclaimed_snapshot.wal_position, 0);
    let after_reclaim = store
        .lifecycle_diagnostics()
        .expect("diagnostics after reclamation");
    assert_eq!(after_reclaim.wal_bytes, 0);
    assert_eq!(after_reclaim.recovery_floor, 0);
    assert_eq!(after_reclaim.reclaimable_wal_bytes, 0);
    assert_eq!(
        after_reclaim.last_successful_snapshot,
        Some(reclaimed_snapshot)
    );

    drop(store);
    let reopened = open(&directory);
    assert_eq!(reopened.get("key").expect("read key"), Some(record(1)));
    assert_eq!(
        reopened
            .lifecycle_diagnostics()
            .expect("reopened diagnostics"),
        after_reclaim
    );
    validate_store(&reopened, &ValidationPolicy::all())
        .expect("validate reclaimed store after reopen");
}

#[test]
fn repeated_reclamation_bounds_files_for_a_fixed_logical_dataset() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);

    for _ in 0..20 {
        store
            .put("seed".to_owned(), record(0))
            .expect("warm transaction identifier width");
    }
    let mut initial = store.begin().expect("begin initial dataset");
    for key in 0..16 {
        initial
            .put(format!("item/{key:02}"), record(0))
            .expect("seed fixed key");
    }
    initial.commit().expect("commit initial dataset");

    let policy = LifecyclePolicy::reclaiming(SnapshotTrigger::Always);
    let first = store.run_lifecycle(&policy).expect("initial lifecycle run");
    let LifecycleOutcome::SnapshotCreated {
        snapshot: baseline_snapshot,
        reclaimed_wal_bytes,
    } = first
    else {
        panic!("always trigger must publish a snapshot");
    };
    assert!(reclaimed_wal_bytes > 0);
    let stable_files = directory_files(&directory);
    assert_eq!(
        stable_files,
        BTreeSet::from([
            "snapshot.bin".to_owned(),
            "store.lock".to_owned(),
            "store.state".to_owned(),
            "store.wal".to_owned(),
        ])
    );

    for round in 0..24 {
        let value = i64::from(round % 2);
        let mut transaction = store.begin().expect("begin update round");
        transaction
            .put("seed".to_owned(), record(value))
            .expect("update seed");
        for key in 0..16 {
            transaction
                .put(format!("item/{key:02}"), record(value))
                .expect("update fixed key");
        }
        transaction.commit().expect("commit update round");

        let outcome = store
            .run_lifecycle(&policy)
            .expect("reclaim after update round");
        let LifecycleOutcome::SnapshotCreated {
            snapshot,
            reclaimed_wal_bytes,
        } = outcome
        else {
            panic!("always trigger must publish a snapshot");
        };
        assert!(reclaimed_wal_bytes > 0);
        assert_eq!(snapshot.wal_position, 0);
        assert_eq!(snapshot.record_count, 17);
        assert_eq!(snapshot.file_bytes, baseline_snapshot.file_bytes);

        let diagnostics = store
            .lifecycle_diagnostics()
            .expect("read bounded diagnostics");
        assert_eq!(diagnostics.wal_bytes, 0);
        assert_eq!(diagnostics.recovery_floor, 0);
        assert_eq!(diagnostics.reclaimable_wal_bytes, 0);
        assert_eq!(diagnostics.last_successful_snapshot, Some(snapshot));
        assert_eq!(directory_files(&directory), stable_files);
    }

    let expected = store.scan_prefix("").expect("capture final state");
    drop(store);
    let reopened = open(&directory);
    assert_eq!(
        reopened.scan_prefix("").expect("read recovered state"),
        expected
    );
    validate_store(&reopened, &ValidationPolicy::all())
        .expect("validate repeated lifecycle result");
}

#[test]
fn startup_removes_only_known_abandoned_lifecycle_files() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store
        .put("preserved".to_owned(), record(9))
        .expect("commit preserved value");
    drop(store);

    for name in [
        "snapshot.tmp",
        "snapshot.reclaim.tmp",
        "store.wal.recovery.tmp",
    ] {
        fs::write(directory.path().join(name), b"abandoned bytes")
            .expect("create abandoned lifecycle file");
    }
    let unrelated = directory.path().join("operator.note");
    fs::write(&unrelated, b"preserve this file").expect("create unrelated file");

    let reopened = open(&directory);
    assert_eq!(
        reopened.get("preserved").expect("read preserved value"),
        Some(record(9))
    );
    for name in [
        "snapshot.tmp",
        "snapshot.reclaim.tmp",
        "store.wal.recovery.tmp",
    ] {
        assert!(
            !directory.path().join(name).exists(),
            "known abandoned file remained: {name}"
        );
    }
    assert_eq!(
        fs::read(&unrelated).expect("read unrelated file"),
        b"preserve this file"
    );
    validate_store(&reopened, &ValidationPolicy::all())
        .expect("validate store after startup cleanup");
}
