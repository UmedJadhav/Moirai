#![allow(missing_docs)]

use std::{fs, num::NonZeroU64};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableStore, LifecycleOutcome, LifecyclePolicy, SnapshotRetention,
    SnapshotTrigger,
};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid record");
    data
}

fn open(directory: &TempDir) -> DurableStore {
    DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open durable store")
        .0
}

#[test]
fn lifecycle_diagnostics_track_snapshot_and_reclamation() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let initial = store.lifecycle_diagnostics().expect("initial diagnostics");
    assert_eq!(initial.wal_bytes, 0);
    assert_eq!(initial.recovery_floor, 0);
    assert_eq!(initial.reclaimable_wal_bytes, 0);
    assert_eq!(initial.last_successful_snapshot, None);

    store.put("a".to_owned(), record(1)).expect("first commit");
    store.put("b".to_owned(), record(2)).expect("second commit");
    let before_snapshot = store
        .lifecycle_diagnostics()
        .expect("pre-snapshot diagnostics");
    assert!(before_snapshot.wal_bytes > 0);

    let snapshot_position = store.create_snapshot().expect("create snapshot");
    let after_snapshot = store
        .lifecycle_diagnostics()
        .expect("post-snapshot diagnostics");
    assert_eq!(snapshot_position, before_snapshot.wal_bytes);
    assert_eq!(after_snapshot.recovery_floor, snapshot_position);
    assert_eq!(after_snapshot.reclaimable_wal_bytes, snapshot_position);
    let snapshot = after_snapshot
        .last_successful_snapshot
        .expect("snapshot diagnostics");
    assert_eq!(snapshot.wal_position, snapshot_position);
    assert_eq!(snapshot.record_count, 2);
    assert!(snapshot.file_bytes > 0);

    let threshold = NonZeroU64::new(after_snapshot.wal_bytes + 1).expect("positive threshold");
    let policy = LifecyclePolicy::reclaiming(SnapshotTrigger::WalBytes(threshold));
    assert_eq!(policy.retention, SnapshotRetention::LatestOnly);
    assert_eq!(
        store.run_lifecycle(&policy).expect("skip lifecycle"),
        LifecycleOutcome::Skipped {
            wal_bytes: after_snapshot.wal_bytes,
            threshold_bytes: threshold,
        }
    );

    let outcome = store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("reclaim lifecycle");
    let LifecycleOutcome::SnapshotCreated {
        snapshot,
        reclaimed_wal_bytes,
    } = outcome
    else {
        panic!("always trigger must create a snapshot");
    };
    assert_eq!(reclaimed_wal_bytes, after_snapshot.wal_bytes);
    assert_eq!(snapshot.wal_position, 0);
    assert_eq!(snapshot.record_count, 2);

    let reclaimed = store
        .lifecycle_diagnostics()
        .expect("reclaimed diagnostics");
    assert_eq!(reclaimed.wal_bytes, 0);
    assert_eq!(reclaimed.recovery_floor, 0);
    assert_eq!(reclaimed.reclaimable_wal_bytes, 0);
    assert_eq!(reclaimed.last_successful_snapshot, Some(snapshot));
    assert_eq!(
        fs::metadata(directory.path().join("store.wal"))
            .expect("WAL metadata")
            .len(),
        0
    );
    drop(store);

    let (recovered, report) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("recover reclaimed store");
    assert_eq!(report.snapshot_records, 2);
    assert_eq!(report.replayed_transactions, 0);
    assert_eq!(recovered.len().expect("record count"), 2);
    assert_eq!(
        recovered
            .lifecycle_diagnostics()
            .expect("recovered diagnostics"),
        reclaimed
    );
}

#[test]
fn repeated_reclamation_bounds_wal_growth_and_preserves_state() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    let policy = LifecyclePolicy::reclaiming(SnapshotTrigger::Always);

    for value in 0..32 {
        store
            .put(format!("key-{value}"), record(value))
            .expect("commit record");
        let before = store
            .lifecycle_diagnostics()
            .expect("pre-reclaim diagnostics");
        assert!(before.wal_bytes > 0);
        let outcome = store.run_lifecycle(&policy).expect("reclaim WAL");
        assert!(matches!(
            outcome,
            LifecycleOutcome::SnapshotCreated {
                reclaimed_wal_bytes,
                ..
            } if reclaimed_wal_bytes == before.wal_bytes
        ));
        assert_eq!(
            store
                .lifecycle_diagnostics()
                .expect("post-reclaim diagnostics")
                .wal_bytes,
            0
        );
    }
    let expected = store.scan_prefix("").expect("expected state");
    drop(store);

    let recovered = open(&directory);
    assert_eq!(
        recovered.scan_prefix("").expect("recovered state"),
        expected
    );
}

#[test]
fn startup_removes_only_known_abandoned_temporary_files() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(9)).expect("commit");
    store.create_snapshot().expect("create snapshot");
    drop(store);

    let known = [
        "snapshot.tmp",
        "snapshot.reclaim.tmp",
        "store.wal.recovery.tmp",
        "store.state.tmp",
    ];
    for name in known {
        fs::write(directory.path().join(name), b"abandoned").expect("write temporary file");
    }
    let unrelated = directory.path().join("operator-note.tmp");
    fs::write(&unrelated, b"retain").expect("write unrelated file");

    let recovered = open(&directory);
    assert_eq!(recovered.len().expect("record count"), 1);
    for name in known {
        assert!(!directory.path().join(name).exists(), "{name}");
    }
    assert_eq!(fs::read(unrelated).expect("read unrelated file"), b"retain");
}

#[test]
fn reclaimed_store_rejects_missing_or_corrupt_authoritative_files() {
    let corrupt_snapshot_directory = TempDir::new().expect("snapshot directory");
    let store = open(&corrupt_snapshot_directory);
    store.put("key".to_owned(), record(1)).expect("commit");
    store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("reclaim WAL");
    drop(store);
    let snapshot_path = corrupt_snapshot_directory.path().join("snapshot.bin");
    let wal_path = corrupt_snapshot_directory.path().join("store.wal");
    let mut corrupt_snapshot = fs::read(&snapshot_path).expect("read snapshot");
    *corrupt_snapshot.last_mut().expect("snapshot checksum") ^= 0xff;
    fs::write(&snapshot_path, &corrupt_snapshot).expect("write corrupt snapshot");
    let wal_before = fs::read(&wal_path).expect("read WAL");

    for _ in 0..2 {
        assert!(matches!(
            DurableStore::open(corrupt_snapshot_directory.path(), DurabilityLevel::Sync),
            Err(moirai_durable_store::DurableError::InvalidSnapshot(_))
        ));
        assert_eq!(
            fs::read(&snapshot_path).expect("snapshot preserved"),
            corrupt_snapshot
        );
        assert_eq!(fs::read(&wal_path).expect("WAL preserved"), wal_before);
    }

    let missing_snapshot_directory = TempDir::new().expect("missing snapshot directory");
    let store = open(&missing_snapshot_directory);
    store.put("key".to_owned(), record(2)).expect("commit");
    store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("reclaim WAL");
    drop(store);
    fs::remove_file(missing_snapshot_directory.path().join("snapshot.bin"))
        .expect("remove snapshot");
    assert!(matches!(
        DurableStore::open(missing_snapshot_directory.path(), DurabilityLevel::Sync),
        Err(moirai_durable_store::DurableError::RequiredSnapshotMissing)
    ));

    let corrupt_state_directory = TempDir::new().expect("state directory");
    let store = open(&corrupt_state_directory);
    store.put("key".to_owned(), record(3)).expect("commit");
    store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("reclaim WAL");
    drop(store);
    let state_path = corrupt_state_directory.path().join("store.state");
    let mut corrupt_state = fs::read(&state_path).expect("read state marker");
    *corrupt_state.last_mut().expect("state checksum") ^= 0xff;
    fs::write(&state_path, &corrupt_state).expect("write corrupt state marker");
    assert!(matches!(
        DurableStore::open(corrupt_state_directory.path(), DurabilityLevel::Sync),
        Err(moirai_durable_store::DurableError::InvalidStoreState(_))
    ));
    assert_eq!(
        fs::read(state_path).expect("state marker preserved"),
        corrupt_state
    );
}

#[cfg(unix)]
#[test]
fn startup_removes_dangling_known_temporary_symlink_without_following_it() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new().expect("temporary directory");
    let dangling_target = directory.path().join("missing-target");
    let temporary = directory.path().join("snapshot.tmp");
    symlink(&dangling_target, &temporary).expect("create dangling symlink");

    let store = open(&directory);

    assert!(store.is_empty().expect("empty store"));
    assert!(!temporary.exists());
    assert!(fs::symlink_metadata(&temporary).is_err());
    assert!(!dangling_target.exists());
}
