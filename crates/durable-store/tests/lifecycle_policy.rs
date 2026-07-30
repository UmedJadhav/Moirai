#![allow(missing_docs)]

use std::{fs, num::NonZeroU64};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableStore, LifecycleOutcome, LifecyclePolicy, SnapshotRetention,
    SnapshotTrigger,
};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

#[cfg(feature = "durability-qualification")]
use moirai_durable_store::{
    DurableError, StorageFailure, StorageFaultEffect, StorageFaultPlan, StorageFaultPoint,
    StorageOperation, StorageTarget,
};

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

#[cfg(feature = "durability-qualification")]
#[test]
fn cleanup_failure_is_non_destructive_and_releases_the_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(5)).expect("commit");
    drop(store);
    let wal_before = fs::read(directory.path().join("store.wal")).expect("read WAL");
    let temporary = directory.path().join("snapshot.tmp");
    fs::write(&temporary, b"abandoned").expect("write temporary file");
    let plan = StorageFaultPlan::new().once(
        StorageFaultPoint::new(StorageOperation::Remove, StorageTarget::SnapshotTemporary),
        StorageFaultEffect::Error(StorageFailure::PermissionDenied),
    );

    let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
        .expect_err("cleanup must fail");
    assert!(
        matches!(error, DurableError::Io(source) if source.kind() == std::io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        fs::read(&temporary).expect("temporary preserved"),
        b"abandoned"
    );
    assert_eq!(
        fs::read(directory.path().join("store.wal")).expect("WAL preserved"),
        wal_before
    );

    let recovered = open(&directory);
    assert_eq!(recovered.len().expect("record count"), 1);
    assert!(!temporary.exists());
}

#[cfg(feature = "durability-qualification")]
#[test]
fn cleanup_metadata_and_directory_sync_failures_are_retryable() {
    let metadata_directory = TempDir::new().expect("metadata directory");
    let metadata_temporary = metadata_directory.path().join("snapshot.tmp");
    fs::write(&metadata_temporary, b"abandoned").expect("write temporary file");
    let metadata_plan = StorageFaultPlan::new().once(
        StorageFaultPoint::new(StorageOperation::Metadata, StorageTarget::SnapshotTemporary),
        StorageFaultEffect::Error(StorageFailure::PermissionDenied),
    );
    assert!(matches!(
        DurableStore::open_with_faults(
            metadata_directory.path(),
            DurabilityLevel::Sync,
            metadata_plan,
        ),
        Err(DurableError::Io(source)) if source.kind() == std::io::ErrorKind::PermissionDenied
    ));
    assert_eq!(
        fs::read(&metadata_temporary).expect("temporary preserved"),
        b"abandoned"
    );
    drop(open(&metadata_directory));
    assert!(!metadata_temporary.exists());

    let sync_directory = TempDir::new().expect("sync directory");
    let sync_temporary = sync_directory.path().join("snapshot.tmp");
    fs::write(&sync_temporary, b"abandoned").expect("write temporary file");
    let sync_point = StorageFaultPoint::new(
        StorageOperation::DirectorySync,
        StorageTarget::StoreDirectory,
    );
    let sync_plan = StorageFaultPlan::new().once(
        sync_point,
        StorageFaultEffect::Error(StorageFailure::InputOutput),
    );
    assert!(
        DurableStore::open_with_faults(sync_directory.path(), DurabilityLevel::Sync, sync_plan,)
            .is_err()
    );
    assert!(!sync_temporary.exists());

    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = std::sync::Arc::clone(&events);
    let retry_plan = StorageFaultPlan::new().with_observer(move |event| {
        observed.lock().expect("event lock").push(event);
    });
    let retry =
        DurableStore::open_with_faults(sync_directory.path(), DurabilityLevel::Sync, retry_plan)
            .expect("retry cleanup")
            .0;
    assert!(retry.is_empty().expect("empty store"));
    assert!(events.lock().expect("event lock").iter().any(|event| {
        event.point == sync_point
            && event.moment == moirai_durable_store::StorageEventMoment::AfterSuccess
    }));
}

#[cfg(feature = "durability-qualification")]
#[test]
fn post_rename_open_and_seek_failures_poison_handle_and_diagnostics() {
    for operation in [StorageOperation::Open, StorageOperation::Seek] {
        let directory = TempDir::new().expect("temporary directory");
        let seeded = open(&directory);
        seeded.put("key".to_owned(), record(8)).expect("commit");
        drop(seeded);
        let plan = StorageFaultPlan::new().once(
            StorageFaultPoint::new(operation, StorageTarget::Wal),
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        );
        let store = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect("open with plan")
            .0;

        assert!(matches!(
            store.run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always)),
            Err(DurableError::LifecyclePublicationUncertain { .. })
        ));
        assert!(matches!(store.begin(), Err(DurableError::StorePoisoned)));
        assert!(matches!(
            store.lifecycle_diagnostics(),
            Err(DurableError::StorePoisoned)
        ));
        drop(store);

        let recovered = open(&directory);
        assert!(recovered.get("key").expect("read recovered key").is_some());
        assert_eq!(
            recovered
                .lifecycle_diagnostics()
                .expect("recovered diagnostics")
                .wal_bytes,
            0
        );
    }
}

#[cfg(feature = "durability-qualification")]
#[test]
fn prepublication_reclamation_failure_restores_wal_cursor_for_reuse() {
    let directory = TempDir::new().expect("temporary directory");
    let seeded = open(&directory);
    seeded.put("before".to_owned(), record(1)).expect("commit");
    drop(seeded);
    let plan = StorageFaultPlan::new().once(
        StorageFaultPoint::new(
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
        ),
        StorageFaultEffect::Error(StorageFailure::InputOutput),
    );
    let store = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
        .expect("open with plan")
        .0;

    assert!(
        store
            .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
            .is_err()
    );
    store
        .put("after".to_owned(), record(2))
        .expect("safe handle remains appendable");
    drop(store);

    let recovered = open(&directory);
    assert!(recovered.get("before").expect("read before").is_some());
    assert!(recovered.get("after").expect("read after").is_some());
}

#[cfg(feature = "durability-qualification")]
#[test]
fn interrupted_reclamation_recovers_through_the_prepared_snapshot() {
    let cases = [
        (
            StorageFaultPoint::new(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            6,
        ),
        (
            StorageFaultPoint::new(StorageOperation::Rename, StorageTarget::Snapshot),
            2,
        ),
        (
            StorageFaultPoint::new(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            7,
        ),
    ];

    for (point, occurrence) in cases {
        let directory = TempDir::new().expect("temporary directory");
        let seeded = open(&directory);
        seeded.put("a".to_owned(), record(1)).expect("first commit");
        seeded
            .put("b".to_owned(), record(2))
            .expect("second commit");
        let expected = seeded.scan_prefix("").expect("expected state");
        drop(seeded);
        let plan = StorageFaultPlan::new().on_occurrence(
            point,
            occurrence,
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        );
        let store = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect("open with fault plan")
            .0;

        assert!(matches!(
            store.run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always)),
            Err(DurableError::LifecyclePublicationUncertain { .. })
        ));
        drop(store);

        let recovered = open(&directory);
        assert_eq!(
            recovered.scan_prefix("").expect("recovered state"),
            expected
        );
        let diagnostics = recovered
            .lifecycle_diagnostics()
            .expect("recovered diagnostics");
        assert_eq!(diagnostics.wal_bytes, 0);
        assert_eq!(diagnostics.recovery_floor, 0);
        assert_eq!(
            diagnostics
                .last_successful_snapshot
                .expect("snapshot info")
                .wal_position,
            0
        );
    }
}
