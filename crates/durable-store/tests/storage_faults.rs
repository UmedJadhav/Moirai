#![allow(missing_docs)]

use std::{
    fs,
    sync::{Arc, Mutex},
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, LifecyclePolicy, RecoveryStop, SnapshotCorruption,
    SnapshotTrigger, StorageEvent, StorageEventMoment, StorageFailure, StorageFaultEffect,
    StorageFaultPlan, StorageFaultPoint, StorageOperation, StorageTarget,
};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid record");
    data
}

const fn point(operation: StorageOperation, target: StorageTarget) -> StorageFaultPoint {
    StorageFaultPoint::new(operation, target)
}

fn open_with_plan(
    directory: &TempDir,
    durability: DurabilityLevel,
    plan: StorageFaultPlan,
) -> DurableStore {
    DurableStore::open_with_faults(directory.path(), durability, plan)
        .expect("open store")
        .0
}

fn assert_io_failure(error: DurableError, failure: StorageFailure) {
    let DurableError::Io(source) = error else {
        panic!("expected I/O failure, got {error:?}");
    };
    let expected = match failure {
        StorageFailure::DiskFull => (std::io::ErrorKind::StorageFull, "capacity exhaustion"),
        StorageFailure::PermissionDenied => {
            (std::io::ErrorKind::PermissionDenied, "permission denial")
        }
        StorageFailure::ReadOnlyFilesystem => (
            std::io::ErrorKind::ReadOnlyFilesystem,
            "read-only filesystem",
        ),
        StorageFailure::InputOutput => (std::io::ErrorKind::Other, "input/output failure"),
    };
    assert_eq!(source.kind(), expected.0);
    assert!(source.to_string().contains(expected.1), "{source}");
}

#[derive(Debug, Clone, Copy)]
enum SnapshotDamage {
    Missing,
    Truncated,
    Magic,
    Length,
    Checksum,
    Payload,
}

fn snapshot_damage(
    clean: &[u8],
    damage: SnapshotDamage,
) -> (Option<Vec<u8>>, Option<SnapshotCorruption>) {
    match damage {
        SnapshotDamage::Missing => (None, None),
        SnapshotDamage::Truncated => (
            Some(clean[..3].to_vec()),
            Some(SnapshotCorruption::TruncatedHeader),
        ),
        SnapshotDamage::Magic => {
            let mut bytes = clean.to_vec();
            bytes[0] ^= 0x5a;
            (Some(bytes), Some(SnapshotCorruption::InvalidMagic))
        }
        SnapshotDamage::Length => {
            let mut bytes = clean.to_vec();
            let declared = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]])
                .checked_add(1)
                .expect("snapshot payload length");
            bytes[6..10].copy_from_slice(&declared.to_le_bytes());
            (
                Some(bytes),
                Some(SnapshotCorruption::InvalidLength {
                    declared_payload_bytes: declared,
                    actual_file_bytes: u64::try_from(clean.len()).expect("snapshot file length"),
                }),
            )
        }
        SnapshotDamage::Checksum => {
            let mut bytes = clean.to_vec();
            *bytes.last_mut().expect("snapshot checksum") ^= 0xff;
            (Some(bytes), Some(SnapshotCorruption::ChecksumMismatch))
        }
        SnapshotDamage::Payload => {
            let mut bytes = clean.to_vec();
            bytes[10] = b'!';
            let checksum_offset = bytes.len() - 4;
            let checksum = test_crc32(&bytes[..checksum_offset]);
            bytes[checksum_offset..].copy_from_slice(&checksum.to_le_bytes());
            (Some(bytes), Some(SnapshotCorruption::InvalidPayload))
        }
    }
}

fn test_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

#[test]
fn operation_catalog_covers_every_durable_boundary() {
    assert_eq!(
        StorageOperation::ALL,
        [
            StorageOperation::Write,
            StorageOperation::Flush,
            StorageOperation::SyncData,
            StorageOperation::SyncAll,
            StorageOperation::Rename,
            StorageOperation::Metadata,
            StorageOperation::SetLen,
            StorageOperation::Remove,
            StorageOperation::Open,
            StorageOperation::Seek,
            StorageOperation::DirectorySync,
        ]
    );
}

#[test]
fn pre_append_capacity_permission_and_read_only_failures_leave_handle_usable() {
    for failure in [
        StorageFailure::DiskFull,
        StorageFailure::PermissionDenied,
        StorageFailure::ReadOnlyFilesystem,
    ] {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().once(
            point(StorageOperation::Write, StorageTarget::Wal),
            StorageFaultEffect::Error(failure),
        );
        let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);
        let initial_position = store.wal_position();

        let mut transaction = store.begin().expect("begin failing transaction");
        transaction
            .put("failed".to_owned(), record(1))
            .expect("buffer value");
        assert_io_failure(transaction.commit().expect_err("commit must fail"), failure);

        assert_eq!(store.wal_position(), initial_position);
        assert!(store.get("failed").expect("read after failure").is_none());
        store
            .put("working".to_owned(), record(2))
            .expect("a pre-append failure must not poison the handle");
    }
}

#[test]
fn zero_byte_short_write_is_known_safe_and_does_not_poison() {
    let directory = TempDir::new().expect("temporary directory");
    let plan = StorageFaultPlan::new().once(
        point(StorageOperation::Write, StorageTarget::Wal),
        StorageFaultEffect::PartialWrite {
            bytes: 0,
            failure: StorageFailure::DiskFull,
        },
    );
    let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);
    let mut transaction = store.begin().expect("begin failing transaction");
    transaction
        .put("failed".to_owned(), record(1))
        .expect("buffer value");

    assert_io_failure(
        transaction.commit().expect_err("commit must fail"),
        StorageFailure::DiskFull,
    );
    store
        .put("working".to_owned(), record(2))
        .expect("zero written bytes preserve handle safety");
}

#[test]
fn successful_short_write_emits_success_only_after_the_frame_is_complete() {
    let directory = TempDir::new().expect("temporary directory");
    let events = Arc::new(Mutex::new(Vec::<StorageEvent>::new()));
    let observed = Arc::clone(&events);
    let success_lengths = Arc::new(Mutex::new(Vec::<u64>::new()));
    let observed_lengths = Arc::clone(&success_lengths);
    let wal_path = directory.path().join("store.wal");
    let write_point = point(StorageOperation::Write, StorageTarget::Wal);
    let plan = StorageFaultPlan::new()
        .once(write_point, StorageFaultEffect::ShortWrite { bytes: 7 })
        .with_observer(move |event| {
            if event.point == write_point && event.moment == StorageEventMoment::AfterSuccess {
                observed_lengths
                    .lock()
                    .expect("length lock")
                    .push(fs::metadata(&wal_path).expect("WAL metadata").len());
            }
            observed.lock().expect("event lock").push(event);
        });
    let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);

    store
        .put("short-write".to_owned(), record(6))
        .expect("write loop must complete the frame");
    drop(store);

    let write_events = events
        .lock()
        .expect("event lock")
        .iter()
        .copied()
        .filter(|event| event.point == write_point)
        .collect::<Vec<_>>();
    assert_eq!(
        write_events,
        vec![
            StorageEvent {
                point: write_point,
                occurrence: 1,
                moment: StorageEventMoment::Before,
            },
            StorageEvent {
                point: write_point,
                occurrence: 1,
                moment: StorageEventMoment::AfterSuccess,
            },
        ]
    );
    let lengths = success_lengths.lock().expect("length lock");
    assert_eq!(lengths.len(), 1);
    assert!(lengths[0] > 7, "success preceded the remainder write");
    let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("reopen complete frame")
        .0;
    assert!(recovered.get("short-write").expect("read record").is_some());
}

#[test]
fn every_torn_write_prefix_poisons_and_recovers_without_partial_publication() {
    for prefix_length in [1, 8, 31] {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().once(
            point(StorageOperation::Write, StorageTarget::Wal),
            StorageFaultEffect::PartialWrite {
                bytes: prefix_length,
                failure: StorageFailure::DiskFull,
            },
        );
        let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);
        let mut transaction = store.begin().expect("begin transaction");
        transaction
            .put("torn".to_owned(), record(7))
            .expect("buffer value");

        assert_io_failure(
            transaction.commit().expect_err("torn commit must fail"),
            StorageFailure::DiskFull,
        );
        assert!(matches!(store.begin(), Err(DurableError::StorePoisoned)));
        assert!(store.get("torn").is_err());
        drop(store);

        let (recovered, report) =
            DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("recover torn WAL");
        assert_eq!(report.replayed_transactions, 0);
        assert!(matches!(report.stop, RecoveryStop::Truncated));
        assert!(
            recovered
                .get("torn")
                .expect("read recovered state")
                .is_none()
        );
        assert_eq!(recovered.wal_position(), 0);
    }
}

#[test]
fn flush_and_data_sync_failures_poison_until_recovery() {
    for (durability, operation) in [
        (DurabilityLevel::Flush, StorageOperation::Flush),
        (DurabilityLevel::Sync, StorageOperation::SyncData),
    ] {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().on_occurrence(
            point(operation, StorageTarget::Wal),
            1,
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        );
        let store = open_with_plan(&directory, durability, plan);
        let mut transaction = store.begin().expect("begin transaction");
        transaction
            .put("committed-frame".to_owned(), record(5))
            .expect("buffer value");

        assert_io_failure(
            transaction
                .commit()
                .expect_err("durability operation must fail"),
            StorageFailure::InputOutput,
        );
        assert!(matches!(store.begin(), Err(DurableError::StorePoisoned)));
        drop(store);

        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("reopen store")
            .0;
        assert!(
            recovered
                .get("committed-frame")
                .expect("read recovered state")
                .is_some()
        );
    }
}

#[test]
fn snapshot_write_sync_rename_and_directory_sync_failures_are_retryable() {
    let cases = [
        (
            point(StorageOperation::Write, StorageTarget::SnapshotTemporary),
            1,
        ),
        (
            point(StorageOperation::SyncAll, StorageTarget::SnapshotTemporary),
            1,
        ),
        (point(StorageOperation::Rename, StorageTarget::Snapshot), 1),
        (
            point(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            4,
        ),
    ];

    for (fault_point, occurrence) in cases {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().on_occurrence(
            fault_point,
            occurrence,
            StorageFaultEffect::Error(StorageFailure::PermissionDenied),
        );
        let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);
        store.put("key".to_owned(), record(3)).expect("seed value");

        assert_io_failure(
            store.create_snapshot().expect_err("snapshot must fail"),
            StorageFailure::PermissionDenied,
        );
        store
            .put("after-failure".to_owned(), record(4))
            .expect("snapshot failure must release the writer and preserve WAL use");
        store.create_snapshot().expect("snapshot retry");
        drop(store);

        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("recover after snapshot retry")
            .0;
        assert_eq!(recovered.len().expect("record count"), 2);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the boundary matrix is kept inline so each fault expectation is auditable"
)]
fn lifecycle_faults_preserve_a_recoverable_generation_and_poison_only_after_wal_publication() {
    let cases = [
        (
            point(StorageOperation::Write, StorageTarget::SnapshotTemporary),
            2,
            false,
        ),
        (
            point(StorageOperation::SyncAll, StorageTarget::SnapshotTemporary),
            2,
            false,
        ),
        (
            point(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            4,
            false,
        ),
        (
            point(StorageOperation::Write, StorageTarget::StoreStateTemporary),
            1,
            false,
        ),
        (
            point(
                StorageOperation::SyncAll,
                StorageTarget::StoreStateTemporary,
            ),
            1,
            false,
        ),
        (
            point(StorageOperation::Rename, StorageTarget::StoreState),
            1,
            false,
        ),
        (
            point(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            5,
            false,
        ),
        (
            point(
                StorageOperation::SetLen,
                StorageTarget::WalRecoveryTemporary,
            ),
            1,
            false,
        ),
        (
            point(
                StorageOperation::SyncData,
                StorageTarget::WalRecoveryTemporary,
            ),
            1,
            false,
        ),
        (
            point(StorageOperation::Rename, StorageTarget::Wal),
            1,
            false,
        ),
        (
            point(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            6,
            true,
        ),
        (point(StorageOperation::Open, StorageTarget::Wal), 1, true),
        (point(StorageOperation::Seek, StorageTarget::Wal), 1, true),
        (
            point(StorageOperation::Rename, StorageTarget::Snapshot),
            2,
            true,
        ),
        (
            point(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            7,
            true,
        ),
    ];

    for (fault_point, occurrence, wal_published) in cases {
        let directory = TempDir::new().expect("temporary directory");
        let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open seed store")
            .0;
        store.put("key".to_owned(), record(21)).expect("seed value");
        let wal_bytes = store.wal_position();
        drop(store);
        let plan = StorageFaultPlan::new().on_occurrence(
            fault_point,
            occurrence,
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        );
        let store = open_with_plan(&directory, DurabilityLevel::Sync, plan);

        let error = store
            .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
            .expect_err("configured lifecycle boundary must fail");
        assert_eq!(
            matches!(error, DurableError::LifecyclePublicationUncertain { .. }),
            wal_published,
            "{fault_point:?}"
        );
        assert_eq!(
            matches!(store.begin(), Err(DurableError::StorePoisoned)),
            wal_published,
            "{fault_point:?}"
        );
        drop(store);

        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("recover lifecycle failure")
            .0;
        assert!(recovered.get("key").expect("read seed value").is_some());
        let diagnostics = recovered
            .lifecycle_diagnostics()
            .expect("lifecycle diagnostics");
        assert_eq!(
            diagnostics.wal_bytes,
            if wal_published { 0 } else { wal_bytes },
            "{fault_point:?}"
        );
        assert!(!directory.path().join("snapshot.tmp").exists());
        assert!(!directory.path().join("snapshot.reclaim.tmp").exists());
        assert!(!directory.path().join("store.wal.recovery.tmp").exists());
    }
}

#[test]
fn reclaimed_store_rejects_missing_or_damaged_required_snapshot_without_mutation() {
    for damage in [
        SnapshotDamage::Missing,
        SnapshotDamage::Truncated,
        SnapshotDamage::Magic,
        SnapshotDamage::Length,
        SnapshotDamage::Checksum,
        SnapshotDamage::Payload,
    ] {
        let directory = TempDir::new().expect("temporary directory");
        let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open seed store")
            .0;
        store
            .put("left".to_owned(), record(31))
            .expect("left value");
        store
            .put("right".to_owned(), record(47))
            .expect("right value");
        let expected = store.scan_prefix("").expect("expected state");
        store
            .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
            .expect("reclaim WAL");
        drop(store);

        let snapshot_path = directory.path().join("snapshot.bin");
        let wal_path = directory.path().join("store.wal");
        let marker_path = directory.path().join("store.state");
        let clean_snapshot = fs::read(&snapshot_path).expect("read clean snapshot");
        let wal = fs::read(&wal_path).expect("read reclaimed WAL");
        let marker = fs::read(&marker_path).expect("read store-state marker");
        assert!(wal.is_empty(), "{damage:?}");
        let (damaged_snapshot, expected_corruption) = snapshot_damage(&clean_snapshot, damage);
        match &damaged_snapshot {
            Some(bytes) => fs::write(&snapshot_path, bytes).expect("write damaged snapshot"),
            None => fs::remove_file(&snapshot_path).expect("remove required snapshot"),
        }

        for attempt in 0..3 {
            let error = DurableStore::open(directory.path(), DurabilityLevel::Sync)
                .expect_err("required snapshot damage must reject open");
            match expected_corruption {
                Some(expected_corruption) => assert!(
                    matches!(error, DurableError::InvalidSnapshot(actual) if actual == expected_corruption),
                    "{damage:?} attempt {attempt}: {error:?}"
                ),
                None => assert!(
                    matches!(error, DurableError::RequiredSnapshotMissing),
                    "{damage:?} attempt {attempt}: {error:?}"
                ),
            }
            assert_eq!(fs::read(&wal_path).expect("read unchanged WAL"), wal);
            assert_eq!(
                fs::read(&marker_path).expect("read unchanged marker"),
                marker
            );
            match &damaged_snapshot {
                Some(bytes) => assert_eq!(
                    fs::read(&snapshot_path).expect("read unchanged snapshot"),
                    *bytes
                ),
                None => assert!(!snapshot_path.exists()),
            }
        }

        fs::write(&snapshot_path, clean_snapshot).expect("restore clean snapshot");
        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open restored snapshot")
            .0;
        assert_eq!(
            recovered.scan_prefix("").expect("recovered state"),
            expected
        );
    }
}

#[test]
fn metadata_failures_before_snapshot_and_wal_existence_checks_are_not_absence() {
    for target in [StorageTarget::Snapshot, StorageTarget::Wal] {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().once(
            point(StorageOperation::Metadata, target),
            StorageFaultEffect::Error(StorageFailure::PermissionDenied),
        );

        let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect_err("existence check must preserve metadata failure");
        assert_io_failure(error, StorageFailure::PermissionDenied);
        assert!(!directory.path().join("store.wal").exists());
    }
}

#[test]
fn every_recovery_prepublication_failure_preserves_authoritative_wal_bytes() {
    let cases = [
        (
            point(
                StorageOperation::SetLen,
                StorageTarget::WalRecoveryTemporary,
            ),
            StorageFaultEffect::Error(StorageFailure::PermissionDenied),
        ),
        (
            point(StorageOperation::Write, StorageTarget::WalRecoveryTemporary),
            StorageFaultEffect::Error(StorageFailure::DiskFull),
        ),
        (
            point(StorageOperation::Write, StorageTarget::WalRecoveryTemporary),
            StorageFaultEffect::PartialWrite {
                bytes: 5,
                failure: StorageFailure::DiskFull,
            },
        ),
        (
            point(
                StorageOperation::SyncData,
                StorageTarget::WalRecoveryTemporary,
            ),
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        ),
        (
            point(StorageOperation::Rename, StorageTarget::Wal),
            StorageFaultEffect::Error(StorageFailure::PermissionDenied),
        ),
    ];

    for (fault_point, effect) in cases {
        let directory = TempDir::new().expect("temporary directory");
        let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open store")
            .0;
        store.put("key".to_owned(), record(12)).expect("seed value");
        drop(store);
        let wal_path = directory.path().join("store.wal");
        let mut damaged = fs::read(&wal_path).expect("read WAL");
        damaged.extend_from_slice(b"damaged suffix");
        fs::write(&wal_path, &damaged).expect("append damaged suffix");
        let plan = StorageFaultPlan::new().once(fault_point, effect);

        DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect_err("prepublication boundary must fail");
        assert_eq!(
            fs::read(&wal_path).expect("read authoritative WAL"),
            damaged,
            "boundary {fault_point:?} changed the authoritative WAL"
        );

        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("retry recovery")
            .0;
        assert!(recovered.get("key").expect("read record").is_some());
    }
}

#[test]
fn directory_sync_failure_after_recovery_rename_reports_publication_uncertainty() {
    let directory = TempDir::new().expect("temporary directory");
    let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store")
        .0;
    store.put("key".to_owned(), record(13)).expect("seed value");
    drop(store);
    let wal_path = directory.path().join("store.wal");
    let clean = fs::read(&wal_path).expect("read clean WAL");
    let mut damaged = clean.clone();
    damaged.extend_from_slice(b"torn suffix");
    fs::write(&wal_path, damaged).expect("append torn suffix");
    let plan = StorageFaultPlan::new().on_occurrence(
        point(
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
        ),
        3,
        StorageFaultEffect::Error(StorageFailure::InputOutput),
    );

    let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
        .expect_err("directory synchronization must fail");
    assert!(matches!(
        error,
        DurableError::RecoveryPublicationUncertain { .. }
    ));
    assert_eq!(fs::read(&wal_path).expect("read published WAL"), clean);

    let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("reopen published replacement")
        .0;
    assert!(recovered.get("key").expect("read record").is_some());
}

#[test]
fn recovery_metadata_and_truncate_failures_do_not_modify_inputs_or_hold_lease() {
    for fault_point in [
        point(StorageOperation::Metadata, StorageTarget::Wal),
        point(
            StorageOperation::SetLen,
            StorageTarget::WalRecoveryTemporary,
        ),
    ] {
        let directory = TempDir::new().expect("temporary directory");
        let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open store")
            .0;
        store.put("key".to_owned(), record(8)).expect("seed value");
        drop(store);
        let wal_path = directory.path().join("store.wal");
        let mut bytes = fs::read(&wal_path).expect("read WAL");
        bytes.extend_from_slice(b"incomplete");
        fs::write(&wal_path, &bytes).expect("append invalid tail");

        let plan = StorageFaultPlan::new().once(
            fault_point,
            StorageFaultEffect::Error(StorageFailure::ReadOnlyFilesystem),
        );
        let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect_err("recovery boundary must fail");
        assert_io_failure(error, StorageFailure::ReadOnlyFilesystem);
        assert_eq!(fs::read(&wal_path).expect("read unchanged WAL"), bytes);

        let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("failed open must release directory lease")
            .0;
        assert!(recovered.get("key").expect("read record").is_some());
    }
}

#[test]
fn snapshot_metadata_failure_is_non_destructive_and_releases_the_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store")
        .0;
    store.put("key".to_owned(), record(9)).expect("seed value");
    store.create_snapshot().expect("create snapshot");
    drop(store);
    let snapshot_path = directory.path().join("snapshot.bin");
    let wal_path = directory.path().join("store.wal");
    let snapshot_before = fs::read(&snapshot_path).expect("read snapshot");
    let wal_before = fs::read(&wal_path).expect("read WAL");
    let plan = StorageFaultPlan::new().once(
        point(StorageOperation::Metadata, StorageTarget::Snapshot),
        StorageFaultEffect::Error(StorageFailure::PermissionDenied),
    );

    let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
        .expect_err("snapshot metadata must fail");
    assert_io_failure(error, StorageFailure::PermissionDenied);
    assert_eq!(
        fs::read(&snapshot_path).expect("read unchanged snapshot"),
        snapshot_before
    );
    assert_eq!(fs::read(&wal_path).expect("read unchanged WAL"), wal_before);

    let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("failed open must release directory lease")
        .0;
    assert!(recovered.get("key").expect("read record").is_some());
}

#[test]
fn recovery_sync_failure_before_publication_is_non_destructive() {
    let directory = TempDir::new().expect("temporary directory");
    let store = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store")
        .0;
    store.put("key".to_owned(), record(11)).expect("seed value");
    drop(store);
    let wal_path = directory.path().join("store.wal");
    let mut before = fs::read(&wal_path).expect("read WAL");
    before.extend_from_slice(b"torn suffix");
    fs::write(&wal_path, &before).expect("append torn suffix");
    let plan = StorageFaultPlan::new().once(
        point(
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
        ),
        StorageFaultEffect::Error(StorageFailure::InputOutput),
    );

    let error = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
        .expect_err("recovery sync must fail");
    assert_io_failure(error, StorageFailure::InputOutput);
    assert_eq!(fs::read(&wal_path).expect("read unchanged WAL"), before);

    let recovered = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("reopen after sync failure")
        .0;
    assert!(recovered.get("key").expect("read record").is_some());
}

#[test]
fn observer_reports_exact_boundary_occurrence_and_outcome() {
    let directory = TempDir::new().expect("temporary directory");
    let events = Arc::new(Mutex::new(Vec::<StorageEvent>::new()));
    let observed = Arc::clone(&events);
    let write_point = point(StorageOperation::Write, StorageTarget::Wal);
    let plan = StorageFaultPlan::new()
        .once(
            write_point,
            StorageFaultEffect::Error(StorageFailure::DiskFull),
        )
        .with_observer(move |event| {
            observed.lock().expect("event lock").push(event);
        });
    let store = open_with_plan(&directory, DurabilityLevel::Memory, plan);

    assert!(store.put("key".to_owned(), record(1)).is_err());
    let write_events = events
        .lock()
        .expect("event lock")
        .iter()
        .copied()
        .filter(|event| event.point == write_point)
        .collect::<Vec<_>>();
    assert_eq!(
        write_events,
        vec![
            StorageEvent {
                point: write_point,
                occurrence: 1,
                moment: StorageEventMoment::Before,
            },
            StorageEvent {
                point: write_point,
                occurrence: 1,
                moment: StorageEventMoment::AfterFailure,
            },
        ]
    );
}
