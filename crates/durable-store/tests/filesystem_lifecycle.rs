#![allow(missing_docs)]

use std::fs;

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore, RecoveryStop};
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
fn nondirectory_store_root_is_rejected_without_mutation() {
    let directory = TempDir::new().expect("temporary directory");
    let root = directory.path().join("database");
    fs::write(&root, b"operator data").expect("write root file");

    assert!(matches!(
        DurableStore::open(&root, DurabilityLevel::Sync),
        Err(DurableError::UntrustedDirectory {
            path,
            reason: moirai_durable_store::StoreDirectoryTrustViolation::NotDirectory,
        }) if path == root
    ));
    assert_eq!(
        fs::read(&root).expect("read unchanged file"),
        b"operator data"
    );
}

#[test]
fn parent_traversal_is_rejected_before_creating_intermediate_directories() {
    let directory = TempDir::new().expect("temporary directory");
    let stray = directory.path().join("missing");
    let database = directory.path().join("database");
    let configured = stray.join("..").join("database");

    assert!(matches!(
        DurableStore::open(&configured, DurabilityLevel::Sync),
        Err(DurableError::InvalidDirectoryPath(path)) if path == configured
    ));
    assert!(!stray.exists());
    assert!(!database.exists());
}

#[cfg(unix)]
#[test]
fn writable_existing_store_root_is_rejected_without_mutation() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new().expect("temporary directory");
    let root = directory.path().join("database");
    fs::create_dir(&root).expect("create database directory");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("expose database");

    assert!(matches!(
        DurableStore::open(&root, DurabilityLevel::Sync),
        Err(DurableError::UntrustedDirectory {
            path,
            reason: moirai_durable_store::StoreDirectoryTrustViolation::WritableByOthers,
        }) if path == root
    ));
    assert!(
        fs::read_dir(&root)
            .expect("read unchanged directory")
            .next()
            .is_none()
    );
    assert_eq!(
        fs::metadata(&root)
            .expect("inspect unchanged directory")
            .permissions()
            .mode()
            & 0o777,
        0o777
    );
}

#[cfg(unix)]
#[test]
fn symlinked_store_root_is_rejected_without_following_it() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new().expect("temporary directory");
    let outside = directory.path().join("outside");
    let root = directory.path().join("database");
    fs::create_dir(&outside).expect("create outside directory");
    symlink(&outside, &root).expect("link database directory");

    assert!(matches!(
        DurableStore::open(&root, DurabilityLevel::Sync),
        Err(DurableError::UntrustedDirectory {
            path,
            reason: moirai_durable_store::StoreDirectoryTrustViolation::SymbolicLink,
        }) if path == root
    ));
    assert!(
        fs::read_dir(&outside)
            .expect("read untouched outside directory")
            .next()
            .is_none()
    );
}

#[test]
fn directory_lease_remains_held_until_the_last_clone_drops() {
    let directory = TempDir::new().expect("temporary directory");
    let first = open(&directory);
    let clone = first.clone();
    let canonical_directory = fs::canonicalize(directory.path()).expect("canonical directory");
    drop(first);

    assert!(matches!(
        DurableStore::open(directory.path(), DurabilityLevel::Sync),
        Err(DurableError::DirectoryAlreadyOpen(path)) if path == canonical_directory
    ));

    drop(clone);
    let reopened = open(&directory);
    assert!(reopened.is_empty().expect("empty reopened store"));
}

#[test]
fn abandoned_snapshot_temporary_file_is_removed_without_affecting_recovery() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("before".to_owned(), record(1)).expect("commit");
    store.create_snapshot().expect("create snapshot");
    store.put("after".to_owned(), record(2)).expect("commit");
    let expected = store.scan_prefix("").expect("expected state");
    drop(store);

    let temporary_path = directory.path().join("snapshot.tmp");
    let abandoned = b"incomplete snapshot publication";
    fs::write(&temporary_path, abandoned).expect("write abandoned temporary file");

    let (first, first_report) =
        DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("first recovery");
    assert_eq!(first_report.snapshot_records, 1);
    assert_eq!(first_report.replayed_transactions, 1);
    assert_eq!(first_report.stop, RecoveryStop::Clean);
    assert_eq!(
        first.scan_prefix("").expect("first recovered state"),
        expected
    );
    assert!(!temporary_path.exists());
    drop(first);

    let (second, second_report) =
        DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("second recovery");
    assert_eq!(second_report, first_report);
    assert_eq!(
        second.scan_prefix("").expect("second recovered state"),
        expected
    );
    assert!(!temporary_path.exists());
}

#[test]
fn snapshot_publication_replaces_an_abandoned_temporary_file() {
    let directory = TempDir::new().expect("temporary directory");
    let store = open(&directory);
    store.put("key".to_owned(), record(7)).expect("commit");
    let expected_position = store.wal_position();
    let temporary_path = directory.path().join("snapshot.tmp");
    let snapshot_path = directory.path().join("snapshot.bin");
    fs::write(&temporary_path, b"stale bytes").expect("write stale temporary file");

    let published_position = store.create_snapshot().expect("publish snapshot");

    assert_eq!(published_position, expected_position);
    assert!(snapshot_path.is_file());
    assert!(!temporary_path.exists());
    drop(store);

    let (recovered, report) =
        DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("recover snapshot");
    assert_eq!(report.snapshot_records, 1);
    assert_eq!(report.replayed_transactions, 0);
    assert_eq!(report.valid_wal_bytes, expected_position);
    assert_eq!(report.stop, RecoveryStop::Clean);
    assert_eq!(recovered.get("key").expect("read key"), Some(record(7)));
}
