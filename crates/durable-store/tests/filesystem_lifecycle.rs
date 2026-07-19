#![allow(missing_docs)]

use std::fs;

use moirai_durable_store::{DurabilityLevel, DurableError, DurableStore};
use tempfile::TempDir;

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
