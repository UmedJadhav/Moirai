//! Adversarial public-API qualification for backup and restore.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use moirai_backup::{
    BackupError, BackupLimits, BackupOptions, DirectoryTrustViolation, MANIFEST_FILE_NAME,
    RestoreOptions, StoreIdentity, create_backup, restore_backup, validate_operator_directory,
    verify_backup,
};
use moirai_core_types::TensorData;
use moirai_durable_store::{DurabilityLevel, DurableStore, LifecyclePolicy, SnapshotTrigger};
use moirai_store_validator::{ValidationPolicy, validate_store};
use moirai_tensor_store::KeyValueStore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "moirai-backup-api-{}-{sequence}-{label}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("protect isolated test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_store(path: &Path, records: usize, reclaim: bool) -> Vec<(String, Value)> {
    let (store, _) =
        DurableStore::open(path, DurabilityLevel::Sync).expect("create durable source store");
    for index in 0..records {
        store
            .put(format!("record/{index:05}"), TensorData::default())
            .expect("insert source record");
    }
    if reclaim {
        store
            .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
            .expect("publish source snapshot and reclaim WAL");
    }
    let expected = store
        .scan_prefix("")
        .expect("capture source state")
        .into_iter()
        .map(|(key, value)| {
            (
                key,
                serde_json::to_value(value).expect("encode source value"),
            )
        })
        .collect();
    drop(store);
    expected
}

fn assert_restored_state(path: &Path, expected: &[(String, Value)]) {
    let (store, _) =
        DurableStore::open(path, DurabilityLevel::Sync).expect("open restored durable store");
    let restored = store
        .scan_prefix("")
        .expect("read restored state")
        .into_iter()
        .map(|(key, value)| {
            (
                key,
                serde_json::to_value(value).expect("encode restored value"),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(restored, expected);
    validate_store(&store, &ValidationPolicy::all()).expect("validate restored durable store");
}

fn directory_bytes(path: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(path)
        .expect("read directory")
        .map(|entry| {
            let entry = entry.expect("read directory entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("test filename is UTF-8");
            let bytes = fs::read(entry.path()).expect("read regular test file");
            (name, bytes)
        })
        .collect()
}

fn directory_names(path: &Path) -> BTreeSet<String> {
    fs::read_dir(path)
        .expect("read parent directory")
        .map(|entry| {
            entry
                .expect("read parent entry")
                .file_name()
                .into_string()
                .expect("test filename is UTF-8")
        })
        .collect()
}

fn directory_tree_bytes(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn visit(root: &Path, current: &Path, entries: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for entry in fs::read_dir(current).expect("read directory tree") {
            let entry = entry.expect("read tree entry");
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .expect("tree entry is below root")
                .to_string_lossy()
                .into_owned();
            let metadata = fs::symlink_metadata(&path).expect("inspect tree entry");
            if metadata.is_dir() {
                entries.insert(relative, None);
                visit(root, &path, entries);
            } else {
                entries.insert(relative, Some(fs::read(path).expect("read tree file")));
            }
        }
    }

    let mut entries = BTreeMap::new();
    visit(root, root, &mut entries);
    entries
}

fn copy_backup(source: &Path, destination: &Path) {
    fs::create_dir(destination).expect("create backup copy");
    for entry in fs::read_dir(source).expect("read backup") {
        let entry = entry.expect("read backup entry");
        fs::copy(entry.path(), destination.join(entry.file_name())).expect("copy backup file");
    }
}

fn read_manifest(backup: &Path) -> Value {
    serde_json::from_slice(
        &fs::read(backup.join(MANIFEST_FILE_NAME)).expect("read backup manifest"),
    )
    .expect("decode backup manifest")
}

fn write_manifest(backup: &Path, manifest: &Value) {
    let mut bytes = serde_json::to_vec_pretty(manifest).expect("encode backup manifest");
    bytes.push(b'\n');
    fs::write(backup.join(MANIFEST_FILE_NAME), bytes).expect("write backup manifest");
}

fn manifest_file_mut<'a>(manifest: &'a mut Value, path: &str) -> &'a mut Value {
    manifest["files"]
        .as_array_mut()
        .expect("manifest file list")
        .iter_mut()
        .find(|entry| entry["path"] == path)
        .expect("manifest payload entry")
}

fn bounded_options(record_limit: usize) -> BackupOptions {
    BackupOptions::default().with_limits(BackupLimits::new(
        NonZeroU64::new(2 * 1024 * 1024).expect("non-zero file limit"),
        NonZeroU64::new(4 * 1024 * 1024).expect("non-zero total limit"),
        NonZeroUsize::new(record_limit).expect("non-zero record limit"),
        NonZeroU64::new(64 * 1024).expect("non-zero manifest limit"),
    ))
}

fn options_with_limits(
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_records: usize,
    max_manifest_bytes: u64,
) -> BackupOptions {
    BackupOptions::default().with_limits(BackupLimits::new(
        NonZeroU64::new(max_file_bytes).expect("non-zero file limit"),
        NonZeroU64::new(max_total_bytes).expect("non-zero total limit"),
        NonZeroUsize::new(max_records).expect("non-zero record limit"),
        NonZeroU64::new(max_manifest_bytes).expect("non-zero manifest limit"),
    ))
}

#[test]
fn empty_representative_and_bounded_large_datasets_round_trip_exactly() {
    for (label, records, reclaim, options) in [
        ("empty", 0, false, BackupOptions::default()),
        ("representative", 17, true, BackupOptions::default()),
        ("bounded-large", 256, true, bounded_options(256)),
    ] {
        let temporary = TestDirectory::new(label);
        let source = temporary.path().join("source");
        let backup = temporary.path().join("backup");
        let restored = temporary.path().join("restored");
        let expected = create_store(&source, records, reclaim);

        let created = create_backup(&source, &backup, &options).expect("create backup");
        let verified = verify_backup(&backup, &options).expect("verify backup");
        let restored_summary = restore_backup(
            &backup,
            &restored,
            &RestoreOptions::default().with_limits(options.limits()),
        )
        .expect("restore backup");

        assert_eq!(created, verified);
        assert_eq!(verified, restored_summary);
        assert_eq!(created.record_count(), records as u64);
        assert_restored_state(&restored, &expected);
    }
}

#[test]
fn verification_and_repeated_restores_leave_the_backup_immutable() {
    let temporary = TestDirectory::new("immutable");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let second_backup = temporary.path().join("second-backup");
    let expected = create_store(&source, 11, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create first backup");

    let source_after_identity = directory_bytes(&source);
    create_backup(&source, &second_backup, &BackupOptions::default())
        .expect("create another backup from identified source");
    assert_eq!(directory_bytes(&source), source_after_identity);

    let backup_before = directory_bytes(&backup);
    let expected_summary = verify_backup(&backup, &BackupOptions::default()).expect("verify once");
    assert_eq!(directory_bytes(&backup), backup_before);

    for index in 0..2 {
        let target = temporary.path().join(format!("restored-{index}"));
        let summary =
            restore_backup(&backup, &target, &RestoreOptions::default()).expect("repeat restore");
        assert_eq!(summary, expected_summary);
        assert_restored_state(&target, &expected);
        assert_eq!(directory_bytes(&backup), backup_before);
    }
    assert_eq!(
        verify_backup(&backup, &BackupOptions::default()).expect("verify again"),
        expected_summary
    );
    assert_eq!(directory_bytes(&backup), backup_before);
}

#[test]
fn missing_extra_and_corrupt_payloads_are_rejected() {
    let temporary = TestDirectory::new("payload-errors");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 3, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let missing = temporary.path().join("missing");
    copy_backup(&backup, &missing);
    fs::remove_file(missing.join("store.wal")).expect("remove required payload");
    assert!(matches!(
        verify_backup(&missing, &BackupOptions::default()),
        Err(BackupError::MissingPayload(path)) if path == "store.wal"
    ));

    let extra = temporary.path().join("extra");
    copy_backup(&backup, &extra);
    fs::write(extra.join("unlisted"), b"unexpected").expect("write extra payload");
    assert!(matches!(
        verify_backup(&extra, &BackupOptions::default()),
        Err(BackupError::UnexpectedEntry(path)) if path == "unlisted"
    ));

    let corrupt = temporary.path().join("corrupt");
    copy_backup(&backup, &corrupt);
    let identity_path = corrupt.join("store.identity");
    let mut bytes = fs::read(&identity_path).expect("read identity payload");
    bytes[6] ^= 1;
    fs::write(identity_path, bytes).expect("corrupt identity payload");
    assert!(matches!(
        verify_backup(&corrupt, &BackupOptions::default()),
        Err(BackupError::DigestMismatch(path)) if path == "store.identity"
    ));
}

#[test]
fn malformed_unknown_and_mismatched_manifests_are_rejected() {
    let temporary = TestDirectory::new("manifest-errors");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 4, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let malformed = temporary.path().join("malformed");
    copy_backup(&backup, &malformed);
    fs::write(malformed.join(MANIFEST_FILE_NAME), b"{").expect("write malformed manifest");
    assert!(matches!(
        verify_backup(&malformed, &BackupOptions::default()),
        Err(BackupError::ManifestMalformed(_))
    ));

    let unknown_field = temporary.path().join("unknown-field");
    copy_backup(&backup, &unknown_field);
    let mut manifest = read_manifest(&unknown_field);
    manifest["unknown"] = json!(true);
    write_manifest(&unknown_field, &manifest);
    assert!(matches!(
        verify_backup(&unknown_field, &BackupOptions::default()),
        Err(BackupError::ManifestMalformed(_))
    ));

    let future = temporary.path().join("future");
    copy_backup(&backup, &future);
    let mut manifest = read_manifest(&future);
    manifest["manifest_format_version"] = json!(2);
    write_manifest(&future, &manifest);
    assert!(matches!(
        verify_backup(&future, &BackupOptions::default()),
        Err(BackupError::UnsupportedFormat {
            format: "backup manifest",
            found: 2,
            supported: 1,
        })
    ));

    let size = temporary.path().join("size");
    copy_backup(&backup, &size);
    let mut manifest = read_manifest(&size);
    let entry = manifest_file_mut(&mut manifest, "store.wal");
    entry["size_bytes"] = json!(entry["size_bytes"].as_u64().expect("payload size") + 1);
    write_manifest(&size, &manifest);
    assert!(matches!(
        verify_backup(&size, &BackupOptions::default()),
        Err(BackupError::SizeMismatch { path, .. }) if path == "store.wal"
    ));

    let checksum = temporary.path().join("checksum");
    copy_backup(&backup, &checksum);
    let mut manifest = read_manifest(&checksum);
    manifest_file_mut(&mut manifest, "store.wal")["sha256"] = json!("00".repeat(32));
    write_manifest(&checksum, &manifest);
    assert!(matches!(
        verify_backup(&checksum, &BackupOptions::default()),
        Err(BackupError::DigestMismatch(path)) if path == "store.wal"
    ));

    let identity = temporary.path().join("identity");
    copy_backup(&backup, &identity);
    let mut manifest = read_manifest(&identity);
    manifest["store_identity"] = json!("00".repeat(32));
    write_manifest(&identity, &manifest);
    assert!(matches!(
        verify_backup(&identity, &BackupOptions::default()),
        Err(BackupError::IdentityMismatch { .. })
    ));
}

#[test]
fn expected_identity_and_state_digest_mismatches_are_rejected() {
    let temporary = TestDirectory::new("logical-mismatch");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 5, true);
    let summary =
        create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let wrong_identity = StoreIdentity::from_str(&"00".repeat(32)).expect("parse identity");
    assert_ne!(wrong_identity, summary.store_identity());
    let target = temporary.path().join("identity-target");
    assert!(matches!(
        restore_backup(
            &backup,
            &target,
            &RestoreOptions::default().with_expected_store_identity(wrong_identity),
        ),
        Err(BackupError::IdentityMismatch { .. })
    ));
    assert!(!target.exists());

    let digest = temporary.path().join("state-digest");
    copy_backup(&backup, &digest);
    let mut manifest = read_manifest(&digest);
    manifest["state_digest"] = json!("00".repeat(32));
    write_manifest(&digest, &manifest);
    assert!(matches!(
        verify_backup(&digest, &BackupOptions::default()),
        Err(BackupError::StateDigestMismatch { .. })
    ));
}

#[test]
fn existing_targets_are_preserved_and_failed_staging_is_cleaned() {
    let temporary = TestDirectory::new("publication");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 6, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    for name in ["backup-existing-empty", "backup-existing-nonempty"] {
        let destination = temporary.path().join(name);
        fs::create_dir(&destination).expect("create existing backup destination");
        if name == "backup-existing-nonempty" {
            fs::write(destination.join("sentinel"), b"keep").expect("write backup sentinel");
        }
        let before = directory_bytes(&destination);
        assert!(matches!(
            create_backup(&source, &destination, &BackupOptions::default()),
            Err(BackupError::DestinationExists(path)) if path == destination
        ));
        assert_eq!(directory_bytes(&destination), before);
    }

    for name in ["existing-empty", "existing-nonempty"] {
        let target = temporary.path().join(name);
        fs::create_dir(&target).expect("create existing target");
        if name == "existing-nonempty" {
            fs::write(target.join("sentinel"), b"keep").expect("write sentinel");
        }
        let before = directory_bytes(&target);
        assert!(matches!(
            restore_backup(&backup, &target, &RestoreOptions::default()),
            Err(BackupError::DestinationExists(path)) if path == target
        ));
        assert_eq!(directory_bytes(&target), before);
    }

    let mismatched = temporary.path().join("mismatched");
    copy_backup(&backup, &mismatched);
    let mut manifest = read_manifest(&mismatched);
    manifest["state_digest"] = json!("00".repeat(32));
    write_manifest(&mismatched, &manifest);
    let target = temporary.path().join("unpublished-target");
    let names_before = directory_names(temporary.path());
    assert!(matches!(
        restore_backup(&mismatched, &target, &RestoreOptions::default()),
        Err(BackupError::StateDigestMismatch { .. })
    ));
    assert!(!target.exists());
    assert_eq!(directory_names(temporary.path()), names_before);
}

#[test]
fn missing_publication_parent_keeps_invalid_path_contract() {
    let temporary = TestDirectory::new("missing-publication-parent");
    let source = temporary.path().join("source");
    create_store(&source, 1, true);
    let destination = temporary.path().join("missing").join("backup");

    assert!(matches!(
        create_backup(&source, &destination, &BackupOptions::default()),
        Err(BackupError::InvalidPublicationPath(path)) if path == destination
    ));
    assert!(!temporary.path().join("missing").exists());
}

#[test]
fn manifest_presence_format_catalog_and_provenance_are_strict() {
    let temporary = TestDirectory::new("manifest-contract");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 2, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let missing = temporary.path().join("missing-manifest");
    copy_backup(&backup, &missing);
    fs::remove_file(missing.join(MANIFEST_FILE_NAME)).expect("remove manifest");
    assert!(matches!(
        verify_backup(&missing, &BackupOptions::default()),
        Err(BackupError::ManifestMissing(_))
    ));

    for (field, format_name) in [
        ("wal_format_version", "WAL"),
        ("snapshot_format_version", "snapshot"),
        ("store_state_format_version", "store state"),
        ("store_identity_format_version", "store identity"),
    ] {
        let changed = temporary.path().join(format!("future-{field}"));
        copy_backup(&backup, &changed);
        let mut manifest = read_manifest(&changed);
        manifest[field] = json!(u16::MAX);
        write_manifest(&changed, &manifest);
        assert!(matches!(
            verify_backup(&changed, &BackupOptions::default()),
            Err(BackupError::UnsupportedFormat {
                format,
                found: u16::MAX,
                ..
            }) if format == format_name
        ));
    }

    let provenance = temporary.path().join("provenance");
    copy_backup(&backup, &provenance);
    let mut manifest = read_manifest(&provenance);
    manifest["software_version"] = json!("9.9.9-build-metadata");
    write_manifest(&provenance, &manifest);
    verify_backup(&provenance, &BackupOptions::default())
        .expect("creating software version is provenance, not a compatibility gate");

    for unsafe_path in ["/absolute", "../store.wal"] {
        let changed = temporary.path().join(if unsafe_path.starts_with('/') {
            "absolute-path"
        } else {
            "parent-path"
        });
        copy_backup(&backup, &changed);
        let mut manifest = read_manifest(&changed);
        manifest["files"][0]["path"] = json!(unsafe_path);
        write_manifest(&changed, &manifest);
        assert!(matches!(
            verify_backup(&changed, &BackupOptions::default()),
            Err(BackupError::InvalidPayloadPath(path)) if path == unsafe_path
        ));
    }

    let duplicate = temporary.path().join("duplicate-path");
    copy_backup(&backup, &duplicate);
    let mut manifest = read_manifest(&duplicate);
    let files = manifest["files"].as_array_mut().expect("manifest files");
    if let Some(position) = files
        .iter()
        .position(|entry| entry["path"] == "store.state")
    {
        files.remove(position);
        fs::remove_file(duplicate.join("store.state")).expect("remove optional payload");
    }
    let wal = files
        .iter()
        .find(|entry| entry["path"] == "store.wal")
        .expect("WAL manifest entry")
        .clone();
    files.push(wal);
    write_manifest(&duplicate, &manifest);
    assert!(matches!(
        verify_backup(&duplicate, &BackupOptions::default()),
        Err(BackupError::InvalidPayloadPath(path)) if path == "store.wal"
    ));
}

#[cfg(unix)]
#[test]
fn manifest_and_payload_symlinks_are_rejected_without_following_them() {
    use std::os::unix::fs::symlink;

    let temporary = TestDirectory::new("symlinks");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 2, false);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let linked_manifest = temporary.path().join("linked-manifest");
    copy_backup(&backup, &linked_manifest);
    fs::remove_file(linked_manifest.join(MANIFEST_FILE_NAME)).expect("remove copied manifest");
    symlink(
        backup.join(MANIFEST_FILE_NAME),
        linked_manifest.join(MANIFEST_FILE_NAME),
    )
    .expect("link manifest");
    assert!(matches!(
        verify_backup(&linked_manifest, &BackupOptions::default()),
        Err(BackupError::NonRegularFile(_))
    ));

    let linked_payload = temporary.path().join("linked-payload");
    copy_backup(&backup, &linked_payload);
    fs::remove_file(linked_payload.join("store.wal")).expect("remove copied WAL");
    symlink(backup.join("store.wal"), linked_payload.join("store.wal")).expect("link WAL");
    assert!(matches!(
        verify_backup(&linked_payload, &BackupOptions::default()),
        Err(BackupError::NonRegularFile(_))
    ));
}

#[test]
fn identity_parser_and_every_configured_resource_bound_are_exercised() {
    let temporary = TestDirectory::new("bounds");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 2, false);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let corrupt_identity = temporary.path().join("corrupt-identity");
    copy_backup(&backup, &corrupt_identity);
    let identity_path = corrupt_identity.join("store.identity");
    let mut identity = fs::read(&identity_path).expect("read identity");
    identity[6] ^= 1;
    fs::write(&identity_path, &identity).expect("write invalid identity");
    let mut manifest = read_manifest(&corrupt_identity);
    manifest_file_mut(&mut manifest, "store.identity")["sha256"] =
        json!(format!("{:x}", Sha256::digest(&identity)));
    write_manifest(&corrupt_identity, &manifest);
    assert!(matches!(
        verify_backup(&corrupt_identity, &BackupOptions::default()),
        Err(BackupError::InvalidStoreIdentity)
    ));

    for (label, options, resource) in [
        (
            "manifest-limit",
            options_with_limits(16 * 1024 * 1024, 32 * 1024 * 1024, 10_000, 1),
            "manifest bytes",
        ),
        (
            "file-limit",
            options_with_limits(1, 32 * 1024 * 1024, 10_000, 1024 * 1024),
            "payload file bytes",
        ),
        (
            "total-limit",
            options_with_limits(16 * 1024 * 1024, 1, 10_000, 1024 * 1024),
            "aggregate payload bytes",
        ),
        (
            "record-limit",
            options_with_limits(16 * 1024 * 1024, 32 * 1024 * 1024, 1, 1024 * 1024),
            "logical record count",
        ),
    ] {
        let result = verify_backup(&backup, &options);
        assert!(
            matches!(
                result,
                Err(BackupError::LimitExceeded {
                    resource: found,
                    ..
                }) if found == resource
            ),
            "limit case {label} returned {result:?}"
        );
    }
}

#[test]
fn backup_excludes_non_authoritative_source_files_and_restore_removes_the_lease() {
    let temporary = TestDirectory::new("payload-catalog");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let restored = temporary.path().join("restored");
    create_store(&source, 3, true);
    for name in [
        "snapshot.tmp",
        "snapshot.reclaim.tmp",
        "store.state.tmp",
        "store.wal.recovery.tmp",
        "operator.note",
    ] {
        fs::write(source.join(name), b"not authoritative").expect("write source artifact");
    }

    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");
    let backup_files = directory_names(&backup);
    assert!(backup_files.contains(MANIFEST_FILE_NAME));
    for excluded in [
        "store.lock",
        "snapshot.tmp",
        "snapshot.reclaim.tmp",
        "store.state.tmp",
        "store.wal.recovery.tmp",
        "operator.note",
    ] {
        assert!(
            !backup_files.contains(excluded),
            "backup included {excluded}"
        );
    }

    restore_backup(&backup, &restored, &RestoreOptions::default()).expect("restore backup");
    assert!(!restored.join("store.lock").exists());
}

#[test]
fn backup_requires_exclusive_source_ownership_before_publishing() {
    let temporary = TestDirectory::new("exclusive-source");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create live source store");
    store
        .put("live".to_owned(), TensorData::default())
        .expect("commit live source value");

    assert!(matches!(
        create_backup(&source, &backup, &BackupOptions::default()),
        Err(BackupError::Recovery { .. })
    ));
    assert!(!backup.exists());

    drop(store);
    create_backup(&source, &backup, &BackupOptions::default())
        .expect("backup succeeds after lease release");
    verify_backup(&backup, &BackupOptions::default()).expect("verify backup after lease release");
}

#[test]
fn backup_destinations_below_the_source_are_rejected_without_source_mutation() {
    let temporary = TestDirectory::new("backup-containment");
    let source = temporary.path().join("source");
    let identity_seed = temporary.path().join("identity-seed");
    create_store(&source, 3, true);
    create_backup(&source, &identity_seed, &BackupOptions::default())
        .expect("install identity with an external backup");
    fs::create_dir(source.join("nested")).expect("create nested source directory");

    for destination in [source.join("nested/backup"), source.join("snapshot.tmp")] {
        let before = directory_tree_bytes(&source);
        assert!(matches!(
            create_backup(&source, &destination, &BackupOptions::default()),
            Err(BackupError::PublicationWithinInput {
                destination: found,
                ..
            }) if found == destination
        ));
        assert!(!destination.exists());
        assert_eq!(directory_tree_bytes(&source), before);
    }
}

#[test]
fn backup_verification_scratch_below_the_source_is_rejected_without_mutation() {
    let temporary = TestDirectory::new("backup-scratch-containment");
    let source = temporary.path().join("source");
    let identity_seed = temporary.path().join("identity-seed");
    create_store(&source, 3, true);
    create_backup(&source, &identity_seed, &BackupOptions::default())
        .expect("install identity with an external backup");
    let nested_scratch = source.join("scratch");
    fs::create_dir(&nested_scratch).expect("create nested scratch parent");

    for (index, scratch) in [&source, &nested_scratch].into_iter().enumerate() {
        let destination = temporary.path().join(format!("rejected-backup-{index}"));
        let before = directory_tree_bytes(&source);
        assert!(matches!(
            create_backup(
                &source,
                &destination,
                &BackupOptions::default().with_verification_scratch_parent(scratch),
            ),
            Err(BackupError::VerificationScratchWithinInput { .. })
        ));
        assert!(!destination.exists());
        assert_eq!(directory_tree_bytes(&source), before);
    }
}

#[test]
fn restore_targets_below_the_backup_are_rejected_without_backup_mutation() {
    let temporary = TestDirectory::new("restore-containment");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_store(&source, 3, true);
    let expected =
        create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    for target in [backup.join("restored"), backup.join("snapshot.tmp")] {
        let before = directory_tree_bytes(&backup);
        assert!(matches!(
            restore_backup(&backup, &target, &RestoreOptions::default()),
            Err(BackupError::PublicationWithinInput {
                destination: found,
                ..
            }) if found == target
        ));
        assert!(!target.exists());
        assert_eq!(directory_tree_bytes(&backup), before);
        assert_eq!(
            verify_backup(&backup, &BackupOptions::default()).expect("backup remains verifiable"),
            expected
        );
    }
}

#[test]
fn operator_directory_validation_rejects_non_directory_paths() {
    let temporary = TestDirectory::new("directory-type");
    let file = temporary.path().join("not-a-directory");
    fs::write(&file, b"regular file").expect("write regular file");

    assert!(matches!(
        validate_operator_directory(&file),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::NotDirectory,
        }) if path == file
    ));
}

#[cfg(unix)]
#[test]
fn operator_directory_validation_rejects_symlinks_and_publicly_writable_directories() {
    use std::os::unix::fs::symlink;

    let temporary = TestDirectory::new("directory-trust");
    let private = temporary.path().join("private");
    let linked = temporary.path().join("linked");
    fs::create_dir(&private).expect("create private directory");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
        .expect("protect private directory");
    symlink(&private, &linked).expect("link private directory");

    assert!(matches!(
        validate_operator_directory(&linked),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::SymbolicLink,
        }) if path == linked
    ));

    fs::set_permissions(&private, fs::Permissions::from_mode(0o1777))
        .expect("make directory publicly writable and sticky");
    assert!(matches!(
        validate_operator_directory(&private),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::WritableByOthers,
        }) if path == private
    ));
}

#[cfg(unix)]
#[test]
fn backup_rejects_insecure_source_and_publication_parent_before_mutation() {
    let temporary = TestDirectory::new("backup-directory-trust");
    let source = temporary.path().join("source");
    let destination = temporary.path().join("backup");
    create_store(&source, 3, true);
    let source_before = directory_tree_bytes(&source);

    fs::set_permissions(&source, fs::Permissions::from_mode(0o777))
        .expect("expose source directory");
    assert!(matches!(
        create_backup(&source, &destination, &BackupOptions::default()),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::WritableByOthers,
        }) if path == source
    ));
    assert!(!destination.exists());
    assert_eq!(directory_tree_bytes(&source), source_before);
    fs::set_permissions(&source, fs::Permissions::from_mode(0o700))
        .expect("protect source directory");

    let publication_parent = temporary.path().join("publication-parent");
    fs::create_dir(&publication_parent).expect("create publication parent");
    fs::set_permissions(&publication_parent, fs::Permissions::from_mode(0o777))
        .expect("expose publication parent");
    let nested_destination = publication_parent.join("backup");
    assert!(matches!(
        create_backup(
            &source,
            &nested_destination,
            &BackupOptions::default(),
        ),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::WritableByOthers,
        }) if path == publication_parent
    ));
    assert!(directory_names(&publication_parent).is_empty());
    assert_eq!(directory_tree_bytes(&source), source_before);
}

#[cfg(unix)]
#[test]
fn verification_and_restore_reject_insecure_inputs_before_workspace_creation() {
    let temporary = TestDirectory::new("restore-directory-trust");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let target = temporary.path().join("target");
    create_store(&source, 3, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");
    let backup_before = directory_tree_bytes(&backup);

    fs::set_permissions(&backup, fs::Permissions::from_mode(0o777))
        .expect("expose backup directory");
    for result in [
        verify_backup(&backup, &BackupOptions::default()),
        restore_backup(&backup, &target, &RestoreOptions::default()),
    ] {
        assert!(matches!(
            result,
            Err(BackupError::UntrustedDirectory {
                ref path,
                reason: DirectoryTrustViolation::WritableByOthers,
            }) if path == &backup
        ));
    }
    assert!(!target.exists());
    assert_eq!(directory_tree_bytes(&backup), backup_before);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))
        .expect("protect backup directory");

    let scratch = temporary.path().join("scratch");
    fs::create_dir(&scratch).expect("create scratch directory");
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o1777))
        .expect("expose configured scratch directory");
    assert!(matches!(
        verify_backup(
            &backup,
            &BackupOptions::default().with_verification_scratch_parent(&scratch),
        ),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::WritableByOthers,
        }) if path == scratch
    ));
    assert!(directory_names(&scratch).is_empty());
    assert_eq!(directory_tree_bytes(&backup), backup_before);

    let target_parent = temporary.path().join("target-parent");
    fs::create_dir(&target_parent).expect("create target parent");
    fs::set_permissions(&target_parent, fs::Permissions::from_mode(0o777))
        .expect("expose target parent");
    let nested_target = target_parent.join("restored");
    assert!(matches!(
        restore_backup(&backup, &nested_target, &RestoreOptions::default()),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::WritableByOthers,
        }) if path == target_parent
    ));
    assert!(directory_names(&target_parent).is_empty());
}

#[cfg(unix)]
#[test]
fn published_backup_and_restore_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = TestDirectory::new("publication-modes");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let restored = temporary.path().join("restored");
    create_store(&source, 3, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");
    restore_backup(&backup, &restored, &RestoreOptions::default()).expect("restore backup");

    for directory in [&backup, &restored] {
        assert_eq!(
            fs::metadata(directory)
                .expect("inspect published directory")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        for entry in fs::read_dir(directory).expect("read published directory") {
            let entry = entry.expect("read published entry");
            assert_eq!(
                entry
                    .metadata()
                    .expect("inspect published file")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "unexpected mode for {:?}",
                entry.path()
            );
        }
    }
}

#[test]
fn explicit_verification_scratch_is_isolated_and_validated() {
    let temporary = TestDirectory::new("verification-scratch");
    let source = temporary.path().join("source");
    let backup_parent = temporary.path().join("backup-parent");
    let backup = backup_parent.join("backup");
    let scratch = temporary.path().join("scratch");
    fs::create_dir(&backup_parent).expect("create backup parent");
    fs::create_dir(&scratch).expect("create scratch parent");
    create_store(&source, 3, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");

    let options = BackupOptions::default().with_verification_scratch_parent(&scratch);
    assert_eq!(options.verification_scratch_parent(), scratch);
    let backup_before = directory_tree_bytes(&backup);
    let siblings_before = directory_names(&backup_parent);
    let scratch_before = directory_names(&scratch);
    verify_backup(&backup, &options).expect("verify with explicit scratch");
    assert_eq!(directory_tree_bytes(&backup), backup_before);
    assert_eq!(directory_names(&backup_parent), siblings_before);
    assert_eq!(directory_names(&scratch), scratch_before);

    let missing = temporary.path().join("missing-scratch");
    assert!(matches!(
        verify_backup(
            &backup,
            &BackupOptions::default().with_verification_scratch_parent(&missing),
        ),
        Err(BackupError::DirectoryMissing(path)) if path == missing
    ));

    let file = temporary.path().join("scratch-file");
    fs::write(&file, b"not a directory").expect("write scratch file");
    assert!(matches!(
        verify_backup(
            &backup,
            &BackupOptions::default().with_verification_scratch_parent(&file),
        ),
        Err(BackupError::UntrustedDirectory {
            path,
            reason: DirectoryTrustViolation::NotDirectory,
        }) if path == file
    ));

    assert!(matches!(
        verify_backup(
            &backup,
            &BackupOptions::default().with_verification_scratch_parent(&backup),
        ),
        Err(BackupError::VerificationScratchWithinInput { scratch, input })
            if scratch == input
    ));
}

#[cfg(unix)]
#[test]
fn verification_with_external_scratch_does_not_write_to_backup_parent() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = TestDirectory::new("read-only-backup-parent");
    let source = temporary.path().join("source");
    let backup_parent = temporary.path().join("backup-parent");
    let backup = backup_parent.join("backup");
    let scratch = temporary.path().join("scratch");
    fs::create_dir(&backup_parent).expect("create backup parent");
    fs::create_dir(&scratch).expect("create scratch parent");
    create_store(&source, 2, true);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create backup");
    let backup_before = directory_tree_bytes(&backup);
    let siblings_before = directory_names(&backup_parent);
    let previous_mode = fs::metadata(&backup_parent)
        .expect("inspect backup parent")
        .permissions()
        .mode();
    fs::set_permissions(&backup_parent, fs::Permissions::from_mode(0o500))
        .expect("make backup parent read-only");

    let result = verify_backup(
        &backup,
        &BackupOptions::default().with_verification_scratch_parent(&scratch),
    );
    fs::set_permissions(
        &backup_parent,
        fs::Permissions::from_mode(previous_mode & 0o777),
    )
    .expect("restore backup parent permissions");

    result.expect("verify without writing beside backup");
    assert_eq!(directory_tree_bytes(&backup), backup_before);
    assert_eq!(directory_names(&backup_parent), siblings_before);
    assert!(directory_names(&scratch).is_empty());
}
