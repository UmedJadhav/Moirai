#![allow(missing_docs)]

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use moirai_backup::{
    BackupError, BackupOptions, MANIFEST_FILE_NAME, RestoreOptions, restore_backup, verify_backup,
};
use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_tensor_store::KeyValueStore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
const FIXTURE_MANIFEST: &str = include_str!("fixtures/SHA256SUMS");
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "moirai-backup-fixture-{}-{sequence}-{label}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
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

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        write!(output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

fn fixture_hashes() -> BTreeMap<String, String> {
    FIXTURE_MANIFEST
        .lines()
        .map(|line| {
            let (hash, path) = line
                .split_once("  ")
                .expect("fixture hash entry must use two-space separation");
            (path.to_owned(), hash.to_owned())
        })
        .collect()
}

fn collect_fixture_bytes(root: &Path, current: &Path, output: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(current).expect("read fixture directory") {
        let entry = entry.expect("read fixture entry");
        let path = entry.path();
        if path.is_dir() {
            collect_fixture_bytes(root, &path, output);
        } else {
            let relative = path
                .strip_prefix(root)
                .expect("fixture is below root")
                .to_string_lossy()
                .into_owned();
            if relative != "SHA256SUMS" {
                output.insert(relative, fs::read(path).expect("read fixture bytes"));
            }
        }
    }
}

fn directory_hashes(root: &Path) -> BTreeMap<String, String> {
    let mut bytes = BTreeMap::new();
    collect_fixture_bytes(root, root, &mut bytes);
    bytes
        .into_iter()
        .map(|(path, bytes)| (path, hash_bytes(&bytes)))
        .collect()
}

fn copy_directory(source: &Path, destination: &Path) {
    fs::create_dir(destination).expect("create fixture copy");
    for entry in fs::read_dir(source).expect("read fixture backup") {
        let entry = entry.expect("read fixture backup entry");
        fs::copy(entry.path(), destination.join(entry.file_name())).expect("copy fixture file");
    }
}

fn decode_hex(input: &str) -> Vec<u8> {
    let input = input.trim();
    assert_eq!(input.len() % 2, 0, "hex fixture must contain whole bytes");
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex fixture must be ASCII");
            u8::from_str_radix(pair, 16).expect("fixture must be hexadecimal")
        })
        .collect()
}

fn replace_identity(backup: &Path, fixture_name: &str) -> Vec<u8> {
    let identity = decode_hex(
        &fs::read_to_string(fixture_root().join(fixture_name)).expect("read identity fixture"),
    );
    fs::write(backup.join("store.identity"), &identity).expect("replace identity in test copy");

    let manifest_path = backup.join(MANIFEST_FILE_NAME);
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("decode manifest");
    let entry = manifest["files"]
        .as_array_mut()
        .expect("manifest file array")
        .iter_mut()
        .find(|entry| entry["path"] == "store.identity")
        .expect("identity entry");
    entry["size_bytes"] = json!(identity.len());
    entry["sha256"] = json!(hash_bytes(&identity));
    let mut encoded = serde_json::to_vec_pretty(&manifest).expect("encode manifest");
    encoded.push(b'\n');
    fs::write(manifest_path, encoded).expect("write adjusted manifest");
    identity
}

#[test]
fn checked_in_backup_fixtures_match_the_complete_hash_manifest() {
    let expected = fixture_hashes();
    let root = fixture_root();
    let actual = directory_hashes(&root);

    assert_eq!(actual, expected);
}

#[test]
fn empty_and_representative_recovery_sets_verify_restore_and_open() {
    for (name, expected_records) in [
        ("backup-empty-v1", 0_u64),
        ("backup-representative-v1", 3_u64),
    ] {
        let fixture = fixture_root().join(name);
        let before = directory_hashes(&fixture);
        let summary = verify_backup(&fixture, &BackupOptions::default())
            .expect("supported backup fixture must verify");
        assert_eq!(summary.record_count(), expected_records);

        let temporary = TestDirectory::new("restore");
        let restored = temporary.path().join("restored");
        restore_backup(&fixture, &restored, &RestoreOptions::default())
            .expect("supported backup fixture must restore");
        let (store, _) = DurableStore::open(&restored, DurabilityLevel::Memory)
            .expect("restored recovery set must open");
        let records = store.scan_prefix("").expect("scan restored fixture");
        assert_eq!(
            u64::try_from(records.len()).expect("record count fits"),
            expected_records
        );
        let keys = records
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>();
        let expected_keys = (0..expected_records)
            .map(|index| format!("record/{index:05}"))
            .collect::<Vec<_>>();
        assert_eq!(keys, expected_keys);
        assert_eq!(directory_hashes(&fixture), before, "fixture is immutable");
    }
}

#[test]
fn identity_version_fixtures_are_rejected_without_modifying_input() {
    for (name, expected_version) in [
        ("store-identity-v0.hex", 0_u16),
        ("store-identity-v2.hex", 2_u16),
        ("store-identity-v65535.hex", u16::MAX),
    ] {
        let temporary = TestDirectory::new("identity-version");
        let backup = temporary.path().join("backup");
        copy_directory(&fixture_root().join("backup-empty-v1"), &backup);
        let identity = replace_identity(&backup, name);

        assert!(matches!(
            verify_backup(&backup, &BackupOptions::default()),
            Err(BackupError::UnsupportedFormat {
                format: "store identity",
                found,
                supported: 1,
            }) if found == expected_version
        ));
        assert_eq!(
            fs::read(backup.join("store.identity")).expect("read rejected identity"),
            identity
        );
    }
}

#[test]
fn malformed_identity_fixtures_are_rejected_without_modifying_input() {
    for name in [
        "store-identity-corrupt.hex",
        "store-identity-truncated.hex",
        "store-identity-extended.hex",
    ] {
        let temporary = TestDirectory::new("identity-damage");
        let backup = temporary.path().join("backup");
        copy_directory(&fixture_root().join("backup-empty-v1"), &backup);
        let identity = replace_identity(&backup, name);

        assert!(matches!(
            verify_backup(&backup, &BackupOptions::default()),
            Err(BackupError::InvalidStoreIdentity)
        ));
        assert_eq!(
            fs::read(backup.join("store.identity")).expect("read rejected identity"),
            identity
        );
    }
}

#[test]
fn unsupported_manifest_and_stored_format_fixtures_return_stable_errors() {
    for (name, expected_format, expected_version) in [
        ("manifest-v0.json", "backup manifest", 0_u16),
        ("manifest-v2.json", "backup manifest", 2_u16),
        ("manifest-v65535.json", "backup manifest", u16::MAX),
        ("manifest-wal-v2.json", "WAL", 2_u16),
        ("manifest-snapshot-v2.json", "snapshot", 2_u16),
        ("manifest-store-state-v2.json", "store state", 2_u16),
        ("manifest-store-identity-v2.json", "store identity", 2_u16),
    ] {
        let temporary = TestDirectory::new("manifest-version");
        let backup = temporary.path().join("backup");
        copy_directory(&fixture_root().join("backup-empty-v1"), &backup);
        let bytes = fs::read(fixture_root().join(name)).expect("read manifest fixture");
        fs::write(backup.join(MANIFEST_FILE_NAME), &bytes).expect("replace manifest in test copy");

        assert!(matches!(
            verify_backup(&backup, &BackupOptions::default()),
            Err(BackupError::UnsupportedFormat { format, found, supported: 1 })
                if format == expected_format && found == expected_version
        ));
        assert_eq!(
            fs::read(backup.join(MANIFEST_FILE_NAME)).expect("read rejected manifest"),
            bytes
        );
    }
}

#[test]
fn strict_manifest_fixtures_reject_malformed_unknown_and_unsafe_documents() {
    for (name, expected) in [
        ("manifest-malformed.json", "malformed"),
        ("manifest-unknown-field.json", "malformed"),
        ("manifest-unsafe-path.json", "unsafe"),
        ("manifest-duplicate-path.json", "duplicate"),
    ] {
        let temporary = TestDirectory::new("manifest-invalid");
        let backup = temporary.path().join("backup");
        copy_directory(&fixture_root().join("backup-empty-v1"), &backup);
        let bytes = fs::read(fixture_root().join(name)).expect("read manifest fixture");
        fs::write(backup.join(MANIFEST_FILE_NAME), &bytes).expect("replace manifest in test copy");

        let error = verify_backup(&backup, &BackupOptions::default())
            .expect_err("invalid manifest fixture must be rejected");
        match expected {
            "malformed" => assert!(matches!(error, BackupError::ManifestMalformed(_))),
            "unsafe" => assert!(
                matches!(error, BackupError::InvalidPayloadPath(path) if path == "../store.wal")
            ),
            "duplicate" => assert!(
                matches!(error, BackupError::InvalidPayloadPath(path) if path == "store.identity")
            ),
            _ => panic!("unknown expected error class"),
        }
        assert_eq!(
            fs::read(backup.join(MANIFEST_FILE_NAME)).expect("read rejected manifest"),
            bytes
        );
    }
}
