#![no_main]

use std::fs;

use libfuzzer_sys::fuzz_target;
use moirai_backup::{BackupOptions, verify_backup};

mod support;

fuzz_target!(|data: &[u8]| {
    let directory = tempfile::tempdir().expect("create disposable backup");
    support::copy_backup_fixture(directory.path());
    let path = directory.path().join("manifest.json");
    if !support::write_bounded(&path, data, support::MAX_STORED_BYTES) {
        return;
    }
    let _ = verify_backup(directory.path(), &BackupOptions::default());
    assert_eq!(fs::read(path).expect("reread manifest"), data);
});
