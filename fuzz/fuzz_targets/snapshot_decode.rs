#![no_main]

use std::fs;

use libfuzzer_sys::fuzz_target;
use moirai_durable_store::{DurabilityLevel, DurableStore};

mod support;

fuzz_target!(|data: &[u8]| {
    let directory = tempfile::tempdir().expect("create disposable store");
    let path = directory.path().join("snapshot.bin");
    if !support::write_bounded(&path, data, support::MAX_STORED_BYTES) {
        return;
    }
    fs::write(directory.path().join("store.wal"), []).expect("create empty WAL");
    let _ = DurableStore::open(directory.path(), DurabilityLevel::Memory);
    assert_eq!(fs::read(path).expect("reread snapshot"), data);
});
