#![no_main]

use std::fs;

use libfuzzer_sys::fuzz_target;
use moirai_durable_store::{DurabilityLevel, DurableStore};

mod support;

const SNAPSHOT_FIXTURE: &str =
    include_str!("../../crates/durable-store/tests/fixtures/snapshot-v1.hex");

fuzz_target!(|data: &[u8]| {
    let directory = tempfile::tempdir().expect("create disposable store");
    let path = directory.path().join("store.state");
    if !support::write_bounded(&path, data, support::MAX_TEXT_BYTES) {
        return;
    }
    fs::write(
        directory.path().join("snapshot.bin"),
        support::decode_hex_fixture(SNAPSHOT_FIXTURE),
    )
    .expect("write immutable snapshot fixture");
    fs::write(directory.path().join("store.wal"), []).expect("create empty WAL");
    let _ = DurableStore::open(directory.path(), DurabilityLevel::Memory);
    assert_eq!(fs::read(path).expect("reread store-state marker"), data);
});
