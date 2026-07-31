#![no_main]

use libfuzzer_sys::fuzz_target;
use moirai_durable_store::{inspect_wal, inspect_wal_checked};

mod support;

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_STORED_BYTES {
        return;
    }
    let inspection = inspect_wal(data);
    assert!(inspection.valid_bytes <= data.len());
    let checked = inspect_wal_checked(data);
    if let Ok(checked) = checked {
        assert_eq!(checked, inspection);
    }
});
