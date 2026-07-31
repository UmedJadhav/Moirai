#![no_main]

use libfuzzer_sys::fuzz_target;
use moirai_query_language::parse_bytes;

mod support;

fuzz_target!(|data: &[u8]| {
    if data.len() <= support::MAX_TEXT_BYTES {
        let _ = parse_bytes(data);
    }
});
