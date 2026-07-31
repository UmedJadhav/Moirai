#![no_main]

use libfuzzer_sys::fuzz_target;
use moirai_network::{RequestEnvelope, ResponseEnvelope};

mod support;

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_TEXT_BYTES {
        return;
    }
    let _ = serde_json::from_slice::<RequestEnvelope>(data);
    let _ = serde_json::from_slice::<ResponseEnvelope>(data);
});
