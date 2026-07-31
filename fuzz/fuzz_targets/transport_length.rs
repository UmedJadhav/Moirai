#![no_main]

use libfuzzer_sys::fuzz_target;
use moirai_network::{NetworkError, decode_frame_length};

fuzz_target!(|data: &[u8]| {
    let mut header = [0_u8; 4];
    let header_bytes = data.len().min(header.len());
    header[..header_bytes].copy_from_slice(&data[..header_bytes]);

    let mut bound = [0_u8; 4];
    if let Some(remaining) = data.get(4..) {
        let bound_bytes = remaining.len().min(bound.len());
        bound[..bound_bytes].copy_from_slice(&remaining[..bound_bytes]);
    }
    let maximum = usize::try_from(u32::from_be_bytes(bound)).unwrap_or(usize::MAX);

    let declared = u32::from_be_bytes(header);
    let representable = usize::try_from(declared);
    let expected_length = representable.unwrap_or(usize::MAX);
    let result = decode_frame_length(header, maximum);
    if representable.is_ok_and(|length| length <= maximum) {
        assert!(matches!(result, Ok(length) if length == expected_length));
    } else {
        assert!(matches!(
            result,
            Err(NetworkError::FrameTooLarge {
                length,
                maximum: actual_maximum,
            }) if length == expected_length && actual_maximum == maximum
        ));
    }
});
