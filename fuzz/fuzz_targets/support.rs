#![allow(dead_code)]

use std::{fs, path::Path};

pub const MAX_STORED_BYTES: usize = 1024 * 1024;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

pub fn write_bounded(path: &Path, bytes: &[u8], maximum: usize) -> bool {
    if bytes.len() > maximum {
        return false;
    }
    fs::write(path, bytes).expect("write disposable fuzz input");
    true
}

pub fn decode_hex_fixture(contents: &str) -> Vec<u8> {
    let compact = contents
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    compact
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("fixture hexadecimal is ASCII");
            u8::from_str_radix(text, 16).expect("fixture hexadecimal is valid")
        })
        .collect()
}

pub fn copy_backup_fixture(destination: &Path) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/backup/tests/fixtures/backup-empty-v1");
    for name in ["manifest.json", "store.identity", "store.wal"] {
        fs::copy(source.join(name), destination.join(name)).expect("copy public backup fixture");
    }
}
