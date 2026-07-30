#![allow(missing_docs)]

use std::{fmt::Write as _, fs, path::Path};

use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, RecoveryStop, SNAPSHOT_FORMAT_VERSION,
    STORE_STATE_FORMAT_VERSION, WAL_FORMAT_VERSION, inspect_wal_checked,
};
use tempfile::TempDir;

const WAL_FIXTURE: &str = include_str!("fixtures/wal-v1.hex");
const SNAPSHOT_FIXTURE: &str = include_str!("fixtures/snapshot-v1.hex");
const STORE_STATE_FIXTURE: &str = include_str!("fixtures/store-state-v1.hex");
const FIXTURE_MANIFEST: &str = include_str!("fixtures/SHA256SUMS");
const SHA256_INITIAL: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const SHA256_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn decode_hex(input: &str) -> Vec<u8> {
    let hex = input.trim();
    assert_eq!(hex.len() % 2, 0, "hex fixture must contain whole bytes");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("fixture must be ASCII");
            u8::from_str_radix(text, 16).expect("fixture must be lowercase hexadecimal")
        })
        .collect()
}

fn write_fixture(directory: &Path, name: &str, fixture: &str) -> Vec<u8> {
    let bytes = decode_hex(fixture);
    fs::write(directory.join(name), &bytes).expect("write fixture");
    bytes
}

fn fixture_hash(name: &str) -> String {
    FIXTURE_MANIFEST
        .lines()
        .find_map(|line| {
            let (hash, file) = line.split_once("  ")?;
            (file == name).then(|| hash.to_owned())
        })
        .expect("fixture must have a manifest entry")
}

#[test]
fn version_one_fixtures_match_the_checked_in_manifest() {
    assert_eq!(
        sha256_hex(WAL_FIXTURE.as_bytes()),
        fixture_hash("wal-v1.hex")
    );
    assert_eq!(
        sha256_hex(SNAPSHOT_FIXTURE.as_bytes()),
        fixture_hash("snapshot-v1.hex")
    );
    assert_eq!(
        sha256_hex(STORE_STATE_FIXTURE.as_bytes()),
        fixture_hash("store-state-v1.hex")
    );
}

#[test]
fn version_one_fixtures_open_and_replay() {
    let directory = TempDir::new().expect("temporary directory");
    let wal = write_fixture(directory.path(), "store.wal", WAL_FIXTURE);
    write_fixture(directory.path(), "snapshot.bin", SNAPSHOT_FIXTURE);
    write_fixture(directory.path(), "store.state", STORE_STATE_FIXTURE);

    let (store, report) = DurableStore::open(directory.path(), DurabilityLevel::Memory)
        .expect("version one fixtures must open");

    assert_eq!(report.snapshot_records, 0);
    assert_eq!(report.replayed_transactions, 1);
    assert_eq!(report.valid_wal_bytes, wal.len() as u64);
    assert_eq!(report.stop, RecoveryStop::Clean);
    assert!(store.is_empty().expect("fixture store must be empty"));
}

#[test]
fn store_state_fixture_requires_a_valid_snapshot_and_rejects_future_versions() {
    let missing = TempDir::new().expect("missing snapshot directory");
    write_fixture(missing.path(), "store.state", STORE_STATE_FIXTURE);
    assert!(matches!(
        DurableStore::open(missing.path(), DurabilityLevel::Memory),
        Err(DurableError::RequiredSnapshotMissing)
    ));

    for version in [0, 2, u16::MAX] {
        let directory = TempDir::new().expect("temporary directory");
        let mut marker = write_fixture(directory.path(), "store.state", STORE_STATE_FIXTURE);
        marker[4..6].copy_from_slice(&version.to_le_bytes());
        fs::write(directory.path().join("store.state"), &marker).expect("write marker version");

        assert!(matches!(
            DurableStore::open(directory.path(), DurabilityLevel::Memory),
            Err(DurableError::UnsupportedStoreStateVersion {
                found,
                supported: STORE_STATE_FORMAT_VERSION,
            }) if found == version
        ));
        assert_eq!(
            fs::read(directory.path().join("store.state")).expect("read marker after rejection"),
            marker
        );
    }

    let corrupt = TempDir::new().expect("corrupt marker directory");
    let mut marker = write_fixture(corrupt.path(), "store.state", STORE_STATE_FIXTURE);
    *marker.last_mut().expect("marker checksum") ^= 0xff;
    fs::write(corrupt.path().join("store.state"), &marker).expect("write corrupt marker");
    assert!(matches!(
        DurableStore::open(corrupt.path(), DurabilityLevel::Memory),
        Err(DurableError::InvalidStoreState(_))
    ));
    assert_eq!(
        fs::read(corrupt.path().join("store.state")).expect("read corrupt marker"),
        marker
    );
}

#[test]
fn unsupported_wal_versions_are_typed_and_leave_inputs_unchanged() {
    for version in [0, 2, u16::MAX] {
        let directory = TempDir::new().expect("temporary directory");
        let mut wal = write_fixture(directory.path(), "store.wal", WAL_FIXTURE);
        let snapshot = write_fixture(directory.path(), "snapshot.bin", SNAPSHOT_FIXTURE);
        wal[4..6].copy_from_slice(&version.to_le_bytes());
        fs::write(directory.path().join("store.wal"), &wal).expect("write WAL version");

        let error = DurableStore::open(directory.path(), DurabilityLevel::Memory)
            .expect_err("unsupported WAL version must fail");

        assert!(matches!(
            error,
            DurableError::UnsupportedWalVersion {
                found,
                supported: WAL_FORMAT_VERSION,
            } if found == version
        ));
        assert_eq!(
            fs::read(directory.path().join("store.wal")).expect("read WAL after rejection"),
            wal
        );
        assert_eq!(
            fs::read(directory.path().join("snapshot.bin")).expect("read snapshot after rejection"),
            snapshot
        );
    }
}

#[test]
fn unsupported_snapshot_versions_are_typed_and_leave_inputs_unchanged() {
    for version in [0, 2, u16::MAX] {
        let directory = TempDir::new().expect("temporary directory");
        let wal = write_fixture(directory.path(), "store.wal", WAL_FIXTURE);
        let mut snapshot = write_fixture(directory.path(), "snapshot.bin", SNAPSHOT_FIXTURE);
        snapshot[4..6].copy_from_slice(&version.to_le_bytes());
        fs::write(directory.path().join("snapshot.bin"), &snapshot)
            .expect("write snapshot version");

        let error = DurableStore::open(directory.path(), DurabilityLevel::Memory)
            .expect_err("unsupported snapshot version must fail");

        assert!(matches!(
            error,
            DurableError::UnsupportedSnapshotVersion {
                found,
                supported: SNAPSHOT_FORMAT_VERSION,
            } if found == version
        ));
        assert_eq!(
            fs::read(directory.path().join("store.wal")).expect("read WAL after rejection"),
            wal
        );
        assert_eq!(
            fs::read(directory.path().join("snapshot.bin")).expect("read snapshot after rejection"),
            snapshot
        );
    }
}

#[test]
fn checked_wal_inspection_separates_versions_from_damage() {
    let wal = decode_hex(WAL_FIXTURE);

    assert_eq!(
        inspect_wal_checked(&wal[..5])
            .expect("short supported header is not a version error")
            .stop,
        RecoveryStop::Truncated
    );

    let mut corrupt = wal.clone();
    let checksum = corrupt.last_mut().expect("fixture has checksum");
    *checksum ^= 0xff;
    assert_eq!(
        inspect_wal_checked(&corrupt)
            .expect("checksum damage is not a version error")
            .stop,
        RecoveryStop::Corrupt
    );

    let mut unsupported = wal;
    unsupported[4..6].copy_from_slice(&2_u16.to_le_bytes());
    assert!(matches!(
        inspect_wal_checked(&unsupported),
        Err(DurableError::UnsupportedWalVersion {
            found: 2,
            supported: WAL_FORMAT_VERSION,
        })
    ));
}

fn sha256_hex(input: &[u8]) -> String {
    let bit_length = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_length.to_be_bytes());

    let mut hash = SHA256_INITIAL;
    for chunk in padded.chunks_exact(64) {
        compress_sha256(&mut hash, chunk);
    }

    let mut output = String::with_capacity(64);
    for word in hash {
        write!(output, "{word:08x}").expect("writing to a string cannot fail");
    }
    output
}

fn compress_sha256(hash: &mut [u32; 8], chunk: &[u8]) {
    let mut words = [0_u32; 64];
    for (index, bytes) in chunk.chunks_exact(4).enumerate() {
        words[index] = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for index in 16..64 {
        let sigma0 = words[index - 15].rotate_right(7)
            ^ words[index - 15].rotate_right(18)
            ^ (words[index - 15] >> 3);
        let sigma1 = words[index - 2].rotate_right(17)
            ^ words[index - 2].rotate_right(19)
            ^ (words[index - 2] >> 10);
        words[index] = words[index - 16]
            .wrapping_add(sigma0)
            .wrapping_add(words[index - 7])
            .wrapping_add(sigma1);
    }

    let [
        mut state0,
        mut state1,
        mut state2,
        mut state3,
        mut state4,
        mut state5,
        mut state6,
        mut state7,
    ] = *hash;
    for index in 0..64 {
        let sum1 = state4.rotate_right(6) ^ state4.rotate_right(11) ^ state4.rotate_right(25);
        let choice = (state4 & state5) ^ ((!state4) & state6);
        let temporary1 = state7
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_CONSTANTS[index])
            .wrapping_add(words[index]);
        let sum0 = state0.rotate_right(2) ^ state0.rotate_right(13) ^ state0.rotate_right(22);
        let majority = (state0 & state1) ^ (state0 & state2) ^ (state1 & state2);
        let temporary2 = sum0.wrapping_add(majority);
        state7 = state6;
        state6 = state5;
        state5 = state4;
        state4 = state3.wrapping_add(temporary1);
        state3 = state2;
        state2 = state1;
        state1 = state0;
        state0 = temporary1.wrapping_add(temporary2);
    }
    for (state, value) in hash.iter_mut().zip([
        state0, state1, state2, state3, state4, state5, state6, state7,
    ]) {
        *state = state.wrapping_add(value);
    }
}
