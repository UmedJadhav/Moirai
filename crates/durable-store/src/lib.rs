//! Single-writer transactions with framed write-ahead logging and snapshots.

use moirai_core_types::TensorData;
use moirai_tensor_store::{StoreError, StoreMutation, validate_mutation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const WAL_MAGIC: [u8; 4] = *b"MRWL";
/// Current write-ahead log format version.
pub const WAL_FORMAT_VERSION: u16 = 1;
const BATCH_OPERATION: u8 = 1;
const HEADER_BYTES: usize = 4 + 2 + 4 + 8 + 1;
const CRC_BYTES: usize = 4;
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Maximum encoded WAL body produced for one write transaction.
pub const MAX_TRANSACTION_BYTES: usize = 8 * 1024 * 1024;

/// Why sequential WAL decoding stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStop {
    /// The input ended exactly after a valid frame.
    Clean,
    /// A final frame was incomplete.
    Truncated,
    /// A frame had invalid magic, version, length, operation, payload, or CRC.
    Corrupt,
}

/// A decoded WAL summary suitable for codec fuzzing and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalInspection {
    /// Transaction identifiers for all complete frames.
    pub transaction_ids: Vec<u64>,
    /// Bytes occupied by complete valid frames.
    pub valid_bytes: usize,
    /// Decoder stop reason.
    pub stop: RecoveryStop,
}

#[derive(Debug, Serialize, Deserialize)]
enum WalMutation {
    Put { key: String, value: TensorData },
    Delete { key: String },
}

#[derive(Debug)]
struct WalFrame {
    transaction_id: u64,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "course: replay reads mutations in the next lesson"
        )
    )]
    mutations: Vec<StoreMutation>,
}

#[derive(Debug)]
struct DecodedFrames {
    frames: Vec<WalFrame>,
    valid_bytes: usize,
    stop: RecoveryStop,
}

/// Inspects arbitrary WAL bytes without panicking.
///
/// An unsupported version is reported as [`RecoveryStop::Corrupt`] for
/// compatibility with this infallible API. Use [`inspect_wal_checked`] when the
/// version must be distinguished from malformed input.
#[must_use]
pub fn inspect_wal(bytes: &[u8]) -> WalInspection {
    let decoded = decode_frames(bytes, UnsupportedVersionPolicy::TreatAsCorrupt)
        .unwrap_or_else(|_| corrupt(Vec::new(), 0));
    inspection_from_decoded(&decoded)
}

/// Inspects arbitrary WAL bytes while preserving format-version errors.
///
/// # Errors
///
/// Returns [`DurableError::UnsupportedWalVersion`] when a frame declares a
/// version other than [`WAL_FORMAT_VERSION`].
pub fn inspect_wal_checked(bytes: &[u8]) -> Result<WalInspection, DurableError> {
    let decoded = decode_frames(bytes, UnsupportedVersionPolicy::Reject)?;
    Ok(inspection_from_decoded(&decoded))
}

fn inspection_from_decoded(decoded: &DecodedFrames) -> WalInspection {
    WalInspection {
        transaction_ids: decoded
            .frames
            .iter()
            .map(|frame| frame.transaction_id)
            .collect(),
        valid_bytes: decoded.valid_bytes,
        stop: decoded.stop,
    }
}

#[cfg(test)]
fn encode_frame(transaction_id: u64, mutations: &[StoreMutation]) -> Result<Vec<u8>, DurableError> {
    let wire = mutations
        .iter()
        .map(|mutation| match mutation {
            StoreMutation::Put { key, value } => WalMutation::Put {
                key: key.clone(),
                value: value.clone(),
            },
            StoreMutation::Delete { key } => WalMutation::Delete { key: key.clone() },
        })
        .collect::<Vec<_>>();
    let payload = serde_json::to_vec(&wire)?;
    let body_length = 8_usize
        .checked_add(1)
        .and_then(|value| value.checked_add(payload.len()))
        .and_then(|value| value.checked_add(CRC_BYTES))
        .ok_or(DurableError::SizeOverflow)?;
    if body_length > MAX_TRANSACTION_BYTES {
        return Err(DurableError::FrameTooLarge(body_length));
    }
    let body_u32 = u32::try_from(body_length).map_err(|_| DurableError::SizeOverflow)?;
    let mut frame = Vec::with_capacity(4 + 2 + 4 + body_length);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.extend_from_slice(&WAL_FORMAT_VERSION.to_le_bytes());
    frame.extend_from_slice(&body_u32.to_le_bytes());
    frame.extend_from_slice(&transaction_id.to_le_bytes());
    frame.push(BATCH_OPERATION);
    frame.extend_from_slice(&payload);
    let checksum = crc32(&frame);
    frame.extend_from_slice(&checksum.to_le_bytes());
    Ok(frame)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnsupportedVersionPolicy {
    Reject,
    TreatAsCorrupt,
}

fn decode_frames(
    bytes: &[u8],
    unsupported_version: UnsupportedVersionPolicy,
) -> Result<DecodedFrames, DurableError> {
    let mut frames = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = &bytes[offset..];
        if remaining.len() < WAL_MAGIC.len() {
            return Ok(DecodedFrames {
                frames,
                valid_bytes: offset,
                stop: RecoveryStop::Truncated,
            });
        }
        if remaining[..4] != WAL_MAGIC {
            return Ok(corrupt(frames, offset));
        }
        let Some(version_bytes) = remaining.get(4..6) else {
            return Ok(DecodedFrames {
                frames,
                valid_bytes: offset,
                stop: RecoveryStop::Truncated,
            });
        };
        let found = u16::from_le_bytes([version_bytes[0], version_bytes[1]]);
        if found != WAL_FORMAT_VERSION {
            return match unsupported_version {
                UnsupportedVersionPolicy::Reject => Err(DurableError::UnsupportedWalVersion {
                    found,
                    supported: WAL_FORMAT_VERSION,
                }),
                UnsupportedVersionPolicy::TreatAsCorrupt => Ok(corrupt(frames, offset)),
            };
        }
        if remaining.len() < HEADER_BYTES + CRC_BYTES {
            return Ok(DecodedFrames {
                frames,
                valid_bytes: offset,
                stop: RecoveryStop::Truncated,
            });
        }
        let body_length =
            u32::from_le_bytes([remaining[6], remaining[7], remaining[8], remaining[9]]) as usize;
        if !(8 + 1 + CRC_BYTES..=MAX_FRAME_BYTES).contains(&body_length) {
            return Ok(corrupt(frames, offset));
        }
        let frame_length = 4 + 2 + 4 + body_length;
        if remaining.len() < frame_length {
            return Ok(DecodedFrames {
                frames,
                valid_bytes: offset,
                stop: RecoveryStop::Truncated,
            });
        }
        let frame = &remaining[..frame_length];
        let checksum_offset = frame_length - CRC_BYTES;
        let expected = u32::from_le_bytes([
            frame[checksum_offset],
            frame[checksum_offset + 1],
            frame[checksum_offset + 2],
            frame[checksum_offset + 3],
        ]);
        if crc32(&frame[..checksum_offset]) != expected {
            return Ok(corrupt(frames, offset));
        }
        let transaction_id = u64::from_le_bytes([
            frame[10], frame[11], frame[12], frame[13], frame[14], frame[15], frame[16], frame[17],
        ]);
        if frame[18] != BATCH_OPERATION {
            return Ok(corrupt(frames, offset));
        }
        let payload = &frame[19..checksum_offset];
        let Ok(wire) = serde_json::from_slice::<Vec<WalMutation>>(payload) else {
            return Ok(corrupt(frames, offset));
        };
        let mutations: Vec<_> = wire
            .into_iter()
            .map(|mutation| match mutation {
                WalMutation::Put { key, value } => StoreMutation::Put { key, value },
                WalMutation::Delete { key } => StoreMutation::Delete { key },
            })
            .collect();
        if mutations
            .iter()
            .any(|mutation| validate_mutation(mutation).is_err())
        {
            return Ok(corrupt(frames, offset));
        }
        frames.push(WalFrame {
            transaction_id,
            mutations,
        });
        offset += frame_length;
    }
    Ok(DecodedFrames {
        frames,
        valid_bytes: offset,
        stop: RecoveryStop::Clean,
    })
}

fn corrupt(frames: Vec<WalFrame>, valid_bytes: usize) -> DecodedFrames {
    DecodedFrames {
        frames,
        valid_bytes,
        stop: RecoveryStop::Corrupt,
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Errors raised by transactions, WAL operations, snapshots, and recovery.
#[derive(Debug, Error)]
pub enum DurableError {
    /// A size calculation overflowed.
    #[error("encoded size overflow")]
    SizeOverflow,
    /// A WAL frame exceeds the supported write-transaction limit.
    #[error("WAL frame is too large: {0} bytes")]
    FrameTooLarge(usize),
    /// A WAL frame declares a format version this build cannot read.
    #[error("unsupported WAL format version {found}; supported version is {supported}")]
    UnsupportedWalVersion {
        /// Version declared by the WAL frame.
        found: u16,
        /// Version this build can read.
        supported: u16,
    },
    /// Tensor serialization failed.
    #[error(transparent)]
    Codec(#[from] serde_json::Error),
    /// In-memory storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod tests {
    use moirai_core_types::{ScalarValue, TensorData, TensorValue};
    use moirai_tensor_store::StoreMutation;

    use super::{
        DurableError, RecoveryStop, WAL_FORMAT_VERSION, encode_frame, inspect_wal,
        inspect_wal_checked,
    };

    fn record(value: i64) -> TensorData {
        let mut data = TensorData::new();
        data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
            .expect("valid field");
        data
    }

    fn two_frames() -> (Vec<u8>, usize) {
        let first = encode_frame(
            1,
            &[StoreMutation::Put {
                key: "a".into(),
                value: record(1),
            }],
        )
        .expect("first frame");
        let second =
            encode_frame(2, &[StoreMutation::Delete { key: "a".into() }]).expect("second frame");
        let boundary = first.len();
        ([first, second].concat(), boundary)
    }

    #[test]
    fn stage_decoded_frames_round_trip_their_mutations() {
        let (bytes, _) = two_frames();
        let decoded = super::decode_frames(&bytes, super::UnsupportedVersionPolicy::Reject)
            .expect("supported version");
        assert_eq!(decoded.frames.len(), 2);
        assert!(matches!(
            decoded.frames[0].mutations.as_slice(),
            [StoreMutation::Put { key, value }] if key == "a" && *value == record(1)
        ));
        assert!(matches!(
            decoded.frames[1].mutations.as_slice(),
            [StoreMutation::Delete { key }] if key == "a"
        ));
    }

    #[test]
    fn stage_every_prefix_keeps_only_complete_frames() {
        let (bytes, boundary) = two_frames();
        assert_eq!(inspect_wal(&bytes).transaction_ids, vec![1, 2]);
        assert_eq!(inspect_wal(&bytes).stop, RecoveryStop::Clean);
        for length in 0..bytes.len() {
            let inspection = inspect_wal(&bytes[..length]);
            let expected = if length >= boundary {
                vec![1]
            } else {
                Vec::new()
            };
            assert_eq!(inspection.transaction_ids, expected, "prefix {length}");
            let valid = if length >= boundary { boundary } else { 0 };
            assert_eq!(inspection.valid_bytes, valid, "prefix {length}");
            let stop = if length == 0 || length == boundary {
                RecoveryStop::Clean
            } else {
                RecoveryStop::Truncated
            };
            assert_eq!(inspection.stop, stop, "prefix {length}");
        }
    }

    #[test]
    fn stage_damage_stops_at_the_last_valid_frame() {
        let (bytes, boundary) = two_frames();
        for offset in boundary..bytes.len() {
            if (boundary + 6..boundary + 10).contains(&offset) {
                continue;
            }
            let mut damaged = bytes.clone();
            damaged[offset] ^= 0x01;
            let inspection = inspect_wal(&damaged);
            assert_eq!(inspection.transaction_ids, vec![1], "offset {offset}");
            assert_eq!(inspection.valid_bytes, boundary, "offset {offset}");
        }
    }

    #[test]
    fn stage_versions_are_typed_only_by_the_checked_inspector() {
        let (mut bytes, _) = two_frames();
        bytes[4..6].copy_from_slice(&(WAL_FORMAT_VERSION + 1).to_le_bytes());
        assert_eq!(inspect_wal(&bytes).stop, RecoveryStop::Corrupt);
        assert!(matches!(
            inspect_wal_checked(&bytes),
            Err(DurableError::UnsupportedWalVersion {
                found: 2,
                supported: 1
            })
        ));
    }
}
