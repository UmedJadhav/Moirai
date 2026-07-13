//! Structured security audit events with bounded, non-sensitive fields.
//!
//! Callers supply timestamps explicitly so event construction is deterministic
//! and testable. Free-form query text, credentials, and secrets have no place in
//! the schema; identifiers accept only a deliberately narrow character set.

use std::{fmt, str::FromStr};

use serde::{Serialize, Serializer};
use thiserror::Error;

const SHA256_BYTES: usize = 32;
const SHA256_HEX_BYTES: usize = SHA256_BYTES * 2;

/// A field rejected while constructing a bounded audit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidField {
    /// A certificate fingerprint was malformed.
    CertificateFingerprint,
    /// A target identifier was malformed.
    TargetId,
    /// An operation correlation identifier was malformed.
    OperationId,
    /// An artifact correlation identifier was malformed.
    ArtifactId,
    /// A request correlation identifier was malformed.
    RequestId,
    /// An in-memory retention limit was invalid.
    RetentionLimit,
}

impl fmt::Display for InvalidField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CertificateFingerprint => "certificate fingerprint",
            Self::TargetId => "target id",
            Self::OperationId => "operation id",
            Self::ArtifactId => "artifact id",
            Self::RequestId => "request id",
            Self::RetentionLimit => "retention limit",
        })
    }
}

/// Why a bounded value was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidReason {
    /// The value was empty.
    Empty,
    /// The value exceeded its maximum length.
    TooLong,
    /// The value had an invalid exact length.
    InvalidLength,
    /// The value contained a character outside its field's allow-list.
    InvalidCharacter,
    /// The value was outside an allowed numeric range.
    OutOfRange,
}

impl fmt::Display for InvalidReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "must not be empty",
            Self::TooLong => "is too long",
            Self::InvalidLength => "has an invalid length",
            Self::InvalidCharacter => "contains an invalid character",
            Self::OutOfRange => "is outside the supported range",
        })
    }
}

/// Error returned when an audit value violates its field invariant.
///
/// The rejected value is intentionally absent from this error and its debug
/// representation, preventing accidental disclosure through diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid {field}: {reason}")]
pub struct ValidationError {
    field: InvalidField,
    reason: InvalidReason,
}

impl ValidationError {
    const fn new(field: InvalidField, reason: InvalidReason) -> Self {
        Self { field, reason }
    }

    /// Returns the field that failed validation.
    #[must_use]
    pub const fn field(self) -> InvalidField {
        self.field
    }

    /// Returns the invariant that failed.
    #[must_use]
    pub const fn reason(self) -> InvalidReason {
        self.reason
    }
}

/// A SHA-256 fingerprint of a validated client certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateFingerprint([u8; SHA256_BYTES]);

impl CertificateFingerprint {
    /// Constructs a fingerprint from an already-computed SHA-256 digest.
    #[must_use]
    pub const fn from_sha256(digest: [u8; SHA256_BYTES]) -> Self {
        Self(digest)
    }

    /// Returns the raw SHA-256 digest.
    #[must_use]
    pub const fn as_sha256(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }

    fn write_hex(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest_hex(&self.0, formatter)
    }
}

impl fmt::Debug for CertificateFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CertificateFingerprint(")?;
        self.write_hex(formatter)?;
        formatter.write_str(")")
    }
}

impl fmt::Display for CertificateFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_hex(formatter)
    }
}

impl Serialize for CertificateFingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl FromStr for CertificateFingerprint {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != SHA256_HEX_BYTES {
            return Err(ValidationError::new(
                InvalidField::CertificateFingerprint,
                InvalidReason::InvalidLength,
            ));
        }

        let mut digest = [0_u8; SHA256_BYTES];
        for (destination, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            let high = decode_lower_hex(pair[0]).ok_or_else(|| {
                ValidationError::new(
                    InvalidField::CertificateFingerprint,
                    InvalidReason::InvalidCharacter,
                )
            })?;
            let low = decode_lower_hex(pair[1]).ok_or_else(|| {
                ValidationError::new(
                    InvalidField::CertificateFingerprint,
                    InvalidReason::InvalidCharacter,
                )
            })?;
            *destination = (high << 4) | low;
        }
        Ok(Self(digest))
    }
}

const fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn write_digest_hex(digest: &[u8], formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in digest {
        write!(formatter, "{byte:02x}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_hex_round_trip_is_stable() {
        let fingerprint = CertificateFingerprint::from_sha256([0x0f; SHA256_BYTES]);
        let encoded = fingerprint.to_string();
        assert_eq!(encoded.len(), SHA256_HEX_BYTES);
        assert_eq!(encoded.parse::<CertificateFingerprint>(), Ok(fingerprint));
    }

    #[test]
    fn stage_fingerprint_encodes_exact_canonical_bytes() {
        let fingerprint = CertificateFingerprint::from_sha256([0xab; 32]);
        let expected = "abababababababababababababababababababababababababababababababab";
        assert_eq!(fingerprint.as_sha256(), &[0xab; 32]);
        assert_eq!(fingerprint.to_string(), expected);
        assert_eq!(
            format!("{fingerprint:?}"),
            format!("CertificateFingerprint({expected})")
        );
        assert_eq!(
            serde_json::to_string(&fingerprint).expect("serializes"),
            format!("\"{expected}\"")
        );
    }

    #[test]
    fn stage_fingerprint_rejects_wrong_width_and_noncanonical_characters() {
        for input in [String::new(), "0".repeat(63), "0".repeat(65)] {
            let error = input
                .parse::<CertificateFingerprint>()
                .expect_err("wrong width");
            assert_eq!(error.field(), InvalidField::CertificateFingerprint);
            assert_eq!(error.reason(), InvalidReason::InvalidLength);
        }
        for input in [
            "A".repeat(64),
            "g".repeat(64),
            " ".repeat(64),
            "é".repeat(32),
        ] {
            let error = input
                .parse::<CertificateFingerprint>()
                .expect_err("noncanonical");
            assert_eq!(error.reason(), InvalidReason::InvalidCharacter);
        }
        for input in ["0".repeat(64), "f".repeat(64)] {
            assert!(input.parse::<CertificateFingerprint>().is_ok());
        }
    }

    #[test]
    fn stage_validation_diagnostics_do_not_retain_rejected_material() {
        let rejected = "PRIVATE-MATERIAL".repeat(4);
        let error = rejected
            .parse::<CertificateFingerprint>()
            .expect_err("rejected");
        assert_eq!(
            error.to_string(),
            "invalid certificate fingerprint: contains an invalid character"
        );
        assert!(!format!("{error:?}").contains(&rejected));
        assert!(!error.to_string().contains(&rejected));
    }
}
