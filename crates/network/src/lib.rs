//! Bounded authenticated networking for the query router.
//!
//! This lesson defines the authenticated identity carried by mutual TLS and
//! the per-principal authorization gate in [`security`].

pub mod security;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum encoded bytes in a complete query response, including frame headers.
pub const MAX_RESPONSE_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of entries accepted in one runtime policy replacement.
pub const MAX_POLICY_UPDATE_PRINCIPALS: usize = security::MAX_POLICY_PRINCIPALS;
/// Maximum concurrent-query allowance accepted in a runtime policy entry.
pub const MAX_POLICY_CONCURRENT_REQUESTS: usize = 64;
/// Maximum query-rate allowance accepted in a runtime policy entry.
pub const MAX_POLICY_REQUESTS_PER_WINDOW: usize = 1_000_000;
/// Maximum query-rate window accepted in a runtime policy entry.
pub const MAX_POLICY_REQUEST_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Maximum result allowance accepted in a runtime policy entry.
pub const MAX_POLICY_RESULTS_PER_REQUEST: usize = 1_000;

/// Stable identity derived from a validated client certificate.
///
/// The value is the SHA-256 digest of the peer's leaf certificate in DER form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertificatePrincipal([u8; 32]);

impl CertificatePrincipal {
    /// Constructs a principal from an already-computed certificate fingerprint.
    #[must_use]
    pub const fn from_fingerprint(fingerprint: [u8; 32]) -> Self {
        Self(fingerprint)
    }

    /// Returns the raw certificate fingerprint.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses one canonical lowercase SHA-256 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an error unless `value` contains exactly 64 lowercase
    /// hexadecimal characters.
    pub fn from_lower_hex(value: &str) -> Result<Self, PrincipalParseError> {
        if value.len() != 64
            || value
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            return Err(PrincipalParseError);
        }
        let mut digest = [0_u8; 32];
        for (target, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            let high = decode_lower_hex(pair[0]).ok_or(PrincipalParseError)?;
            let low = decode_lower_hex(pair[1]).ok_or(PrincipalParseError)?;
            *target = (high << 4) | low;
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

/// A certificate principal was not encoded as a canonical SHA-256 fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("certificate principal must be a canonical SHA-256 fingerprint")]
pub struct PrincipalParseError;

impl Serialize for CertificatePrincipal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CertificatePrincipal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_lower_hex(&value).map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Debug for CertificatePrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificatePrincipal([redacted])")
    }
}

impl std::fmt::Display for CertificatePrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_principal_hex_round_trips_and_debug_is_redacted() {
        let principal = CertificatePrincipal::from_fingerprint([0xab; 32]);
        let text = principal.to_string();
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(CertificatePrincipal::from_lower_hex(&text), Ok(principal));
        assert_eq!(format!("{principal:?}"), "CertificatePrincipal([redacted])");
        let json = serde_json::to_string(&principal).expect("serialize principal");
        assert_eq!(json, format!("\"{text}\""));
    }

    #[test]
    fn stage_principal_parser_rejects_noncanonical_text() {
        for value in [
            "AB".repeat(32),
            "ab".repeat(31),
            "zz".repeat(32),
            String::new(),
        ] {
            assert_eq!(
                CertificatePrincipal::from_lower_hex(&value),
                Err(PrincipalParseError)
            );
        }
    }
}
