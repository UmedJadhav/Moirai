//! Structured security audit events with bounded, non-sensitive fields.
//!
//! Callers supply timestamps explicitly so event construction is deterministic
//! and testable. Free-form query text, credentials, and secrets have no place in
//! the schema; identifiers accept only a deliberately narrow character set.

mod archive;

pub use archive::{
    AUDIT_ARCHIVE_MANIFEST_VERSION, ArchiveCorrelation, AuditArchiveError, AuditArchiveInfo,
    AuditArchiveRequest, COMBINED_AUDIT_ARCHIVE_MANIFEST_VERSION, CombinedAuditArchiveInfo,
    create_audit_archive, create_combined_audit_archive, verify_audit_archive,
    verify_combined_audit_archive,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::VecDeque,
    fmt,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Mutex,
};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;

const SHA256_BYTES: usize = 32;
const SHA256_HEX_BYTES: usize = SHA256_BYTES * 2;
const CORRELATION_ID_BYTES: usize = 16;
const CORRELATION_ID_HEX_BYTES: usize = CORRELATION_ID_BYTES * 2;
const MAX_TARGET_ID_BYTES: usize = 64;
const MAX_RETENTION: usize = 1_000_000;
const LEDGER_MAGIC: [u8; 4] = *b"MRAU";
const RECONCILIATION_MAGIC: [u8; 4] = *b"MRRC";
const LEDGER_VERSION: u16 = 1;
const LEDGER_HEADER_BYTES: usize = 4 + 2 + 4;
const LEDGER_SEQUENCE_BYTES: usize = 8;
const LEDGER_HASH_BYTES: usize = 32;
const LEDGER_MIN_BODY_BYTES: usize = LEDGER_SEQUENCE_BYTES + LEDGER_HASH_BYTES * 2;
/// Maximum encoded event bytes accepted by the durable audit ledger.
pub const MAX_AUDIT_EVENT_BYTES: usize = 4 * 1_024;
/// Maximum supported durable audit ledger size.
pub const MAX_AUDIT_LEDGER_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum size of the durable uncertain-outcome reconciliation journal.
pub const MAX_RECONCILIATION_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum records returned by one reconciliation journal read.
pub const MAX_RECONCILIATION_READ_RECORDS: usize = 1_024;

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

/// A trusted process component responsible for an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemActor {
    /// The service runtime.
    Runtime,
    /// The backup subsystem.
    Backup,
    /// The restore subsystem.
    Restore,
}

/// The authenticated or internal actor responsible for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Actor {
    /// A client identified by a validated certificate.
    Certificate(CertificateFingerprint),
    /// A trusted internal component.
    System(SystemActor),
}

/// A security-relevant operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Validate request authentication evidence after transport identity is known.
    Authentication,
    /// Validate the bounded request protocol contract.
    ProtocolValidation,
    /// Probe process health or readiness.
    Probe,
    /// Read the bounded operational metrics snapshot.
    Monitor,
    /// Read data.
    Read,
    /// Write data.
    Write,
    /// Cancel admitted work.
    Cancel,
    /// Begin or observe draining.
    Drain,
    /// Shut down the service.
    Shutdown,
    /// Create a backup.
    Backup,
    /// Restore a backup.
    Restore,
    /// Reload serving identity or trust roots.
    IdentityReload,
    /// Inspect or replace the runtime authorization policy.
    AuthorizationPolicy,
    /// Revoke one certificate principal from runtime authorization.
    PrincipalRevocation,
}

/// The security or execution result of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Policy admitted the operation.
    Allowed,
    /// Policy rejected the operation.
    Denied,
    /// Execution completed successfully.
    Succeeded,
    /// Execution failed.
    Failed,
    /// A bounded resource prevented admission or completion.
    ResourceExhausted,
}

/// A fixed, non-sensitive resource category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// The service as a whole.
    Service,
    /// A request execution.
    Request,
    /// A stored database.
    Database,
    /// A backup artifact.
    Backup,
    /// The serving identity and trust configuration.
    Identity,
    /// The runtime authorization policy.
    AuthorizationPolicy,
}

/// A bounded opaque resource identifier.
#[derive(Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct TargetId(String);

impl TargetId {
    /// Parses a target identifier.
    ///
    /// Accepted identifiers contain 1 to 64 lowercase ASCII letters, digits,
    /// `.`, `_`, or `-`. Callers must use opaque identifiers, never query text,
    /// credentials, filesystem paths, or other sensitive values.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is empty, too long, or outside the
    /// allow-list. The error never contains the rejected value.
    pub fn new(value: impl AsRef<str>) -> Result<Self, ValidationError> {
        let value = value.as_ref();
        validate_identifier(value, MAX_TARGET_ID_BYTES, InvalidField::TargetId)?;
        Ok(Self(value.to_owned()))
    }

    /// Returns the validated identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TargetId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("TargetId").field(&self.0).finish()
    }
}

impl fmt::Display for TargetId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A categorized, bounded audit target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    kind: TargetKind,
    id: TargetId,
}

impl Target {
    /// Constructs a target from a fixed category and validated identifier.
    #[must_use]
    pub const fn new(kind: TargetKind, id: TargetId) -> Self {
        Self { kind, id }
    }

    /// Returns the target category.
    #[must_use]
    pub const fn kind(&self) -> TargetKind {
        self.kind
    }

    /// Returns the target identifier.
    #[must_use]
    pub const fn id(&self) -> &TargetId {
        &self.id
    }
}

/// A SHA-256 correlation digest derived from a request identifier.
///
/// The original caller-supplied identifier is deliberately not retained.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId([u8; SHA256_BYTES]);

impl RequestId {
    /// Constructs a correlation identifier from an already-computed SHA-256 digest.
    #[must_use]
    pub const fn from_sha256(digest: [u8; SHA256_BYTES]) -> Self {
        Self(digest)
    }

    /// Returns the correlation digest.
    #[must_use]
    pub const fn as_sha256(&self) -> &[u8; SHA256_BYTES] {
        &self.0
    }

    fn write_hex(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest_hex(&self.0, formatter)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RequestId(")?;
        self.write_hex(formatter)?;
        formatter.write_str(")")
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_hex(formatter)
    }
}

fn write_digest_hex(digest: &[u8], formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in digest {
        write!(formatter, "{byte:02x}")?;
    }
    Ok(())
}

impl Serialize for RequestId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl FromStr for RequestId {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != SHA256_HEX_BYTES {
            return Err(ValidationError::new(
                InvalidField::RequestId,
                InvalidReason::InvalidLength,
            ));
        }
        let mut digest = [0_u8; SHA256_BYTES];
        for (output, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            let high = decode_lower_hex(pair[0]).ok_or_else(|| {
                ValidationError::new(InvalidField::RequestId, InvalidReason::InvalidCharacter)
            })?;
            let low = decode_lower_hex(pair[1]).ok_or_else(|| {
                ValidationError::new(InvalidField::RequestId, InvalidReason::InvalidCharacter)
            })?;
            *output = (high << 4) | low;
        }
        Ok(Self(digest))
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A fixed-width, non-sensitive correlation for one administrative attempt.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationId([u8; CORRELATION_ID_BYTES]);

impl OperationId {
    /// Constructs an identifier from 128 bits produced by the owning boundary.
    ///
    /// Local administration uses secure random bytes. Authenticated network
    /// administration may use a bounded domain-separated derivation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CORRELATION_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the fixed-width identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CORRELATION_ID_BYTES] {
        &self.0
    }
}

impl fmt::Debug for OperationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OperationId(")?;
        write_digest_hex(&self.0, formatter)?;
        formatter.write_str(")")
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest_hex(&self.0, formatter)
    }
}

impl FromStr for OperationId {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        decode_correlation_id(value, InvalidField::OperationId).map(Self)
    }
}

impl Serialize for OperationId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for OperationId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A fixed-width, non-sensitive correlation for an administrative artifact.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArtifactId([u8; CORRELATION_ID_BYTES]);

impl ArtifactId {
    /// Constructs an identifier from 128 bits produced by the artifact owner.
    ///
    /// The backup implementation derives this value from canonical validated
    /// manifest bytes without storing it in the manifest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CORRELATION_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the fixed-width identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CORRELATION_ID_BYTES] {
        &self.0
    }
}

impl fmt::Debug for ArtifactId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ArtifactId(")?;
        write_digest_hex(&self.0, formatter)?;
        formatter.write_str(")")
    }
}

impl fmt::Display for ArtifactId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_digest_hex(&self.0, formatter)
    }
}

impl FromStr for ArtifactId {
    type Err = ValidationError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        decode_correlation_id(value, InvalidField::ArtifactId).map(Self)
    }
}

impl Serialize for ArtifactId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for ArtifactId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

fn decode_correlation_id(
    value: &str,
    field: InvalidField,
) -> Result<[u8; CORRELATION_ID_BYTES], ValidationError> {
    if value.len() != CORRELATION_ID_HEX_BYTES {
        return Err(ValidationError::new(field, InvalidReason::InvalidLength));
    }
    let mut decoded = [0_u8; CORRELATION_ID_BYTES];
    for (output, pair) in decoded.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        let high = decode_lower_hex(pair[0])
            .ok_or_else(|| ValidationError::new(field, InvalidReason::InvalidCharacter))?;
        let low = decode_lower_hex(pair[1])
            .ok_or_else(|| ValidationError::new(field, InvalidReason::InvalidCharacter))?;
        *output = (high << 4) | low;
    }
    Ok(decoded)
}

fn validate_identifier(
    value: &str,
    maximum: usize,
    field: InvalidField,
) -> Result<(), ValidationError> {
    if value.is_empty() {
        return Err(ValidationError::new(field, InvalidReason::Empty));
    }
    if value.len() > maximum {
        return Err(ValidationError::new(field, InvalidReason::TooLong));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte))
    {
        return Err(ValidationError::new(field, InvalidReason::InvalidCharacter));
    }
    Ok(())
}

/// An explicitly supplied Unix timestamp in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventTimestamp(u64);

impl EventTimestamp {
    /// Constructs a timestamp from milliseconds since the Unix epoch.
    #[must_use]
    pub const fn from_unix_millis(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Returns milliseconds since the Unix epoch.
    #[must_use]
    pub const fn as_unix_millis(self) -> u64 {
        self.0
    }
}

/// A complete structured security audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEvent {
    timestamp_unix_ms: EventTimestamp,
    actor: Actor,
    action: Action,
    target: Target,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<OperationId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_id: Option<ArtifactId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<RequestId>,
}

impl AuditEvent {
    /// Constructs a complete audit event.
    #[must_use]
    pub const fn new(
        timestamp: EventTimestamp,
        actor: Actor,
        action: Action,
        target: Target,
        outcome: Outcome,
        request_id: Option<RequestId>,
    ) -> Self {
        Self {
            timestamp_unix_ms: timestamp,
            actor,
            action,
            target,
            outcome,
            operation_id: None,
            artifact_id: None,
            request_id,
        }
    }

    /// Adds stable, non-sensitive administrative correlations.
    #[must_use]
    pub const fn with_correlations(
        mut self,
        operation_id: OperationId,
        artifact_id: Option<ArtifactId>,
    ) -> Self {
        self.operation_id = Some(operation_id);
        self.artifact_id = artifact_id;
        self
    }

    /// Returns the explicitly supplied timestamp.
    #[must_use]
    pub const fn timestamp(&self) -> EventTimestamp {
        self.timestamp_unix_ms
    }

    /// Returns the actor.
    #[must_use]
    pub const fn actor(&self) -> Actor {
        self.actor
    }

    /// Returns the action.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// Returns the target.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Returns the outcome.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Returns the administrative attempt correlation, when present.
    #[must_use]
    pub const fn operation_id(&self) -> Option<OperationId> {
        self.operation_id
    }

    /// Returns the affected artifact correlation, when present.
    #[must_use]
    pub const fn artifact_id(&self) -> Option<ArtifactId> {
        self.artifact_id
    }

    /// Returns the optional request correlation identifier.
    #[must_use]
    pub const fn request_id(&self) -> Option<&RequestId> {
        self.request_id.as_ref()
    }

    /// Encodes this event as one deterministic JSON line.
    ///
    /// # Errors
    ///
    /// Returns an error if JSON serialization unexpectedly fails.
    pub fn to_json_line(&self) -> Result<Vec<u8>, EncodeError> {
        let mut encoded = serde_json::to_vec(self)?;
        encoded.push(b'\n');
        Ok(encoded)
    }
}

/// An audit event could not be encoded.
#[derive(Debug, Error)]
#[error("could not encode security audit event")]
pub struct EncodeError {
    #[from]
    source: serde_json::Error,
}

/// Delivery boundary that left a request outcome requiring reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationBoundary {
    /// Execution reached an outcome but its terminal audit event was not acknowledged.
    TerminalAuditDeliveryFailed,
    /// The terminal audit event was acknowledged but response delivery failed.
    ResponseDeliveryFailed,
}

/// Bounded, non-sensitive evidence for one uncertain request outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationRecord {
    timestamp_unix_ms: EventTimestamp,
    boundary: ReconciliationBoundary,
    action: Action,
    outcome: Outcome,
    request_id: RequestId,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<OperationId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_id: Option<ArtifactId>,
}

impl ReconciliationRecord {
    /// Constructs one reconciliation record from already-bounded correlations.
    #[must_use]
    pub const fn new(
        timestamp: EventTimestamp,
        boundary: ReconciliationBoundary,
        action: Action,
        outcome: Outcome,
        request_id: RequestId,
        operation_id: Option<OperationId>,
        artifact_id: Option<ArtifactId>,
    ) -> Self {
        Self {
            timestamp_unix_ms: timestamp,
            boundary,
            action,
            outcome,
            request_id,
            operation_id,
            artifact_id,
        }
    }

    /// Returns the timestamp supplied at the failed delivery boundary.
    #[must_use]
    pub const fn timestamp(&self) -> EventTimestamp {
        self.timestamp_unix_ms
    }

    /// Returns the recorded delivery boundary.
    #[must_use]
    pub const fn boundary(&self) -> ReconciliationBoundary {
        self.boundary
    }

    /// Returns the operation class.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// Returns the terminal outcome that could not be observed consistently.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Returns the hashed request correlation.
    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Returns the administrative attempt correlation, when present.
    #[must_use]
    pub const fn operation_id(&self) -> Option<OperationId> {
        self.operation_id
    }

    /// Returns the artifact correlation, when present.
    #[must_use]
    pub const fn artifact_id(&self) -> Option<ArtifactId> {
        self.artifact_id
    }

    fn to_json_line(&self) -> Result<Vec<u8>, EncodeError> {
        let mut encoded = serde_json::to_vec(self)?;
        encoded.push(b'\n');
        Ok(encoded)
    }
}

/// A structured event destination.
pub trait AuditSink: Send + Sync {
    /// Records one complete audit event.
    ///
    /// # Errors
    ///
    /// Returns an error when the destination cannot accept the event.
    fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError>;

    /// Records durable evidence for an uncertain terminal delivery boundary.
    ///
    /// Implementations without an independent reconciliation destination fail
    /// closed. A durable implementation must not write this record through the
    /// same state that rejected the terminal audit event.
    ///
    /// # Errors
    ///
    /// Returns an error when independent durable evidence cannot be accepted.
    fn record_reconciliation(&self, _record: ReconciliationRecord) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::Unavailable)
    }
}

/// An audit destination failure that does not disclose event contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AuditSinkError {
    /// The destination is temporarily unavailable.
    #[error("security audit destination is unavailable")]
    Unavailable,
    /// Sink synchronization was poisoned.
    #[error("security audit destination synchronization failed")]
    Synchronization,
    /// The configured durable retention ceiling was reached.
    #[error("security audit destination reached its retention limit")]
    CapacityExceeded,
    /// A prior uncertain write requires the destination to be reopened.
    #[error("security audit destination requires recovery")]
    RecoveryRequired,
}

/// A thread-safe audit sink retaining only the newest bounded set of events.
#[derive(Debug)]
pub struct InMemoryAuditSink {
    capacity: NonZeroUsize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl InMemoryAuditSink {
    /// Constructs an in-memory sink with a fixed retention limit.
    ///
    /// # Errors
    ///
    /// Returns an error when capacity is zero or exceeds one million events.
    pub fn new(capacity: usize) -> Result<Self, ValidationError> {
        let capacity = NonZeroUsize::new(capacity).ok_or_else(|| {
            ValidationError::new(InvalidField::RetentionLimit, InvalidReason::OutOfRange)
        })?;
        if capacity.get() > MAX_RETENTION {
            return Err(ValidationError::new(
                InvalidField::RetentionLimit,
                InvalidReason::OutOfRange,
            ));
        }
        Ok(Self {
            capacity,
            events: Mutex::new(VecDeque::new()),
        })
    }

    /// Returns retained events from oldest to newest.
    ///
    /// # Errors
    ///
    /// Returns an error if sink synchronization was poisoned.
    pub fn snapshot(&self) -> Result<Vec<AuditEvent>, AuditSinkError> {
        self.events
            .lock()
            .map(|events| events.iter().cloned().collect())
            .map_err(|_| AuditSinkError::Synchronization)
    }

    /// Returns the configured retention limit.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity.get()
    }
}

impl AuditSink for InMemoryAuditSink {
    fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError> {
        let mut events = self
            .events
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?;
        if events.len() == self.capacity.get() {
            let _discarded = events.pop_front();
        }
        events.push_back(event);
        drop(events);
        Ok(())
    }
}

/// Result of opening and validating a durable audit ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLedgerRecovery {
    entries: u64,
    valid_bytes: u64,
    truncated_tail: bool,
}

impl AuditLedgerRecovery {
    /// Returns the number of complete verified entries.
    #[must_use]
    pub const fn entries(self) -> u64 {
        self.entries
    }

    /// Returns the byte position after the last complete verified entry.
    #[must_use]
    pub const fn valid_bytes(self) -> u64 {
        self.valid_bytes
    }

    /// Reports whether an incomplete final write was removed during recovery.
    #[must_use]
    pub const fn truncated_tail(self) -> bool {
        self.truncated_tail
    }
}

/// Failure while opening or validating a durable audit ledger.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuditLedgerError {
    /// The configured byte ceiling is zero or above the supported maximum.
    #[error("audit ledger byte limit is outside the supported range")]
    InvalidLimit,
    /// Another process or sink instance already owns the ledger.
    #[error("audit ledger is already open")]
    AlreadyOpen,
    /// The existing ledger exceeds its configured byte ceiling.
    #[error("audit ledger exceeds its configured byte limit")]
    TooLarge,
    /// A reconciliation read requested an invalid page size.
    #[error("audit reconciliation read limit is outside the supported range")]
    InvalidReadLimit,
    /// More matching records exist after a full requested page.
    #[error("audit reconciliation read requires another page")]
    MoreRecords,
    /// An existing ledger is readable or writable by another account.
    #[error("audit ledger permissions are not owner-only")]
    UnsafePermissions,
    /// A complete frame is structurally invalid or breaks sequence continuity.
    #[error("audit ledger is corrupt at byte {offset}")]
    Corrupt {
        /// Byte offset of the first invalid frame.
        offset: u64,
    },
    /// A complete frame declares an unsupported format version.
    #[error("unsupported audit ledger version {found}; supported version is {supported}")]
    UnsupportedVersion {
        /// Version found in the ledger.
        found: u16,
        /// Version understood by this build.
        supported: u16,
    },
    /// Filesystem access failed.
    #[error("audit ledger filesystem operation failed")]
    Io(#[source] io::Error),
}

/// One verified reconciliation record with its journal sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationEntry {
    sequence: u64,
    record: ReconciliationRecord,
}

impl ReconciliationEntry {
    /// Returns the one-based journal sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the verified reconciliation record.
    #[must_use]
    pub const fn record(&self) -> &ReconciliationRecord {
        &self.record
    }
}

/// Strictly verified bounded page from a closed reconciliation journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationPage {
    recovery: AuditLedgerRecovery,
    records: Vec<ReconciliationEntry>,
    has_more: bool,
}

impl ReconciliationPage {
    /// Returns verified journal progress.
    #[must_use]
    pub const fn recovery(&self) -> AuditLedgerRecovery {
        self.recovery
    }

    /// Returns matching records in journal order.
    #[must_use]
    pub fn records(&self) -> &[ReconciliationEntry] {
        &self.records
    }

    /// Reports whether another matching page follows this one.
    #[must_use]
    pub const fn has_more(&self) -> bool {
        self.has_more
    }
}

impl From<io::Error> for AuditLedgerError {
    fn from(source: io::Error) -> Self {
        Self::Io(source)
    }
}

#[derive(Debug)]
struct AuditLedgerState {
    file: File,
    next_sequence: u64,
    previous_hash: [u8; LEDGER_HASH_BYTES],
    bytes: u64,
    poisoned: bool,
}

/// Synchronous append-only audit destination with hash-chain continuity.
///
/// An event is acknowledged only after its complete frame is appended and
/// synchronized. Reopening verifies every complete frame and removes only an
/// incomplete final frame. Complete corruption is never repaired implicitly.
#[derive(Debug)]
pub struct DurableAuditSink {
    maximum_bytes: u64,
    state: Mutex<AuditLedgerState>,
    reconciliation_state: Mutex<AuditLedgerState>,
}

impl DurableAuditSink {
    /// Opens or creates an owner-only ledger and acquires its exclusive lease.
    ///
    /// `maximum_bytes` is a hard retention ceiling. Once reached, new events
    /// fail closed until an operator archives the complete ledger and opens a
    /// new destination.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid limit, unsafe file type, concurrent
    /// owner, oversized input, complete corruption, unsupported version, or
    /// filesystem failure.
    pub fn open(
        path: impl AsRef<Path>,
        maximum_bytes: u64,
    ) -> Result<(Self, AuditLedgerRecovery), AuditLedgerError> {
        if maximum_bytes == 0 || maximum_bytes > MAX_AUDIT_LEDGER_BYTES {
            return Err(AuditLedgerError::InvalidLimit);
        }
        let path = path.as_ref();
        let descriptor = open(
            path,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| AuditLedgerError::Io(io::Error::from(error)))?;
        let mut file = File::from(descriptor);
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(AuditLedgerError::Io(io::Error::other(
                "audit ledger is not a regular file",
            )));
        }
        #[cfg(unix)]
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(AuditLedgerError::UnsafePermissions);
        }
        if flock(&file, FlockOperation::NonBlockingLockExclusive).is_err() {
            return Err(AuditLedgerError::AlreadyOpen);
        }
        if metadata.len() > maximum_bytes {
            return Err(AuditLedgerError::TooLarge);
        }
        let (recovery, next_sequence, previous_hash) = scan_ledger(&mut file)?;
        if recovery.truncated_tail {
            file.set_len(recovery.valid_bytes)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        let reconciliation_path = reconciliation_journal_path(path);
        let (reconciliation_state, _) = open_journal_state(
            &reconciliation_path,
            MAX_RECONCILIATION_JOURNAL_BYTES,
            RECONCILIATION_MAGIC,
        )?;
        Ok((
            Self {
                maximum_bytes,
                state: Mutex::new(AuditLedgerState {
                    file,
                    next_sequence,
                    previous_hash,
                    bytes: recovery.valid_bytes,
                    poisoned: false,
                }),
                reconciliation_state: Mutex::new(reconciliation_state),
            },
            recovery,
        ))
    }

    /// Returns verified ledger progress held by this sink.
    ///
    /// # Errors
    ///
    /// Returns an error if sink synchronization was poisoned.
    pub fn progress(&self) -> Result<AuditLedgerRecovery, AuditSinkError> {
        let state = self
            .state
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?;
        Ok(AuditLedgerRecovery {
            entries: state.next_sequence.saturating_sub(1),
            valid_bytes: state.bytes,
            truncated_tail: false,
        })
    }

    /// Returns verified progress for the independent reconciliation journal.
    ///
    /// # Errors
    ///
    /// Returns an error if journal synchronization was poisoned.
    pub fn reconciliation_progress(&self) -> Result<AuditLedgerRecovery, AuditSinkError> {
        let state = self
            .reconciliation_state
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?;
        Ok(AuditLedgerRecovery {
            entries: state.next_sequence.saturating_sub(1),
            valid_bytes: state.bytes,
            truncated_tail: false,
        })
    }
}

impl AuditSink for DurableAuditSink {
    fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError> {
        let encoded = event
            .to_json_line()
            .map_err(|_| AuditSinkError::Unavailable)?;
        if encoded.len() > MAX_AUDIT_EVENT_BYTES {
            return Err(AuditSinkError::CapacityExceeded);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?;
        if state.poisoned {
            return Err(AuditSinkError::RecoveryRequired);
        }
        let frame = encode_ledger_frame(
            LEDGER_MAGIC,
            state.next_sequence,
            &state.previous_hash,
            &encoded,
        )
        .map_err(|_| AuditSinkError::CapacityExceeded)?;
        let frame_bytes =
            u64::try_from(frame.len()).map_err(|_| AuditSinkError::CapacityExceeded)?;
        let projected = state
            .bytes
            .checked_add(frame_bytes)
            .ok_or(AuditSinkError::CapacityExceeded)?;
        if projected > self.maximum_bytes {
            return Err(AuditSinkError::CapacityExceeded);
        }
        if state.file.write_all(&frame).is_err() || state.file.sync_data().is_err() {
            state.poisoned = true;
            return Err(AuditSinkError::RecoveryRequired);
        }
        let hash = frame_hash(&frame).ok_or(AuditSinkError::RecoveryRequired)?;
        state.previous_hash = hash;
        state.next_sequence = state
            .next_sequence
            .checked_add(1)
            .ok_or(AuditSinkError::CapacityExceeded)?;
        state.bytes = projected;
        drop(state);
        Ok(())
    }

    fn record_reconciliation(&self, record: ReconciliationRecord) -> Result<(), AuditSinkError> {
        let encoded = record
            .to_json_line()
            .map_err(|_| AuditSinkError::Unavailable)?;
        let result = self
            .reconciliation_state
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)
            .and_then(|mut state| {
                append_frame(
                    &mut state,
                    RECONCILIATION_MAGIC,
                    MAX_RECONCILIATION_JOURNAL_BYTES,
                    &encoded,
                )
            });
        if result.is_err() {
            if let Ok(mut state) = self.state.lock() {
                state.poisoned = true;
            }
        }
        result
    }
}

/// Returns the reconciliation journal path derived from an audit-ledger path.
#[must_use]
pub fn reconciliation_journal_path(audit_path: impl AsRef<Path>) -> PathBuf {
    let audit_path = audit_path.as_ref();
    let mut path = audit_path.as_os_str().to_os_string();
    path.push(".reconciliation");
    PathBuf::from(path)
}

/// Verifies and reads one bounded page from a closed reconciliation journal.
///
/// `after_sequence` is exclusive. When `request_id` is present, only records
/// with that hashed correlation are returned. The complete journal is still
/// verified before any page is returned.
///
/// # Errors
///
/// Returns an error for an invalid page size, unsafe or live journal,
/// oversized input, incomplete or corrupt frames, unsupported versions, or
/// filesystem failure.
pub fn read_reconciliation_records(
    audit_path: impl AsRef<Path>,
    request_id: Option<RequestId>,
    after_sequence: u64,
    maximum_records: usize,
) -> Result<ReconciliationPage, AuditLedgerError> {
    if maximum_records == 0 || maximum_records > MAX_RECONCILIATION_READ_RECORDS {
        return Err(AuditLedgerError::InvalidReadLimit);
    }
    let path = reconciliation_journal_path(audit_path);
    let descriptor = open(
        &path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| AuditLedgerError::Io(io::Error::from(error)))?;
    let mut file = File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(AuditLedgerError::Io(io::Error::other(
            "audit reconciliation journal is not a regular file",
        )));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(AuditLedgerError::UnsafePermissions);
    }
    if metadata.len() > MAX_RECONCILIATION_JOURNAL_BYTES {
        return Err(AuditLedgerError::TooLarge);
    }
    if flock(&file, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Err(AuditLedgerError::AlreadyOpen);
    }
    let mut records = Vec::with_capacity(maximum_records.min(64));
    let (recovery, _, _) = scan_ledger_with(
        &mut file,
        RECONCILIATION_MAGIC,
        |sequence, encoded, offset| {
            let record: ReconciliationRecord = serde_json::from_slice(encoded)
                .map_err(|_| AuditLedgerError::Corrupt { offset })?;
            if sequence > after_sequence
                && request_id
                    .as_ref()
                    .is_none_or(|expected| expected == record.request_id())
                && records.len() <= maximum_records
            {
                records.push(ReconciliationEntry { sequence, record });
            }
            Ok(())
        },
    )?;
    if recovery.truncated_tail {
        return Err(AuditLedgerError::Corrupt {
            offset: recovery.valid_bytes,
        });
    }
    let has_more = records.len() > maximum_records;
    records.truncate(maximum_records);
    Ok(ReconciliationPage {
        recovery,
        records,
        has_more,
    })
}

fn open_journal_state(
    path: &Path,
    maximum_bytes: u64,
    magic: [u8; 4],
) -> Result<(AuditLedgerState, AuditLedgerRecovery), AuditLedgerError> {
    let descriptor = open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| AuditLedgerError::Io(io::Error::from(error)))?;
    let mut file = File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(AuditLedgerError::Io(io::Error::other(
            "audit reconciliation journal is not a regular file",
        )));
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(AuditLedgerError::UnsafePermissions);
    }
    if flock(&file, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Err(AuditLedgerError::AlreadyOpen);
    }
    if metadata.len() > maximum_bytes {
        return Err(AuditLedgerError::TooLarge);
    }
    let (recovery, next_sequence, previous_hash) = scan_journal(&mut file, magic)?;
    if recovery.truncated_tail {
        file.set_len(recovery.valid_bytes)?;
        file.sync_all()?;
    }
    file.seek(SeekFrom::End(0))?;
    Ok((
        AuditLedgerState {
            file,
            next_sequence,
            previous_hash,
            bytes: recovery.valid_bytes,
            poisoned: false,
        },
        recovery,
    ))
}

fn append_frame(
    state: &mut AuditLedgerState,
    magic: [u8; 4],
    maximum_bytes: u64,
    encoded: &[u8],
) -> Result<(), AuditSinkError> {
    if encoded.len() > MAX_AUDIT_EVENT_BYTES {
        return Err(AuditSinkError::CapacityExceeded);
    }
    if state.poisoned {
        return Err(AuditSinkError::RecoveryRequired);
    }
    let frame = encode_ledger_frame(magic, state.next_sequence, &state.previous_hash, encoded)
        .map_err(|_| AuditSinkError::CapacityExceeded)?;
    let frame_bytes = u64::try_from(frame.len()).map_err(|_| AuditSinkError::CapacityExceeded)?;
    let projected = state
        .bytes
        .checked_add(frame_bytes)
        .ok_or(AuditSinkError::CapacityExceeded)?;
    if projected > maximum_bytes {
        return Err(AuditSinkError::CapacityExceeded);
    }
    if state.file.write_all(&frame).is_err() || state.file.sync_data().is_err() {
        state.poisoned = true;
        return Err(AuditSinkError::RecoveryRequired);
    }
    state.previous_hash = frame_hash(&frame).ok_or(AuditSinkError::RecoveryRequired)?;
    state.next_sequence = state
        .next_sequence
        .checked_add(1)
        .ok_or(AuditSinkError::CapacityExceeded)?;
    state.bytes = projected;
    Ok(())
}

fn encode_ledger_frame(
    magic: [u8; 4],
    sequence: u64,
    previous_hash: &[u8; LEDGER_HASH_BYTES],
    event: &[u8],
) -> Result<Vec<u8>, AuditLedgerError> {
    let body_length = LEDGER_SEQUENCE_BYTES
        .checked_add(LEDGER_HASH_BYTES)
        .and_then(|length| length.checked_add(event.len()))
        .and_then(|length| length.checked_add(LEDGER_HASH_BYTES))
        .ok_or(AuditLedgerError::TooLarge)?;
    let body_length = u32::try_from(body_length).map_err(|_| AuditLedgerError::TooLarge)?;
    let mut frame = Vec::with_capacity(
        LEDGER_HEADER_BYTES
            .checked_add(usize::try_from(body_length).map_err(|_| AuditLedgerError::TooLarge)?)
            .ok_or(AuditLedgerError::TooLarge)?,
    );
    frame.extend_from_slice(&magic);
    frame.extend_from_slice(&LEDGER_VERSION.to_le_bytes());
    frame.extend_from_slice(&body_length.to_le_bytes());
    frame.extend_from_slice(&sequence.to_le_bytes());
    frame.extend_from_slice(previous_hash);
    frame.extend_from_slice(event);
    let digest = Sha256::digest(&frame);
    frame.extend_from_slice(&digest);
    Ok(frame)
}

fn frame_hash(frame: &[u8]) -> Option<[u8; LEDGER_HASH_BYTES]> {
    let start = frame.len().checked_sub(LEDGER_HASH_BYTES)?;
    frame.get(start..)?.try_into().ok()
}

fn scan_ledger(
    file: &mut File,
) -> Result<(AuditLedgerRecovery, u64, [u8; LEDGER_HASH_BYTES]), AuditLedgerError> {
    scan_journal(file, LEDGER_MAGIC)
}

fn scan_journal(
    file: &mut File,
    magic: [u8; 4],
) -> Result<(AuditLedgerRecovery, u64, [u8; LEDGER_HASH_BYTES]), AuditLedgerError> {
    scan_ledger_with(file, magic, |_sequence, encoded, offset| {
        serde_json::from_slice::<serde_json::Value>(encoded)
            .map(|_| ())
            .map_err(|_| AuditLedgerError::Corrupt { offset })
    })
}

fn scan_ledger_with(
    file: &mut File,
    magic: [u8; 4],
    mut inspect: impl FnMut(u64, &[u8], u64) -> Result<(), AuditLedgerError>,
) -> Result<(AuditLedgerRecovery, u64, [u8; LEDGER_HASH_BYTES]), AuditLedgerError> {
    file.seek(SeekFrom::Start(0))?;
    let mut offset = 0_u64;
    let mut expected_sequence = 1_u64;
    let mut previous_hash = [0_u8; LEDGER_HASH_BYTES];
    loop {
        let mut header = [0_u8; LEDGER_HEADER_BYTES];
        match read_exact_status(file, &mut header)? {
            ReadStatus::Complete => {}
            ReadStatus::CleanEnd => {
                return Ok((
                    AuditLedgerRecovery {
                        entries: expected_sequence.saturating_sub(1),
                        valid_bytes: offset,
                        truncated_tail: false,
                    },
                    expected_sequence,
                    previous_hash,
                ));
            }
            ReadStatus::Partial => {
                return Ok((
                    AuditLedgerRecovery {
                        entries: expected_sequence.saturating_sub(1),
                        valid_bytes: offset,
                        truncated_tail: true,
                    },
                    expected_sequence,
                    previous_hash,
                ));
            }
        }
        if header[..4] != magic {
            return Err(AuditLedgerError::Corrupt { offset });
        }
        let found = u16::from_le_bytes([header[4], header[5]]);
        if found != LEDGER_VERSION {
            return Err(AuditLedgerError::UnsupportedVersion {
                found,
                supported: LEDGER_VERSION,
            });
        }
        let body_length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
        if !(LEDGER_MIN_BODY_BYTES..=LEDGER_MIN_BODY_BYTES + MAX_AUDIT_EVENT_BYTES)
            .contains(&body_length)
        {
            return Err(AuditLedgerError::Corrupt { offset });
        }
        let mut body = vec![0_u8; body_length];
        if read_exact_status(file, &mut body)? != ReadStatus::Complete {
            return Ok((
                AuditLedgerRecovery {
                    entries: expected_sequence.saturating_sub(1),
                    valid_bytes: offset,
                    truncated_tail: true,
                },
                expected_sequence,
                previous_hash,
            ));
        }
        let sequence = u64::from_le_bytes(
            body[..LEDGER_SEQUENCE_BYTES]
                .try_into()
                .map_err(|_| AuditLedgerError::Corrupt { offset })?,
        );
        if sequence != expected_sequence
            || body[LEDGER_SEQUENCE_BYTES..LEDGER_SEQUENCE_BYTES + LEDGER_HASH_BYTES]
                != previous_hash
        {
            return Err(AuditLedgerError::Corrupt { offset });
        }
        let event_end = body_length - LEDGER_HASH_BYTES;
        let event_start = LEDGER_SEQUENCE_BYTES + LEDGER_HASH_BYTES;
        inspect(sequence, &body[event_start..event_end], offset)?;
        let mut verified = Vec::with_capacity(LEDGER_HEADER_BYTES + event_end);
        verified.extend_from_slice(&header);
        verified.extend_from_slice(&body[..event_end]);
        let expected_hash = Sha256::digest(&verified);
        if expected_hash.as_slice() != &body[event_end..] {
            return Err(AuditLedgerError::Corrupt { offset });
        }
        previous_hash.copy_from_slice(&body[event_end..]);
        let frame_length = LEDGER_HEADER_BYTES
            .checked_add(body_length)
            .ok_or(AuditLedgerError::TooLarge)?;
        offset = offset
            .checked_add(u64::try_from(frame_length).map_err(|_| AuditLedgerError::TooLarge)?)
            .ok_or(AuditLedgerError::TooLarge)?;
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(AuditLedgerError::TooLarge)?;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadStatus {
    Complete,
    CleanEnd,
    Partial,
}

fn read_exact_status(reader: &mut File, buffer: &mut [u8]) -> io::Result<ReadStatus> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..])? {
            0 if filled == 0 => return Ok(ReadStatus::CleanEnd),
            0 => return Ok(ReadStatus::Partial),
            read => filled = filled.saturating_add(read),
        }
    }
    Ok(ReadStatus::Complete)
}

#[cfg(test)]
mod tests {
    use std::{fs, fs::OpenOptions};

    use tempfile::tempdir;

    use super::*;

    fn event(sequence: u64) -> AuditEvent {
        AuditEvent::new(
            EventTimestamp::from_unix_millis(1_700_000_000_000 + sequence),
            Actor::Certificate(CertificateFingerprint::from_sha256([0xab; 32])),
            Action::Read,
            Target::new(
                TargetKind::Database,
                TargetId::new(format!("database-{sequence}")).expect("valid target id"),
            ),
            Outcome::Succeeded,
            Some(RequestId::from_sha256(
                [u8::try_from(sequence).expect("test sequence fits in one byte"); SHA256_BYTES],
            )),
        )
    }

    fn reconciliation(sequence: u8, boundary: ReconciliationBoundary) -> ReconciliationRecord {
        ReconciliationRecord::new(
            EventTimestamp::from_unix_millis(1_700_000_100_000 + u64::from(sequence)),
            boundary,
            Action::Write,
            Outcome::Succeeded,
            RequestId::from_sha256([sequence; SHA256_BYTES]),
            None,
            None,
        )
    }

    #[test]
    fn event_schema_serializes_every_field_deterministically() {
        let event = event(7);
        let first = event.to_json_line().expect("event encodes");
        let second = event.to_json_line().expect("event encodes again");

        assert_eq!(first, second);
        assert_eq!(
            String::from_utf8(first).expect("JSON is UTF-8"),
            concat!(
                "{\"timestamp_unix_ms\":1700000000007,",
                "\"actor\":{\"kind\":\"certificate\",",
                "\"id\":\"abababababababababababababababababababababababababababababababab\"},",
                "\"action\":\"read\",\"target\":{\"kind\":\"database\",",
                "\"id\":\"database-7\"},\"outcome\":\"succeeded\",",
                "\"request_id\":\"0707070707070707070707070707070707070707070707070707070707070707\"}\n"
            )
        );
    }

    #[test]
    fn administrative_correlations_are_fixed_width_and_deterministic() {
        let operation = OperationId::from_bytes([0x12; CORRELATION_ID_BYTES]);
        let artifact = ArtifactId::from_bytes([0x34; CORRELATION_ID_BYTES]);
        let correlated = event(7).with_correlations(operation, Some(artifact));
        let encoded = String::from_utf8(correlated.to_json_line().expect("event encodes"))
            .expect("JSON is UTF-8");

        assert!(encoded.contains(&format!("\"operation_id\":\"{operation}\"")));
        assert!(encoded.contains(&format!("\"artifact_id\":\"{artifact}\"")));
        assert_eq!(correlated.operation_id(), Some(operation));
        assert_eq!(correlated.artifact_id(), Some(artifact));
        assert_eq!(operation.to_string().parse(), Ok(operation));
        assert_eq!(artifact.to_string().parse(), Ok(artifact));
    }

    #[test]
    fn administrative_correlations_reject_noncanonical_input_without_disclosure() {
        let secret = "SECRET-CORRELATION-MATERIAL";
        for error in [
            secret
                .parse::<OperationId>()
                .expect_err("operation id rejected"),
            secret
                .parse::<ArtifactId>()
                .expect_err("artifact id rejected"),
        ] {
            assert!(!error.to_string().contains(secret));
            assert!(!format!("{error:?}").contains(secret));
        }
        assert!(
            "00".repeat(CORRELATION_ID_BYTES)
                .parse::<OperationId>()
                .is_ok()
        );
        assert!(
            "ff".repeat(CORRELATION_ID_BYTES)
                .parse::<ArtifactId>()
                .is_ok()
        );
        assert!(
            "FF".repeat(CORRELATION_ID_BYTES)
                .parse::<ArtifactId>()
                .is_err()
        );
    }

    #[test]
    fn schema_names_cover_every_action_and_outcome() {
        let actions = [
            Action::Authentication,
            Action::ProtocolValidation,
            Action::Probe,
            Action::Monitor,
            Action::Read,
            Action::Write,
            Action::Cancel,
            Action::Drain,
            Action::Shutdown,
            Action::Backup,
            Action::Restore,
            Action::IdentityReload,
            Action::AuthorizationPolicy,
            Action::PrincipalRevocation,
        ];
        let outcomes = [
            Outcome::Allowed,
            Outcome::Denied,
            Outcome::Succeeded,
            Outcome::Failed,
            Outcome::ResourceExhausted,
        ];
        assert_eq!(
            serde_json::to_string(&actions).expect("actions encode"),
            "[\"authentication\",\"protocol_validation\",\"probe\",\"monitor\",\"read\",\"write\",\"cancel\",\"drain\",\"shutdown\",\"backup\",\"restore\",\"identity_reload\",\"authorization_policy\",\"principal_revocation\"]"
        );
        assert_eq!(
            serde_json::to_string(&outcomes).expect("outcomes encode"),
            "[\"allowed\",\"denied\",\"succeeded\",\"failed\",\"resource_exhausted\"]"
        );

        let system_actors = [
            SystemActor::Runtime,
            SystemActor::Backup,
            SystemActor::Restore,
        ];
        let target_kinds = [
            TargetKind::Service,
            TargetKind::Request,
            TargetKind::Database,
            TargetKind::Backup,
            TargetKind::Identity,
        ];
        assert_eq!(
            serde_json::to_string(&system_actors).expect("system actors encode"),
            "[\"runtime\",\"backup\",\"restore\"]"
        );
        assert_eq!(
            serde_json::to_string(&target_kinds).expect("target kinds encode"),
            "[\"service\",\"request\",\"database\",\"backup\",\"identity\"]"
        );
    }

    #[test]
    fn optional_request_id_is_absent_instead_of_null() {
        let without_request = AuditEvent::new(
            EventTimestamp::from_unix_millis(5),
            Actor::System(SystemActor::Runtime),
            Action::Shutdown,
            Target::new(
                TargetKind::Service,
                TargetId::new("server").expect("valid id"),
            ),
            Outcome::Allowed,
            None,
        );
        let encoded = String::from_utf8(without_request.to_json_line().expect("event encodes"))
            .expect("JSON is UTF-8");
        assert!(!encoded.contains("request_id"));
        assert_eq!(encoded.as_bytes().last(), Some(&b'\n'));
    }

    #[test]
    fn bounded_sink_discards_oldest_events() {
        let sink = InMemoryAuditSink::new(2).expect("valid capacity");
        sink.record(event(1)).expect("first event accepted");
        sink.record(event(2)).expect("second event accepted");
        sink.record(event(3)).expect("third event accepted");

        let retained = sink.snapshot().expect("snapshot available");
        assert_eq!(retained, vec![event(2), event(3)]);
        assert_eq!(sink.capacity(), 2);
    }

    #[test]
    fn durable_ledger_reopens_with_verified_sequence_continuity() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, recovery) =
            DurableAuditSink::open(&path, 1024 * 1024).expect("open empty ledger");
        assert_eq!(recovery.entries(), 0);
        sink.record(event(1)).expect("record first event");
        sink.record(event(2)).expect("record second event");
        let progress = sink.progress().expect("read progress");
        assert_eq!(progress.entries(), 2);
        assert!(progress.valid_bytes() > 0);
        drop(sink);

        let (reopened, recovery) =
            DurableAuditSink::open(&path, 1024 * 1024).expect("reopen verified ledger");
        assert_eq!(recovery.entries(), 2);
        assert!(!recovery.truncated_tail());
        reopened.record(event(3)).expect("continue sequence");
        assert_eq!(reopened.progress().expect("read progress").entries(), 3);
    }

    #[test]
    fn reconciliation_journal_restarts_and_supports_strict_bounded_lookup() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1024 * 1024).expect("open ledger");
        sink.record_reconciliation(reconciliation(
            1,
            ReconciliationBoundary::TerminalAuditDeliveryFailed,
        ))
        .expect("first reconciliation");
        sink.record_reconciliation(reconciliation(
            2,
            ReconciliationBoundary::ResponseDeliveryFailed,
        ))
        .expect("second reconciliation");
        assert_eq!(
            sink.reconciliation_progress()
                .expect("journal progress")
                .entries(),
            2
        );
        assert!(matches!(
            read_reconciliation_records(&path, None, 0, 10),
            Err(AuditLedgerError::AlreadyOpen)
        ));
        drop(sink);

        let first = read_reconciliation_records(&path, None, 0, 1).expect("first page");
        assert_eq!(first.records().len(), 1);
        assert_eq!(first.records()[0].sequence(), 1);
        assert!(first.has_more());
        let second = read_reconciliation_records(&path, None, 1, 1).expect("second page");
        assert_eq!(second.records().len(), 1);
        assert_eq!(second.records()[0].sequence(), 2);
        assert!(!second.has_more());

        let correlation = RequestId::from_sha256([2; SHA256_BYTES]);
        let filtered =
            read_reconciliation_records(&path, Some(correlation), 0, 10).expect("filtered page");
        assert_eq!(filtered.records().len(), 1);
        assert_eq!(filtered.records()[0].record().request_id(), &correlation);
        assert_eq!(
            filtered.records()[0].record().timestamp(),
            EventTimestamp::from_unix_millis(1_700_000_100_002)
        );

        let (reopened, _) =
            DurableAuditSink::open(&path, 1024 * 1024).expect("restart with journal");
        assert_eq!(
            reopened
                .reconciliation_progress()
                .expect("reopened progress")
                .entries(),
            2
        );
    }

    #[test]
    fn reconciliation_journal_recovers_only_a_torn_tail() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1024 * 1024).expect("open ledger");
        sink.record_reconciliation(reconciliation(
            1,
            ReconciliationBoundary::ResponseDeliveryFailed,
        ))
        .expect("reconciliation");
        drop(sink);
        let journal = reconciliation_journal_path(&path);
        OpenOptions::new()
            .append(true)
            .open(&journal)
            .expect("open journal")
            .write_all(b"MRR")
            .expect("append torn header");
        assert!(matches!(
            read_reconciliation_records(&path, None, 0, 10),
            Err(AuditLedgerError::Corrupt { .. })
        ));

        let (reopened, _) =
            DurableAuditSink::open(&path, 1024 * 1024).expect("recover torn journal tail");
        assert_eq!(
            reopened
                .reconciliation_progress()
                .expect("progress")
                .entries(),
            1
        );
        drop(reopened);
        assert_eq!(
            read_reconciliation_records(&path, None, 0, 10)
                .expect("strict read after recovery")
                .records()
                .len(),
            1
        );
    }

    #[test]
    fn reconciliation_journal_rejects_complete_corruption_and_capacity_overflow() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1024 * 1024).expect("open ledger");
        sink.record_reconciliation(reconciliation(
            1,
            ReconciliationBoundary::TerminalAuditDeliveryFailed,
        ))
        .expect("reconciliation");
        drop(sink);
        let journal = reconciliation_journal_path(&path);
        let mut corrupt = fs::read(&journal).expect("read journal");
        corrupt[LEDGER_HEADER_BYTES + LEDGER_SEQUENCE_BYTES + LEDGER_HASH_BYTES] ^= 1;
        fs::write(&journal, &corrupt).expect("inject corruption");
        assert!(matches!(
            DurableAuditSink::open(&path, 1024 * 1024),
            Err(AuditLedgerError::Corrupt { offset: 0 })
        ));
        assert_eq!(fs::read(&journal).expect("read rejected journal"), corrupt);

        let capacity_path = directory.path().join("capacity.reconciliation");
        let (mut state, _) = open_journal_state(&capacity_path, 1, RECONCILIATION_MAGIC)
            .expect("open bounded journal");
        let encoded = reconciliation(2, ReconciliationBoundary::ResponseDeliveryFailed)
            .to_json_line()
            .expect("encode");
        assert_eq!(
            append_frame(&mut state, RECONCILIATION_MAGIC, 1, &encoded),
            Err(AuditSinkError::CapacityExceeded)
        );
    }

    #[test]
    fn durable_ledger_removes_only_an_incomplete_tail() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1024 * 1024).expect("open ledger");
        sink.record(event(1)).expect("record event");
        let valid_bytes = sink.progress().expect("read progress").valid_bytes();
        drop(sink);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open append handle")
            .write_all(b"MRA")
            .expect("append incomplete header");

        let (reopened, recovery) =
            DurableAuditSink::open(&path, 1024 * 1024).expect("recover incomplete tail");
        assert!(recovery.truncated_tail());
        assert_eq!(recovery.entries(), 1);
        assert_eq!(
            fs::metadata(&path).expect("ledger metadata").len(),
            valid_bytes
        );
        reopened.record(event(2)).expect("append after recovery");
    }

    #[test]
    fn durable_ledger_rejects_complete_corruption_without_repair() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1024 * 1024).expect("open ledger");
        sink.record(event(1)).expect("record event");
        drop(sink);
        let mut corrupt = fs::read(&path).expect("read ledger");
        corrupt[LEDGER_HEADER_BYTES + LEDGER_SEQUENCE_BYTES + LEDGER_HASH_BYTES] ^= 1;
        fs::write(&path, &corrupt).expect("inject corruption");

        assert!(matches!(
            DurableAuditSink::open(&path, 1024 * 1024),
            Err(AuditLedgerError::Corrupt { offset: 0 })
        ));
        assert_eq!(fs::read(&path).expect("read rejected ledger"), corrupt);
    }

    #[test]
    fn durable_ledger_enforces_exclusive_ownership_and_capacity() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        let (sink, _) = DurableAuditSink::open(&path, 1).expect("open bounded ledger");
        assert!(matches!(
            DurableAuditSink::open(&path, 1),
            Err(AuditLedgerError::AlreadyOpen)
        ));
        assert_eq!(sink.record(event(1)), Err(AuditSinkError::CapacityExceeded));
        assert_eq!(sink.progress().expect("read progress").entries(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn durable_ledger_refuses_symbolic_link_targets() {
        use std::os::unix::fs::symlink;

        let directory = tempdir().expect("temporary directory");
        let target = directory.path().join("target");
        fs::write(&target, []).expect("create target");
        let link = directory.path().join("audit.ledger");
        symlink(&target, &link).expect("create symbolic link");
        assert!(matches!(
            DurableAuditSink::open(&link, 1024),
            Err(AuditLedgerError::Io(_))
        ));
        assert!(fs::read(&target).expect("read target").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn durable_ledger_rejects_permissions_exposed_to_other_accounts() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("audit.ledger");
        fs::write(&path, []).expect("create ledger");
        let mut permissions = fs::metadata(&path).expect("ledger metadata").permissions();
        permissions.set_mode(0o640);
        fs::set_permissions(&path, permissions).expect("expose ledger fixture");

        assert!(matches!(
            DurableAuditSink::open(&path, 1024),
            Err(AuditLedgerError::UnsafePermissions)
        ));
    }

    #[test]
    fn rejected_values_are_absent_from_errors_and_debug_output() {
        let secret = "SELECT-secret-token";
        let error = TargetId::new(secret).expect_err("query-shaped input rejected");
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));

        let request_digest = RequestId::from_sha256([0xcd; SHA256_BYTES]);
        assert!(!request_digest.to_string().contains(secret));
    }

    #[test]
    fn constructors_reject_unbounded_and_free_form_input() {
        assert_eq!(
            TargetId::new("").expect_err("empty id rejected").reason(),
            InvalidReason::Empty
        );
        assert_eq!(
            TargetId::new("a".repeat(MAX_TARGET_ID_BYTES + 1))
                .expect_err("oversized id rejected")
                .reason(),
            InvalidReason::TooLong
        );
        assert_eq!(
            TargetId::new("select * from records")
                .expect_err("query text rejected")
                .reason(),
            InvalidReason::InvalidCharacter
        );
        assert_eq!(
            CertificateFingerprint::from_str(&"a".repeat(63))
                .expect_err("short digest rejected")
                .field(),
            InvalidField::CertificateFingerprint
        );
        assert!(CertificateFingerprint::from_str(&"A".repeat(64)).is_err());
        assert!(InMemoryAuditSink::new(0).is_err());
        assert!(InMemoryAuditSink::new(MAX_RETENTION + 1).is_err());
    }

    #[test]
    fn fingerprint_hex_round_trip_is_stable() {
        let fingerprint = CertificateFingerprint::from_sha256([0x0f; SHA256_BYTES]);
        let encoded = fingerprint.to_string();
        assert_eq!(encoded.len(), SHA256_HEX_BYTES);
        assert_eq!(encoded.parse::<CertificateFingerprint>(), Ok(fingerprint));
    }

    #[test]
    fn sink_trait_is_object_safe() {
        fn use_sink(sink: &dyn AuditSink) {
            sink.record(event(1)).expect("event accepted");
        }

        let sink = InMemoryAuditSink::new(1).expect("valid capacity");
        use_sink(&sink);
    }
    fn stage_scan_bytes(
        bytes: &[u8],
    ) -> Result<(AuditLedgerRecovery, u64, [u8; LEDGER_HASH_BYTES]), AuditLedgerError> {
        let mut file = tempfile::tempfile().expect("temporary ledger");
        std::io::Write::write_all(&mut file, bytes).expect("write fixture");
        let result = scan_ledger(&mut file);
        assert_eq!(
            file.metadata().expect("metadata").len(),
            u64::try_from(bytes.len()).expect("length fits")
        );
        result
    }

    #[test]
    fn stage_scan_recovers_only_complete_chained_entries() {
        let first = encode_ledger_frame(LEDGER_MAGIC, 1, &[0; 32], b"{}\n").expect("first frame");
        let first_hash = frame_hash(&first).expect("first hash");
        let second =
            encode_ledger_frame(LEDGER_MAGIC, 2, &first_hash, b"[]\n").expect("second frame");
        for cut in 0..=second.len() {
            let mut bytes = first.clone();
            bytes.extend_from_slice(&second[..cut]);
            let (recovery, sequence, hash) = stage_scan_bytes(&bytes).expect("scan");
            let complete = cut == second.len();
            assert_eq!(recovery.entries(), if complete { 2 } else { 1 });
            assert_eq!(sequence, if complete { 3 } else { 2 });
            assert_eq!(recovery.valid_bytes(), if complete { 170 } else { 85 });
            assert_eq!(recovery.truncated_tail(), cut > 0 && !complete);
            assert_eq!(
                hash,
                if complete {
                    frame_hash(&second).expect("hash")
                } else {
                    first_hash
                }
            );
        }
        let (empty, sequence, hash) = stage_scan_bytes(&[]).expect("empty scan");
        assert_eq!(empty.entries(), 0);
        assert_eq!(empty.valid_bytes(), 0);
        assert!(!empty.truncated_tail());
        assert_eq!(sequence, 1);
        assert_eq!(hash, [0; 32]);
    }

    #[test]
    fn stage_scan_rejects_complete_corruption_and_wrong_versions() {
        let first = encode_ledger_frame(LEDGER_MAGIC, 1, &[0; 32], b"{}\n").expect("frame");
        for index in [0, 6, 10, 18, 50, 53, 84] {
            let mut bytes = first.clone();
            bytes[index] ^= 1;
            assert!(
                matches!(
                    stage_scan_bytes(&bytes),
                    Err(AuditLedgerError::Corrupt { offset: 0 })
                ),
                "index {index}"
            );
        }
        let mut future = first.clone();
        future[4..6].copy_from_slice(&2_u16.to_le_bytes());
        assert!(matches!(
            stage_scan_bytes(&future),
            Err(AuditLedgerError::UnsupportedVersion {
                found: 2,
                supported: 1
            })
        ));
        let ancestor = frame_hash(&first).expect("hash");
        for (sequence, previous, payload) in [
            (3, ancestor, b"{}\n".as_slice()),
            (2, [9; 32], b"{}\n".as_slice()),
            (2, ancestor, b"xxx".as_slice()),
        ] {
            let second =
                encode_ledger_frame(LEDGER_MAGIC, sequence, &previous, payload).expect("frame");
            let mut bytes = first.clone();
            bytes.extend_from_slice(&second);
            assert!(matches!(
                stage_scan_bytes(&bytes),
                Err(AuditLedgerError::Corrupt { offset: 85 })
            ));
        }
    }

    #[test]
    fn stage_scan_bounds_body_allocation_before_reading() {
        for declared in [0_u32, 71, 4169, u32::MAX] {
            let mut header = b"MRAU".to_vec();
            header.extend_from_slice(&1_u16.to_le_bytes());
            header.extend_from_slice(&declared.to_le_bytes());
            assert!(matches!(
                stage_scan_bytes(&header),
                Err(AuditLedgerError::Corrupt { offset: 0 })
            ));
        }
        let payload = format!("\"{}\"", "x".repeat(MAX_AUDIT_EVENT_BYTES - 2));
        let frame = encode_ledger_frame(LEDGER_MAGIC, 1, &[0; 32], payload.as_bytes())
            .expect("maximum frame");
        let (recovery, _, _) = stage_scan_bytes(&frame).expect("bounded JSON");
        assert_eq!(recovery.entries(), 1);
        let oversized = encode_ledger_frame(
            LEDGER_MAGIC,
            1,
            &[0; 32],
            &vec![b' '; MAX_AUDIT_EVENT_BYTES + 1],
        )
        .expect("raw encoding");
        assert!(matches!(
            stage_scan_bytes(&oversized),
            Err(AuditLedgerError::Corrupt { offset: 0 })
        ));
    }

    #[test]
    fn stage_ledger_frame_matches_independent_wire_oracle() {
        let frame =
            encode_ledger_frame(LEDGER_MAGIC, 7, &[0x11; 32], b"{}\n").expect("frame encodes");
        assert_eq!(frame.len(), 85);
        assert_eq!(&frame[..10], &[b'M', b'R', b'A', b'U', 1, 0, 75, 0, 0, 0]);
        assert_eq!(&frame[10..18], &[7, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&frame[18..50], &[0x11; 32]);
        assert_eq!(&frame[50..53], b"{}\n");
        // Python hashlib over an independently packed header/body gives this.
        let expected: CertificateFingerprint =
            "f0560acf7358be30e94f76b003f2358178f3baee1001d7b3fbcde82453956b7e"
                .parse()
                .expect("canonical digest");
        assert_eq!(&frame[53..], expected.as_sha256());
        assert_eq!(frame_hash(&frame), Some(*expected.as_sha256()));
    }

    #[test]
    fn stage_ledger_digest_binds_header_sequence_chain_and_payload() {
        let baseline =
            encode_ledger_frame(LEDGER_MAGIC, 1, &[0; 32], b"{}\n").expect("frame encodes");
        for (magic, sequence, previous, payload) in [
            (*b"MRRC", 1, [0; 32], b"{}\n".as_slice()),
            (LEDGER_MAGIC, 2, [0; 32], b"{}\n".as_slice()),
            (LEDGER_MAGIC, 1, [1; 32], b"{}\n".as_slice()),
            (LEDGER_MAGIC, 1, [0; 32], b"[]\n".as_slice()),
        ] {
            let changed =
                encode_ledger_frame(magic, sequence, &previous, payload).expect("frame encodes");
            assert_ne!(frame_hash(&baseline), frame_hash(&changed));
        }
        let second = encode_ledger_frame(
            LEDGER_MAGIC,
            2,
            &frame_hash(&baseline).expect("first digest"),
            b"[]\n",
        )
        .expect("second frame encodes");
        assert_eq!(&second[18..50], &baseline[baseline.len() - 32..]);
        assert_eq!(frame_hash(&[]), None);
        assert_eq!(frame_hash(&[0; 31]), None);
    }

    #[test]
    fn stage_memory_sink_rejects_invalid_retention_and_reconciliation() {
        for capacity in [0, MAX_RETENTION + 1] {
            let error = InMemoryAuditSink::new(capacity).expect_err("invalid retention");
            assert_eq!(error.field(), InvalidField::RetentionLimit);
            assert_eq!(error.reason(), InvalidReason::OutOfRange);
        }
        let sink = InMemoryAuditSink::new(1).expect("valid retention");
        let record = ReconciliationRecord::new(
            EventTimestamp::from_unix_millis(3),
            ReconciliationBoundary::ResponseDeliveryFailed,
            Action::Write,
            Outcome::Succeeded,
            RequestId::from_sha256([1; 32]),
            None,
            None,
        );
        assert_eq!(record.timestamp().as_unix_millis(), 3);
        assert_eq!(
            record.boundary(),
            ReconciliationBoundary::ResponseDeliveryFailed
        );
        assert_eq!(record.action(), Action::Write);
        assert_eq!(record.outcome(), Outcome::Succeeded);
        assert_eq!(record.request_id(), &RequestId::from_sha256([1; 32]));
        assert_eq!(record.operation_id(), None);
        assert_eq!(record.artifact_id(), None);
        let json = serde_json::to_string(&record).expect("encodes");
        assert_eq!(
            serde_json::from_str::<ReconciliationRecord>(&json).expect("decodes"),
            record
        );
        let unknown = json.replacen('{', r#"{"unexpected":1,"#, 1);
        assert!(serde_json::from_str::<ReconciliationRecord>(&unknown).is_err());
        assert_eq!(
            sink.record_reconciliation(record),
            Err(AuditSinkError::Unavailable)
        );
        assert!(sink.snapshot().expect("snapshot").is_empty());
    }

    #[test]
    fn stage_memory_sink_serializes_concurrent_delivery_and_isolates_snapshots() {
        let sink = InMemoryAuditSink::new(8).expect("valid retention");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for sequence in 0..8 {
                let sink = &sink;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    sink.record(event(sequence)).expect("accept event");
                });
            }
        });
        let mut snapshot = sink.snapshot().expect("snapshot");
        snapshot.sort_by_key(AuditEvent::timestamp);
        assert_eq!(snapshot, (0..8).map(event).collect::<Vec<_>>());
        snapshot.clear();
        assert_eq!(sink.snapshot().expect("independent snapshot").len(), 8);
    }

    #[test]
    fn stage_event_getters_and_optional_correlations_are_consistent() {
        let event = event(7);
        assert_eq!(event.timestamp().as_unix_millis(), 1_700_000_000_007);
        assert_eq!(
            event.actor(),
            Actor::Certificate(CertificateFingerprint::from_sha256([0xab; 32]))
        );
        assert_eq!(event.action(), Action::Read);
        assert_eq!(event.target().id().as_str(), "database-7");
        assert_eq!(event.outcome(), Outcome::Succeeded);
        assert_eq!(event.request_id(), Some(&RequestId::from_sha256([7; 32])));
        assert_eq!(event.operation_id(), None);
        assert_eq!(event.artifact_id(), None);
        let encoded = String::from_utf8(event.to_json_line().expect("encodes")).expect("UTF-8");
        assert!(!encoded.contains("operation_id"));
        assert!(!encoded.contains("artifact_id"));
        let correlated = event.with_correlations(OperationId::from_bytes([1; 16]), None);
        let encoded =
            String::from_utf8(correlated.to_json_line().expect("encodes")).expect("UTF-8");
        assert!(encoded.contains("operation_id"));
        assert!(!encoded.contains("artifact_id"));
    }

    #[test]
    fn stage_correlation_types_encode_fixed_width_and_round_trip() {
        let request = RequestId::from_sha256([0xab; 32]);
        let operation = OperationId::from_bytes([0x12; 16]);
        let artifact = ArtifactId::from_bytes([0x34; 16]);
        assert_eq!(request.as_sha256(), &[0xab; 32]);
        assert_eq!(operation.as_bytes(), &[0x12; 16]);
        assert_eq!(artifact.as_bytes(), &[0x34; 16]);
        assert_eq!(request.to_string(), "ab".repeat(32));
        assert_eq!(operation.to_string(), "12".repeat(16));
        assert_eq!(artifact.to_string(), "34".repeat(16));
        assert_eq!(request.to_string().parse(), Ok(request));
        assert_eq!(operation.to_string().parse(), Ok(operation));
        assert_eq!(artifact.to_string().parse(), Ok(artifact));
        let encoded = serde_json::to_string(&request).expect("encodes");
        assert_eq!(encoded, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_str::<RequestId>(&encoded).expect("decodes"),
            request
        );
        let encoded = serde_json::to_string(&operation).expect("encodes");
        assert_eq!(encoded, format!("\"{}\"", "12".repeat(16)));
        assert_eq!(
            serde_json::from_str::<OperationId>(&encoded).expect("decodes"),
            operation
        );
        let encoded = serde_json::to_string(&artifact).expect("encodes");
        assert_eq!(encoded, format!("\"{}\"", "34".repeat(16)));
        assert_eq!(
            serde_json::from_str::<ArtifactId>(&encoded).expect("decodes"),
            artifact
        );
    }

    #[test]
    fn stage_correlation_decoding_rejects_noncanonical_and_redacts_input() {
        for input in [
            String::new(),
            "a".repeat(31),
            "f".repeat(33),
            "A".repeat(32),
            "é".repeat(16),
        ] {
            for error in [
                input
                    .parse::<OperationId>()
                    .expect_err("operation rejected"),
                input.parse::<ArtifactId>().expect_err("artifact rejected"),
            ] {
                let reason = if input.len() == 32 {
                    InvalidReason::InvalidCharacter
                } else {
                    InvalidReason::InvalidLength
                };
                assert_eq!(error.reason(), reason);
            }
            let json = serde_json::to_string(&input).expect("encodes");
            assert!(serde_json::from_str::<OperationId>(&json).is_err());
            assert!(serde_json::from_str::<ArtifactId>(&json).is_err());
        }
        for input in [
            String::new(),
            "a".repeat(63),
            "f".repeat(65),
            "A".repeat(64),
            "é".repeat(32),
        ] {
            let error = input.parse::<RequestId>().expect_err("request rejected");
            assert_eq!(error.field(), InvalidField::RequestId);
            let json = serde_json::to_string(&input).expect("encodes");
            assert!(serde_json::from_str::<RequestId>(&json).is_err());
        }
        let rejected = "PRIVATE-CORRELATION-MATERIAL";
        for error in [
            rejected.parse::<RequestId>().expect_err("request rejected"),
            rejected
                .parse::<OperationId>()
                .expect_err("operation rejected"),
            rejected
                .parse::<ArtifactId>()
                .expect_err("artifact rejected"),
        ] {
            assert!(!error.to_string().contains(rejected));
            assert!(!format!("{error:?}").contains(rejected));
        }
    }

    #[test]
    fn stage_targets_enforce_bounds_and_character_allow_list() {
        for input in ["a", "database-7", "a.b_c-9"] {
            let id = TargetId::new(input).expect("valid id");
            assert_eq!(id.as_str(), input);
            assert_eq!(id.to_string(), input);
        }
        assert!(TargetId::new("a".repeat(64)).is_ok());
        for (input, reason) in [
            (String::new(), InvalidReason::Empty),
            ("a".repeat(65), InvalidReason::TooLong),
            ("Upper".to_owned(), InvalidReason::InvalidCharacter),
            ("a/b".to_owned(), InvalidReason::InvalidCharacter),
            ("query text".to_owned(), InvalidReason::InvalidCharacter),
            ("é".to_owned(), InvalidReason::InvalidCharacter),
        ] {
            let error = TargetId::new(&input).expect_err("invalid id");
            assert_eq!(error.field(), InvalidField::TargetId);
            assert_eq!(error.reason(), reason);
        }
    }

    #[test]
    fn stage_actor_and_target_tags_are_exact() {
        let target = Target::new(
            TargetKind::AuthorizationPolicy,
            TargetId::new("policy-1").expect("valid id"),
        );
        assert_eq!(target.kind(), TargetKind::AuthorizationPolicy);
        assert_eq!(target.id().as_str(), "policy-1");
        assert_eq!(
            serde_json::to_string(&target).expect("encodes"),
            r#"{"kind":"authorization_policy","id":"policy-1"}"#
        );
        assert_eq!(
            serde_json::to_string(&Actor::System(SystemActor::Runtime)).expect("encodes"),
            r#"{"kind":"system","id":"runtime"}"#
        );
        assert_eq!(
            serde_json::from_str::<Action>(r#""principal_revocation""#).expect("decodes"),
            Action::PrincipalRevocation
        );
        assert_eq!(
            serde_json::from_str::<Outcome>(r#""resource_exhausted""#).expect("decodes"),
            Outcome::ResourceExhausted
        );
        assert!(serde_json::from_str::<Action>(r#""custom""#).is_err());
        assert!(serde_json::from_str::<Outcome>(r#""unknown""#).is_err());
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
