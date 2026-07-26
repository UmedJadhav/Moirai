//! Atomic, validated backup and restore for durable stores.
//!
//! Backups are created from an exclusively leased store, published through a
//! same-parent staging directory, and accepted only after recovery and
//! whole-store validation succeed on an isolated copy.

use std::{
    fmt, fs, io,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    str::FromStr,
};

use moirai_durable_store::DurableError;
use moirai_tensor_store::StoreError;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// Name of the strict backup manifest.
pub const MANIFEST_FILE_NAME: &str = "manifest.json";
/// Current backup manifest format version.
pub const MANIFEST_FORMAT_VERSION: u16 = 1;
/// Current persistent logical-store identity format version.
pub const STORE_IDENTITY_FORMAT_VERSION: u16 = 1;

/// Reason an operation rejected a directory at its local trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DirectoryTrustViolation {
    /// The path names a symbolic link rather than a directory directly.
    #[error("directory path is a symbolic link")]
    SymbolicLink,
    /// The path does not name a directory.
    #[error("path is not a directory")]
    NotDirectory,
    /// The directory is not owned by the effective process user.
    #[error("directory is not owned by the effective process user")]
    OwnerMismatch,
    /// Group or other users can modify the directory.
    #[error("directory is writable by group or other users")]
    WritableByOthers,
}

const IDENTITY_BYTES: usize = 32;
const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_RECORDS: usize = 10_000_000;
const DEFAULT_MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// A persistent, random logical-store identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreIdentity([u8; IDENTITY_BYTES]);

impl StoreIdentity {
    /// Returns the lowercase hexadecimal representation.
    #[must_use]
    pub fn as_hex(self) -> String {
        encode_hex(&self.0)
    }

    /// Returns the raw 32-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTITY_BYTES] {
        &self.0
    }
}

impl fmt::Display for StoreIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_hex(&self.0))
    }
}

impl FromStr for StoreIdentity {
    type Err = BackupError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(decode_digest(value, "store identity")?))
    }
}

/// A canonical digest of the ordered logical key/value state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateDigest([u8; 32]);

impl StateDigest {
    /// Returns the lowercase hexadecimal representation.
    #[must_use]
    pub fn as_hex(self) -> String {
        encode_hex(&self.0)
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for StateDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_hex(&self.0))
    }
}

impl FromStr for StateDigest {
    type Err = BackupError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(decode_digest(value, "state digest")?))
    }
}

/// Hard bounds applied while creating, verifying, and restoring backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupLimits {
    file_bytes: NonZeroU64,
    total_bytes: NonZeroU64,
    records: NonZeroUsize,
    manifest_bytes: NonZeroU64,
}

impl BackupLimits {
    /// Creates a complete set of non-zero resource bounds.
    #[must_use]
    pub const fn new(
        max_file_bytes: NonZeroU64,
        max_total_bytes: NonZeroU64,
        max_records: NonZeroUsize,
        max_manifest_bytes: NonZeroU64,
    ) -> Self {
        Self {
            file_bytes: max_file_bytes,
            total_bytes: max_total_bytes,
            records: max_records,
            manifest_bytes: max_manifest_bytes,
        }
    }

    /// Maximum bytes accepted for one payload file.
    #[must_use]
    pub const fn max_file_bytes(self) -> u64 {
        self.file_bytes.get()
    }

    /// Maximum aggregate payload bytes accepted for one backup.
    #[must_use]
    pub const fn max_total_bytes(self) -> u64 {
        self.total_bytes.get()
    }

    /// Maximum logical records accepted during validation.
    #[must_use]
    pub const fn max_records(self) -> usize {
        self.records.get()
    }

    /// Maximum encoded manifest bytes accepted during parsing.
    #[must_use]
    pub const fn max_manifest_bytes(self) -> u64 {
        self.manifest_bytes.get()
    }
}

impl Default for BackupLimits {
    fn default() -> Self {
        Self::new(
            NonZeroU64::new(DEFAULT_MAX_FILE_BYTES)
                .expect("default maximum file bytes must be non-zero"),
            NonZeroU64::new(DEFAULT_MAX_TOTAL_BYTES)
                .expect("default maximum total bytes must be non-zero"),
            NonZeroUsize::new(DEFAULT_MAX_RECORDS)
                .expect("default maximum record count must be non-zero"),
            NonZeroU64::new(DEFAULT_MAX_MANIFEST_BYTES)
                .expect("default maximum manifest bytes must be non-zero"),
        )
    }
}

/// Cleanup boundary that failed for an unpublished staging workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingCleanupStep {
    /// Removing the staging directory failed.
    Remove,
    /// Synchronizing the parent after removal failed.
    SynchronizeParent,
}

impl fmt::Display for StagingCleanupStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remove => formatter.write_str("remove staging directory"),
            Self::SynchronizeParent => formatter.write_str("synchronize cleanup parent"),
        }
    }
}

/// Operation result that preceded a staging cleanup failure.
#[derive(Debug)]
pub struct PrecedingOperationFailure(Option<Box<BackupError>>);

impl PrecedingOperationFailure {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: staging cleanup constructs this later")
    )]
    fn new(error: Option<BackupError>) -> Self {
        Self(error.map(Box::new))
    }

    /// Returns the operation failure, or `None` when successful work was
    /// followed by a cleanup failure.
    #[must_use]
    pub fn error(&self) -> Option<&BackupError> {
        self.0.as_deref()
    }
}

impl fmt::Display for PrecedingOperationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error() {
            Some(error) => write!(formatter, "{error}"),
            None => formatter.write_str("none; operation completed before cleanup"),
        }
    }
}

impl std::error::Error for PrecedingOperationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

/// Failures from backup creation, verification, and restore.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BackupError {
    /// A required source path does not exist or is not a directory.
    #[error("directory does not exist: {0}")]
    DirectoryMissing(PathBuf),
    /// A directory violates the local ownership, permissions, or path-type contract.
    #[error("untrusted directory {path}: {reason}")]
    UntrustedDirectory {
        /// Directory rejected before the operation performed any mutation.
        path: PathBuf,
        /// Stable reason the directory cannot be trusted.
        reason: DirectoryTrustViolation,
    },
    /// A publication target already exists and is never overwritten.
    #[error("destination already exists: {0}")]
    DestinationExists(PathBuf),
    /// A path has no usable final component or existing parent directory.
    #[error("invalid publication path: {0}")]
    InvalidPublicationPath(PathBuf),
    /// Source and destination resolve to the same directory.
    #[error("source and destination must be different directories")]
    SourceEqualsDestination,
    /// A publication target is nested within the input it is derived from.
    #[error("publication destination {destination} is within protected input {input}")]
    PublicationWithinInput {
        /// Caller-provided destination path.
        destination: PathBuf,
        /// Canonical input directory that must not contain the publication.
        input: PathBuf,
    },
    /// Verification scratch space is nested within protected operation input.
    #[error("verification scratch directory {scratch} is within protected input {input}")]
    VerificationScratchWithinInput {
        /// Canonical scratch parent.
        scratch: PathBuf,
        /// Canonical backup directory that must remain immutable.
        input: PathBuf,
    },
    /// A required manifest is absent.
    #[error("backup manifest is missing: {0}")]
    ManifestMissing(PathBuf),
    /// A strict JSON manifest could not be decoded.
    #[error("backup manifest is malformed")]
    ManifestMalformed(#[source] serde_json::Error),
    /// A manifest or persistent identity declares an unsupported version.
    #[error("unsupported {format} version {found}; supported version is {supported}")]
    UnsupportedFormat {
        /// Stable format name.
        format: &'static str,
        /// Version found in the input.
        found: u16,
        /// Version supported by this build.
        supported: u16,
    },
    /// A manifest hexadecimal field is not exactly 32 lowercase bytes.
    #[error("invalid hexadecimal {field}")]
    InvalidHex {
        /// Manifest field containing invalid data.
        field: &'static str,
    },
    /// A required authoritative payload is absent.
    #[error("required backup payload is missing: {0}")]
    MissingPayload(String),
    /// A backup contains an entry not declared by its manifest.
    #[error("unexpected backup entry: {0}")]
    UnexpectedEntry(String),
    /// An input is not a regular file and may not be followed.
    #[error("payload is not a regular file: {0}")]
    NonRegularFile(PathBuf),
    /// A manifest repeats a path or names a path outside the fixed catalog.
    #[error("invalid manifest payload path: {0}")]
    InvalidPayloadPath(String),
    /// A payload does not have the exact declared length.
    #[error("payload size mismatch for {path}: expected {expected}, found {found}")]
    SizeMismatch {
        /// Relative payload path.
        path: String,
        /// Manifest length.
        expected: u64,
        /// Observed length.
        found: u64,
    },
    /// A payload does not have the declared SHA-256 digest.
    #[error("payload digest mismatch: {0}")]
    DigestMismatch(String),
    /// A payload or manifest exceeds a configured resource bound.
    #[error("{resource} exceeds configured limit {limit}: {actual}")]
    LimitExceeded {
        /// Resource whose bound was exceeded.
        resource: &'static str,
        /// Configured maximum.
        limit: u64,
        /// Observed value.
        actual: u64,
    },
    /// A checked byte or record calculation overflowed.
    #[error("backup size calculation overflow")]
    SizeOverflow,
    /// The persistent identity is structurally invalid.
    #[error("persistent store identity is corrupt")]
    InvalidStoreIdentity,
    /// The manifest identity and persistent identity do not agree.
    #[error("store identity mismatch: expected {expected}, found {found}")]
    IdentityMismatch {
        /// Expected identity.
        expected: StoreIdentity,
        /// Observed identity.
        found: StoreIdentity,
    },
    /// Recovered logical state has a different digest.
    #[error("logical state digest mismatch: expected {expected}, found {found}")]
    StateDigestMismatch {
        /// Manifest digest.
        expected: StateDigest,
        /// Recovered digest.
        found: StateDigest,
    },
    /// Recovered logical state has a different record count.
    #[error("logical record count mismatch: expected {expected}, found {found}")]
    RecordCountMismatch {
        /// Manifest record count.
        expected: u64,
        /// Recovered record count.
        found: u64,
    },
    /// Secure random bytes could not be obtained.
    #[error("secure random source is unavailable")]
    RandomUnavailable,
    /// System time precedes the Unix epoch.
    #[error("system clock precedes the Unix epoch")]
    InvalidSystemTime,
    /// Opening, recovering, or validating a store failed.
    #[error("store recovery or validation failed for {path}")]
    Recovery {
        /// Store directory being checked.
        path: PathBuf,
        /// Durable-store failure.
        #[source]
        source: DurableError,
    },
    /// Reading canonical logical state failed.
    #[error("logical store scan failed")]
    Store(#[source] StoreError),
    /// Canonical logical-state serialization failed.
    #[error("logical state serialization failed")]
    StateCodec(#[source] serde_json::Error),
    /// A filesystem operation failed.
    #[error("filesystem operation {operation} failed for {path}")]
    Io {
        /// Stable operation description.
        operation: &'static str,
        /// Affected path.
        path: PathBuf,
        /// Operating-system error.
        #[source]
        source: io::Error,
    },
    /// Publication was renamed into place but its parent synchronization failed.
    #[error("publication of {destination} could not be confirmed")]
    PublicationUncertain {
        /// Destination that may already be visible.
        destination: PathBuf,
        /// Parent-directory synchronization failure.
        #[source]
        source: io::Error,
    },
    /// Store identity was renamed into place but its directory sync failed.
    #[error("store identity publication at {path} could not be confirmed")]
    IdentityPublicationUncertain {
        /// Identity path that may already be visible.
        path: PathBuf,
        /// Store-directory synchronization failure.
        #[source]
        source: io::Error,
    },
    /// Cleanup of an unpublished staging workspace failed or was not confirmed.
    #[error(
        "staging cleanup step {step} failed for {staging}: cleanup failure: {cleanup}; preceding operation failure: {preceding}"
    )]
    StagingCleanupFailed {
        /// Workspace that may require operator inspection.
        staging: PathBuf,
        /// Exact cleanup boundary that failed.
        step: StagingCleanupStep,
        /// Operation failure that preceded cleanup, when one occurred.
        #[source]
        preceding: PrecedingOperationFailure,
        /// Cleanup operation failure.
        cleanup: io::Error,
    },
}

/// Verifies that a local administration directory is directly named, owned by
/// the effective process user, and not writable by group or other users.
///
/// On platforms without Unix ownership and mode bits, this verifies that the
/// path directly names a directory and is not a symbolic link.
///
/// # Errors
///
/// Returns a typed trust violation, a missing-directory error, or an I/O error
/// without changing the directory.
pub fn validate_operator_directory(path: impl AsRef<Path>) -> Result<(), BackupError> {
    canonicalize_trusted_directory(path.as_ref(), DirectoryTrustPolicy::OperatorPrivate).map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectoryTrustPolicy {
    OperatorPrivate,
    SystemTemporary,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: backup and restore call this later")
)]
fn canonicalize_operator_directory(path: &Path) -> Result<PathBuf, BackupError> {
    canonicalize_trusted_directory(path, DirectoryTrustPolicy::OperatorPrivate)
}

fn canonicalize_trusted_directory(
    path: &Path,
    policy: DirectoryTrustPolicy,
) -> Result<PathBuf, BackupError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(BackupError::DirectoryMissing(path.to_path_buf()));
        }
        Err(source) => return Err(io_error("inspect trusted directory", path, source)),
    };
    if metadata.file_type().is_symlink() {
        return Err(untrusted_directory(
            path,
            DirectoryTrustViolation::SymbolicLink,
        ));
    }
    if !metadata.is_dir() {
        return Err(untrusted_directory(
            path,
            DirectoryTrustViolation::NotDirectory,
        ));
    }
    validate_directory_metadata(path, &metadata, policy)?;
    fs::canonicalize(path).map_err(|source| io_error("canonicalize directory", path, source))
}

#[cfg(unix)]
fn validate_directory_metadata(
    path: &Path,
    metadata: &fs::Metadata,
    policy: DirectoryTrustPolicy,
) -> Result<(), BackupError> {
    let owner = metadata.uid();
    let effective_owner = rustix::process::geteuid().as_raw();
    let mode = metadata.permissions().mode();
    unix_directory_trust_violation(owner, effective_owner, mode, policy)
        .map_or(Ok(()), |reason| Err(untrusted_directory(path, reason)))
}

#[cfg(unix)]
fn unix_directory_trust_violation(
    owner: u32,
    effective_owner: u32,
    mode: u32,
    policy: DirectoryTrustPolicy,
) -> Option<DirectoryTrustViolation> {
    if owner == effective_owner && mode & 0o022 == 0 {
        return None;
    }
    if policy == DirectoryTrustPolicy::SystemTemporary && owner == 0 && mode & 0o1000 != 0 {
        return None;
    }
    Some(if owner == effective_owner {
        DirectoryTrustViolation::WritableByOthers
    } else {
        DirectoryTrustViolation::OwnerMismatch
    })
}

#[cfg(all(test, unix))]
mod directory_trust_tests {
    use super::*;

    #[test]
    fn unix_directory_policy_is_closed_over_owner_mode_and_system_temporary_exception() {
        assert_eq!(
            unix_directory_trust_violation(
                1_000,
                1_001,
                0o700,
                DirectoryTrustPolicy::OperatorPrivate
            ),
            Some(DirectoryTrustViolation::OwnerMismatch)
        );
        assert_eq!(
            unix_directory_trust_violation(
                1_000,
                1_000,
                0o770,
                DirectoryTrustPolicy::OperatorPrivate
            ),
            Some(DirectoryTrustViolation::WritableByOthers)
        );
        assert_eq!(
            unix_directory_trust_violation(0, 1_000, 0o1777, DirectoryTrustPolicy::SystemTemporary),
            None
        );
        assert_eq!(
            unix_directory_trust_violation(0, 1_000, 0o1777, DirectoryTrustPolicy::OperatorPrivate),
            Some(DirectoryTrustViolation::OwnerMismatch)
        );
        assert_eq!(
            unix_directory_trust_violation(0, 1_000, 0o0777, DirectoryTrustPolicy::SystemTemporary),
            Some(DirectoryTrustViolation::OwnerMismatch)
        );
    }
}

#[cfg(not(unix))]
fn validate_directory_metadata(
    _path: &Path,
    _metadata: &fs::Metadata,
    _policy: DirectoryTrustPolicy,
) -> Result<(), BackupError> {
    Ok(())
}

fn untrusted_directory(path: &Path, reason: DirectoryTrustViolation) -> BackupError {
    BackupError::UntrustedDirectory {
        path: path.to_path_buf(),
        reason,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_digest(value: &str, field: &'static str) -> Result<[u8; 32], BackupError> {
    if value.len() != 64 {
        return Err(BackupError::InvalidHex { field });
    }
    let mut decoded = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = decode_nibble(pair[0]).ok_or(BackupError::InvalidHex { field })?;
        let low = decode_nibble(pair[1]).ok_or(BackupError::InvalidHex { field })?;
        decoded[index] = (high << 4) | low;
    }
    Ok(decoded)
}

const fn decode_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn io_error(operation: &'static str, path: &Path, source: io::Error) -> BackupError {
    BackupError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_identity_hex_round_trips_in_lowercase() {
        let text = "0123456789abcdef".repeat(4);
        let identity = StoreIdentity::from_str(&text).expect("identity");
        assert_eq!(identity.to_string(), text);
        assert_eq!(identity.as_hex(), text);
        assert_eq!(identity.as_bytes()[0], 0x01);
        let digest = StateDigest::from_str(&"ff".repeat(32)).expect("digest");
        assert_eq!(digest.as_bytes(), &[0xff; 32]);
    }

    #[test]
    fn stage_hex_decoder_rejects_noncanonical_text() {
        for value in [
            "AB".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
            String::new(),
        ] {
            assert!(matches!(
                StoreIdentity::from_str(&value),
                Err(BackupError::InvalidHex {
                    field: "store identity"
                })
            ));
        }
    }

    #[test]
    fn stage_cleanup_failure_reports_the_preceding_error_as_source() {
        let completed = PrecedingOperationFailure::new(None);
        assert!(completed.error().is_none());
        assert_eq!(
            completed.to_string(),
            "none; operation completed before cleanup"
        );
        let failed = PrecedingOperationFailure::new(Some(BackupError::SizeOverflow));
        assert!(matches!(failed.error(), Some(BackupError::SizeOverflow)));
        assert!(std::error::Error::source(&failed).is_some());
        assert_eq!(
            StagingCleanupStep::SynchronizeParent.to_string(),
            "synchronize cleanup parent"
        );
    }

    #[test]
    fn stage_operator_directory_rejects_links_files_and_missing_paths() {
        let root = tempfile::tempdir().expect("temporary root");
        let private = root.path().join("private");
        fs::create_dir(&private).expect("private directory");
        #[cfg(unix)]
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))
            .expect("owner-only permissions");
        validate_operator_directory(&private).expect("private directory is trusted");
        assert_eq!(
            canonicalize_operator_directory(&private).expect("canonical directory"),
            fs::canonicalize(&private).expect("canonicalize")
        );

        let file = root.path().join("file");
        fs::write(&file, b"not a directory").expect("file");
        assert!(matches!(
            validate_operator_directory(&file),
            Err(BackupError::UntrustedDirectory {
                reason: DirectoryTrustViolation::NotDirectory,
                ..
            })
        ));
        assert!(matches!(
            validate_operator_directory(root.path().join("missing")),
            Err(BackupError::DirectoryMissing(_))
        ));
        #[cfg(unix)]
        {
            let link = root.path().join("link");
            std::os::unix::fs::symlink(&private, &link).expect("symlink");
            assert!(matches!(
                validate_operator_directory(&link),
                Err(BackupError::UntrustedDirectory {
                    reason: DirectoryTrustViolation::SymbolicLink,
                    ..
                })
            ));
        }
    }

    #[test]
    fn stage_default_limits_are_bounded_and_nonzero() {
        let limits = BackupLimits::default();
        assert_eq!(limits.max_file_bytes(), 1024 * 1024 * 1024);
        assert_eq!(limits.max_total_bytes(), 2 * 1024 * 1024 * 1024);
        assert_eq!(limits.max_records(), 10_000_000);
        assert_eq!(limits.max_manifest_bytes(), 1024 * 1024);
    }
}
