use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use rustix::fs::{CWD, FlockOperation, Mode, OFlags, RenameFlags, flock, open, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{
    AuditLedgerError, EventTimestamp, LEDGER_HASH_BYTES, LEDGER_VERSION, MAX_AUDIT_LEDGER_BYTES,
    scan_ledger,
};

/// Current strict audit archive manifest format.
pub const AUDIT_ARCHIVE_MANIFEST_VERSION: u16 = 1;

const ARCHIVE_LEDGER_FILE: &str = "ledger.bin";
const ARCHIVE_MANIFEST_FILE: &str = "manifest.json";
const MAX_ARCHIVE_COMPONENT_BYTES: usize = 120;
const MAX_ARCHIVE_MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_CORRELATION_BYTES: usize = 64;
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const ARCHIVE_DIGEST_DOMAIN: &[u8] = b"moirai-audit-archive-v1\0";

/// A bounded opaque operator or custody correlation.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ArchiveCorrelation(String);

impl ArchiveCorrelation {
    /// Parses an opaque correlation containing lowercase ASCII letters,
    /// digits, `.`, `_`, or `-`.
    ///
    /// # Errors
    ///
    /// Returns [`AuditArchiveError::InvalidCorrelation`] for an empty,
    /// oversized, or malformed value. The rejected value is not retained.
    pub fn new(value: impl AsRef<str>) -> Result<Self, AuditArchiveError> {
        let value = value.as_ref();
        if value.is_empty()
            || value.len() > MAX_CORRELATION_BYTES
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return Err(AuditArchiveError::InvalidCorrelation);
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the validated opaque value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ArchiveCorrelation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ArchiveCorrelation")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for ArchiveCorrelation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Deterministic metadata supplied when creating an audit archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArchiveRequest {
    created_at_utc: EventTimestamp,
    operator_correlation: ArchiveCorrelation,
    custody_correlation: ArchiveCorrelation,
}

impl AuditArchiveRequest {
    /// Creates archive metadata. Unix milliseconds are an unambiguous UTC
    /// instant and keep archive construction independent of the host clock.
    #[must_use]
    pub const fn new(
        created_at_utc: EventTimestamp,
        operator_correlation: ArchiveCorrelation,
        custody_correlation: ArchiveCorrelation,
    ) -> Self {
        Self {
            created_at_utc,
            operator_correlation,
            custody_correlation,
        }
    }

    /// Returns the UTC creation instant in Unix milliseconds.
    #[must_use]
    pub const fn created_at_utc(&self) -> EventTimestamp {
        self.created_at_utc
    }

    /// Returns the opaque operator correlation.
    #[must_use]
    pub const fn operator_correlation(&self) -> &ArchiveCorrelation {
        &self.operator_correlation
    }

    /// Returns the opaque custody correlation.
    #[must_use]
    pub const fn custody_correlation(&self) -> &ArchiveCorrelation {
        &self.custody_correlation
    }
}

/// Verified facts bound by an audit archive manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArchiveInfo {
    ledger_version: u16,
    entry_count: u64,
    terminal_chain_digest: [u8; LEDGER_HASH_BYTES],
    byte_length: u64,
    source_digest: [u8; 32],
    archive_digest: [u8; 32],
    created_at_utc_unix_ms: u64,
    operator_correlation: ArchiveCorrelation,
    custody_correlation: ArchiveCorrelation,
}

impl AuditArchiveInfo {
    /// Returns the archived ledger format version.
    #[must_use]
    pub const fn ledger_version(&self) -> u16 {
        self.ledger_version
    }

    /// Returns the verified entry count.
    #[must_use]
    pub const fn entry_count(&self) -> u64 {
        self.entry_count
    }

    /// Returns the terminal ledger-chain digest.
    #[must_use]
    pub const fn terminal_chain_digest(&self) -> &[u8; LEDGER_HASH_BYTES] {
        &self.terminal_chain_digest
    }

    /// Returns the exact archived ledger byte length.
    #[must_use]
    pub const fn byte_length(&self) -> u64 {
        self.byte_length
    }

    /// Returns the SHA-256 digest of the archived ledger bytes.
    #[must_use]
    pub const fn source_digest(&self) -> &[u8; 32] {
        &self.source_digest
    }

    /// Returns the domain-separated digest binding all manifest facts.
    #[must_use]
    pub const fn archive_digest(&self) -> &[u8; 32] {
        &self.archive_digest
    }

    /// Returns archive creation time as UTC Unix milliseconds.
    #[must_use]
    pub const fn created_at_utc_unix_ms(&self) -> u64 {
        self.created_at_utc_unix_ms
    }

    /// Returns the operator correlation.
    #[must_use]
    pub const fn operator_correlation(&self) -> &ArchiveCorrelation {
        &self.operator_correlation
    }

    /// Returns the custody correlation.
    #[must_use]
    pub const fn custody_correlation(&self) -> &ArchiveCorrelation {
        &self.custody_correlation
    }
}

/// Audit archive creation or independent verification failure.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuditArchiveError {
    /// A correlation was empty, oversized, or outside the allow-list.
    #[error("audit archive correlation is invalid")]
    InvalidCorrelation,
    /// The source and archive paths were not safe same-directory paths.
    #[error("audit archive path is invalid")]
    InvalidPath,
    /// The containing directory is accessible by another account.
    #[error("audit archive parent permissions are not owner-only")]
    UnsafeParentPermissions,
    /// The source ledger permissions are not owner-only.
    #[error("audit archive source permissions are not owner-only")]
    UnsafeSourcePermissions,
    /// Another process owns the source ledger.
    #[error("audit archive source ledger is already open")]
    SourceAlreadyOpen,
    /// Another process owns the reconciliation journal.
    #[error("audit reconciliation journal is already open")]
    ReconciliationAlreadyOpen,
    /// The source ledger exceeds its supported size.
    #[error("audit archive source ledger is too large")]
    SourceTooLarge,
    /// The reconciliation journal exceeds its supported size.
    #[error("audit reconciliation journal is too large")]
    ReconciliationTooLarge,
    /// The source ledger ends with an incomplete frame.
    #[error("audit archive source ledger has an incomplete tail at byte {valid_bytes}")]
    SourceTorn {
        /// Position after the last complete frame.
        valid_bytes: u64,
    },
    /// The reconciliation journal ends with an incomplete frame.
    #[error("audit reconciliation journal has an incomplete tail at byte {valid_bytes}")]
    ReconciliationTorn {
        /// Position after the last complete frame.
        valid_bytes: u64,
    },
    /// The final archive path already exists.
    #[error("audit archive destination already exists")]
    AlreadyExists,
    /// The deterministic temporary path already exists.
    #[error("audit archive temporary path already exists")]
    TemporaryExists,
    /// Archive directory membership is not exactly the manifest and ledger.
    #[error("audit archive contains unexpected or missing entries")]
    InvalidMembership,
    /// A symbolic link or non-regular archive member was found.
    #[error("audit archive contains an unsafe file type")]
    UnsafeFileType,
    /// Archive permissions do not preserve read-only owner custody.
    #[error("audit archive permissions are unsafe")]
    UnsafeArchivePermissions,
    /// The archive manifest is missing, oversized, malformed, or noncanonical.
    #[error("audit archive manifest is invalid")]
    InvalidManifest,
    /// The archive manifest version is unsupported.
    #[error("unsupported audit archive manifest version {found}; supported version is {supported}")]
    UnsupportedManifestVersion {
        /// Version declared by the archive.
        found: u16,
        /// Version understood by this build.
        supported: u16,
    },
    /// Archive metadata does not match the verified ledger.
    #[error("audit archive ledger metadata does not match")]
    LedgerMismatch,
    /// Reconciliation metadata does not match the verified journal.
    #[error("audit reconciliation journal metadata does not match")]
    ReconciliationMismatch,
    /// The archived ledger byte digest does not match the manifest.
    #[error("audit archive source digest does not match")]
    SourceDigestMismatch,
    /// The reconciliation byte digest does not match the manifest.
    #[error("audit reconciliation journal digest does not match")]
    ReconciliationDigestMismatch,
    /// The domain-separated archive digest does not match the manifest.
    #[error("audit archive digest does not match")]
    ArchiveDigestMismatch,
    /// Cleanup of an unpublished temporary archive failed.
    #[error("audit archive temporary cleanup failed")]
    CleanupFailed(#[source] io::Error),
    /// The archive was renamed but directory synchronization failed.
    #[error("audit archive publication could not be confirmed")]
    PublicationUncertain(#[source] io::Error),
    /// The ledger chain or format is invalid.
    #[error(transparent)]
    Ledger(#[from] AuditLedgerError),
    /// The reconciliation chain or record format is invalid.
    #[error("audit reconciliation journal is invalid")]
    Reconciliation(#[source] AuditLedgerError),
    /// A filesystem operation failed.
    #[error("audit archive filesystem operation failed")]
    Io(#[source] io::Error),
}

impl From<io::Error> for AuditArchiveError {
    fn from(source: io::Error) -> Self {
        Self::Io(source)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ArchiveManifest {
    manifest_version: u16,
    ledger_file: String,
    ledger_version: u16,
    entry_count: u64,
    terminal_chain_digest: String,
    byte_length: u64,
    source_digest: String,
    archive_digest: String,
    created_at_utc_unix_ms: u64,
    operator_correlation: String,
    custody_correlation: String,
}

#[derive(Clone, Copy, Serialize)]
struct ArchiveDigestMaterial<'a> {
    manifest_version: u16,
    ledger_file: &'a str,
    ledger_version: u16,
    entry_count: u64,
    terminal_chain_digest: &'a str,
    byte_length: u64,
    source_digest: &'a str,
    created_at_utc_unix_ms: u64,
    operator_correlation: &'a str,
    custody_correlation: &'a str,
}

/// Verifies and archives a closed live audit ledger.
///
/// The destination must be absent, share the source's parent directory, and
/// use one bounded safe path component. The function acquires the ledger's
/// exclusive lease, verifies its complete chain, writes and synchronizes a
/// read-only temporary archive, publishes it with a no-replace rename, and
/// synchronizes the parent directory.
///
/// # Errors
///
/// Returns a typed error for unsafe paths or permissions, concurrent ownership,
/// an incomplete or invalid ledger, an existing destination, serialization,
/// cleanup, publication, or filesystem failure.
pub fn create_audit_archive(
    ledger_path: impl AsRef<Path>,
    archive_path: impl AsRef<Path>,
    request: &AuditArchiveRequest,
) -> Result<AuditArchiveInfo, AuditArchiveError> {
    let ledger_path = ledger_path.as_ref();
    let archive_path = archive_path.as_ref();
    let (parent, archive_name) = validate_creation_paths(ledger_path, archive_path)?;
    ensure_private_parent(parent)?;
    match fs::symlink_metadata(archive_path) {
        Ok(_) => return Err(AuditArchiveError::AlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let descriptor = open(
        ledger_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR,
    )
    .map_err(|error| AuditArchiveError::Io(io::Error::from(error)))?;
    let mut source = File::from(descriptor);
    let source_metadata = source.metadata()?;
    if !source_metadata.is_file() {
        return Err(AuditArchiveError::UnsafeFileType);
    }
    #[cfg(unix)]
    if source_metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(AuditArchiveError::UnsafeSourcePermissions);
    }
    if source_metadata.len() > MAX_AUDIT_LEDGER_BYTES {
        return Err(AuditArchiveError::SourceTooLarge);
    }
    if flock(&source, FlockOperation::NonBlockingLockExclusive).is_err() {
        return Err(AuditArchiveError::SourceAlreadyOpen);
    }
    let (recovery, _, terminal_chain_digest) = scan_ledger(&mut source)?;
    if recovery.truncated_tail() {
        return Err(AuditArchiveError::SourceTorn {
            valid_bytes: recovery.valid_bytes(),
        });
    }
    if recovery.valid_bytes() != source_metadata.len() {
        return Err(AuditArchiveError::LedgerMismatch);
    }

    let temporary_name = format!(".{archive_name}.tmp");
    let temporary_path = parent.join(temporary_name);
    match create_private_directory(&temporary_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(AuditArchiveError::TemporaryExists);
        }
        Err(error) => return Err(error.into()),
    }

    let prepared = prepare_archive(
        &mut source,
        &temporary_path,
        recovery.entries(),
        recovery.valid_bytes(),
        terminal_chain_digest,
        request,
    );
    let info = match prepared {
        Ok(info) => info,
        Err(error) => return cleanup_after_error(&temporary_path, error),
    };

    if let Err(error) = renameat_with(
        CWD,
        &temporary_path,
        CWD,
        archive_path,
        RenameFlags::NOREPLACE,
    ) {
        let error = io::Error::from(error);
        let archive_error = if error.kind() == io::ErrorKind::AlreadyExists {
            AuditArchiveError::AlreadyExists
        } else {
            AuditArchiveError::Io(error)
        };
        return cleanup_after_error(&temporary_path, archive_error);
    }
    if let Err(error) = sync_directory(parent) {
        return Err(AuditArchiveError::PublicationUncertain(error));
    }
    Ok(info)
}

/// Independently verifies a published audit archive without opening the live
/// ledger or modifying the archive.
///
/// # Errors
///
/// Returns a typed error for unsafe membership, permissions, manifest syntax,
/// unsupported versions, ledger corruption, metadata mismatch, digest mismatch,
/// or filesystem failure.
pub fn verify_audit_archive(
    archive_path: impl AsRef<Path>,
) -> Result<AuditArchiveInfo, AuditArchiveError> {
    let archive_path = archive_path.as_ref();
    validate_archive_component(archive_path)?;
    let metadata = fs::symlink_metadata(archive_path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(AuditArchiveError::UnsafeFileType);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o500 {
        return Err(AuditArchiveError::UnsafeArchivePermissions);
    }
    validate_membership(archive_path)?;

    let manifest_path = archive_path.join(ARCHIVE_MANIFEST_FILE);
    let ledger_path = archive_path.join(ARCHIVE_LEDGER_FILE);
    validate_archive_file(&manifest_path)?;
    validate_archive_file(&ledger_path)?;
    let manifest_metadata = fs::metadata(&manifest_path)?;
    if manifest_metadata.len() > MAX_ARCHIVE_MANIFEST_BYTES {
        return Err(AuditArchiveError::InvalidManifest);
    }
    let manifest_bytes = fs::read(&manifest_path)?;
    let manifest: ArchiveManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| AuditArchiveError::InvalidManifest)?;
    let mut canonical =
        serde_json::to_vec(&manifest).map_err(|_| AuditArchiveError::InvalidManifest)?;
    canonical.push(b'\n');
    if canonical != manifest_bytes {
        return Err(AuditArchiveError::InvalidManifest);
    }
    if manifest.manifest_version != AUDIT_ARCHIVE_MANIFEST_VERSION {
        return Err(AuditArchiveError::UnsupportedManifestVersion {
            found: manifest.manifest_version,
            supported: AUDIT_ARCHIVE_MANIFEST_VERSION,
        });
    }
    if manifest.ledger_file != ARCHIVE_LEDGER_FILE || manifest.ledger_version != LEDGER_VERSION {
        return Err(AuditArchiveError::LedgerMismatch);
    }
    let operator_correlation = ArchiveCorrelation::new(&manifest.operator_correlation)?;
    let custody_correlation = ArchiveCorrelation::new(&manifest.custody_correlation)?;
    let declared_terminal = decode_digest(&manifest.terminal_chain_digest)?;
    let declared_source = decode_digest(&manifest.source_digest)?;
    let declared_archive = decode_digest(&manifest.archive_digest)?;

    let descriptor = open(
        &ledger_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR,
    )
    .map_err(|error| AuditArchiveError::Io(io::Error::from(error)))?;
    let mut ledger = File::from(descriptor);
    let ledger_metadata = ledger.metadata()?;
    if ledger_metadata.len() > MAX_AUDIT_LEDGER_BYTES {
        return Err(AuditArchiveError::SourceTooLarge);
    }
    let (recovery, _, terminal_chain_digest) = scan_ledger(&mut ledger)?;
    if recovery.truncated_tail() {
        return Err(AuditArchiveError::SourceTorn {
            valid_bytes: recovery.valid_bytes(),
        });
    }
    if recovery.entries() != manifest.entry_count
        || recovery.valid_bytes() != manifest.byte_length
        || ledger_metadata.len() != manifest.byte_length
        || terminal_chain_digest != declared_terminal
    {
        return Err(AuditArchiveError::LedgerMismatch);
    }
    let source_digest = digest_file(&mut ledger)?;
    if source_digest != declared_source {
        return Err(AuditArchiveError::SourceDigestMismatch);
    }
    let archive_digest = archive_digest(&manifest)?;
    if archive_digest != declared_archive {
        return Err(AuditArchiveError::ArchiveDigestMismatch);
    }
    Ok(AuditArchiveInfo {
        ledger_version: manifest.ledger_version,
        entry_count: manifest.entry_count,
        terminal_chain_digest,
        byte_length: manifest.byte_length,
        source_digest,
        archive_digest,
        created_at_utc_unix_ms: manifest.created_at_utc_unix_ms,
        operator_correlation,
        custody_correlation,
    })
}

fn prepare_archive(
    source: &mut File,
    temporary_path: &Path,
    entry_count: u64,
    byte_length: u64,
    terminal_chain_digest: [u8; LEDGER_HASH_BYTES],
    request: &AuditArchiveRequest,
) -> Result<AuditArchiveInfo, AuditArchiveError> {
    let ledger_path = temporary_path.join(ARCHIVE_LEDGER_FILE);
    let mut ledger = create_private_file(&ledger_path)?;
    source.seek(SeekFrom::Start(0))?;
    let mut remaining = byte_length;
    let mut source_hasher = Sha256::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    while remaining > 0 {
        let requested = usize::try_from(remaining.min(COPY_BUFFER_BYTES as u64))
            .map_err(|_| AuditArchiveError::SourceTooLarge)?;
        let read = source.read(&mut buffer[..requested])?;
        if read == 0 {
            return Err(AuditArchiveError::LedgerMismatch);
        }
        ledger.write_all(&buffer[..read])?;
        source_hasher.update(&buffer[..read]);
        remaining = remaining
            .checked_sub(u64::try_from(read).map_err(|_| AuditArchiveError::SourceTooLarge)?)
            .ok_or(AuditArchiveError::SourceTooLarge)?;
    }
    if source.metadata()?.len() != byte_length {
        return Err(AuditArchiveError::LedgerMismatch);
    }
    ledger.sync_all()?;
    let (copied_recovery, _, copied_terminal_digest) = scan_ledger(&mut ledger)?;
    if copied_recovery.truncated_tail()
        || copied_recovery.entries() != entry_count
        || copied_recovery.valid_bytes() != byte_length
        || copied_terminal_digest != terminal_chain_digest
    {
        return Err(AuditArchiveError::LedgerMismatch);
    }
    make_file_read_only(&ledger_path)?;
    ledger.sync_all()?;
    let source_digest: [u8; 32] = source_hasher.finalize().into();
    let terminal_hex = encode_digest(&terminal_chain_digest);
    let source_hex = encode_digest(&source_digest);
    let material = ArchiveDigestMaterial {
        manifest_version: AUDIT_ARCHIVE_MANIFEST_VERSION,
        ledger_file: ARCHIVE_LEDGER_FILE,
        ledger_version: LEDGER_VERSION,
        entry_count,
        terminal_chain_digest: &terminal_hex,
        byte_length,
        source_digest: &source_hex,
        created_at_utc_unix_ms: request.created_at_utc.as_unix_millis(),
        operator_correlation: request.operator_correlation.as_str(),
        custody_correlation: request.custody_correlation.as_str(),
    };
    let archive_digest = digest_material(&material)?;
    let manifest = ArchiveManifest {
        manifest_version: material.manifest_version,
        ledger_file: material.ledger_file.to_owned(),
        ledger_version: material.ledger_version,
        entry_count: material.entry_count,
        terminal_chain_digest: material.terminal_chain_digest.to_owned(),
        byte_length: material.byte_length,
        source_digest: material.source_digest.to_owned(),
        archive_digest: encode_digest(&archive_digest),
        created_at_utc_unix_ms: material.created_at_utc_unix_ms,
        operator_correlation: material.operator_correlation.to_owned(),
        custody_correlation: material.custody_correlation.to_owned(),
    };
    let mut manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|_| AuditArchiveError::InvalidManifest)?;
    manifest_bytes.push(b'\n');
    if u64::try_from(manifest_bytes.len()).map_err(|_| AuditArchiveError::InvalidManifest)?
        > MAX_ARCHIVE_MANIFEST_BYTES
    {
        return Err(AuditArchiveError::InvalidManifest);
    }
    let manifest_path = temporary_path.join(ARCHIVE_MANIFEST_FILE);
    let mut manifest_file = create_private_file(&manifest_path)?;
    manifest_file.write_all(&manifest_bytes)?;
    manifest_file.sync_all()?;
    make_file_read_only(&manifest_path)?;
    manifest_file.sync_all()?;
    make_directory_read_only(temporary_path)?;
    sync_directory(temporary_path)?;
    Ok(AuditArchiveInfo {
        ledger_version: LEDGER_VERSION,
        entry_count,
        terminal_chain_digest,
        byte_length,
        source_digest,
        archive_digest,
        created_at_utc_unix_ms: request.created_at_utc.as_unix_millis(),
        operator_correlation: request.operator_correlation.clone(),
        custody_correlation: request.custody_correlation.clone(),
    })
}

fn validate_creation_paths<'a>(
    ledger_path: &'a Path,
    archive_path: &'a Path,
) -> Result<(&'a Path, &'a str), AuditArchiveError> {
    let ledger_parent = ledger_path.parent().ok_or(AuditArchiveError::InvalidPath)?;
    let archive_parent = archive_path
        .parent()
        .ok_or(AuditArchiveError::InvalidPath)?;
    if ledger_parent != archive_parent || ledger_path == archive_path {
        return Err(AuditArchiveError::InvalidPath);
    }
    let ledger_name = ledger_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AuditArchiveError::InvalidPath)?;
    if ledger_name.is_empty() {
        return Err(AuditArchiveError::InvalidPath);
    }
    let archive_name = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AuditArchiveError::InvalidPath)?;
    validate_component(archive_name)?;
    Ok((ledger_parent, archive_name))
}

fn validate_archive_component(path: &Path) -> Result<(), AuditArchiveError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AuditArchiveError::InvalidPath)?;
    validate_component(name)
}

fn validate_component(name: &str) -> Result<(), AuditArchiveError> {
    if name.is_empty()
        || name.len() > MAX_ARCHIVE_COMPONENT_BYTES
        || name.starts_with('.')
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        return Err(AuditArchiveError::InvalidPath);
    }
    Ok(())
}

fn ensure_private_parent(parent: &Path) -> Result<(), AuditArchiveError> {
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(AuditArchiveError::InvalidPath);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(AuditArchiveError::UnsafeParentPermissions);
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

fn make_file_read_only(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    permissions.set_mode(0o400);
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)
}

fn make_directory_read_only(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    permissions.set_mode(0o500);
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn cleanup_after_error<T>(path: &Path, error: AuditArchiveError) -> Result<T, AuditArchiveError> {
    // Course simplification: the combined-archive lesson replaces this body
    // with the pinned delegation through its injectable operations seam.
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            make_directory_writable(path).map_err(AuditArchiveError::CleanupFailed)?;
        }
        Ok(_) => {
            return Err(AuditArchiveError::CleanupFailed(io::Error::other(
                "temporary archive path changed file type",
            )));
        }
        Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => return Err(error),
        Err(cleanup) => return Err(AuditArchiveError::CleanupFailed(cleanup)),
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Err(error),
        Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => Err(error),
        Err(cleanup) => Err(AuditArchiveError::CleanupFailed(cleanup)),
    }
}

fn make_directory_writable(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    permissions.set_mode(0o700);
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
}

fn validate_membership(path: &Path) -> Result<(), AuditArchiveError> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| AuditArchiveError::InvalidMembership)?;
        names.push(name);
    }
    names.sort_unstable();
    if names != [ARCHIVE_LEDGER_FILE, ARCHIVE_MANIFEST_FILE] {
        return Err(AuditArchiveError::InvalidMembership);
    }
    Ok(())
}

fn validate_archive_file(path: &Path) -> Result<(), AuditArchiveError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(AuditArchiveError::UnsafeFileType);
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o777 != 0o400 {
        return Err(AuditArchiveError::UnsafeArchivePermissions);
    }
    Ok(())
}

fn digest_file(file: &mut File) -> Result<[u8; 32], AuditArchiveError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

fn archive_digest(manifest: &ArchiveManifest) -> Result<[u8; 32], AuditArchiveError> {
    let material = ArchiveDigestMaterial {
        manifest_version: manifest.manifest_version,
        ledger_file: &manifest.ledger_file,
        ledger_version: manifest.ledger_version,
        entry_count: manifest.entry_count,
        terminal_chain_digest: &manifest.terminal_chain_digest,
        byte_length: manifest.byte_length,
        source_digest: &manifest.source_digest,
        created_at_utc_unix_ms: manifest.created_at_utc_unix_ms,
        operator_correlation: &manifest.operator_correlation,
        custody_correlation: &manifest.custody_correlation,
    };
    digest_material(&material)
}

fn digest_material(material: &ArchiveDigestMaterial<'_>) -> Result<[u8; 32], AuditArchiveError> {
    let encoded = serde_json::to_vec(material).map_err(|_| AuditArchiveError::InvalidManifest)?;
    let mut hasher = Sha256::new();
    hasher.update(ARCHIVE_DIGEST_DOMAIN);
    hasher.update(encoded);
    Ok(hasher.finalize().into())
}

fn encode_digest(digest: &[u8; 32]) -> String {
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        use fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

fn decode_digest(value: &str) -> Result<[u8; 32], AuditArchiveError> {
    if value.len() != 64 {
        return Err(AuditArchiveError::InvalidManifest);
    }
    let mut digest = [0_u8; 32];
    for (destination, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        let high = decode_hex(pair[0]).ok_or(AuditArchiveError::InvalidManifest)?;
        let low = decode_hex(pair[1]).ok_or(AuditArchiveError::InvalidManifest)?;
        *destination = (high << 4) | low;
    }
    Ok(digest)
}

const fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_correlations_are_bounded_and_redacted_on_error() {
        assert!(ArchiveCorrelation::new("operator-42").is_ok());
        assert!(matches!(
            ArchiveCorrelation::new(""),
            Err(AuditArchiveError::InvalidCorrelation)
        ));
        assert!(matches!(
            ArchiveCorrelation::new("x".repeat(MAX_CORRELATION_BYTES + 1)),
            Err(AuditArchiveError::InvalidCorrelation)
        ));
        let secret = "OPERATOR/SECRET";
        let error = ArchiveCorrelation::new(secret).expect_err("invalid correlation");
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn archive_digest_binds_custody_metadata() {
        let first = ArchiveDigestMaterial {
            manifest_version: 1,
            ledger_file: ARCHIVE_LEDGER_FILE,
            ledger_version: LEDGER_VERSION,
            entry_count: 2,
            terminal_chain_digest: "00",
            byte_length: 10,
            source_digest: "11",
            created_at_utc_unix_ms: 7,
            operator_correlation: "operator-1",
            custody_correlation: "custody-1",
        };
        let second = ArchiveDigestMaterial {
            custody_correlation: "custody-2",
            ..first
        };
        assert_ne!(
            digest_material(&first).expect("digest material"),
            digest_material(&second).expect("digest changed material")
        );
    }
}
