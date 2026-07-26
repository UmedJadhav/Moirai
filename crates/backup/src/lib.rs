//! Atomic, validated backup and restore for durable stores.
//!
//! Backups are created from an exclusively leased store, published through a
//! same-parent staging directory, and accepted only after recovery and
//! whole-store validation succeed on an isolated copy.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "durability-qualification")]
use std::collections::BTreeMap;
#[cfg(feature = "durability-qualification")]
use std::{
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, SNAPSHOT_FORMAT_VERSION,
    STORE_STATE_FORMAT_VERSION, WAL_FORMAT_VERSION,
};
use moirai_security_audit::ArtifactId;
use moirai_store_validator::{ValidationPolicy, open_durable_store_validated, validate_store};
use moirai_tensor_store::{KeyValueStore, StoreError};
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, open, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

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

const IDENTITY_FILE_NAME: &str = "store.identity";
const IDENTITY_TEMP_FILE_NAME: &str = "store.identity.tmp";
const WAL_FILE_NAME: &str = "store.wal";
const SNAPSHOT_FILE_NAME: &str = "snapshot.bin";
const STORE_STATE_FILE_NAME: &str = "store.state";
const STORE_LOCK_FILE_NAME: &str = "store.lock";
const IDENTITY_MAGIC: [u8; 4] = *b"MRID";
const IDENTITY_BYTES: usize = 32;
const IDENTITY_ENCODED_BYTES: usize = 4 + 2 + IDENTITY_BYTES + 32;
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_RECORDS: usize = 10_000_000;
const DEFAULT_MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_STAGING_ATTEMPTS: usize = 16;
const STATE_DIGEST_DOMAIN: &[u8] = b"moirai-state-digest-v1";
const ARTIFACT_ID_DOMAIN: &[u8] = b"moirai-backup-artifact-v1\0";

/// Staging workspace selected by the deterministic publication test seam.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationWorkspace {
    /// Workspace used to assemble a new backup.
    Backup,
    /// Isolated workspace used while verifying a backup.
    Verification,
    /// Workspace used to assemble a restored store.
    Restore,
}

/// Filesystem boundary selected by the deterministic publication test seam.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationOperation {
    /// No-replace rename that makes a backup or restore visible.
    Rename,
    /// Parent-directory synchronization after publication.
    SynchronizePublicationParent,
    /// Recursive removal of an unpublished staging workspace.
    RemoveStaging,
    /// Parent-directory synchronization after staging cleanup.
    SynchronizeCleanupParent,
}

/// Exact boundary addressed by a deterministic publication fault.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicationFaultPoint {
    /// Workspace affected by the operation.
    pub workspace: PublicationWorkspace,
    /// Filesystem operation that fails.
    pub operation: PublicationOperation,
}

#[cfg(feature = "durability-qualification")]
impl PublicationFaultPoint {
    /// Creates an exact deterministic fault point.
    #[must_use]
    pub const fn new(workspace: PublicationWorkspace, operation: PublicationOperation) -> Self {
        Self {
            workspace,
            operation,
        }
    }
}

/// Portable failure category used by deterministic publication tests.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationFailure {
    /// The storage device has no remaining capacity.
    DiskFull,
    /// The process lacks permission for the operation.
    PermissionDenied,
    /// The backing filesystem rejects writes.
    ReadOnlyFilesystem,
    /// A generic input/output failure.
    InputOutput,
}

#[cfg(feature = "durability-qualification")]
const PUBLICATION_GATE_DEADLINE: Duration = Duration::from_secs(10);

#[cfg(feature = "durability-qualification")]
struct PublicationGateState {
    status: Mutex<PublicationGateStatus>,
    ready: Condvar,
    deadline: Duration,
}

#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PublicationGateStatus {
    Empty,
    Waiting,
    Released,
    Poisoned,
}

/// Shared one-shot gate that releases exactly two publication invocations.
///
/// Each invocation waits immediately before its no-replace rename. The gate
/// releases only after both have arrived, returns a bounded error after ten
/// seconds, and rejects reuse after the two admitted arrivals.
#[cfg(feature = "durability-qualification")]
#[derive(Clone)]
pub struct PublicationGate(Arc<PublicationGateState>);

#[cfg(feature = "durability-qualification")]
impl PublicationGate {
    /// Creates a gate for exactly two competing publication invocations.
    #[must_use]
    pub fn pair() -> Self {
        Self::with_deadline(PUBLICATION_GATE_DEADLINE)
    }

    fn with_deadline(deadline: Duration) -> Self {
        Self(Arc::new(PublicationGateState {
            status: Mutex::new(PublicationGateStatus::Empty),
            ready: Condvar::new(),
            deadline,
        }))
    }

    fn wait(&self) -> io::Result<()> {
        let status = self
            .0
            .status
            .lock()
            .map_err(|_| io::Error::other("publication gate is poisoned"))?;
        let mut status = status;
        match *status {
            PublicationGateStatus::Empty => {
                *status = PublicationGateStatus::Waiting;
                let (mut status, timeout) = self
                    .0
                    .ready
                    .wait_timeout_while(status, self.0.deadline, |status| {
                        *status == PublicationGateStatus::Waiting
                    })
                    .map_err(|_| io::Error::other("publication gate is poisoned"))?;
                match *status {
                    PublicationGateStatus::Released => Ok(()),
                    PublicationGateStatus::Poisoned => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "publication gate deadline elapsed",
                    )),
                    PublicationGateStatus::Waiting if timeout.timed_out() => {
                        *status = PublicationGateStatus::Poisoned;
                        self.0.ready.notify_all();
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "publication gate deadline elapsed",
                        ))
                    }
                    PublicationGateStatus::Empty | PublicationGateStatus::Waiting => {
                        Err(io::Error::other("publication gate changed unexpectedly"))
                    }
                }
            }
            PublicationGateStatus::Waiting => {
                *status = PublicationGateStatus::Released;
                self.0.ready.notify_all();
                Ok(())
            }
            PublicationGateStatus::Released => {
                Err(io::Error::other("publication gate is exhausted"))
            }
            PublicationGateStatus::Poisoned => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "publication gate was poisoned by an earlier timeout",
            )),
        }
    }
}

#[cfg(feature = "durability-qualification")]
impl fmt::Debug for PublicationGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicationGate")
            .field("shared", &Arc::as_ptr(&self.0))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "durability-qualification")]
impl PartialEq for PublicationGate {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[cfg(feature = "durability-qualification")]
impl Eq for PublicationGate {}

#[cfg(all(test, feature = "durability-qualification"))]
mod publication_gate_tests {
    use std::{io, thread, time::Duration};

    use super::PublicationGate;

    #[test]
    fn timeout_poisoning_rejects_every_late_arrival() {
        let gate = PublicationGate::with_deadline(Duration::from_millis(20));
        let first = {
            let gate = gate.clone();
            thread::spawn(move || gate.wait())
        };
        let first_error = first
            .join()
            .expect("join first gate arrival")
            .expect_err("unpaired arrival must time out");
        assert_eq!(first_error.kind(), io::ErrorKind::TimedOut);

        let late_error = gate
            .wait()
            .expect_err("late arrival must not release a timed-out gate");
        assert_eq!(late_error.kind(), io::ErrorKind::BrokenPipe);
        let repeated_error = gate.wait().expect_err("poisoned gate must remain terminal");
        assert_eq!(repeated_error.kind(), io::ErrorKind::BrokenPipe);
    }
}

#[cfg(feature = "durability-qualification")]
impl PublicationFailure {
    fn into_io_error(self) -> io::Error {
        let (kind, message) = match self {
            Self::DiskFull => (
                io::ErrorKind::StorageFull,
                "injected publication capacity exhaustion",
            ),
            Self::PermissionDenied => (
                io::ErrorKind::PermissionDenied,
                "injected publication permission denial",
            ),
            Self::ReadOnlyFilesystem => (
                io::ErrorKind::ReadOnlyFilesystem,
                "injected read-only publication filesystem",
            ),
            Self::InputOutput => (
                io::ErrorKind::Other,
                "injected publication input/output failure",
            ),
        };
        io::Error::new(kind, message)
    }
}

/// Immutable deterministic fault plan for publication and workspace cleanup.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicationFaultPlan {
    failures: BTreeMap<PublicationFaultPoint, PublicationFailure>,
    rename_gates: BTreeMap<PublicationWorkspace, PublicationGate>,
}

#[cfg(feature = "durability-qualification")]
impl PublicationFaultPlan {
    /// Creates an empty plan that uses the standard filesystem path.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            failures: BTreeMap::new(),
            rename_gates: BTreeMap::new(),
        }
    }

    /// Adds or replaces the failure at one exact boundary.
    #[must_use]
    pub fn fail_at(mut self, point: PublicationFaultPoint, failure: PublicationFailure) -> Self {
        self.failures.insert(point, failure);
        self
    }

    /// Waits at the selected workspace's next publication rename.
    ///
    /// Two independently configured invocations must share clones of the same
    /// gate. Each invocation can cross the gate once.
    #[must_use]
    pub fn gate_before_rename(
        mut self,
        workspace: PublicationWorkspace,
        gate: PublicationGate,
    ) -> Self {
        self.rename_gates.insert(workspace, gate);
        self
    }

    fn failure(&self, point: PublicationFaultPoint) -> Option<io::Error> {
        self.failures
            .get(&point)
            .copied()
            .map(PublicationFailure::into_io_error)
    }

    fn wait_before_rename(&self, workspace: PublicationWorkspace) -> io::Result<()> {
        self.rename_gates
            .get(&workspace)
            .map_or(Ok(()), PublicationGate::wait)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkspaceKind {
    Backup,
    Verification,
    Restore,
}

#[derive(Debug, Clone, Default)]
struct PublicationFaults {
    #[cfg(feature = "durability-qualification")]
    plan: PublicationFaultPlan,
}

impl PublicationFaults {
    #[cfg(feature = "durability-qualification")]
    fn from_plan(plan: &PublicationFaultPlan) -> Self {
        Self { plan: plan.clone() }
    }

    #[cfg_attr(
        not(feature = "durability-qualification"),
        allow(
            clippy::unused_self,
            reason = "production keeps the instance fault interface but has no injected fault state"
        )
    )]
    fn failure(
        &self,
        workspace: WorkspaceKind,
        operation: InternalPublicationOperation,
    ) -> Option<io::Error> {
        #[cfg(feature = "durability-qualification")]
        {
            let workspace = match workspace {
                WorkspaceKind::Backup => PublicationWorkspace::Backup,
                WorkspaceKind::Verification => PublicationWorkspace::Verification,
                WorkspaceKind::Restore => PublicationWorkspace::Restore,
            };
            let operation = match operation {
                InternalPublicationOperation::Rename => PublicationOperation::Rename,
                InternalPublicationOperation::SynchronizePublicationParent => {
                    PublicationOperation::SynchronizePublicationParent
                }
                InternalPublicationOperation::RemoveStaging => PublicationOperation::RemoveStaging,
                InternalPublicationOperation::SynchronizeCleanupParent => {
                    PublicationOperation::SynchronizeCleanupParent
                }
            };
            self.plan
                .failure(PublicationFaultPoint::new(workspace, operation))
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            let _ = (workspace, operation);
            None
        }
    }

    #[cfg_attr(
        not(feature = "durability-qualification"),
        allow(
            clippy::unused_self,
            clippy::unnecessary_wraps,
            reason = "the fallible instance gate is a no-op only when qualification is disabled"
        )
    )]
    fn wait_before_rename(&self, workspace: WorkspaceKind) -> io::Result<()> {
        #[cfg(feature = "durability-qualification")]
        {
            let workspace = match workspace {
                WorkspaceKind::Backup => PublicationWorkspace::Backup,
                WorkspaceKind::Verification => PublicationWorkspace::Verification,
                WorkspaceKind::Restore => PublicationWorkspace::Restore,
            };
            self.plan.wait_before_rename(workspace)
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            let _ = workspace;
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalPublicationOperation {
    Rename,
    SynchronizePublicationParent,
    RemoveStaging,
    SynchronizeCleanupParent,
}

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

/// Options for backup creation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupOptions {
    limits: BackupLimits,
    validation_policy: ValidationPolicy,
    verification_scratch_parent: PathBuf,
    verification_scratch_is_system_default: bool,
    #[cfg(feature = "durability-qualification")]
    publication_fault_plan: PublicationFaultPlan,
}

impl BackupOptions {
    #[cfg_attr(
        not(feature = "durability-qualification"),
        allow(
            clippy::unused_self,
            reason = "qualification reads this instance's plan; production contains no fault plan"
        )
    )]
    fn publication_faults(&self) -> PublicationFaults {
        #[cfg(feature = "durability-qualification")]
        {
            PublicationFaults::from_plan(&self.publication_fault_plan)
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            PublicationFaults::default()
        }
    }

    /// Replaces the resource bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: BackupLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Replaces the whole-store validation policy.
    #[must_use]
    pub fn with_validation_policy(mut self, policy: ValidationPolicy) -> Self {
        self.validation_policy = policy;
        self
    }

    /// Selects an existing directory for private verification workspaces.
    ///
    /// The directory is canonicalized when an operation starts and must not be
    /// inside the backup being verified. Callers must provision enough free
    /// space for one complete authoritative recovery set. Random child
    /// directories are owner-only on Unix and are removed after verification.
    #[must_use]
    pub fn with_verification_scratch_parent(mut self, path: impl Into<PathBuf>) -> Self {
        self.verification_scratch_parent = path.into();
        self.verification_scratch_is_system_default = false;
        self
    }

    /// Returns the configured resource bounds.
    #[must_use]
    pub const fn limits(&self) -> BackupLimits {
        self.limits
    }

    /// Returns the configured whole-store validation policy.
    #[must_use]
    pub const fn validation_policy(&self) -> &ValidationPolicy {
        &self.validation_policy
    }

    /// Returns the directory used for private verification workspaces.
    #[must_use]
    pub fn verification_scratch_parent(&self) -> &Path {
        &self.verification_scratch_parent
    }

    /// Installs deterministic publication failures for qualification tests.
    #[cfg(feature = "durability-qualification")]
    #[must_use]
    pub fn with_publication_fault_plan(mut self, plan: PublicationFaultPlan) -> Self {
        self.publication_fault_plan = plan;
        self
    }
}

impl Default for BackupOptions {
    fn default() -> Self {
        Self {
            limits: BackupLimits::default(),
            validation_policy: ValidationPolicy::default(),
            verification_scratch_parent: std::env::temp_dir(),
            verification_scratch_is_system_default: true,
            #[cfg(feature = "durability-qualification")]
            publication_fault_plan: PublicationFaultPlan::default(),
        }
    }
}

/// Options for publishing a restored database directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreOptions {
    limits: BackupLimits,
    validation_policy: ValidationPolicy,
    expected_store_identity: Option<StoreIdentity>,
    #[cfg(feature = "durability-qualification")]
    publication_fault_plan: PublicationFaultPlan,
}

impl RestoreOptions {
    #[cfg_attr(
        not(feature = "durability-qualification"),
        allow(
            clippy::unused_self,
            reason = "qualification reads this instance's plan; production contains no fault plan"
        )
    )]
    fn publication_faults(&self) -> PublicationFaults {
        #[cfg(feature = "durability-qualification")]
        {
            PublicationFaults::from_plan(&self.publication_fault_plan)
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            PublicationFaults::default()
        }
    }

    /// Replaces the resource bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: BackupLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Replaces the whole-store validation policy.
    #[must_use]
    pub fn with_validation_policy(mut self, policy: ValidationPolicy) -> Self {
        self.validation_policy = policy;
        self
    }

    /// Requires the backup to carry this logical-store identity.
    #[must_use]
    pub const fn with_expected_store_identity(mut self, identity: StoreIdentity) -> Self {
        self.expected_store_identity = Some(identity);
        self
    }

    /// Returns the configured resource bounds.
    #[must_use]
    pub const fn limits(&self) -> BackupLimits {
        self.limits
    }

    /// Returns the required store identity, when configured.
    #[must_use]
    pub const fn expected_store_identity(&self) -> Option<StoreIdentity> {
        self.expected_store_identity
    }

    /// Returns the configured whole-store validation policy.
    #[must_use]
    pub const fn validation_policy(&self) -> &ValidationPolicy {
        &self.validation_policy
    }

    /// Installs deterministic publication failures for qualification tests.
    #[cfg(feature = "durability-qualification")]
    #[must_use]
    pub fn with_publication_fault_plan(mut self, plan: PublicationFaultPlan) -> Self {
        self.publication_fault_plan = plan;
        self
    }
}

/// One authoritative payload entry recorded by a backup manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    path: String,
    size_bytes: u64,
    sha256: String,
}

impl ManifestFile {
    /// Returns the fixed relative payload path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the exact encoded payload size.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns the lowercase SHA-256 digest.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Strict, versioned description of one complete backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    manifest_format_version: u16,
    software_version: String,
    wal_format_version: u16,
    snapshot_format_version: u16,
    store_state_format_version: u16,
    store_identity_format_version: u16,
    store_identity: String,
    created_unix_seconds: u64,
    state_digest: String,
    record_count: u64,
    files: Vec<ManifestFile>,
}

impl BackupManifest {
    /// Returns the backup manifest format version.
    #[must_use]
    pub const fn manifest_format_version(&self) -> u16 {
        self.manifest_format_version
    }

    /// Returns the software version that created the backup.
    #[must_use]
    pub fn software_version(&self) -> &str {
        &self.software_version
    }

    /// Returns the WAL format version.
    #[must_use]
    pub const fn wal_format_version(&self) -> u16 {
        self.wal_format_version
    }

    /// Returns the snapshot format version.
    #[must_use]
    pub const fn snapshot_format_version(&self) -> u16 {
        self.snapshot_format_version
    }

    /// Returns the store-state marker format version.
    #[must_use]
    pub const fn store_state_format_version(&self) -> u16 {
        self.store_state_format_version
    }

    /// Returns the persistent identity format version.
    #[must_use]
    pub const fn store_identity_format_version(&self) -> u16 {
        self.store_identity_format_version
    }

    /// Returns the logical-store identity recorded by the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidHex`] if the in-memory manifest was
    /// constructed with a malformed identity string.
    pub fn store_identity(&self) -> Result<StoreIdentity, BackupError> {
        self.store_identity.parse()
    }

    /// Returns the creation time as seconds since the Unix epoch.
    #[must_use]
    pub const fn created_unix_seconds(&self) -> u64 {
        self.created_unix_seconds
    }

    /// Returns the canonical logical-state digest recorded by the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidHex`] if the in-memory manifest was
    /// constructed with a malformed digest string.
    pub fn state_digest(&self) -> Result<StateDigest, BackupError> {
        self.state_digest.parse()
    }

    /// Returns the logical record count.
    #[must_use]
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }

    /// Returns authoritative payload entries in lexical path order.
    #[must_use]
    pub fn files(&self) -> &[ManifestFile] {
        &self.files
    }
}

/// Verified facts about a created, checked, or restored backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupSummary {
    store_identity: StoreIdentity,
    state_digest: StateDigest,
    record_count: u64,
    payload_files: usize,
    payload_bytes: u64,
    created_unix_seconds: u64,
    artifact_id: ArtifactId,
}

impl BackupSummary {
    /// Returns the persistent logical-store identity.
    #[must_use]
    pub const fn store_identity(self) -> StoreIdentity {
        self.store_identity
    }

    /// Returns the canonical logical-state digest.
    #[must_use]
    pub const fn state_digest(self) -> StateDigest {
        self.state_digest
    }

    /// Returns the logical record count.
    #[must_use]
    pub const fn record_count(self) -> u64 {
        self.record_count
    }

    /// Returns the number of authoritative payload files.
    #[must_use]
    pub const fn payload_files(self) -> usize {
        self.payload_files
    }

    /// Returns the aggregate authoritative payload size.
    #[must_use]
    pub const fn payload_bytes(self) -> u64 {
        self.payload_bytes
    }

    /// Returns the manifest creation time as seconds since the Unix epoch.
    #[must_use]
    pub const fn created_unix_seconds(self) -> u64 {
        self.created_unix_seconds
    }

    /// Returns the stable correlation derived from the verified manifest.
    #[must_use]
    pub const fn artifact_id(self) -> ArtifactId {
        self.artifact_id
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

/// Creates and atomically publishes a complete backup at an absent destination.
///
/// The source is opened with an exclusive durable-store lease and validated
/// before any authoritative file is copied. The final directory appears only
/// after its manifest, payload checksums, isolated recovery, and whole-store
/// validation all succeed.
///
/// # Errors
///
/// Returns an error when the source cannot be exclusively opened and validated,
/// the destination exists, a resource bound is exceeded, any file operation
/// fails, or the staged backup fails verification. A failed attempt removes its
/// unpublished staging directory and reports a typed cleanup failure if removal
/// or cleanup-parent synchronization cannot be confirmed.
pub fn create_backup(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    options: &BackupOptions,
) -> Result<BackupSummary, BackupError> {
    let destination_input = destination.as_ref();
    let source_input = source.as_ref();
    let source = canonicalize_operator_directory(source_input)?;
    let destination = publication_target(destination_input)?;
    reject_publication_within_input(destination_input, &destination, &source)?;
    let verification_scratch = verification_scratch_parent(&source, options)?;
    reject_existing_destination(destination_input)?;
    let (store, _) = open_durable_store_validated(
        source_input,
        DurabilityLevel::Sync,
        options.validation_policy(),
    )
    .map_err(|source_error| BackupError::Recovery {
        path: source_input.to_path_buf(),
        source: source_error,
    })?;
    create_backup_from_validated_source(
        &store,
        &source,
        &destination,
        &verification_scratch,
        options,
    )
}

/// Creates a backup from an already-open, externally quiesced durable store.
///
/// This entry point exists for the authenticated server administration path,
/// which already owns the store's exclusive directory lease. The caller must
/// prevent mutations for the entire call. The logical state is validated
/// before staging and the staged recovery set is independently verified before
/// publication. The destination must be absent.
///
/// # Errors
///
/// Returns an error when validation fails, paths are unsafe, a configured
/// resource bound is exceeded, staging fails, or publication is uncertain.
pub fn create_backup_from_open_store(
    store: &DurableStore,
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    options: &BackupOptions,
) -> Result<BackupSummary, BackupError> {
    let source_input = source.as_ref();
    let destination_input = destination.as_ref();
    let source = canonicalize_operator_directory(source_input)?;
    let destination = publication_target(destination_input)?;
    reject_publication_within_input(destination_input, &destination, &source)?;
    let verification_scratch = verification_scratch_parent(&source, options)?;
    reject_existing_destination(destination_input)?;
    validate_store(store, options.validation_policy()).map_err(|source_error| {
        BackupError::Recovery {
            path: source_input.to_path_buf(),
            source: DurableError::RecoveryValidation(source_error.to_string()),
        }
    })?;
    create_backup_from_validated_source(
        store,
        &source,
        &destination,
        &verification_scratch,
        options,
    )
}

fn create_backup_from_validated_source(
    store: &DurableStore,
    source: &Path,
    destination: &Path,
    verification_scratch: &Path,
    options: &BackupOptions,
) -> Result<BackupSummary, BackupError> {
    let identity = ensure_store_identity(source)?;
    let (state_digest, record_count) = logical_state_digest(store, options.limits())?;
    let created_unix_seconds = current_unix_seconds()?;
    let parent = destination
        .parent()
        .ok_or_else(|| BackupError::InvalidPublicationPath(destination.to_path_buf()))?;
    let faults = options.publication_faults();
    let mut staging = StagingDirectory::create(parent, ".moirai-backup-", WorkspaceKind::Backup)?;
    let result = (|| {
        let files = copy_authoritative_store(source, staging.path(), options.limits())?;
        let manifest = BackupManifest {
            manifest_format_version: MANIFEST_FORMAT_VERSION,
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            wal_format_version: WAL_FORMAT_VERSION,
            snapshot_format_version: SNAPSHOT_FORMAT_VERSION,
            store_state_format_version: STORE_STATE_FORMAT_VERSION,
            store_identity_format_version: STORE_IDENTITY_FORMAT_VERSION,
            store_identity: identity.as_hex(),
            created_unix_seconds,
            state_digest: state_digest.as_hex(),
            record_count,
            files,
        };
        write_manifest(staging.path(), &manifest, options.limits())?;
        sync_directory(staging.path())?;
        reject_verification_scratch_within(staging.path(), verification_scratch)?;
        let summary = verify_directory_with_scratch(staging.path(), options, verification_scratch)?;
        publish_directory(&mut staging, destination, &faults)?;
        Ok(summary)
    })();
    staging.finish(result, &faults)
}

/// Verifies a backup without modifying its directory.
///
/// Payload sizes and digests are checked before files are copied to an isolated
/// temporary directory. Normal recovery and whole-store validation run only on
/// that disposable copy.
///
/// # Errors
///
/// Returns an error for missing, extra, corrupt, incompatible, non-regular, or
/// over-limit input, when isolated recovery and validation fail, or when the
/// isolated verification workspace cannot be durably removed.
pub fn verify_backup(
    backup: impl AsRef<Path>,
    options: &BackupOptions,
) -> Result<BackupSummary, BackupError> {
    let backup = canonicalize_operator_directory(backup.as_ref())?;
    verify_directory(&backup, options)
}

/// Restores a verified backup to a new, atomically published store directory.
///
/// The backup directory is read-only input. The target must be absent and its
/// parent must already exist. Publication never replaces an existing path.
///
/// # Errors
///
/// Returns an error when verification fails, an expected identity differs,
/// the target exists, a resource bound is exceeded, recovery or validation of
/// the staged store fails, staging cleanup cannot be confirmed, or publication
/// cannot be synchronized.
pub fn restore_backup(
    backup: impl AsRef<Path>,
    target: impl AsRef<Path>,
    options: &RestoreOptions,
) -> Result<BackupSummary, BackupError> {
    let backup = canonicalize_operator_directory(backup.as_ref())?;
    let target_input = target.as_ref();
    let target = publication_target(target_input)?;
    reject_publication_within_input(target_input, &target, &backup)?;
    reject_existing_destination(target_input)?;
    let manifest = load_and_check_manifest(&backup, options.limits())?;
    let identity = manifest.store_identity()?;
    if let Some(expected) = options.expected_store_identity() {
        if expected != identity {
            return Err(BackupError::IdentityMismatch {
                expected,
                found: identity,
            });
        }
    }
    verify_payload_catalog(&backup, &manifest, options.limits())?;

    let parent = target
        .parent()
        .ok_or_else(|| BackupError::InvalidPublicationPath(target.clone()))?;
    let faults = options.publication_faults();
    let mut staging = StagingDirectory::create(parent, ".moirai-restore-", WorkspaceKind::Restore)?;
    let result = (|| {
        copy_manifest_payload(&backup, staging.path(), &manifest, options.limits())?;
        sync_directory(staging.path())?;
        validate_recovered_state(
            staging.path(),
            &manifest,
            options.validation_policy(),
            options.limits(),
        )?;
        remove_store_lock(staging.path())?;
        sync_directory(staging.path())?;
        let summary = summary_from_manifest(&manifest)?;
        publish_directory(&mut staging, &target, &faults)?;
        Ok(summary)
    })();
    staging.finish(result, &faults)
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

fn publication_target(path: &Path) -> Result<PathBuf, BackupError> {
    let Some(name) = path.file_name() else {
        return Err(BackupError::InvalidPublicationPath(path.to_path_buf()));
    };
    if name == "." || name == ".." {
        return Err(BackupError::InvalidPublicationPath(path.to_path_buf()));
    }
    let parent_input = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = match canonicalize_operator_directory(parent_input) {
        Err(BackupError::DirectoryMissing(_)) => {
            return Err(BackupError::InvalidPublicationPath(path.to_path_buf()));
        }
        result => result?,
    };
    Ok(parent.join(name))
}

fn reject_existing_destination(path: &Path) -> Result<(), BackupError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(BackupError::DestinationExists(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("inspect destination", path, source)),
    }
}

fn reject_publication_within_input(
    reported_destination: &Path,
    destination: &Path,
    input: &Path,
) -> Result<(), BackupError> {
    if destination == input {
        return Err(BackupError::SourceEqualsDestination);
    }
    if destination
        .parent()
        .is_some_and(|parent| parent.starts_with(input))
    {
        return Err(BackupError::PublicationWithinInput {
            destination: reported_destination.to_path_buf(),
            input: input.to_path_buf(),
        });
    }
    Ok(())
}

fn ensure_store_identity(root: &Path) -> Result<StoreIdentity, BackupError> {
    let installed = root.join(IDENTITY_FILE_NAME);
    match fs::symlink_metadata(&installed) {
        Ok(_) => return read_store_identity(&installed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_error("inspect store identity", &installed, source)),
    }

    let mut random = [0_u8; IDENTITY_BYTES];
    getrandom::fill(&mut random).map_err(|_| BackupError::RandomUnavailable)?;
    let identity = StoreIdentity(random);
    let encoded = encode_store_identity(identity);
    let temporary = root.join(IDENTITY_TEMP_FILE_NAME);
    remove_abandoned_identity_temporary(&temporary)?;
    let mut guard = TemporaryFile::new(temporary.clone());
    let mut file = create_private_file(&temporary)
        .map_err(|source| io_error("create store identity", &temporary, source))?;
    file.write_all(&encoded)
        .map_err(|source| io_error("write store identity", &temporary, source))?;
    file.sync_all()
        .map_err(|source| io_error("synchronize store identity", &temporary, source))?;
    drop(file);
    rename_no_replace(&temporary, &installed)?;
    guard.disarm();
    let directory =
        File::open(root).map_err(|source| BackupError::IdentityPublicationUncertain {
            path: installed.clone(),
            source,
        })?;
    directory
        .sync_all()
        .map_err(|source| BackupError::IdentityPublicationUncertain {
            path: installed,
            source,
        })?;
    Ok(identity)
}

fn remove_abandoned_identity_temporary(path: &Path) -> Result<(), BackupError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {
            fs::remove_file(path)
                .map_err(|source| io_error("remove abandoned store identity", path, source))
        }
        Ok(_) => Err(BackupError::NonRegularFile(path.to_path_buf())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("inspect abandoned store identity", path, source)),
    }
}

fn encode_store_identity(identity: StoreIdentity) -> [u8; IDENTITY_ENCODED_BYTES] {
    let mut encoded = [0_u8; IDENTITY_ENCODED_BYTES];
    encoded[..4].copy_from_slice(&IDENTITY_MAGIC);
    encoded[4..6].copy_from_slice(&STORE_IDENTITY_FORMAT_VERSION.to_le_bytes());
    encoded[6..6 + IDENTITY_BYTES].copy_from_slice(identity.as_bytes());
    let checksum = Sha256::digest(&encoded[..6 + IDENTITY_BYTES]);
    encoded[6 + IDENTITY_BYTES..].copy_from_slice(&checksum);
    encoded
}

fn read_store_identity(path: &Path) -> Result<StoreIdentity, BackupError> {
    let mut file = open_regular_read(path)?;
    let metadata = file
        .metadata()
        .map_err(|source| io_error("inspect store identity", path, source))?;
    if metadata.len()
        != u64::try_from(IDENTITY_ENCODED_BYTES).map_err(|_| BackupError::SizeOverflow)?
    {
        return Err(BackupError::InvalidStoreIdentity);
    }
    let mut encoded = [0_u8; IDENTITY_ENCODED_BYTES];
    file.read_exact(&mut encoded)
        .map_err(|source| io_error("read store identity", path, source))?;
    if encoded[..4] != IDENTITY_MAGIC {
        return Err(BackupError::InvalidStoreIdentity);
    }
    let version = u16::from_le_bytes([encoded[4], encoded[5]]);
    if version != STORE_IDENTITY_FORMAT_VERSION {
        return Err(BackupError::UnsupportedFormat {
            format: "store identity",
            found: version,
            supported: STORE_IDENTITY_FORMAT_VERSION,
        });
    }
    let checksum_offset = 6 + IDENTITY_BYTES;
    let expected = Sha256::digest(&encoded[..checksum_offset]);
    if encoded[checksum_offset..] != expected[..] {
        return Err(BackupError::InvalidStoreIdentity);
    }
    let mut identity = [0_u8; IDENTITY_BYTES];
    identity.copy_from_slice(&encoded[6..checksum_offset]);
    Ok(StoreIdentity(identity))
}

fn logical_state_digest(
    store: &DurableStore,
    limits: BackupLimits,
) -> Result<(StateDigest, u64), BackupError> {
    let records = store.scan_prefix("").map_err(BackupError::Store)?;
    if records.len() > limits.max_records() {
        return Err(BackupError::LimitExceeded {
            resource: "logical record count",
            limit: u64::try_from(limits.max_records()).map_err(|_| BackupError::SizeOverflow)?,
            actual: u64::try_from(records.len()).map_err(|_| BackupError::SizeOverflow)?,
        });
    }
    let record_count = u64::try_from(records.len()).map_err(|_| BackupError::SizeOverflow)?;
    let mut hasher = Sha256::new();
    hasher.update(STATE_DIGEST_DOMAIN);
    hasher.update(record_count.to_le_bytes());
    for (key, value) in records {
        let value = serde_json::to_vec(&value).map_err(BackupError::StateCodec)?;
        hash_framed(&mut hasher, key.as_bytes())?;
        hash_framed(&mut hasher, &value)?;
    }
    Ok((StateDigest(hasher.finalize().into()), record_count))
}

fn hash_framed(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), BackupError> {
    let length = u64::try_from(bytes.len()).map_err(|_| BackupError::SizeOverflow)?;
    hasher.update(length.to_le_bytes());
    hasher.update(bytes);
    Ok(())
}

fn copy_authoritative_store(
    source: &Path,
    destination: &Path,
    limits: BackupLimits,
) -> Result<Vec<ManifestFile>, BackupError> {
    let mut names = Vec::with_capacity(4);
    names.push(IDENTITY_FILE_NAME);
    for optional in [SNAPSHOT_FILE_NAME, STORE_STATE_FILE_NAME] {
        match fs::symlink_metadata(source.join(optional)) {
            Ok(_) => names.push(optional),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source_error) => {
                return Err(io_error(
                    "inspect authoritative payload",
                    &source.join(optional),
                    source_error,
                ));
            }
        }
    }
    names.push(WAL_FILE_NAME);
    names.sort_unstable();

    let mut total = 0_u64;
    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let entry = copy_one_file(&source.join(name), &destination.join(name), name, limits)?;
        total = total
            .checked_add(entry.size_bytes)
            .ok_or(BackupError::SizeOverflow)?;
        enforce_total_limit(total, limits)?;
        files.push(entry);
    }
    Ok(files)
}

fn copy_one_file(
    source: &Path,
    destination: &Path,
    relative: &str,
    limits: BackupLimits,
) -> Result<ManifestFile, BackupError> {
    let input = open_regular_read(source)?;
    let size = input
        .metadata()
        .map_err(|source_error| io_error("inspect payload", source, source_error))?
        .len();
    enforce_file_limit(size, limits)?;
    let output = create_private_file(destination)
        .map_err(|source_error| io_error("create payload", destination, source_error))?;
    let mut reader = BufReader::with_capacity(COPY_BUFFER_BYTES, input);
    let mut writer = BufWriter::with_capacity(COPY_BUFFER_BYTES, output);
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut copied = 0_u64;
    let mut hasher = Sha256::new();
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source_error| io_error("read payload", source, source_error))?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|source_error| io_error("write payload", destination, source_error))?;
        hasher.update(&buffer[..read]);
        copied = copied
            .checked_add(u64::try_from(read).map_err(|_| BackupError::SizeOverflow)?)
            .ok_or(BackupError::SizeOverflow)?;
        enforce_file_limit(copied, limits)?;
    }
    writer
        .flush()
        .map_err(|source_error| io_error("flush payload", destination, source_error))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|source_error| io_error("synchronize payload", destination, source_error))?;
    if copied != size {
        return Err(BackupError::SizeMismatch {
            path: relative.to_owned(),
            expected: size,
            found: copied,
        });
    }
    Ok(ManifestFile {
        path: relative.to_owned(),
        size_bytes: copied,
        sha256: encode_hex(&hasher.finalize()),
    })
}

fn write_manifest(
    root: &Path,
    manifest: &BackupManifest,
    limits: BackupLimits,
) -> Result<(), BackupError> {
    let mut bytes = serde_json::to_vec_pretty(manifest).map_err(BackupError::ManifestMalformed)?;
    bytes.push(b'\n');
    let size = u64::try_from(bytes.len()).map_err(|_| BackupError::SizeOverflow)?;
    if size > limits.max_manifest_bytes() {
        return Err(BackupError::LimitExceeded {
            resource: "manifest bytes",
            limit: limits.max_manifest_bytes(),
            actual: size,
        });
    }
    let path = root.join(MANIFEST_FILE_NAME);
    let mut file =
        create_private_file(&path).map_err(|source| io_error("create manifest", &path, source))?;
    file.write_all(&bytes)
        .map_err(|source| io_error("write manifest", &path, source))?;
    file.sync_all()
        .map_err(|source| io_error("synchronize manifest", &path, source))
}

fn verify_directory(backup: &Path, options: &BackupOptions) -> Result<BackupSummary, BackupError> {
    let scratch = verification_scratch_parent(backup, options)?;
    verify_directory_with_scratch(backup, options, &scratch)
}

fn verify_directory_with_scratch(
    backup: &Path,
    options: &BackupOptions,
    scratch: &Path,
) -> Result<BackupSummary, BackupError> {
    let manifest = load_and_check_manifest(backup, options.limits())?;
    verify_payload_catalog(backup, &manifest, options.limits())?;
    let faults = options.publication_faults();
    let isolated =
        StagingDirectory::create(scratch, ".moirai-verify-", WorkspaceKind::Verification)?;
    let result = (|| {
        copy_manifest_payload(backup, isolated.path(), &manifest, options.limits())?;
        sync_directory(isolated.path())?;
        validate_recovered_state(
            isolated.path(),
            &manifest,
            options.validation_policy(),
            options.limits(),
        )?;
        summary_from_manifest(&manifest)
    })();
    isolated.finish(result, &faults)
}

fn verification_scratch_parent(
    protected_input: &Path,
    options: &BackupOptions,
) -> Result<PathBuf, BackupError> {
    let policy = if options.verification_scratch_is_system_default {
        DirectoryTrustPolicy::SystemTemporary
    } else {
        DirectoryTrustPolicy::OperatorPrivate
    };
    let scratch = canonicalize_trusted_directory(options.verification_scratch_parent(), policy)?;
    reject_verification_scratch_within(protected_input, &scratch)?;
    Ok(scratch)
}

fn reject_verification_scratch_within(
    protected_input: &Path,
    scratch: &Path,
) -> Result<(), BackupError> {
    if scratch == protected_input || scratch.starts_with(protected_input) {
        return Err(BackupError::VerificationScratchWithinInput {
            scratch: scratch.to_path_buf(),
            input: protected_input.to_path_buf(),
        });
    }
    Ok(())
}

fn load_and_check_manifest(
    root: &Path,
    limits: BackupLimits,
) -> Result<BackupManifest, BackupError> {
    let path = root.join(MANIFEST_FILE_NAME);
    let file = match open_regular_read(&path) {
        Ok(file) => file,
        Err(BackupError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(BackupError::ManifestMissing(path));
        }
        Err(error) => return Err(error),
    };
    let size = file
        .metadata()
        .map_err(|source| io_error("inspect manifest", &path, source))?
        .len();
    if size > limits.max_manifest_bytes() {
        return Err(BackupError::LimitExceeded {
            resource: "manifest bytes",
            limit: limits.max_manifest_bytes(),
            actual: size,
        });
    }
    let capacity = usize::try_from(size).map_err(|_| BackupError::SizeOverflow)?;
    let mut bytes = Vec::with_capacity(capacity);
    let read_limit = limits
        .max_manifest_bytes()
        .checked_add(1)
        .ok_or(BackupError::SizeOverflow)?;
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error("read manifest", &path, source))?;
    let actual_size = u64::try_from(bytes.len()).map_err(|_| BackupError::SizeOverflow)?;
    if actual_size > limits.max_manifest_bytes() {
        return Err(BackupError::LimitExceeded {
            resource: "manifest bytes",
            limit: limits.max_manifest_bytes(),
            actual: actual_size,
        });
    }
    let manifest: BackupManifest =
        serde_json::from_slice(&bytes).map_err(BackupError::ManifestMalformed)?;
    check_manifest_compatibility(&manifest)?;
    check_manifest_files(&manifest, limits)?;
    Ok(manifest)
}

fn check_manifest_compatibility(manifest: &BackupManifest) -> Result<(), BackupError> {
    for (format, found, supported) in [
        (
            "backup manifest",
            manifest.manifest_format_version,
            MANIFEST_FORMAT_VERSION,
        ),
        ("WAL", manifest.wal_format_version, WAL_FORMAT_VERSION),
        (
            "snapshot",
            manifest.snapshot_format_version,
            SNAPSHOT_FORMAT_VERSION,
        ),
        (
            "store state",
            manifest.store_state_format_version,
            STORE_STATE_FORMAT_VERSION,
        ),
        (
            "store identity",
            manifest.store_identity_format_version,
            STORE_IDENTITY_FORMAT_VERSION,
        ),
    ] {
        if found != supported {
            return Err(BackupError::UnsupportedFormat {
                format,
                found,
                supported,
            });
        }
    }
    let _ = manifest.store_identity()?;
    let _ = manifest.state_digest()?;
    Ok(())
}

fn check_manifest_files(
    manifest: &BackupManifest,
    limits: BackupLimits,
) -> Result<(), BackupError> {
    if manifest.files.len() > 4 {
        return Err(BackupError::LimitExceeded {
            resource: "payload file count",
            limit: 4,
            actual: u64::try_from(manifest.files.len()).map_err(|_| BackupError::SizeOverflow)?,
        });
    }
    let allowed = [
        IDENTITY_FILE_NAME,
        SNAPSHOT_FILE_NAME,
        STORE_STATE_FILE_NAME,
        WAL_FILE_NAME,
    ];
    let mut previous: Option<&str> = None;
    let mut total = 0_u64;
    for entry in &manifest.files {
        if !allowed.contains(&entry.path.as_str())
            || previous.is_some_and(|path| path >= entry.path.as_str())
        {
            return Err(BackupError::InvalidPayloadPath(entry.path.clone()));
        }
        let _ = decode_digest(&entry.sha256, "payload digest")?;
        enforce_file_limit(entry.size_bytes, limits)?;
        total = total
            .checked_add(entry.size_bytes)
            .ok_or(BackupError::SizeOverflow)?;
        enforce_total_limit(total, limits)?;
        previous = Some(&entry.path);
    }
    for required in [IDENTITY_FILE_NAME, WAL_FILE_NAME] {
        if !manifest.files.iter().any(|entry| entry.path == required) {
            return Err(BackupError::MissingPayload(required.to_owned()));
        }
    }
    Ok(())
}

fn verify_payload_catalog(
    root: &Path,
    manifest: &BackupManifest,
    limits: BackupLimits,
) -> Result<(), BackupError> {
    for directory_entry in
        fs::read_dir(root).map_err(|source| io_error("read backup directory", root, source))?
    {
        let directory_entry = directory_entry
            .map_err(|source| io_error("read backup directory entry", root, source))?;
        let name = directory_entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(BackupError::UnexpectedEntry("<non-utf8>".to_owned()));
        };
        if name != MANIFEST_FILE_NAME && !manifest.files.iter().any(|entry| entry.path == name) {
            return Err(BackupError::UnexpectedEntry(name.to_owned()));
        }
    }
    for entry in &manifest.files {
        let path = root.join(&entry.path);
        let digest = digest_file(&path, entry.size_bytes, limits)?;
        let expected = decode_digest(&entry.sha256, "payload digest")?;
        if digest != expected {
            return Err(BackupError::DigestMismatch(entry.path.clone()));
        }
    }
    let identity = read_store_identity(&root.join(IDENTITY_FILE_NAME))?;
    let expected_identity = manifest.store_identity()?;
    if identity != expected_identity {
        return Err(BackupError::IdentityMismatch {
            expected: expected_identity,
            found: identity,
        });
    }
    Ok(())
}

fn digest_file(
    path: &Path,
    expected_size: u64,
    limits: BackupLimits,
) -> Result<[u8; 32], BackupError> {
    let file = match open_regular_read(path) {
        Ok(file) => file,
        Err(BackupError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Err(BackupError::MissingPayload(
                path.file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or("<non-utf8>")
                    .to_owned(),
            ));
        }
        Err(error) => return Err(error),
    };
    let found_size = file
        .metadata()
        .map_err(|source| io_error("inspect payload", path, source))?
        .len();
    if found_size != expected_size {
        return Err(BackupError::SizeMismatch {
            path: path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("<non-utf8>")
                .to_owned(),
            expected: expected_size,
            found: found_size,
        });
    }
    enforce_file_limit(found_size, limits)?;
    let mut reader = BufReader::with_capacity(COPY_BUFFER_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut read_total = 0_u64;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| io_error("read payload", path, source))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        read_total = read_total
            .checked_add(u64::try_from(read).map_err(|_| BackupError::SizeOverflow)?)
            .ok_or(BackupError::SizeOverflow)?;
        enforce_file_limit(read_total, limits)?;
    }
    if read_total != expected_size {
        return Err(BackupError::SizeMismatch {
            path: path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("<non-utf8>")
                .to_owned(),
            expected: expected_size,
            found: read_total,
        });
    }
    Ok(hasher.finalize().into())
}

fn copy_manifest_payload(
    source: &Path,
    destination: &Path,
    manifest: &BackupManifest,
    limits: BackupLimits,
) -> Result<(), BackupError> {
    let mut total = 0_u64;
    for entry in &manifest.files {
        let copied = copy_one_file(
            &source.join(&entry.path),
            &destination.join(&entry.path),
            &entry.path,
            limits,
        )?;
        if copied.size_bytes != entry.size_bytes {
            return Err(BackupError::SizeMismatch {
                path: entry.path.clone(),
                expected: entry.size_bytes,
                found: copied.size_bytes,
            });
        }
        if copied.sha256 != entry.sha256 {
            return Err(BackupError::DigestMismatch(entry.path.clone()));
        }
        total = total
            .checked_add(copied.size_bytes)
            .ok_or(BackupError::SizeOverflow)?;
        enforce_total_limit(total, limits)?;
    }
    Ok(())
}

fn validate_recovered_state(
    root: &Path,
    manifest: &BackupManifest,
    policy: &ValidationPolicy,
    limits: BackupLimits,
) -> Result<(), BackupError> {
    let (store, _) =
        open_durable_store_validated(root, DurabilityLevel::Sync, policy).map_err(|source| {
            BackupError::Recovery {
                path: root.to_path_buf(),
                source,
            }
        })?;
    let found_identity = read_store_identity(&root.join(IDENTITY_FILE_NAME))?;
    let expected_identity = manifest.store_identity()?;
    if found_identity != expected_identity {
        return Err(BackupError::IdentityMismatch {
            expected: expected_identity,
            found: found_identity,
        });
    }
    let (found_digest, found_count) = logical_state_digest(&store, limits)?;
    let expected_digest = manifest.state_digest()?;
    if found_digest != expected_digest {
        return Err(BackupError::StateDigestMismatch {
            expected: expected_digest,
            found: found_digest,
        });
    }
    if found_count != manifest.record_count {
        return Err(BackupError::RecordCountMismatch {
            expected: manifest.record_count,
            found: found_count,
        });
    }
    drop(store);
    Ok(())
}

fn summary_from_manifest(manifest: &BackupManifest) -> Result<BackupSummary, BackupError> {
    let payload_bytes = manifest.files.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.size_bytes)
            .ok_or(BackupError::SizeOverflow)
    })?;
    Ok(BackupSummary {
        store_identity: manifest.store_identity()?,
        state_digest: manifest.state_digest()?,
        record_count: manifest.record_count,
        payload_files: manifest.files.len(),
        payload_bytes,
        created_unix_seconds: manifest.created_unix_seconds,
        artifact_id: artifact_id_from_manifest(manifest)?,
    })
}

fn artifact_id_from_manifest(manifest: &BackupManifest) -> Result<ArtifactId, BackupError> {
    let encoded = serde_json::to_vec(manifest).map_err(BackupError::ManifestMalformed)?;
    let mut hasher = Sha256::new();
    hasher.update(ARTIFACT_ID_DOMAIN);
    hasher.update(
        u64::try_from(encoded.len())
            .map_err(|_| BackupError::SizeOverflow)?
            .to_le_bytes(),
    );
    hasher.update(encoded);
    let digest = hasher.finalize();
    let bytes: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| BackupError::SizeOverflow)?;
    Ok(ArtifactId::from_bytes(bytes))
}

fn open_regular_read(path: &Path) -> Result<File, BackupError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(BackupError::NonRegularFile(path.to_path_buf()));
        }
        Ok(_) => {}
        Err(source) => return Err(io_error("inspect regular file", path, source)),
    }
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| io_error("open regular file", path, io::Error::from(error)))?;
    let file = File::from(descriptor);
    let metadata = file
        .metadata()
        .map_err(|source| io_error("inspect regular file", path, source))?;
    if !metadata.is_file() {
        return Err(BackupError::NonRegularFile(path.to_path_buf()));
    }
    Ok(file)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)
}

fn enforce_file_limit(size: u64, limits: BackupLimits) -> Result<(), BackupError> {
    if size > limits.max_file_bytes() {
        Err(BackupError::LimitExceeded {
            resource: "payload file bytes",
            limit: limits.max_file_bytes(),
            actual: size,
        })
    } else {
        Ok(())
    }
}

fn enforce_total_limit(size: u64, limits: BackupLimits) -> Result<(), BackupError> {
    if size > limits.max_total_bytes() {
        Err(BackupError::LimitExceeded {
            resource: "aggregate payload bytes",
            limit: limits.max_total_bytes(),
            actual: size,
        })
    } else {
        Ok(())
    }
}

fn current_unix_seconds() -> Result<u64, BackupError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BackupError::InvalidSystemTime)
        .map(|duration| duration.as_secs())
}

fn publish_directory(
    staging: &mut StagingDirectory,
    destination: &Path,
    faults: &PublicationFaults,
) -> Result<(), BackupError> {
    if let Some(source) = faults.failure(staging.workspace, InternalPublicationOperation::Rename) {
        return Err(io_error("publish path", destination, source));
    }
    faults
        .wait_before_rename(staging.workspace)
        .map_err(|source| io_error("wait before publication rename", destination, source))?;
    rename_no_replace(staging.path(), destination)?;
    let parent = destination
        .parent()
        .ok_or_else(|| BackupError::InvalidPublicationPath(destination.to_path_buf()))?;
    staging.disarm();
    if let Some(source) = faults.failure(
        staging.workspace,
        InternalPublicationOperation::SynchronizePublicationParent,
    ) {
        return Err(BackupError::PublicationUncertain {
            destination: destination.to_path_buf(),
            source,
        });
    }
    let directory = File::open(parent).map_err(|source| BackupError::PublicationUncertain {
        destination: destination.to_path_buf(),
        source,
    })?;
    directory
        .sync_all()
        .map_err(|source| BackupError::PublicationUncertain {
            destination: destination.to_path_buf(),
            source,
        })
}

fn rename_no_replace(source: &Path, destination: &Path) -> Result<(), BackupError> {
    renameat_with(CWD, source, CWD, destination, RenameFlags::NOREPLACE).map_err(|error| {
        let source_error = io::Error::from(error);
        if source_error.kind() == io::ErrorKind::AlreadyExists {
            BackupError::DestinationExists(destination.to_path_buf())
        } else {
            io_error("publish path", destination, source_error)
        }
    })
}

fn sync_directory(path: &Path) -> Result<(), BackupError> {
    let directory = File::open(path)
        .map_err(|source| io_error("open directory for synchronization", path, source))?;
    directory
        .sync_all()
        .map_err(|source| io_error("synchronize directory", path, source))
}

fn remove_store_lock(root: &Path) -> Result<(), BackupError> {
    let path = root.join(STORE_LOCK_FILE_NAME);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(io_error("remove restored lease file", &path, source)),
    }
}

fn unique_path(parent: &Path, prefix: &str) -> Result<PathBuf, BackupError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| BackupError::RandomUnavailable)?;
    Ok(parent.join(format!("{prefix}{}", encode_hex(&random))))
}

struct StagingDirectory {
    path: PathBuf,
    workspace: WorkspaceKind,
    armed: bool,
}

impl StagingDirectory {
    fn create(parent: &Path, prefix: &str, workspace: WorkspaceKind) -> Result<Self, BackupError> {
        for _ in 0..MAX_STAGING_ATTEMPTS {
            let path = unique_path(parent, prefix)?;
            match create_private_directory(&path) {
                Ok(()) => {
                    let staging = Self {
                        path,
                        workspace,
                        armed: true,
                    };
                    #[cfg(unix)]
                    if let Err(source) =
                        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))
                    {
                        let error =
                            io_error("set staging directory permissions", staging.path(), source);
                        return match staging.finish::<()>(Err(error), &PublicationFaults::default())
                        {
                            Err(error) => Err(error),
                            Ok(()) => unreachable!("failed staging creation returned success"),
                        };
                    }
                    if let Err(error) = sync_directory(parent) {
                        return match staging.finish::<()>(Err(error), &PublicationFaults::default())
                        {
                            Err(error) => Err(error),
                            Ok(()) => unreachable!("failed staging creation returned success"),
                        };
                    }
                    return Ok(staging);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(source) => return Err(io_error("create staging directory", &path, source)),
            }
        }
        Err(BackupError::RandomUnavailable)
    }

    fn path(&self) -> &Path {
        self.path.as_path()
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn finish<T>(
        mut self,
        result: Result<T, BackupError>,
        faults: &PublicationFaults,
    ) -> Result<T, BackupError> {
        if !self.armed {
            return result;
        }
        let cleanup = self.cleanup(faults);
        match cleanup {
            Ok(()) => result,
            Err((step, source)) => Err(BackupError::StagingCleanupFailed {
                staging: self.path.clone(),
                step,
                preceding: PrecedingOperationFailure::new(result.err()),
                cleanup: source,
            }),
        }
    }

    fn cleanup(
        &mut self,
        faults: &PublicationFaults,
    ) -> Result<(), (StagingCleanupStep, io::Error)> {
        self.armed = false;
        if let Some(source) =
            faults.failure(self.workspace, InternalPublicationOperation::RemoveStaging)
        {
            return Err((StagingCleanupStep::Remove, source));
        }
        fs::remove_dir_all(&self.path).map_err(|source| (StagingCleanupStep::Remove, source))?;
        let Some(parent) = self.path.parent() else {
            return Err((
                StagingCleanupStep::SynchronizeParent,
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "staging directory has no parent",
                ),
            ));
        };
        if let Some(source) = faults.failure(
            self.workspace,
            InternalPublicationOperation::SynchronizeCleanupParent,
        ) {
            return Err((StagingCleanupStep::SynchronizeParent, source));
        }
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| (StagingCleanupStep::SynchronizeParent, source))
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
            if let Some(parent) = self.path.parent() {
                let _ = File::open(parent).and_then(|directory| directory.sync_all());
            }
        }
    }
}

struct TemporaryFile {
    path: PathBuf,
    armed: bool,
}

impl TemporaryFile {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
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

    #[test]
    fn stage_store_identity_is_created_once_and_checksummed() {
        let root = tempfile::tempdir().expect("store root");
        let first = ensure_store_identity(root.path()).expect("create identity");
        let second = ensure_store_identity(root.path()).expect("reuse identity");
        assert_eq!(first, second);
        let path = root.path().join(IDENTITY_FILE_NAME);
        let mut bytes = fs::read(&path).expect("identity bytes");
        assert_eq!(bytes.len(), IDENTITY_ENCODED_BYTES);
        assert_eq!(&bytes[..4], b"MRID");
        assert!(!root.path().join(IDENTITY_TEMP_FILE_NAME).exists());
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&path, &bytes).expect("corrupt identity");
        assert!(matches!(
            read_store_identity(&path),
            Err(BackupError::InvalidStoreIdentity)
        ));
    }

    #[test]
    fn stage_state_digest_depends_on_ordered_logical_records() {
        let left = tempfile::tempdir().expect("left store");
        let right = tempfile::tempdir().expect("right store");
        let (left_store, _) =
            DurableStore::open(left.path(), moirai_durable_store::DurabilityLevel::Sync)
                .expect("left");
        let (right_store, _) =
            DurableStore::open(right.path(), moirai_durable_store::DurabilityLevel::Sync)
                .expect("right");
        for store in [&left_store, &right_store] {
            store
                .put("a".to_owned(), moirai_core_types::TensorData::default())
                .expect("put a");
        }
        let limits = BackupLimits::default();
        let (left_digest, left_count) = logical_state_digest(&left_store, limits).expect("digest");
        let (right_digest, _) = logical_state_digest(&right_store, limits).expect("digest");
        assert_eq!(left_digest, right_digest);
        assert_eq!(left_count, 1);
        right_store
            .put("b".to_owned(), moirai_core_types::TensorData::default())
            .expect("put b");
        let (changed, _) = logical_state_digest(&right_store, limits).expect("digest");
        assert_ne!(left_digest, changed);
        let tight = BackupLimits::new(
            NonZeroU64::MIN,
            NonZeroU64::MIN,
            NonZeroUsize::MIN,
            NonZeroU64::MIN,
        );
        assert!(matches!(
            logical_state_digest(&right_store, tight),
            Err(BackupError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn stage_staging_is_private_and_removed_unless_published() {
        let parent = tempfile::tempdir().expect("parent");
        let staging =
            StagingDirectory::create(parent.path(), ".course-", WorkspaceKind::Verification)
                .expect("staging");
        let staged = staging.path().to_path_buf();
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&staged)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let result: Result<(), BackupError> = staging.finish(
            Err(BackupError::SizeOverflow),
            &PublicationFaults::default(),
        );
        assert!(matches!(result, Err(BackupError::SizeOverflow)));
        assert!(!staged.exists());

        let mut staging =
            StagingDirectory::create(parent.path(), ".course-", WorkspaceKind::Backup)
                .expect("staging");
        fs::write(staging.path().join("payload"), b"bytes").expect("payload");
        let destination = parent.path().join("published");
        publish_directory(&mut staging, &destination, &PublicationFaults::default())
            .expect("publish");
        drop(staging);
        assert_eq!(
            fs::read(destination.join("payload")).expect("published payload"),
            b"bytes"
        );
    }

    #[test]
    fn stage_publication_never_replaces_or_nests_in_its_input() {
        let parent = tempfile::tempdir().expect("parent");
        let input = parent.path().join("input");
        fs::create_dir(&input).expect("input");
        let existing = parent.path().join("existing");
        fs::create_dir(&existing).expect("existing");
        assert!(matches!(
            reject_existing_destination(&existing),
            Err(BackupError::DestinationExists(_))
        ));
        assert!(matches!(
            reject_publication_within_input(&input, &input, &input),
            Err(BackupError::SourceEqualsDestination)
        ));
        let nested = input.join("copy");
        assert!(matches!(
            reject_publication_within_input(&nested, &nested, &input),
            Err(BackupError::PublicationWithinInput { .. })
        ));
        assert!(matches!(
            publication_target(Path::new("..")),
            Err(BackupError::InvalidPublicationPath(_))
        ));
        let mut staging =
            StagingDirectory::create(parent.path(), ".course-", WorkspaceKind::Restore)
                .expect("staging");
        assert!(matches!(
            publish_directory(&mut staging, &existing, &PublicationFaults::default()),
            Err(BackupError::DestinationExists(_))
        ));
    }

    fn stage_manifest(root: &Path) -> BackupManifest {
        let identity = ensure_store_identity(root).expect("identity");
        fs::write(root.join(WAL_FILE_NAME), b"wal bytes").expect("wal");
        let mut files = Vec::new();
        for name in [IDENTITY_FILE_NAME, WAL_FILE_NAME] {
            let bytes = fs::read(root.join(name)).expect("payload");
            files.push(ManifestFile {
                path: name.to_owned(),
                size_bytes: u64::try_from(bytes.len()).expect("size"),
                sha256: encode_hex(&Sha256::digest(&bytes)),
            });
        }
        BackupManifest {
            manifest_format_version: MANIFEST_FORMAT_VERSION,
            software_version: "course".to_owned(),
            wal_format_version: WAL_FORMAT_VERSION,
            snapshot_format_version: SNAPSHOT_FORMAT_VERSION,
            store_state_format_version: STORE_STATE_FORMAT_VERSION,
            store_identity_format_version: STORE_IDENTITY_FORMAT_VERSION,
            store_identity: identity.as_hex(),
            created_unix_seconds: 1,
            state_digest: "00".repeat(32),
            record_count: 0,
            files,
        }
    }

    #[test]
    fn stage_manifest_catalog_and_payload_digests_are_checked() {
        let root = tempfile::tempdir().expect("backup root");
        let manifest = stage_manifest(root.path());
        fs::write(
            root.path().join(MANIFEST_FILE_NAME),
            serde_json::to_vec(&manifest).expect("encode"),
        )
        .expect("manifest");
        let limits = BackupLimits::default();
        let loaded = load_and_check_manifest(root.path(), limits).expect("load");
        assert_eq!(loaded, manifest);
        verify_payload_catalog(root.path(), &loaded, limits).expect("catalog");
        let summary = summary_from_manifest(&loaded).expect("summary");
        assert_eq!(summary.payload_files(), 2);
        assert_eq!(
            summary.artifact_id(),
            artifact_id_from_manifest(&manifest).expect("artifact")
        );

        fs::write(root.path().join("extra"), b"x").expect("extra");
        assert!(matches!(
            verify_payload_catalog(root.path(), &loaded, limits),
            Err(BackupError::UnexpectedEntry(name)) if name == "extra"
        ));
        fs::remove_file(root.path().join("extra")).expect("remove extra");
        fs::write(root.path().join(WAL_FILE_NAME), b"WAL bytes").expect("tamper");
        assert!(matches!(
            verify_payload_catalog(root.path(), &loaded, limits),
            Err(BackupError::DigestMismatch(path)) if path == WAL_FILE_NAME
        ));
    }

    #[test]
    fn stage_manifest_loads_only_bounded_strict_json() {
        let root = tempfile::tempdir().expect("backup root");
        let manifest = stage_manifest(root.path());
        let encoded = serde_json::to_vec(&manifest).expect("encode");
        fs::write(root.path().join(MANIFEST_FILE_NAME), &encoded).expect("manifest");
        let loaded = load_and_check_manifest(root.path(), BackupLimits::default()).expect("load");
        assert_eq!(loaded, manifest);
        let tight = BackupLimits::new(
            NonZeroU64::MAX,
            NonZeroU64::MAX,
            NonZeroUsize::MAX,
            NonZeroU64::new(16).expect("nonzero"),
        );
        assert!(matches!(
            load_and_check_manifest(root.path(), tight),
            Err(BackupError::LimitExceeded {
                resource: "manifest bytes",
                ..
            })
        ));
        fs::remove_file(root.path().join(MANIFEST_FILE_NAME)).expect("remove");
        assert!(matches!(
            load_and_check_manifest(root.path(), BackupLimits::default()),
            Err(BackupError::ManifestMissing(_))
        ));
    }

    #[test]
    fn stage_manifest_rejects_versions_order_and_unknown_fields() {
        let root = tempfile::tempdir().expect("backup root");
        let manifest = stage_manifest(root.path());
        let mut future = manifest.clone();
        future.wal_format_version = WAL_FORMAT_VERSION + 1;
        assert!(matches!(
            check_manifest_compatibility(&future),
            Err(BackupError::UnsupportedFormat { format: "WAL", .. })
        ));
        let mut reordered = manifest.clone();
        reordered.files.reverse();
        assert!(matches!(
            check_manifest_files(&reordered, BackupLimits::default()),
            Err(BackupError::InvalidPayloadPath(_))
        ));
        let mut value = serde_json::to_value(&manifest).expect("value");
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<BackupManifest>(value).is_err());
    }

    #[test]
    fn stage_verification_recovers_an_isolated_copy_without_touching_input() {
        let parent = tempfile::tempdir().expect("parent");
        let source = parent.path().join("source");
        fs::create_dir(&source).expect("source");
        {
            let (store, _) =
                DurableStore::open(&source, DurabilityLevel::Sync).expect("open source");
            store
                .put(
                    "record".to_owned(),
                    moirai_core_types::TensorData::default(),
                )
                .expect("put");
        }
        let identity = ensure_store_identity(&source).expect("identity");
        let backup = parent.path().join("backup");
        fs::create_dir(&backup).expect("backup");
        #[cfg(unix)]
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o700)).expect("private");
        let limits = BackupLimits::default();
        let files = {
            let mut entries = Vec::new();
            for name in [IDENTITY_FILE_NAME, WAL_FILE_NAME] {
                entries.push(
                    copy_one_file(&source.join(name), &backup.join(name), name, limits)
                        .expect("copy"),
                );
            }
            entries
        };
        let (store, _) = DurableStore::open(&source, DurabilityLevel::Sync).expect("reopen");
        let (digest, count) = logical_state_digest(&store, limits).expect("digest");
        drop(store);
        let manifest = BackupManifest {
            manifest_format_version: MANIFEST_FORMAT_VERSION,
            software_version: "course".to_owned(),
            wal_format_version: WAL_FORMAT_VERSION,
            snapshot_format_version: SNAPSHOT_FORMAT_VERSION,
            store_state_format_version: STORE_STATE_FORMAT_VERSION,
            store_identity_format_version: STORE_IDENTITY_FORMAT_VERSION,
            store_identity: identity.as_hex(),
            created_unix_seconds: 1,
            state_digest: digest.as_hex(),
            record_count: count,
            files,
        };
        fs::write(
            backup.join(MANIFEST_FILE_NAME),
            serde_json::to_vec(&manifest).expect("encode"),
        )
        .expect("manifest");
        let before = fs::read_dir(&backup).expect("list").count();
        let scratch = parent.path().join("scratch");
        fs::create_dir(&scratch).expect("scratch");
        #[cfg(unix)]
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).expect("private");
        let options = BackupOptions::default().with_verification_scratch_parent(&scratch);
        let summary = verify_backup(&backup, &options).expect("verify");
        assert_eq!(summary.record_count(), 1);
        assert_eq!(summary.store_identity(), identity);
        assert_eq!(fs::read_dir(&backup).expect("list").count(), before);
        assert_eq!(fs::read_dir(&scratch).expect("scratch").count(), 0);
        let nested = BackupOptions::default().with_verification_scratch_parent(&backup);
        assert!(matches!(
            verify_backup(&backup, &nested),
            Err(BackupError::VerificationScratchWithinInput { .. })
        ));
    }

    #[test]
    fn stage_created_backup_verifies_and_never_overwrites() {
        let parent = tempfile::tempdir().expect("parent");
        #[cfg(unix)]
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).expect("private");
        let source = parent.path().join("source");
        fs::create_dir(&source).expect("source");
        {
            let (store, _) =
                DurableStore::open(&source, DurabilityLevel::Sync).expect("open source");
            for key in ["a", "b"] {
                store
                    .put(key.to_owned(), moirai_core_types::TensorData::default())
                    .expect("put");
            }
        }
        let scratch = parent.path().join("scratch");
        fs::create_dir(&scratch).expect("scratch");
        let options = BackupOptions::default().with_verification_scratch_parent(&scratch);
        let destination = parent.path().join("backup");
        let created = create_backup(&source, &destination, &options).expect("create");
        assert_eq!(created.record_count(), 2);
        assert_eq!(
            verify_backup(&destination, &options).expect("verify"),
            created
        );
        assert!(matches!(
            create_backup(&source, &destination, &options),
            Err(BackupError::DestinationExists(_))
        ));
        assert!(matches!(
            create_backup(&source, source.join("nested"), &options),
            Err(BackupError::PublicationWithinInput { .. })
        ));
        let leftovers = fs::read_dir(parent.path())
            .expect("list")
            .filter(|entry| {
                entry
                    .as_ref()
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".moirai-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn stage_restore_publishes_a_recovered_store_with_identity_checks() {
        let parent = tempfile::tempdir().expect("parent");
        #[cfg(unix)]
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).expect("private");
        let source = parent.path().join("source");
        fs::create_dir(&source).expect("source");
        {
            let (store, _) =
                DurableStore::open(&source, DurabilityLevel::Sync).expect("open source");
            store
                .put("kept".to_owned(), moirai_core_types::TensorData::default())
                .expect("put");
        }
        let scratch = parent.path().join("scratch");
        fs::create_dir(&scratch).expect("scratch");
        let backup = parent.path().join("backup");
        let summary = create_backup(
            &source,
            &backup,
            &BackupOptions::default().with_verification_scratch_parent(&scratch),
        )
        .expect("create");

        let wrong = StoreIdentity([0x11; IDENTITY_BYTES]);
        assert!(matches!(
            restore_backup(
                &backup,
                parent.path().join("wrong"),
                &RestoreOptions::default().with_expected_store_identity(wrong),
            ),
            Err(BackupError::IdentityMismatch { .. })
        ));
        let target = parent.path().join("restored");
        let restored = restore_backup(
            &backup,
            &target,
            &RestoreOptions::default().with_expected_store_identity(summary.store_identity()),
        )
        .expect("restore");
        assert_eq!(restored, summary);
        assert!(!target.join(STORE_LOCK_FILE_NAME).exists());
        let (store, _) = DurableStore::open(&target, DurabilityLevel::Sync).expect("open");
        assert!(store.get("kept").expect("get").is_some());
        drop(store);
        assert!(matches!(
            restore_backup(&backup, &target, &RestoreOptions::default()),
            Err(BackupError::DestinationExists(_))
        ));
    }
}
