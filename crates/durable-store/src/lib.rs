//! Single-writer transactions with framed write-ahead logging and snapshots.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

use moirai_core_types::TensorData;
use moirai_tensor_store::{
    KeyValueStore, MemoryStore, StoreError, StoreMutation, validate_key as validate_store_key,
    validate_mutation, validate_value,
};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const WAL_MAGIC: [u8; 4] = *b"MRWL";
const SNAPSHOT_MAGIC: [u8; 4] = *b"MRSP";
/// Current write-ahead log format version.
pub const WAL_FORMAT_VERSION: u16 = 1;
/// Current snapshot format version.
pub const SNAPSHOT_FORMAT_VERSION: u16 = 1;
const BATCH_OPERATION: u8 = 1;
const HEADER_BYTES: usize = 4 + 2 + 4 + 8 + 1;
const CRC_BYTES: usize = 4;
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Maximum encoded WAL body produced for one write transaction.
pub const MAX_TRANSACTION_BYTES: usize = 8 * 1024 * 1024;
/// Maximum serialized size of the authoritative record state.
pub const MAX_DATABASE_STATE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum valid WAL bytes following the installed snapshot position.
pub const MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR: u64 = 512 * 1024 * 1024;
const MAX_RECOVERY_BYTES: u64 = 1024 * 1024 * 1024;
const WAL_FILE: &str = "store.wal";
const WAL_RECOVERY_FILE: &str = "store.wal.recovery.tmp";
const SNAPSHOT_FILE: &str = "snapshot.bin";
const SNAPSHOT_TEMPORARY_FILE: &str = "snapshot.tmp";

/// Reason a durable-store directory was rejected at its local trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum StoreDirectoryTrustViolation {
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

mod storage_target {
    /// Storage object affected by a filesystem operation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum StorageTarget {
        /// The write-ahead log.
        Wal,
        /// A synchronized replacement WAL prepared during recovery.
        WalRecoveryTemporary,
        /// The installed snapshot.
        Snapshot,
        /// The temporary snapshot written before installation.
        SnapshotTemporary,
    }
}

use storage_target::StorageTarget;

#[derive(Debug, Clone, Copy, Default)]
struct FileSystem;

#[derive(Debug)]
struct OperationFailure {
    source: io::Error,
    may_have_modified: bool,
}

// Keep this interface identical to the stateful qualification implementation so
// production call sites exercise the same storage boundaries in either build.
#[allow(clippy::trivially_copy_pass_by_ref, clippy::unused_self)]
impl FileSystem {
    const fn standard() -> Self {
        Self
    }

    fn write_all(
        &self,
        file: &mut File,
        _target: StorageTarget,
        bytes: &[u8],
    ) -> Result<(), OperationFailure> {
        file.write_all(bytes).map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn metadata(
        &self,
        path: &Path,
        _target: StorageTarget,
    ) -> Result<fs::Metadata, OperationFailure> {
        path.metadata().map_err(|source| OperationFailure {
            source,
            may_have_modified: false,
        })
    }

    fn try_exists(&self, path: &Path, _target: StorageTarget) -> Result<bool, OperationFailure> {
        path.try_exists().map_err(|source| OperationFailure {
            source,
            may_have_modified: false,
        })
    }

    fn directory_entry_exists(
        &self,
        path: &Path,
        _target: StorageTarget,
    ) -> Result<bool, OperationFailure> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(OperationFailure {
                source,
                may_have_modified: false,
            }),
        }
    }

    fn flush(&self, file: &mut File, _target: StorageTarget) -> Result<(), OperationFailure> {
        file.flush().map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn sync_data(&self, file: &File, _target: StorageTarget) -> Result<(), OperationFailure> {
        file.sync_data().map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn sync_all(&self, file: &File, _target: StorageTarget) -> Result<(), OperationFailure> {
        file.sync_all().map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn set_len(
        &self,
        file: &File,
        _target: StorageTarget,
        length: u64,
    ) -> Result<(), OperationFailure> {
        file.set_len(length).map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn rename(
        &self,
        from: &Path,
        to: &Path,
        _target: StorageTarget,
    ) -> Result<(), OperationFailure> {
        fs::rename(from, to).map_err(|source| OperationFailure {
            source,
            may_have_modified: true,
        })
    }

    fn remove_file(&self, path: &Path, _target: StorageTarget) -> Result<(), OperationFailure> {
        fs::remove_file(path).map_err(|source| OperationFailure {
            source,
            may_have_modified: false,
        })
    }

    fn sync_directory(&self, root: &Path) -> Result<(), OperationFailure> {
        File::open(root)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| OperationFailure {
                source,
                may_have_modified: true,
            })
    }
}

impl From<OperationFailure> for DurableError {
    fn from(failure: OperationFailure) -> Self {
        Self::Io(failure.source)
    }
}

/// Persistence guarantee requested for committed WAL bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityLevel {
    /// Write to the operating-system file cache.
    Memory,
    /// Flush the file handle without requesting stable-media persistence.
    Flush,
    /// Request stable storage with `sync_data`.
    Sync,
}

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

/// Structural reason a present snapshot cannot be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCorruption {
    /// The fixed snapshot header is incomplete.
    TruncatedHeader,
    /// The file does not begin with the snapshot marker.
    InvalidMagic,
    /// The declared payload length does not match the file length.
    InvalidLength {
        /// Payload bytes declared in the header.
        declared_payload_bytes: u32,
        /// Complete bytes present in the file.
        actual_file_bytes: u64,
    },
    /// The encoded checksum does not match the snapshot bytes.
    ChecksumMismatch,
    /// The framed payload is not a valid snapshot value.
    InvalidPayload,
}

/// Result of opening and recovering a durable store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Valid snapshot records loaded before WAL replay.
    pub snapshot_records: usize,
    /// Complete WAL transactions replayed.
    pub replayed_transactions: usize,
    /// Byte position immediately after the last valid WAL frame.
    pub valid_wal_bytes: u64,
    /// Decoder stop reason.
    pub stop: RecoveryStop,
}

/// Metadata returned by a successful commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitInfo {
    /// Monotonic transaction identifier.
    pub transaction_id: u64,
    /// Number of published key mutations.
    pub mutations: usize,
    /// WAL byte position immediately after this commit.
    pub wal_position: u64,
}

/// Metadata for the last valid snapshot observed or published by this handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// WAL byte position from which recovery continues.
    pub wal_position: u64,
    /// Number of authoritative records encoded in the snapshot.
    pub record_count: usize,
    /// Encoded snapshot file size.
    pub file_bytes: u64,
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

#[derive(Debug)]
struct Shared {
    memory: MemoryStore,
    root: PathBuf,
    file_system: FileSystem,
    wal: Mutex<File>,
    writer_active: AtomicBool,
    poisoned: AtomicBool,
    next_transaction_id: AtomicU64,
    wal_position: AtomicU64,
    recovery_floor: AtomicU64,
    resource_limits: ResourceLimits,
    durability: DurabilityLevel,
    _lease: DirectoryLease,
}

#[derive(Debug, Clone, Copy)]
struct ResourceLimits {
    database_state_bytes: u64,
    wal_bytes_after_recovery_floor: u64,
}

impl ResourceLimits {
    const PRODUCTION: Self = Self {
        database_state_bytes: MAX_DATABASE_STATE_BYTES,
        wal_bytes_after_recovery_floor: MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
    };
}

static OPEN_DIRECTORIES: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();

#[derive(Debug)]
struct DirectoryLease {
    root: PathBuf,
    _lock_file: File,
}

impl Drop for DirectoryLease {
    fn drop(&mut self) {
        if let Ok(mut directories) = OPEN_DIRECTORIES
            .get_or_init(|| Mutex::new(BTreeSet::new()))
            .lock()
        {
            directories.remove(&self.root);
        }
    }
}

fn prepare_store_directory(path: &Path) -> Result<(), DurableError> {
    if path
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(DurableError::InvalidDirectoryPath(path.to_path_buf()));
    }
    let target = std::path::absolute(path)?;
    match fs::symlink_metadata(&target) {
        Ok(metadata) => return validate_store_directory(&target, &metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut missing = Vec::new();
    let mut cursor = target.as_path();
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) => {
                validate_directory_path_type(cursor, &metadata)?;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                cursor = cursor.parent().ok_or(error)?;
            }
            Err(error) => return Err(error.into()),
        }
    }

    for directory in missing.iter().rev() {
        create_private_store_directory(directory)?;
    }
    Ok(())
}

fn validate_directory_path_type(path: &Path, metadata: &fs::Metadata) -> Result<(), DurableError> {
    let reason = if metadata.file_type().is_symlink() {
        Some(StoreDirectoryTrustViolation::SymbolicLink)
    } else if metadata.is_dir() {
        None
    } else {
        Some(StoreDirectoryTrustViolation::NotDirectory)
    };
    reason.map_or(Ok(()), |reason| {
        Err(untrusted_store_directory(path, reason))
    })
}

fn validate_store_directory(path: &Path, metadata: &fs::Metadata) -> Result<(), DurableError> {
    validate_directory_path_type(path, metadata)?;
    validate_store_directory_metadata(path, metadata)
}

#[cfg(unix)]
fn validate_store_directory_metadata(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), DurableError> {
    let reason = if metadata.uid() != rustix::process::geteuid().as_raw() {
        Some(StoreDirectoryTrustViolation::OwnerMismatch)
    } else if metadata.permissions().mode() & 0o022 != 0 {
        Some(StoreDirectoryTrustViolation::WritableByOthers)
    } else {
        None
    };
    reason.map_or(Ok(()), |reason| {
        Err(untrusted_store_directory(path, reason))
    })
}

#[cfg(not(unix))]
fn validate_store_directory_metadata(
    _path: &Path,
    _metadata: &fs::Metadata,
) -> Result<(), DurableError> {
    Ok(())
}

#[cfg(unix)]
fn create_private_store_directory(path: &Path) -> Result<(), DurableError> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            let metadata = fs::symlink_metadata(path)?;
            validate_store_directory(path, &metadata)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            validate_store_directory(path, &metadata)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(unix))]
fn create_private_store_directory(path: &Path) -> Result<(), DurableError> {
    match fs::create_dir(path) {
        Ok(()) => {
            let metadata = fs::symlink_metadata(path)?;
            validate_store_directory(path, &metadata)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            validate_store_directory(path, &metadata)
        }
        Err(error) => Err(error.into()),
    }
}

fn untrusted_store_directory(path: &Path, reason: StoreDirectoryTrustViolation) -> DurableError {
    DurableError::UntrustedDirectory {
        path: path.to_path_buf(),
        reason,
    }
}

/// A cloneable store whose writes commit through a framed WAL.
#[derive(Debug, Clone)]
pub struct DurableStore {
    shared: Arc<Shared>,
}

impl DurableStore {
    /// Opens a store, loads a valid snapshot, replays complete WAL batches, and
    /// truncates any torn or corrupt tail written in the supported format.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::UnsupportedWalVersion`] or
    /// [`DurableError::UnsupportedSnapshotVersion`] without rewriting either
    /// input file when its version is not supported. Other failures include
    /// directory, file, snapshot, WAL, codec, and storage errors.
    pub fn open(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system(root, durability, FileSystem::standard())
    }

    #[cfg(test)]
    fn open_with_resource_limits(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        resource_limits: ResourceLimits,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system_inner(root, durability, FileSystem::standard(), resource_limits)
    }

    fn open_with_file_system(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        file_system: FileSystem,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system_inner(root, durability, file_system, ResourceLimits::PRODUCTION)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered lease, cleanup, marker, snapshot, and WAL recovery protocol is kept linear for auditability"
    )]
    fn open_with_file_system_inner(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        file_system: FileSystem,
        resource_limits: ResourceLimits,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        let root = root.as_ref().to_path_buf();
        prepare_store_directory(&root)?;
        let root = root.canonicalize()?;
        let lease = acquire_directory(&root)?;
        cleanup_abandoned_files(
            &root,
            &[SNAPSHOT_TEMPORARY_FILE, WAL_RECOVERY_FILE],
            &file_system,
        )?;
        let wal_path = root.join(WAL_FILE);
        let wal_existed = file_system.try_exists(&wal_path, StorageTarget::Wal)?;
        let wal_length = if wal_existed {
            file_system.metadata(&wal_path, StorageTarget::Wal)?.len()
        } else {
            0
        };
        let snapshot = read_snapshot(
            &root.join(SNAPSHOT_FILE),
            &file_system,
            resource_limits.database_state_bytes,
        )?;
        let memory = MemoryStore::new();
        let (snapshot_records, snapshot_position, snapshot_next_id) =
            if let Some(snapshot) = snapshot {
                apply_loaded_snapshot(&memory, &snapshot)?;
                (
                    snapshot.info.record_count,
                    snapshot.info.wal_position,
                    snapshot.next_transaction_id,
                )
            } else {
                (0, 0, initial_transaction_id())
            };
        let mut wal = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&wal_path)?;
        if !wal_existed {
            file_system.sync_directory(&root)?;
        }
        if snapshot_position > wal_length {
            return Err(DurableError::InvalidSnapshotPosition {
                position: snapshot_position,
                wal_length,
            });
        }
        ensure_wal_extent_within_limit(
            wal_length,
            snapshot_position,
            resource_limits.wal_bytes_after_recovery_floor,
        )?;
        let start = snapshot_position;
        wal.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::new();
        wal.read_to_end(&mut tail)?;
        let decoded = decode_frames(&tail, UnsupportedVersionPolicy::Reject)?;
        for frame in &decoded.frames {
            memory.apply_batch(&frame.mutations)?;
        }
        let recovered_records = memory
            .scan_prefix("")?
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        ensure_database_state_within_limit(
            &recovered_records,
            resource_limits.database_state_bytes,
        )?;
        let valid_wal_bytes = start
            .checked_add(
                u64::try_from(decoded.valid_bytes).map_err(|_| DurableError::SizeOverflow)?,
            )
            .ok_or(DurableError::SizeOverflow)?;
        if valid_wal_bytes < wal_length {
            wal = replace_wal_prefix(&root, &wal_path, wal, valid_wal_bytes, &file_system)?;
        }
        wal.seek(SeekFrom::Start(valid_wal_bytes))?;
        let replay_next_id = decoded
            .frames
            .iter()
            .map(|frame| frame.transaction_id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(DurableError::TransactionIdExhausted)?;
        let next_id = snapshot_next_id.max(replay_next_id);
        let store = Self {
            shared: Arc::new(Shared {
                memory,
                root,
                file_system,
                wal: Mutex::new(wal),
                writer_active: AtomicBool::new(false),
                poisoned: AtomicBool::new(false),
                next_transaction_id: AtomicU64::new(next_id),
                wal_position: AtomicU64::new(valid_wal_bytes),
                recovery_floor: AtomicU64::new(snapshot_position),
                resource_limits,
                durability,
                _lease: lease,
            }),
        };
        Ok((
            store,
            RecoveryReport {
                snapshot_records,
                replayed_transactions: decoded.frames.len(),
                valid_wal_bytes,
                stop: decoded.stop,
            },
        ))
    }

    /// Starts the only active writer and captures a stable point-in-time view.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::TransactionBusy`] when another writer is active
    /// or a storage error when the snapshot cannot be read.
    pub fn begin(&self) -> Result<Transaction, DurableError> {
        if self.shared.poisoned.load(Ordering::Acquire) {
            return Err(DurableError::StorePoisoned);
        }
        if self
            .shared
            .writer_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(DurableError::TransactionBusy);
        }
        let snapshot = match self.shared.memory.scan_prefix("") {
            Ok(records) => records.into_iter().collect(),
            Err(error) => {
                self.shared.writer_active.store(false, Ordering::Release);
                return Err(error.into());
            }
        };
        let transaction_id = self
            .shared
            .next_transaction_id
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| {
                self.shared.writer_active.store(false, Ordering::Release);
                DurableError::TransactionIdExhausted
            })?;
        Ok(Transaction {
            store: self.clone(),
            id: transaction_id,
            snapshot,
            writes: BTreeMap::new(),
            finished: false,
        })
    }

    /// Writes an atomic snapshot at the current WAL position.
    ///
    /// The file is fully written and synchronized before an atomic rename.
    ///
    /// # Errors
    ///
    /// Returns an error when another writer is active or snapshot I/O fails.
    pub fn create_snapshot(&self) -> Result<u64, DurableError> {
        let transaction = self.begin()?;
        let position = self.shared.wal_position.load(Ordering::Acquire);
        let (bytes, info) = self.encode_snapshot_view(&transaction.snapshot, position)?;
        self.publish_snapshot(&bytes, SNAPSHOT_TEMPORARY_FILE, info)?;
        transaction.abort();
        Ok(position)
    }

    /// Returns the current in-memory record count.
    ///
    /// # Errors
    ///
    /// Returns an error when the memory store cannot be accessed.
    pub fn len(&self) -> Result<usize, DurableError> {
        self.ensure_usable()?;
        Ok(self.shared.memory.len()?)
    }

    /// Reports whether the recovered store has no records.
    ///
    /// # Errors
    ///
    /// Returns an error when the memory store cannot be accessed.
    pub fn is_empty(&self) -> Result<bool, DurableError> {
        self.ensure_usable()?;
        Ok(self.shared.memory.is_empty()?)
    }

    /// Returns the current valid WAL position.
    #[must_use]
    pub fn wal_position(&self) -> u64 {
        self.shared.wal_position.load(Ordering::Acquire)
    }

    /// Reports whether a storage operation left this handle unsafe to use.
    ///
    /// A poisoned handle must be dropped and reopened through normal recovery.
    /// The value is suitable for closing an external admission gate immediately
    /// after a failed operation; it does not replace recovery or validation.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.shared.poisoned.load(Ordering::Acquire)
    }

    fn encode_snapshot_view(
        &self,
        records: &BTreeMap<String, TensorData>,
        wal_position: u64,
    ) -> Result<(Vec<u8>, SnapshotInfo), DurableError> {
        ensure_database_state_within_limit(
            records,
            self.shared.resource_limits.database_state_bytes,
        )?;
        let snapshot = SnapshotPayload {
            log_position: wal_position,
            next_transaction_id: self.shared.next_transaction_id.load(Ordering::Acquire),
            records: records
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        };
        let payload = serde_json::to_vec(&snapshot)?;
        let bytes = encode_snapshot(&payload)?;
        let file_bytes = u64::try_from(bytes.len()).map_err(|_| DurableError::SizeOverflow)?;
        if file_bytes > MAX_RECOVERY_BYTES {
            return Err(DurableError::RecoveryInputTooLarge(file_bytes));
        }
        Ok((
            bytes,
            SnapshotInfo {
                wal_position,
                record_count: records.len(),
                file_bytes,
            },
        ))
    }

    fn write_snapshot_temporary(
        &self,
        bytes: &[u8],
        temporary_name: &str,
    ) -> Result<(), DurableError> {
        let temporary = self.shared.root.join(temporary_name);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(temporary)?;
        self.shared
            .file_system
            .write_all(&mut file, StorageTarget::SnapshotTemporary, bytes)?;
        self.shared
            .file_system
            .sync_all(&file, StorageTarget::SnapshotTemporary)?;
        Ok(())
    }

    fn publish_snapshot(
        &self,
        bytes: &[u8],
        temporary_name: &str,
        info: SnapshotInfo,
    ) -> Result<(), DurableError> {
        self.write_snapshot_temporary(bytes, temporary_name)?;
        let temporary = self.shared.root.join(temporary_name);
        let final_path = self.shared.root.join(SNAPSHOT_FILE);
        self.shared
            .file_system
            .rename(&temporary, &final_path, StorageTarget::Snapshot)?;
        self.shared.file_system.sync_directory(&self.shared.root)?;
        self.shared
            .recovery_floor
            .store(info.wal_position, Ordering::Release);
        Ok(())
    }

    fn ensure_usable(&self) -> Result<(), DurableError> {
        if self.shared.poisoned.load(Ordering::Acquire) {
            Err(DurableError::StorePoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for DurableStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.ensure_usable()
            .map_err(|_| StoreError::DurabilityFailure)?;
        self.shared.memory.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        let mut transaction = self
            .begin()
            .map_err(|error| durable_to_store_error(&error))?;
        let previous = transaction
            .put(key, value)
            .map_err(|error| durable_to_store_error(&error))?;
        transaction
            .commit()
            .map_err(|error| durable_to_store_error(&error))?;
        Ok(previous)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        let mut transaction = self
            .begin()
            .map_err(|error| durable_to_store_error(&error))?;
        let previous = transaction
            .delete(key)
            .map_err(|error| durable_to_store_error(&error))?;
        transaction
            .commit()
            .map_err(|error| durable_to_store_error(&error))?;
        Ok(previous)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.ensure_usable()
            .map_err(|_| StoreError::DurabilityFailure)?;
        self.shared.memory.scan_prefix(prefix)
    }

    fn scan_prefix_with_cancellation(
        &self,
        prefix: &str,
        should_cancel: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<(String, TensorData)>>, StoreError> {
        self.ensure_usable()
            .map_err(|_| StoreError::DurabilityFailure)?;
        self.shared
            .memory
            .scan_prefix_with_cancellation(prefix, should_cancel)
    }

    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        let mut transaction = self
            .begin()
            .map_err(|error| durable_to_store_error(&error))?;
        let mut previous = Vec::with_capacity(mutations.len());
        for mutation in mutations {
            previous.push(match mutation {
                StoreMutation::Put { key, value } => transaction
                    .put(key.clone(), value.clone())
                    .map_err(|error| durable_to_store_error(&error))?,
                StoreMutation::Delete { key } => transaction
                    .delete(key)
                    .map_err(|error| durable_to_store_error(&error))?,
            });
        }
        transaction
            .commit()
            .map_err(|error| durable_to_store_error(&error))?;
        Ok(previous)
    }
}

/// A stable-snapshot transaction with read-your-writes behavior.
#[derive(Debug)]
pub struct Transaction {
    store: DurableStore,
    id: u64,
    snapshot: BTreeMap<String, TensorData>,
    writes: BTreeMap<String, Option<TensorData>>,
    finished: bool,
}

impl Transaction {
    /// Returns this transaction's monotonic identifier.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Reads from buffered writes and then the stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty key or a finished transaction.
    pub fn get(&self, key: &str) -> Result<Option<TensorData>, DurableError> {
        self.ensure_active()?;
        validate_key(key)?;
        Ok(self
            .writes
            .get(key)
            .cloned()
            .unwrap_or_else(|| self.snapshot.get(key).cloned()))
    }

    /// Buffers a value and returns the transaction-visible previous value.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty key or a finished transaction.
    pub fn put(
        &mut self,
        key: String,
        value: TensorData,
    ) -> Result<Option<TensorData>, DurableError> {
        self.ensure_active()?;
        validate_key(&key)?;
        validate_value(&value)?;
        let previous = self.get(&key)?;
        self.writes.insert(key, Some(value));
        Ok(previous)
    }

    /// Buffers deletion and returns the transaction-visible previous value.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty key or a finished transaction.
    pub fn delete(&mut self, key: &str) -> Result<Option<TensorData>, DurableError> {
        self.ensure_active()?;
        validate_key(key)?;
        let previous = self.get(key)?;
        self.writes.insert(key.to_owned(), None);
        Ok(previous)
    }

    /// Scans the merged snapshot and buffered writes in lexical key order.
    ///
    /// # Errors
    ///
    /// Returns an error for a finished transaction.
    pub fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, DurableError> {
        self.ensure_active()?;
        let mut merged = self.snapshot.clone();
        for (key, value) in &self.writes {
            if let Some(value) = value {
                merged.insert(key.clone(), value.clone());
            } else {
                merged.remove(key);
            }
        }
        Ok(merged
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    /// Discards buffered writes and releases the writer slot.
    pub fn abort(mut self) {
        self.finish();
    }

    /// Commits buffered writes using the configured durability level.
    ///
    /// # Errors
    ///
    /// Returns an error for WAL encoding, I/O, storage publication, or a
    /// finished transaction.
    pub fn commit(self) -> Result<CommitInfo, DurableError> {
        self.commit_inner()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered commit protocol and its terminal observation remain linear for auditability"
    )]
    fn commit_inner(mut self) -> Result<CommitInfo, DurableError> {
        self.ensure_active()?;
        let visible = self.merged_view();
        ensure_database_state_within_limit(
            &visible,
            self.store.shared.resource_limits.database_state_bytes,
        )?;
        let mutations = self
            .writes
            .iter()
            .map(|(key, value)| match value {
                Some(value) => StoreMutation::Put {
                    key: key.clone(),
                    value: value.clone(),
                },
                None => StoreMutation::Delete { key: key.clone() },
            })
            .collect::<Vec<_>>();
        let frame = encode_frame(self.id, &mutations)?;
        let wal_position = {
            let mut wal = self
                .store
                .shared
                .wal
                .lock()
                .map_err(|_| DurableError::LockPoisoned)?;
            let start = wal.stream_position()?;
            let frame_length =
                u64::try_from(frame.len()).map_err(|_| DurableError::SizeOverflow)?;
            let projected = start
                .checked_add(frame_length)
                .ok_or(DurableError::SizeOverflow)?;
            let recovery_floor = self.store.shared.recovery_floor.load(Ordering::Acquire);
            ensure_wal_extent_within_limit(
                projected,
                recovery_floor,
                self.store
                    .shared
                    .resource_limits
                    .wal_bytes_after_recovery_floor,
            )?;
            if let Err(failure) =
                self.store
                    .shared
                    .file_system
                    .write_all(&mut wal, StorageTarget::Wal, &frame)
            {
                if failure.may_have_modified {
                    self.store.shared.poisoned.store(true, Ordering::Release);
                }
                return Err(failure.into());
            }
            let position = match wal.stream_position() {
                Ok(position) => position,
                Err(error) => {
                    self.store.shared.poisoned.store(true, Ordering::Release);
                    return Err(error.into());
                }
            };
            self.store
                .shared
                .wal_position
                .store(position, Ordering::Release);
            let durability_result = match self.store.shared.durability {
                DurabilityLevel::Memory => Ok(()),
                DurabilityLevel::Flush => self
                    .store
                    .shared
                    .file_system
                    .flush(&mut wal, StorageTarget::Wal),
                DurabilityLevel::Sync => self
                    .store
                    .shared
                    .file_system
                    .sync_data(&wal, StorageTarget::Wal),
            };
            if let Err(failure) = durability_result {
                self.store.shared.poisoned.store(true, Ordering::Release);
                return Err(failure.into());
            }
            position
        };
        if let Err(error) = self.store.shared.memory.apply_batch(&mutations) {
            self.store.shared.poisoned.store(true, Ordering::Release);
            return Err(error.into());
        }
        let info = CommitInfo {
            transaction_id: self.id,
            mutations: mutations.len(),
            wal_position,
        };
        self.finish();
        Ok(info)
    }

    fn merged_view(&self) -> BTreeMap<String, TensorData> {
        let mut visible = self.snapshot.clone();
        for (key, value) in &self.writes {
            if let Some(value) = value {
                visible.insert(key.clone(), value.clone());
            } else {
                visible.remove(key);
            }
        }
        visible
    }

    fn ensure_active(&self) -> Result<(), DurableError> {
        if self.finished {
            Err(DurableError::TransactionFinished)
        } else if self.store.shared.poisoned.load(Ordering::Acquire) {
            Err(DurableError::StorePoisoned)
        } else {
            Ok(())
        }
    }

    fn finish(&mut self) {
        if !self.finished {
            self.finished = true;
            self.store
                .shared
                .writer_active
                .store(false, Ordering::Release);
        }
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        self.finish();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotPayload {
    log_position: u64,
    #[serde(default = "initial_transaction_id")]
    next_transaction_id: u64,
    records: Vec<(String, TensorData)>,
}

const fn initial_transaction_id() -> u64 {
    1
}

#[derive(Debug, Serialize, Deserialize)]
enum WalMutation {
    Put { key: String, value: TensorData },
    Delete { key: String },
}

#[derive(Debug)]
struct WalFrame {
    transaction_id: u64,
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

#[derive(Default)]
struct CountingWriter {
    bytes: u64,
}

impl Write for CountingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let bytes = u64::try_from(buffer.len())
            .map_err(|_| io::Error::other("serialized state size overflow"))?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| io::Error::other("serialized state size overflow"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_database_state_bytes<T: Serialize + ?Sized>(
    records: &T,
) -> Result<u64, DurableError> {
    let mut writer = CountingWriter::default();
    serde_json::to_writer(&mut writer, records)?;
    Ok(writer.bytes)
}

fn ensure_database_state_bytes_within_limit(bytes: u64, maximum: u64) -> Result<(), DurableError> {
    if bytes > maximum {
        return Err(DurableError::DatabaseStateTooLarge { bytes, maximum });
    }
    Ok(())
}

fn ensure_database_state_within_limit(
    records: &BTreeMap<String, TensorData>,
    maximum: u64,
) -> Result<(), DurableError> {
    let ordered_records = records.iter().collect::<Vec<_>>();
    let bytes = serialized_database_state_bytes(&ordered_records)?;
    ensure_database_state_bytes_within_limit(bytes, maximum)
}

fn ensure_database_state_slice_within_limit(
    records: &[(String, TensorData)],
    maximum: u64,
) -> Result<(), DurableError> {
    let bytes = serialized_database_state_bytes(records)?;
    ensure_database_state_bytes_within_limit(bytes, maximum)
}

fn ensure_wal_extent_within_limit(
    wal_position: u64,
    recovery_floor: u64,
    maximum: u64,
) -> Result<(), DurableError> {
    let extent = wal_position
        .checked_sub(recovery_floor)
        .ok_or(DurableError::SizeOverflow)?;
    if extent > maximum {
        return Err(DurableError::WalLimitExceeded);
    }
    Ok(())
}

fn encode_snapshot(payload: &[u8]) -> Result<Vec<u8>, DurableError> {
    let length = u32::try_from(payload.len()).map_err(|_| DurableError::SizeOverflow)?;
    let mut bytes = Vec::with_capacity(4 + 2 + 4 + payload.len() + CRC_BYTES);
    bytes.extend_from_slice(&SNAPSHOT_MAGIC);
    bytes.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(payload);
    let checksum = crc32(&bytes);
    bytes.extend_from_slice(&checksum.to_le_bytes());
    Ok(bytes)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn cleanup_abandoned_files(
    root: &Path,
    names: &[&str],
    file_system: &FileSystem,
) -> Result<(), DurableError> {
    for name in names {
        let path = root.join(name);
        let target = match *name {
            SNAPSHOT_TEMPORARY_FILE => StorageTarget::SnapshotTemporary,
            WAL_RECOVERY_FILE => StorageTarget::WalRecoveryTemporary,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown durable-store temporary file",
                )
                .into());
            }
        };
        if file_system.directory_entry_exists(&path, target)? {
            file_system.remove_file(&path, target)?;
        }
    }
    file_system.sync_directory(root)?;
    Ok(())
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn replace_wal_prefix(
    root: &Path,
    wal_path: &Path,
    mut wal: File,
    valid_wal_bytes: u64,
    file_system: &FileSystem,
) -> Result<File, DurableError> {
    let temporary_path = root.join(WAL_RECOVERY_FILE);
    let mut temporary = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&temporary_path)?;
    file_system.set_len(&temporary, StorageTarget::WalRecoveryTemporary, 0)?;
    wal.seek(SeekFrom::Start(0))?;
    let mut prefix = (&mut wal).take(valid_wal_bytes);
    let mut buffer = [0_u8; 16 * 1024];
    let mut copied = 0_u64;
    loop {
        let read = prefix.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        file_system.write_all(
            &mut temporary,
            StorageTarget::WalRecoveryTemporary,
            &buffer[..read],
        )?;
        copied = copied
            .checked_add(u64::try_from(read).map_err(|_| DurableError::SizeOverflow)?)
            .ok_or(DurableError::SizeOverflow)?;
    }
    if copied != valid_wal_bytes {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "WAL changed while preparing its recovery replacement",
        )
        .into());
    }
    file_system.sync_data(&temporary, StorageTarget::WalRecoveryTemporary)?;
    drop(temporary);
    drop(wal);
    if let Err(failure) = file_system.rename(&temporary_path, wal_path, StorageTarget::Wal) {
        if failure.may_have_modified {
            return Err(DurableError::RecoveryPublicationUncertain {
                source: failure.source,
            });
        }
        return Err(failure.into());
    }
    if let Err(failure) = file_system.sync_directory(root) {
        return Err(DurableError::RecoveryPublicationUncertain {
            source: failure.source,
        });
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(wal_path)
        .map_err(|source| DurableError::RecoveryPublicationUncertain { source })
}

#[derive(Debug)]
struct LoadedSnapshot {
    info: SnapshotInfo,
    next_transaction_id: u64,
    records: Vec<(String, TensorData)>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn read_snapshot(
    path: &Path,
    file_system: &FileSystem,
    maximum_database_state_bytes: u64,
) -> Result<Option<LoadedSnapshot>, DurableError> {
    if !file_system.directory_entry_exists(path, StorageTarget::Snapshot)? {
        return Ok(None);
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::InvalidMagic,
        ));
    }
    let metadata = file_system.metadata(path, StorageTarget::Snapshot)?;
    let file_bytes = metadata.len();
    if file_bytes > MAX_RECOVERY_BYTES {
        return Err(DurableError::RecoveryInputTooLarge(file_bytes));
    }
    let bytes = fs::read(path)?;
    let Some(magic) = bytes.get(..SNAPSHOT_MAGIC.len()) else {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::TruncatedHeader,
        ));
    };
    if magic != SNAPSHOT_MAGIC {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::InvalidMagic,
        ));
    }
    let Some(version_bytes) = bytes.get(4..6) else {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::TruncatedHeader,
        ));
    };
    let found = u16::from_le_bytes([version_bytes[0], version_bytes[1]]);
    if found != SNAPSHOT_FORMAT_VERSION {
        return Err(DurableError::UnsupportedSnapshotVersion {
            found,
            supported: SNAPSHOT_FORMAT_VERSION,
        });
    }
    let Some(header) = bytes.get(..10) else {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::TruncatedHeader,
        ));
    };
    let declared_length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]);
    let length = usize::try_from(declared_length).map_err(|_| DurableError::SizeOverflow)?;
    let expected_length = 10_usize
        .checked_add(length)
        .and_then(|value| value.checked_add(CRC_BYTES))
        .ok_or(DurableError::SizeOverflow)?;
    if bytes.len() != expected_length {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::InvalidLength {
                declared_payload_bytes: declared_length,
                actual_file_bytes: file_bytes,
            },
        ));
    }
    let checksum_offset = bytes.len() - CRC_BYTES;
    let expected = u32::from_le_bytes([
        bytes[checksum_offset],
        bytes[checksum_offset + 1],
        bytes[checksum_offset + 2],
        bytes[checksum_offset + 3],
    ]);
    if crc32(&bytes[..checksum_offset]) != expected {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::ChecksumMismatch,
        ));
    }
    let snapshot: SnapshotPayload = match serde_json::from_slice(&bytes[10..checksum_offset]) {
        Ok(snapshot) => snapshot,
        Err(_) => {
            return Err(DurableError::InvalidSnapshot(
                SnapshotCorruption::InvalidPayload,
            ));
        }
    };
    if snapshot
        .records
        .iter()
        .any(|(key, value)| validate_store_key(key).is_err() || validate_value(value).is_err())
    {
        return Err(DurableError::InvalidSnapshot(
            SnapshotCorruption::InvalidPayload,
        ));
    }
    ensure_database_state_slice_within_limit(&snapshot.records, maximum_database_state_bytes)?;
    Ok(Some(LoadedSnapshot {
        info: SnapshotInfo {
            wal_position: snapshot.log_position,
            record_count: snapshot.records.len(),
            file_bytes,
        },
        next_transaction_id: snapshot.next_transaction_id,
        records: snapshot.records,
    }))
}

fn apply_loaded_snapshot(
    memory: &MemoryStore,
    snapshot: &LoadedSnapshot,
) -> Result<(), DurableError> {
    let mutations = snapshot
        .records
        .iter()
        .map(|(key, value)| StoreMutation::Put {
            key: key.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    memory.apply_batch(&mutations)?;
    Ok(())
}

fn validate_key(key: &str) -> Result<(), DurableError> {
    validate_store_key(key).map_err(DurableError::Store)
}

fn durable_to_store_error(error: &DurableError) -> StoreError {
    match error {
        DurableError::Store(error) => *error,
        _ => StoreError::DurabilityFailure,
    }
}

fn acquire_directory(root: &Path) -> Result<DirectoryLease, DurableError> {
    let mut directories = OPEN_DIRECTORIES
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .map_err(|_| DurableError::LockPoisoned)?;
    if !directories.insert(root.to_path_buf()) {
        return Err(DurableError::DirectoryAlreadyOpen(root.to_path_buf()));
    }
    let lock_path = root.join("store.lock");
    let lock_file = match OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
    {
        Ok(file) => file,
        Err(error) => {
            directories.remove(root);
            return Err(error.into());
        }
    };
    if flock(&lock_file, FlockOperation::NonBlockingLockExclusive).is_err() {
        directories.remove(root);
        return Err(DurableError::DirectoryAlreadyOpen(root.to_path_buf()));
    }
    Ok(DirectoryLease {
        root: root.to_path_buf(),
        _lock_file: lock_file,
    })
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
    /// Only one writer transaction may be active.
    #[error("another writer transaction is active")]
    TransactionBusy,
    /// The transaction has already committed, aborted, or failed.
    #[error("transaction is finished")]
    TransactionFinished,
    /// A failed commit requires reopening the store before more work.
    #[error("durable store requires recovery before reuse")]
    StorePoisoned,
    /// Another live store instance already owns the directory.
    #[error("durable store directory is already open: {0}")]
    DirectoryAlreadyOpen(PathBuf),
    /// The configured directory contains an ambiguous parent traversal.
    #[error("durable store directory contains a parent traversal: {0}")]
    InvalidDirectoryPath(PathBuf),
    /// The configured directory violates the local ownership, permissions, or path-type contract.
    #[error("untrusted durable store directory {path}: {reason}")]
    UntrustedDirectory {
        /// Directory rejected before recovery or storage files were changed.
        path: PathBuf,
        /// Stable reason the directory cannot be trusted.
        reason: StoreDirectoryTrustViolation,
    },
    /// No more transaction identifiers are available.
    #[error("transaction identifier space is exhausted")]
    TransactionIdExhausted,
    /// A size calculation overflowed.
    #[error("encoded size overflow")]
    SizeOverflow,
    /// A WAL frame exceeds the supported write-transaction limit.
    #[error("WAL frame is too large: {0} bytes")]
    FrameTooLarge(usize),
    /// Recovery input exceeded the configured total byte bound.
    #[error("recovery input is too large: {0} bytes")]
    RecoveryInputTooLarge(u64),
    /// Serialized authoritative record state exceeds the configured bound.
    #[error("serialized database state is too large: {bytes} bytes; maximum is {maximum} bytes")]
    DatabaseStateTooLarge {
        /// Observed serialized state size.
        bytes: u64,
        /// Maximum supported serialized state size.
        maximum: u64,
    },
    /// A WAL frame declares a format version this build cannot read.
    #[error("unsupported WAL format version {found}; supported version is {supported}")]
    UnsupportedWalVersion {
        /// Version declared by the WAL frame.
        found: u16,
        /// Version this build can read.
        supported: u16,
    },
    /// A snapshot declares a format version this build cannot read.
    #[error("unsupported snapshot format version {found}; supported version is {supported}")]
    UnsupportedSnapshotVersion {
        /// Version declared by the snapshot.
        found: u16,
        /// Version this build can read.
        supported: u16,
    },
    /// A present snapshot is structurally invalid.
    #[error("invalid snapshot: {0:?}")]
    InvalidSnapshot(SnapshotCorruption),
    /// The WAL extent after the recovery floor reached its configured bound.
    #[error("WAL tail reached its configured size limit; create a snapshot")]
    WalLimitExceeded,
    /// A snapshot refers beyond the available WAL.
    #[error("snapshot WAL position {position} exceeds WAL length {wal_length}")]
    InvalidSnapshotPosition {
        /// Position recorded by the snapshot.
        position: u64,
        /// Current WAL length.
        wal_length: u64,
    },
    /// A recovered WAL replacement was renamed but its publication could not
    /// be fully confirmed. Reopening determines the authoritative contents.
    #[error("recovered WAL publication could not be confirmed; reopen required")]
    RecoveryPublicationUncertain {
        /// I/O failure encountered after publication may have begun.
        #[source]
        source: io::Error,
    },
    /// A synchronization primitive was poisoned.
    #[error("durable store lock is poisoned")]
    LockPoisoned,
    /// File I/O failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Tensor serialization failed.
    #[error(transparent)]
    Codec(#[from] serde_json::Error),
    /// In-memory storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[cfg(test)]
mod resource_limit_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resource_limit_boundaries_are_inclusive() {
        assert!(ensure_database_state_bytes_within_limit(32, 32).is_ok());
        assert!(matches!(
            ensure_database_state_bytes_within_limit(33, 32),
            Err(DurableError::DatabaseStateTooLarge {
                bytes: 33,
                maximum: 32
            })
        ));
        assert!(ensure_wal_extent_within_limit(42, 10, 32).is_ok());
        assert!(matches!(
            ensure_wal_extent_within_limit(43, 10, 32),
            Err(DurableError::WalLimitExceeded)
        ));
    }

    #[test]
    fn database_state_rejection_precedes_wal_append_and_publication() {
        let directory = tempdir().expect("temporary directory");
        let limits = ResourceLimits {
            database_state_bytes: 2,
            wal_bytes_after_recovery_floor: MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
        };
        let (store, _) = DurableStore::open_with_resource_limits(
            directory.path(),
            DurabilityLevel::Memory,
            limits,
        )
        .expect("open limited store");
        let wal_path = directory.path().join(WAL_FILE);
        let initial_wal_bytes = fs::metadata(&wal_path).expect("WAL metadata").len();
        let mut transaction = store.begin().expect("begin transaction");
        transaction
            .put("record".to_owned(), TensorData::new())
            .expect("buffer supported record");

        assert!(matches!(
            transaction.commit(),
            Err(DurableError::DatabaseStateTooLarge { maximum: 2, .. })
        ));
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            initial_wal_bytes
        );
        assert_eq!(store.get("record").expect("read store"), None);
        assert!(!store.is_poisoned());
    }

    #[test]
    fn wal_extent_rejection_precedes_append_and_publication() {
        let directory = tempdir().expect("temporary directory");
        let first_mutation = StoreMutation::Put {
            key: "first".to_owned(),
            value: TensorData::new(),
        };
        let first_frame =
            encode_frame(1, std::slice::from_ref(&first_mutation)).expect("encode boundary frame");
        let maximum = u64::try_from(first_frame.len()).expect("frame length fits u64");
        let limits = ResourceLimits {
            database_state_bytes: MAX_DATABASE_STATE_BYTES,
            wal_bytes_after_recovery_floor: maximum,
        };
        let (store, _) = DurableStore::open_with_resource_limits(
            directory.path(),
            DurabilityLevel::Memory,
            limits,
        )
        .expect("open limited store");
        let mut first = store.begin().expect("begin boundary transaction");
        first
            .put("first".to_owned(), TensorData::new())
            .expect("buffer boundary write");
        first.commit().expect("commit at exact WAL boundary");
        let wal_path = directory.path().join(WAL_FILE);
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            maximum
        );

        let mut rejected = store.begin().expect("begin rejected transaction");
        rejected
            .put("second".to_owned(), TensorData::new())
            .expect("buffer supported record");
        assert!(matches!(
            rejected.commit(),
            Err(DurableError::WalLimitExceeded)
        ));
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            maximum
        );
        assert_eq!(store.get("second").expect("read store"), None);
        assert!(!store.is_poisoned());
    }

    #[test]
    fn snapshot_recovery_rejects_oversized_authoritative_state_without_rewrite() {
        let directory = tempdir().expect("temporary directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Memory)
            .expect("open durable store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("commit record");
        store.create_snapshot().expect("create snapshot");
        drop(store);
        let snapshot_path = directory.path().join(SNAPSHOT_FILE);
        let snapshot_before = fs::read(&snapshot_path).expect("read snapshot");
        let limits = ResourceLimits {
            database_state_bytes: 2,
            wal_bytes_after_recovery_floor: MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
        };

        let error = DurableStore::open_with_resource_limits(
            directory.path(),
            DurabilityLevel::Memory,
            limits,
        )
        .expect_err("oversized snapshot state must be rejected");
        assert!(matches!(
            error,
            DurableError::DatabaseStateTooLarge { maximum: 2, .. }
        ));
        assert_eq!(
            fs::read(&snapshot_path).expect("read snapshot after rejection"),
            snapshot_before
        );
    }

    #[test]
    fn wal_replay_rejects_oversized_authoritative_state_without_rewrite() {
        let directory = tempdir().expect("temporary directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Memory)
            .expect("open durable store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("commit record");
        drop(store);
        let wal_path = directory.path().join(WAL_FILE);
        let wal_before = fs::read(&wal_path).expect("read WAL");
        let limits = ResourceLimits {
            database_state_bytes: 2,
            wal_bytes_after_recovery_floor: MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
        };

        let error = DurableStore::open_with_resource_limits(
            directory.path(),
            DurabilityLevel::Memory,
            limits,
        )
        .expect_err("oversized recovered state must be rejected");
        assert!(matches!(
            error,
            DurableError::DatabaseStateTooLarge { maximum: 2, .. }
        ));
        assert_eq!(
            fs::read(&wal_path).expect("read WAL after rejection"),
            wal_before
        );
    }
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

    #[test]
    fn stage_lease_is_exclusive_until_released() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path().join("database");
        super::prepare_store_directory(&root).expect("create private directory");
        let root = root.canonicalize().expect("canonical root");
        let lease = super::acquire_directory(&root).expect("first lease");
        assert!(matches!(
            super::acquire_directory(&root),
            Err(DurableError::DirectoryAlreadyOpen(path)) if path == root
        ));
        drop(lease);
        super::acquire_directory(&root).expect("lease after release");
    }

    #[cfg(unix)]
    #[test]
    fn stage_created_directories_are_private_and_traversal_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("temporary directory");
        let nested = directory.path().join("a").join("b");
        super::prepare_store_directory(&nested).expect("create nested directories");
        for path in [directory.path().join("a"), nested.clone()] {
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{}", path.display());
        }
        let traversal = nested.join("..").join("c");
        assert!(matches!(
            super::prepare_store_directory(&traversal),
            Err(DurableError::InvalidDirectoryPath(path)) if path == traversal
        ));
        assert!(!directory.path().join("a").join("c").exists());
    }

    #[test]
    fn stage_open_replays_a_written_wal_and_truncates_its_torn_tail() {
        let directory = tempfile::tempdir().expect("temporary directory");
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
        let wal = directory.path().join("store.wal");
        std::fs::write(
            &wal,
            [first.as_slice(), &second[..second.len() - 1]].concat(),
        )
        .expect("write torn WAL");

        let (store, report) =
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Memory)
                .expect("recover");
        assert_eq!(report.replayed_transactions, 1);
        assert_eq!(report.stop, RecoveryStop::Truncated);
        assert_eq!(report.valid_wal_bytes, first.len() as u64);
        assert_eq!(store.len().expect("length"), 1);
        assert_eq!(store.wal_position(), first.len() as u64);
        assert_eq!(std::fs::read(&wal).expect("read WAL"), first);
    }

    #[test]
    fn stage_unsupported_wal_version_is_rejected_without_rewrite() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut frame =
            encode_frame(1, &[StoreMutation::Delete { key: "a".into() }]).expect("frame");
        frame[4..6].copy_from_slice(&2_u16.to_le_bytes());
        let wal = directory.path().join("store.wal");
        std::fs::write(&wal, &frame).expect("write WAL");
        assert!(matches!(
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Memory),
            Err(DurableError::UnsupportedWalVersion { found: 2, .. })
        ));
        assert_eq!(std::fs::read(&wal).expect("read WAL"), frame);
    }

    #[test]
    fn stage_recovery_rejects_a_wal_longer_than_its_limit() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let frame = encode_frame(
            1,
            &[StoreMutation::Put {
                key: "a".into(),
                value: record(1),
            }],
        )
        .expect("frame");
        std::fs::write(directory.path().join("store.wal"), &frame).expect("write WAL");
        let limits = super::ResourceLimits {
            database_state_bytes: super::MAX_DATABASE_STATE_BYTES,
            wal_bytes_after_recovery_floor: frame.len() as u64 - 1,
        };

        let error = super::DurableStore::open_with_file_system_inner(
            directory.path(),
            super::DurabilityLevel::Memory,
            super::FileSystem::standard(),
            limits,
        )
        .expect_err("WAL extent exceeds the limit");
        assert!(matches!(error, super::DurableError::WalLimitExceeded));
    }

    #[test]
    fn stage_recovery_rejects_state_larger_than_its_limit() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let frame = encode_frame(
            1,
            &[StoreMutation::Put {
                key: "a".into(),
                value: record(1),
            }],
        )
        .expect("frame");
        std::fs::write(directory.path().join("store.wal"), &frame).expect("write WAL");
        let limits = super::ResourceLimits {
            database_state_bytes: 8,
            wal_bytes_after_recovery_floor: super::MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
        };

        let error = super::DurableStore::open_with_file_system_inner(
            directory.path(),
            super::DurabilityLevel::Memory,
            super::FileSystem::standard(),
            limits,
        )
        .expect_err("recovered state exceeds the limit");
        assert!(matches!(
            error,
            super::DurableError::DatabaseStateTooLarge { maximum: 8, .. }
        ));
    }

    #[test]
    fn stage_committed_transactions_survive_reopen() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let (store, _) = super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync)
            .expect("open");
        let mut transaction = store.begin().expect("begin");
        assert_eq!(transaction.put("a".into(), record(1)).expect("put"), None);
        assert_eq!(transaction.put("b".into(), record(2)).expect("put"), None);
        let info = transaction.commit().expect("commit");
        assert_eq!(info.mutations, 2);
        assert_eq!(info.wal_position, store.wal_position());
        let mut transaction = store.begin().expect("begin");
        assert_eq!(transaction.delete("a").expect("delete"), Some(record(1)));
        transaction.commit().expect("commit delete");
        drop(store);

        let (store, report) =
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync)
                .expect("reopen");
        assert_eq!(report.replayed_transactions, 2);
        assert_eq!(report.stop, RecoveryStop::Clean);
        assert_eq!(store.len().expect("length"), 1);
        let transaction = store.begin().expect("begin");
        assert_eq!(transaction.get("a").expect("read"), None);
        assert_eq!(transaction.get("b").expect("read"), Some(record(2)));
    }

    #[test]
    fn stage_one_writer_at_a_time_and_abort_discards_writes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let (store, _) =
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Memory)
                .expect("open");
        let mut first = store.begin().expect("begin");
        assert!(matches!(store.begin(), Err(DurableError::TransactionBusy)));
        first.put("a".into(), record(1)).expect("put");
        assert_eq!(first.get("a").expect("read own write"), Some(record(1)));
        assert_eq!(first.scan_prefix("").expect("scan").len(), 1);
        first.abort();

        let second = store.begin().expect("slot released by abort");
        assert_eq!(second.get("a").expect("read"), None);
        assert_eq!(store.len().expect("length"), 0);
        assert_eq!(store.wal_position(), 0);
    }

    #[test]
    fn stage_rejected_commit_appends_nothing() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let limits = super::ResourceLimits {
            database_state_bytes: 8,
            wal_bytes_after_recovery_floor: super::MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR,
        };
        let (store, _) = super::DurableStore::open_with_resource_limits(
            directory.path(),
            super::DurabilityLevel::Memory,
            limits,
        )
        .expect("open");
        let mut transaction = store.begin().expect("begin");
        transaction.put("a".into(), record(1)).expect("put");
        assert!(matches!(
            transaction.commit(),
            Err(DurableError::DatabaseStateTooLarge { maximum: 8, .. })
        ));
        assert_eq!(store.wal_position(), 0);
        assert_eq!(store.len().expect("length"), 0);
        assert!(store.begin().is_ok());
    }

    #[test]
    fn stage_snapshot_bounds_replay_and_rejects_damage() {
        use moirai_tensor_store::KeyValueStore;

        let directory = tempfile::tempdir().expect("temporary directory");
        let (store, _) = super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync)
            .expect("open");
        store.put("a".into(), record(1)).expect("put a");
        let floor = store.create_snapshot().expect("snapshot");
        assert_eq!(floor, store.wal_position());
        store.put("b".into(), record(2)).expect("put b");
        drop(store);

        let (store, report) =
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync)
                .expect("reopen");
        assert_eq!(report.snapshot_records, 1);
        assert_eq!(report.replayed_transactions, 1);
        assert_eq!(store.get("b").expect("read"), Some(record(2)));
        drop(store);

        let snapshot = directory.path().join("snapshot.bin");
        let mut bytes = std::fs::read(&snapshot).expect("read snapshot");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&snapshot, &bytes).expect("damage snapshot");
        assert!(matches!(
            super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync),
            Err(DurableError::InvalidSnapshot(
                super::SnapshotCorruption::ChecksumMismatch
            ))
        ));
        assert_eq!(std::fs::read(&snapshot).expect("reread"), bytes);
    }
}
