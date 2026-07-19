//! Single-writer transactions with framed write-ahead logging and snapshots.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

#[cfg(feature = "durability-qualification")]
use std::fmt;

use moirai_core_types::TensorData;
use moirai_observability::{
    Correlation, Durability as ObservationDurability, EventName, Labels, Layer, Measurement,
    MetricName, Observation, Observer, Operation, Outcome, SpanGuard, SpanName, SpanOutcome,
    SpanSpec, Subject, current_correlation, duration_micros,
};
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
const SNAPSHOT_RECLAIM_FILE: &str = "snapshot.reclaim.tmp";
const STORE_STATE_FILE: &str = "store.state";
const STORE_STATE_TEMPORARY_FILE: &str = "store.state.tmp";
const STORE_STATE_MAGIC: [u8; 4] = *b"MRST";
/// Current durable store-state marker format version.
pub const STORE_STATE_FORMAT_VERSION: u16 = 1;
const SNAPSHOT_REQUIRED_FLAG: u8 = 1;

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

/// A filesystem operation exposed by the deterministic storage test seam.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageOperation {
    /// Write an entire logical buffer.
    Write,
    /// Flush userspace buffering to the operating system.
    Flush,
    /// Synchronize file data.
    SyncData,
    /// Synchronize file data and metadata.
    SyncAll,
    /// Atomically rename a path.
    Rename,
    /// Read file metadata.
    Metadata,
    /// Change a file's length.
    SetLen,
    /// Remove an abandoned temporary file.
    Remove,
    /// Open a file after an atomic publication.
    Open,
    /// Move a file cursor after an atomic publication.
    Seek,
    /// Synchronize the store directory after a namespace change.
    DirectorySync,
}

#[cfg(feature = "durability-qualification")]
impl StorageOperation {
    /// Complete operation catalog in stable declaration order.
    pub const ALL: [Self; 11] = [
        Self::Write,
        Self::Flush,
        Self::SyncData,
        Self::SyncAll,
        Self::Rename,
        Self::Metadata,
        Self::SetLen,
        Self::Remove,
        Self::Open,
        Self::Seek,
        Self::DirectorySync,
    ];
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
        /// The installed store-state marker.
        StoreState,
        /// The temporary store-state marker written before installation.
        StoreStateTemporary,
        /// The directory containing all durable files.
        #[cfg(feature = "durability-qualification")]
        StoreDirectory,
    }
}

#[cfg(not(feature = "durability-qualification"))]
use storage_target::StorageTarget;
#[cfg(feature = "durability-qualification")]
pub use storage_target::StorageTarget;

/// A precise injectable filesystem boundary.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageFaultPoint {
    /// Operation reaching the boundary.
    pub operation: StorageOperation,
    /// Durable object affected by the operation.
    pub target: StorageTarget,
}

#[cfg(feature = "durability-qualification")]
impl StorageFaultPoint {
    /// Creates a boundary from an operation and target.
    #[must_use]
    pub const fn new(operation: StorageOperation, target: StorageTarget) -> Self {
        Self { operation, target }
    }
}

/// Portable failure category used by deterministic storage tests.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFailure {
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
impl StorageFailure {
    fn into_io_error(self) -> io::Error {
        let (kind, message) = match self {
            Self::DiskFull => (
                io::ErrorKind::StorageFull,
                "injected storage capacity exhaustion",
            ),
            Self::PermissionDenied => (
                io::ErrorKind::PermissionDenied,
                "injected storage permission denial",
            ),
            Self::ReadOnlyFilesystem => (
                io::ErrorKind::ReadOnlyFilesystem,
                "injected read-only filesystem",
            ),
            Self::InputOutput => (io::ErrorKind::Other, "injected input/output failure"),
        };
        io::Error::new(kind, message)
    }
}

/// Effect produced when a configured storage boundary is reached.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageFaultEffect {
    /// Fail without attempting the operation.
    Error(StorageFailure),
    /// Complete only the given prefix and allow the write loop to retry.
    ShortWrite {
        /// Maximum number of bytes completed by this write call.
        bytes: usize,
    },
    /// Write the given prefix and then return an error.
    ///
    /// This effect is valid only for [`StorageOperation::Write`]. On another
    /// operation it behaves like [`StorageFaultEffect::Error`].
    PartialWrite {
        /// Maximum number of bytes written before failure.
        bytes: usize,
        /// Failure returned after the prefix write.
        failure: StorageFailure,
    },
}

/// Moment represented by a storage-boundary event.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageEventMoment {
    /// Immediately before the operation or injected effect.
    Before,
    /// Immediately after the operation succeeds.
    AfterSuccess,
    /// Immediately after the operation or injected effect fails.
    AfterFailure,
}

/// Event delivered to an optional storage-boundary observer.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageEvent {
    /// Boundary that was reached.
    pub point: StorageFaultPoint,
    /// One-based invocation count for this exact boundary.
    pub occurrence: usize,
    /// Position relative to the operation outcome.
    pub moment: StorageEventMoment,
}

#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FaultSpecification {
    point: StorageFaultPoint,
    occurrence: usize,
    effect: StorageFaultEffect,
}

#[cfg(feature = "durability-qualification")]
type StorageObserver = Arc<dyn Fn(StorageEvent) + Send + Sync + 'static>;

/// Cloneable deterministic fault script for storage operations.
///
/// Each entry fires once on the selected one-based occurrence. An observer can
/// terminate a helper process at an exact before/after boundary.
#[cfg(feature = "durability-qualification")]
#[derive(Clone, Default)]
pub struct StorageFaultPlan {
    specifications: Vec<FaultSpecification>,
    observer: Option<StorageObserver>,
}

#[cfg(feature = "durability-qualification")]
impl fmt::Debug for StorageFaultPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StorageFaultPlan")
            .field("specifications", &self.specifications)
            .field("has_observer", &self.observer.is_some())
            .finish()
    }
}

#[cfg(feature = "durability-qualification")]
impl StorageFaultPlan {
    /// Creates an empty plan that observes real filesystem behavior.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            specifications: Vec::new(),
            observer: None,
        }
    }

    /// Adds an effect for an exact one-based occurrence of a boundary.
    ///
    /// An occurrence of zero never fires.
    #[must_use]
    pub fn on_occurrence(
        mut self,
        point: StorageFaultPoint,
        occurrence: usize,
        effect: StorageFaultEffect,
    ) -> Self {
        self.specifications.push(FaultSpecification {
            point,
            occurrence,
            effect,
        });
        self
    }

    /// Adds an effect for the first occurrence of a boundary.
    #[must_use]
    pub fn once(self, point: StorageFaultPoint, effect: StorageFaultEffect) -> Self {
        self.on_occurrence(point, 1, effect)
    }

    /// Installs a callback invoked before and after every instrumented operation.
    #[must_use]
    pub fn with_observer(
        mut self,
        observer: impl Fn(StorageEvent) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }
}

#[cfg(feature = "durability-qualification")]
#[derive(Debug)]
struct FaultRuntimeState {
    counts: BTreeMap<StorageFaultPoint, usize>,
}

#[cfg(feature = "durability-qualification")]
#[derive(Clone)]
struct FileSystem {
    plan: StorageFaultPlan,
    state: Arc<Mutex<FaultRuntimeState>>,
}

#[cfg(not(feature = "durability-qualification"))]
#[derive(Debug, Clone, Copy, Default)]
struct FileSystem;

#[cfg(feature = "durability-qualification")]
impl fmt::Debug for FileSystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileSystem")
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct OperationFailure {
    source: io::Error,
    may_have_modified: bool,
}

#[cfg(feature = "durability-qualification")]
impl FileSystem {
    fn standard() -> Self {
        Self::new(StorageFaultPlan::new())
    }

    fn new(plan: StorageFaultPlan) -> Self {
        Self {
            plan,
            state: Arc::new(Mutex::new(FaultRuntimeState {
                counts: BTreeMap::new(),
            })),
        }
    }

    fn begin_operation(
        &self,
        point: StorageFaultPoint,
    ) -> Result<(usize, Option<StorageFaultEffect>), OperationFailure> {
        let occurrence = {
            let mut state = self.state.lock().map_err(|_| OperationFailure {
                source: io::Error::other("storage fault state lock is poisoned"),
                may_have_modified: false,
            })?;
            let count = state.counts.entry(point).or_default();
            *count = count.saturating_add(1);
            *count
        };
        self.observe(point, occurrence, StorageEventMoment::Before);
        let effect = self
            .plan
            .specifications
            .iter()
            .find(|entry| entry.point == point && entry.occurrence == occurrence)
            .map(|entry| entry.effect);
        Ok((occurrence, effect))
    }

    fn observe(&self, point: StorageFaultPoint, occurrence: usize, moment: StorageEventMoment) {
        if let Some(observer) = &self.plan.observer {
            observer(StorageEvent {
                point,
                occurrence,
                moment,
            });
        }
    }

    fn write_all(
        &self,
        file: &mut File,
        target: StorageTarget,
        bytes: &[u8],
    ) -> Result<(), OperationFailure> {
        let point = StorageFaultPoint::new(StorageOperation::Write, target);
        let (occurrence, mut effect) = self.begin_operation(point)?;
        let mut written = 0;
        let result = loop {
            if written == bytes.len() {
                break Ok(());
            }
            let attempt = match effect.take() {
                Some(StorageFaultEffect::Error(failure)) => Err(OperationFailure {
                    source: failure.into_io_error(),
                    may_have_modified: written != 0,
                }),
                Some(StorageFaultEffect::ShortWrite {
                    bytes: prefix_length,
                }) => {
                    let prefix_length = prefix_length.min(bytes.len() - written);
                    if prefix_length == 0 {
                        Ok(0)
                    } else {
                        file.write(&bytes[written..written + prefix_length])
                            .map_err(|source| OperationFailure {
                                source,
                                may_have_modified: true,
                            })
                    }
                }
                Some(StorageFaultEffect::PartialWrite {
                    bytes: prefix_length,
                    failure,
                }) => {
                    let prefix_length = prefix_length.min(bytes.len() - written);
                    if let Err(source) = file.write_all(&bytes[written..written + prefix_length]) {
                        Err(OperationFailure {
                            source,
                            may_have_modified: true,
                        })
                    } else {
                        Err(OperationFailure {
                            source: failure.into_io_error(),
                            may_have_modified: written != 0 || prefix_length != 0,
                        })
                    }
                }
                None => file
                    .write(&bytes[written..])
                    .map_err(|source| OperationFailure {
                        source,
                        may_have_modified: written != 0,
                    }),
            };
            let completed = match attempt {
                Ok(completed) => completed,
                Err(failure) if failure.source.kind() == io::ErrorKind::Interrupted => continue,
                Err(failure) => break Err(failure),
            };
            if completed == 0 {
                break Err(OperationFailure {
                    source: io::Error::new(
                        io::ErrorKind::WriteZero,
                        "storage write made no progress",
                    ),
                    may_have_modified: written != 0,
                });
            }
            written = written.saturating_add(completed);
        };
        self.observe(
            point,
            occurrence,
            if result.is_ok() {
                StorageEventMoment::AfterSuccess
            } else {
                StorageEventMoment::AfterFailure
            },
        );
        result
    }

    fn simple_operation<T>(
        &self,
        point: StorageFaultPoint,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> Result<T, OperationFailure> {
        let (occurrence, effect) = self.begin_operation(point)?;
        let result = match effect {
            Some(effect) => {
                let failure = match effect {
                    StorageFaultEffect::Error(failure)
                    | StorageFaultEffect::PartialWrite { failure, .. } => failure,
                    StorageFaultEffect::ShortWrite { .. } => StorageFailure::InputOutput,
                };
                Err(OperationFailure {
                    source: failure.into_io_error(),
                    may_have_modified: false,
                })
            }
            None => operation().map_err(|source| OperationFailure {
                source,
                may_have_modified: true,
            }),
        };
        self.observe(
            point,
            occurrence,
            if result.is_ok() {
                StorageEventMoment::AfterSuccess
            } else {
                StorageEventMoment::AfterFailure
            },
        );
        result
    }

    fn metadata(
        &self,
        path: &Path,
        target: StorageTarget,
    ) -> Result<fs::Metadata, OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Metadata, target),
            || path.metadata(),
        )
    }

    fn try_exists(&self, path: &Path, target: StorageTarget) -> Result<bool, OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Metadata, target),
            || path.try_exists(),
        )
    }

    fn directory_entry_exists(
        &self,
        path: &Path,
        target: StorageTarget,
    ) -> Result<bool, OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Metadata, target),
            || match fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            },
        )
    }

    fn flush(&self, file: &mut File, target: StorageTarget) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Flush, target),
            || file.flush(),
        )
    }

    fn sync_data(&self, file: &File, target: StorageTarget) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::SyncData, target),
            || file.sync_data(),
        )
    }

    fn sync_all(&self, file: &File, target: StorageTarget) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::SyncAll, target),
            || file.sync_all(),
        )
    }

    fn set_len(
        &self,
        file: &File,
        target: StorageTarget,
        length: u64,
    ) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::SetLen, target),
            || file.set_len(length),
        )
    }

    fn rename(
        &self,
        from: &Path,
        to: &Path,
        target: StorageTarget,
    ) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Rename, target),
            || fs::rename(from, to),
        )
    }

    fn remove_file(&self, path: &Path, target: StorageTarget) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Remove, target),
            || fs::remove_file(path),
        )
    }

    fn open_read_write(
        &self,
        path: &Path,
        target: StorageTarget,
    ) -> Result<File, OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Open, target),
            || OpenOptions::new().read(true).write(true).open(path),
        )
    }

    fn seek(
        &self,
        file: &mut File,
        position: SeekFrom,
        target: StorageTarget,
    ) -> Result<u64, OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(StorageOperation::Seek, target),
            || file.seek(position),
        )
    }

    fn sync_directory(&self, root: &Path) -> Result<(), OperationFailure> {
        self.simple_operation(
            StorageFaultPoint::new(
                StorageOperation::DirectorySync,
                StorageTarget::StoreDirectory,
            ),
            || File::open(root)?.sync_all(),
        )
    }
}

#[cfg(not(feature = "durability-qualification"))]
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

    fn open_read_write(
        &self,
        path: &Path,
        _target: StorageTarget,
    ) -> Result<File, OperationFailure> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|source| OperationFailure {
                source,
                may_have_modified: false,
            })
    }

    fn seek(
        &self,
        file: &mut File,
        position: SeekFrom,
        _target: StorageTarget,
    ) -> Result<u64, OperationFailure> {
        file.seek(position).map_err(|source| OperationFailure {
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

/// A crash boundary used by deterministic commit-failure tests.
#[cfg(feature = "durability-qualification")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFault {
    /// Fail before writing a WAL frame.
    BeforeAppend,
    /// Fail after the complete frame is appended.
    AfterAppend,
    /// Fail after the configured durability operation.
    AfterFlush,
    /// Fail after mutations become visible in memory.
    AfterPublish,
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

/// Structural reason a present store-state marker cannot be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreStateCorruption {
    /// The fixed marker is incomplete or has extra bytes.
    InvalidLength,
    /// The file does not begin with the store-state marker.
    InvalidMagic,
    /// The marker contains unsupported flag bits.
    InvalidFlags,
    /// The encoded checksum does not match the marker bytes.
    ChecksumMismatch,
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

/// Condition that causes an explicit lifecycle run to create a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotTrigger {
    /// Create a snapshot every time lifecycle maintenance is requested.
    Always,
    /// Create a snapshot when the WAL has reached the given total byte size.
    WalBytes(NonZeroU64),
}

/// Snapshot-history policy for lifecycle maintenance.
///
/// The current format has one authoritative snapshot name. Retaining a history
/// without a versioned manifest would create ambiguous recovery candidates, so
/// maintenance deliberately supports exactly one installed snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotRetention {
    /// Retain only the newest installed snapshot.
    LatestOnly,
}

/// Opt-in snapshot and WAL lifecycle behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecyclePolicy {
    /// Condition checked while no writer can mutate the store.
    pub trigger: SnapshotTrigger,
    /// Bounded snapshot-history behavior.
    pub retention: SnapshotRetention,
    /// Reclaim the WAL prefix covered by the new durable snapshot.
    pub reclaim_wal: bool,
}

impl LifecyclePolicy {
    /// Creates a policy that retains the WAL after taking a snapshot.
    #[must_use]
    pub const fn snapshot_only(trigger: SnapshotTrigger) -> Self {
        Self {
            trigger,
            retention: SnapshotRetention::LatestOnly,
            reclaim_wal: false,
        }
    }

    /// Creates a policy that reclaims WAL bytes covered by the new snapshot.
    #[must_use]
    pub const fn reclaiming(trigger: SnapshotTrigger) -> Self {
        Self {
            trigger,
            retention: SnapshotRetention::LatestOnly,
            reclaim_wal: true,
        }
    }
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self::snapshot_only(SnapshotTrigger::Always)
    }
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

/// Current storage lifecycle counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleDiagnostics {
    /// Bytes in the current valid WAL.
    pub wal_bytes: u64,
    /// WAL byte position already represented by the installed snapshot.
    pub recovery_floor: u64,
    /// WAL prefix bytes eligible for reclamation after a replacement snapshot.
    pub reclaimable_wal_bytes: u64,
    /// Last valid snapshot loaded or successfully published by this handle.
    pub last_successful_snapshot: Option<SnapshotInfo>,
}

/// Result of one explicit lifecycle maintenance request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleOutcome {
    /// The configured WAL threshold has not been reached.
    Skipped {
        /// Current valid WAL size.
        wal_bytes: u64,
        /// Configured threshold that was not reached.
        threshold_bytes: NonZeroU64,
    },
    /// A snapshot was published, optionally followed by WAL reclamation.
    SnapshotCreated {
        /// Metadata for the installed snapshot.
        snapshot: SnapshotInfo,
        /// WAL bytes removed by this operation.
        reclaimed_wal_bytes: u64,
    },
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
    snapshot_state: Mutex<SnapshotState>,
    durability: DurabilityLevel,
    observer: Observer,
    _lease: DirectoryLease,
}

#[derive(Debug, Clone, Copy)]
struct SnapshotState {
    info: Option<SnapshotInfo>,
    published_at: Option<SystemTime>,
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
        let observer = Observer::default();
        Self::open_with_observer(root, durability, &observer)
    }

    /// Opens and recovers a store with a best-effort operational observer.
    ///
    /// Observation delivery failures never alter recovery or storage results.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::open`].
    pub fn open_with_observer(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        observer: &Observer,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system(root, durability, FileSystem::standard(), observer)
    }

    #[cfg(test)]
    fn open_with_resource_limits(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        resource_limits: ResourceLimits,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system_inner(
            root,
            durability,
            FileSystem::standard(),
            Observer::default(),
            resource_limits,
        )
    }

    /// Opens a store through a deterministic filesystem fault and observation seam.
    ///
    /// The standard filesystem remains authoritative; the plan only intercepts
    /// the documented boundaries. This entry point is intended for durability
    /// qualification and process-crash harnesses.
    ///
    /// # Errors
    ///
    /// Returns the same recovery errors as [`DurableStore::open`], including an
    /// injected [`DurableError::Io`] at a configured boundary. A failure after
    /// the recovered WAL replacement is renamed is reported as
    /// [`DurableError::RecoveryPublicationUncertain`]; callers must reopen to
    /// learn whether the directory entry became durable.
    #[cfg(feature = "durability-qualification")]
    pub fn open_with_faults(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        fault_plan: StorageFaultPlan,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        Self::open_with_file_system(
            root,
            durability,
            FileSystem::new(fault_plan),
            &Observer::default(),
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered lease, cleanup, marker, snapshot, and WAL recovery protocol is kept linear for auditability"
    )]
    fn open_with_file_system(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        file_system: FileSystem,
        observer: &Observer,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        let started = Instant::now();
        let result = Self::open_with_file_system_inner(
            root,
            durability,
            file_system,
            observer.clone(),
            ResourceLimits::PRODUCTION,
        );
        let outcome = if result.is_ok() {
            Outcome::Success
        } else {
            Outcome::Error
        };
        let (wal_bytes, replayed) = result.as_ref().map_or((0, 0), |(_, report)| {
            (
                report.valid_wal_bytes,
                u64::try_from(report.replayed_transactions).unwrap_or(u64::MAX),
            )
        });
        record_observation(
            observer,
            EventName::StorageRecovery,
            Labels::new(Layer::Storage, Operation::Recovery, outcome)
                .with_durability(observation_durability(durability)),
            Correlation::none(),
            [
                Measurement::new(MetricName::StorageRecoveries, 1),
                Measurement::new(
                    MetricName::StorageRecoveryDuration,
                    duration_micros(started.elapsed()),
                ),
                Measurement::new(MetricName::StorageWalBytes, wal_bytes),
                Measurement::new(MetricName::StorageReplayedTransactions, replayed),
            ],
        );
        if let Ok((store, _)) = &result {
            store.record_current_snapshot_status();
        }
        result
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered lease, cleanup, marker, snapshot, and WAL recovery protocol is kept linear for auditability"
    )]
    fn open_with_file_system_inner(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        file_system: FileSystem,
        observer: Observer,
        resource_limits: ResourceLimits,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        let root = root.as_ref().to_path_buf();
        prepare_store_directory(&root)?;
        let root = root.canonicalize()?;
        let lease = acquire_directory(&root)?;
        cleanup_abandoned_files(
            &root,
            &[
                SNAPSHOT_TEMPORARY_FILE,
                WAL_RECOVERY_FILE,
                STORE_STATE_TEMPORARY_FILE,
            ],
            &file_system,
        )?;
        let snapshot_required = read_store_state(&root.join(STORE_STATE_FILE), &file_system)?;
        let wal_path = root.join(WAL_FILE);
        let wal_existed = file_system.try_exists(&wal_path, StorageTarget::Wal)?;
        let wal_length = if wal_existed {
            file_system.metadata(&wal_path, StorageTarget::Wal)?.len()
        } else {
            0
        };
        let snapshot = reconcile_snapshot_for_open(
            &root,
            wal_length,
            &file_system,
            resource_limits.database_state_bytes,
            resource_limits.wal_bytes_after_recovery_floor,
        )?;
        if snapshot_required && snapshot.is_none() {
            return Err(DurableError::RequiredSnapshotMissing);
        }
        let memory = MemoryStore::new();
        let (
            snapshot_records,
            snapshot_position,
            snapshot_next_id,
            snapshot_info,
            snapshot_published_at,
        ) = if let Some(snapshot) = snapshot {
            apply_loaded_snapshot(&memory, &snapshot)?;
            (
                snapshot.info.record_count,
                snapshot.info.wal_position,
                snapshot.next_transaction_id,
                Some(snapshot.info),
                snapshot.published_at,
            )
        } else {
            (0, 0, initial_transaction_id(), None, None)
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
        let snapshot_state = SnapshotState {
            info: snapshot_info,
            published_at: snapshot_published_at,
        };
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
                snapshot_state: Mutex::new(snapshot_state),
                durability,
                observer,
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

    /// Opens and recovers a store, then runs an application-level invariant
    /// checker before returning the handle.
    ///
    /// The checker can reconstruct derived indexes and verify every engine that
    /// shares this store. A rejected handle is dropped and releases its
    /// directory lock.
    ///
    /// # Errors
    ///
    /// Returns a recovery error or [`DurableError::RecoveryValidation`] when
    /// `validate` rejects the recovered state.
    pub fn open_validated(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        validate: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        let (store, report) = Self::open(root, durability)?;
        validate(&store).map_err(DurableError::RecoveryValidation)?;
        Ok((store, report))
    }

    /// Opens, recovers, and validates a store with a best-effort observer.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::open_validated`].
    pub fn open_validated_with_observer(
        root: impl AsRef<Path>,
        durability: DurabilityLevel,
        observer: &Observer,
        validate: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<(Self, RecoveryReport), DurableError> {
        let (store, report) = Self::open_with_observer(root, durability, observer)?;
        validate(&store).map_err(DurableError::RecoveryValidation)?;
        Ok((store, report))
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
        let mut observation =
            SnapshotObservation::new(self.shared.observer.clone(), self.shared.durability);
        let transaction = self.begin()?;
        let position = self.shared.wal_position.load(Ordering::Acquire);
        let (bytes, info) = self.encode_snapshot_view(&transaction.snapshot, position)?;
        self.publish_snapshot(&bytes, SNAPSHOT_TEMPORARY_FILE, info)?;
        transaction.abort();
        observation.succeed(info);
        Ok(position)
    }

    /// Runs explicit snapshot maintenance under the supplied opt-in policy.
    ///
    /// WAL reclamation first installs a normal snapshot, then persists a
    /// position-zero recovery snapshot before replacing the WAL. Startup can
    /// promote that recovery snapshot if a crash leaves the installed snapshot
    /// referring beyond the replacement WAL.
    ///
    /// # Errors
    ///
    /// Returns an error when another writer is active, snapshot or WAL I/O
    /// fails, an encoded size overflows, or publication becomes uncertain.
    pub fn run_lifecycle(
        &self,
        policy: &LifecyclePolicy,
    ) -> Result<LifecycleOutcome, DurableError> {
        let transaction = self.begin()?;
        let wal_bytes = self.shared.wal_position.load(Ordering::Acquire);
        if let SnapshotTrigger::WalBytes(threshold) = policy.trigger {
            if wal_bytes < threshold.get() {
                transaction.abort();
                return Ok(LifecycleOutcome::Skipped {
                    wal_bytes,
                    threshold_bytes: threshold,
                });
            }
        }

        let mut observation =
            SnapshotObservation::new(self.shared.observer.clone(), self.shared.durability);

        let (ordinary_bytes, ordinary_info) =
            self.encode_snapshot_view(&transaction.snapshot, wal_bytes)?;
        self.publish_snapshot(&ordinary_bytes, SNAPSHOT_TEMPORARY_FILE, ordinary_info)?;
        if !policy.reclaim_wal {
            transaction.abort();
            observation.succeed(ordinary_info);
            return Ok(LifecycleOutcome::SnapshotCreated {
                snapshot: ordinary_info,
                reclaimed_wal_bytes: 0,
            });
        }

        let (reclaim_snapshot_bytes, reclaim_snapshot_info) =
            self.encode_snapshot_view(&transaction.snapshot, 0)?;
        self.write_snapshot_temporary(&reclaim_snapshot_bytes, SNAPSHOT_RECLAIM_FILE)?;
        self.shared.file_system.sync_directory(&self.shared.root)?;
        self.publish_store_state()?;

        let reclaimed_wal_bytes = self.replace_live_wal_suffix(wal_bytes)?;
        let prepared = self.shared.root.join(SNAPSHOT_RECLAIM_FILE);
        let installed = self.shared.root.join(SNAPSHOT_FILE);
        if let Err(failure) =
            self.shared
                .file_system
                .rename(&prepared, &installed, StorageTarget::Snapshot)
        {
            self.shared.poisoned.store(true, Ordering::Release);
            return Err(DurableError::LifecyclePublicationUncertain {
                source: failure.source,
            });
        }
        if let Err(failure) = self.shared.file_system.sync_directory(&self.shared.root) {
            self.shared.poisoned.store(true, Ordering::Release);
            return Err(DurableError::LifecyclePublicationUncertain {
                source: failure.source,
            });
        }
        self.shared.recovery_floor.store(0, Ordering::Release);
        self.record_snapshot_info(reclaim_snapshot_info)?;
        transaction.abort();
        observation.succeed(reclaim_snapshot_info);
        Ok(LifecycleOutcome::SnapshotCreated {
            snapshot: reclaim_snapshot_info,
            reclaimed_wal_bytes,
        })
    }

    /// Returns current WAL, snapshot, and reclamation counters.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::StorePoisoned`] when lifecycle publication is
    /// uncertain, or [`DurableError::LockPoisoned`] if snapshot diagnostics
    /// cannot be read safely.
    pub fn lifecycle_diagnostics(&self) -> Result<LifecycleDiagnostics, DurableError> {
        self.ensure_usable()?;
        let wal_bytes = self.shared.wal_position.load(Ordering::Acquire);
        let recovery_floor = self.shared.recovery_floor.load(Ordering::Acquire);
        let snapshot_state = *self
            .shared
            .snapshot_state
            .lock()
            .map_err(|_| DurableError::LockPoisoned)?;
        Ok(LifecycleDiagnostics {
            wal_bytes,
            recovery_floor,
            reclaimable_wal_bytes: recovery_floor.min(wal_bytes),
            last_successful_snapshot: snapshot_state.info,
        })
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
        self.record_snapshot_info(info)
    }

    fn publish_store_state(&self) -> Result<(), DurableError> {
        let temporary = self.shared.root.join(STORE_STATE_TEMPORARY_FILE);
        let installed = self.shared.root.join(STORE_STATE_FILE);
        let bytes = encode_store_state();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)?;
        self.shared
            .file_system
            .write_all(&mut file, StorageTarget::StoreStateTemporary, &bytes)?;
        self.shared
            .file_system
            .sync_all(&file, StorageTarget::StoreStateTemporary)?;
        drop(file);
        self.shared
            .file_system
            .rename(&temporary, &installed, StorageTarget::StoreState)?;
        self.shared.file_system.sync_directory(&self.shared.root)?;
        Ok(())
    }

    fn record_snapshot_info(&self, info: SnapshotInfo) -> Result<(), DurableError> {
        let state = SnapshotState {
            info: Some(info),
            published_at: Some(SystemTime::now()),
        };
        *self
            .shared
            .snapshot_state
            .lock()
            .map_err(|_| DurableError::LockPoisoned)? = state;
        self.record_snapshot_status(state);
        Ok(())
    }

    fn record_snapshot_status(&self, state: SnapshotState) {
        let present = u64::from(state.info.is_some());
        let age = state.published_at.map_or(0, |published_at| {
            published_at.elapsed().unwrap_or(Duration::ZERO).as_secs()
        });
        record_observation(
            &self.shared.observer,
            EventName::StorageSnapshotStatus,
            Labels::new(Layer::Storage, Operation::ObserveActivity, Outcome::Success)
                .with_subject(Subject::Storage),
            current_correlation(),
            [
                Measurement::new(MetricName::StorageSnapshotPresent, present),
                Measurement::new(MetricName::StorageSnapshotAge, age),
            ],
        );
    }

    fn record_current_snapshot_status(&self) {
        let state = self.shared.snapshot_state.lock().map(|state| *state).ok();
        if let Some(state) = state {
            self.record_snapshot_status(state);
        }
    }

    fn replace_live_wal_suffix(&self, start: u64) -> Result<u64, DurableError> {
        let mut wal = self
            .shared
            .wal
            .lock()
            .map_err(|_| DurableError::LockPoisoned)?;
        let end = wal.metadata()?.len();
        let suffix_bytes = end
            .checked_sub(start)
            .ok_or(DurableError::LifecycleWalPosition {
                position: start,
                wal_length: end,
            })?;
        let temporary_path = self.shared.root.join(WAL_RECOVERY_FILE);
        let mut temporary = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&temporary_path)?;
        let preparation = (|| -> Result<(), DurableError> {
            self.shared
                .file_system
                .set_len(&temporary, StorageTarget::WalRecoveryTemporary, 0)?;
            wal.seek(SeekFrom::Start(start))?;
            copy_exact_range(
                &mut wal,
                &mut temporary,
                suffix_bytes,
                &self.shared.file_system,
            )?;
            self.shared
                .file_system
                .sync_data(&temporary, StorageTarget::WalRecoveryTemporary)?;
            Ok(())
        })();
        if let Err(error) = preparation {
            if wal.seek(SeekFrom::End(0)).is_err() {
                self.shared.poisoned.store(true, Ordering::Release);
            }
            return Err(error);
        }
        drop(temporary);

        let wal_path = self.shared.root.join(WAL_FILE);
        if let Err(failure) =
            self.shared
                .file_system
                .rename(&temporary_path, &wal_path, StorageTarget::Wal)
        {
            if failure.may_have_modified {
                self.shared.poisoned.store(true, Ordering::Release);
                return Err(DurableError::LifecyclePublicationUncertain {
                    source: failure.source,
                });
            }
            return Err(failure.into());
        }
        if let Err(failure) = self.shared.file_system.sync_directory(&self.shared.root) {
            self.shared.poisoned.store(true, Ordering::Release);
            return Err(DurableError::LifecyclePublicationUncertain {
                source: failure.source,
            });
        }
        let mut replacement = match self
            .shared
            .file_system
            .open_read_write(&wal_path, StorageTarget::Wal)
        {
            Ok(replacement) => replacement,
            Err(failure) => {
                self.shared.poisoned.store(true, Ordering::Release);
                return Err(DurableError::LifecyclePublicationUncertain {
                    source: failure.source,
                });
            }
        };
        if let Err(failure) =
            self.shared
                .file_system
                .seek(&mut replacement, SeekFrom::End(0), StorageTarget::Wal)
        {
            self.shared.poisoned.store(true, Ordering::Release);
            return Err(DurableError::LifecyclePublicationUncertain {
                source: failure.source,
            });
        }
        *wal = replacement;
        self.shared
            .wal_position
            .store(suffix_bytes, Ordering::Release);
        Ok(start)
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
        #[cfg(feature = "durability-qualification")]
        {
            self.commit_inner(None, |_| Ok(()))
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            self.commit_inner(|_| Ok(()))
        }
    }

    /// Validates the complete transaction-visible state before committing.
    ///
    /// # Errors
    ///
    /// Returns [`DurableError::Validation`] when `validate` rejects the state,
    /// or an error from WAL or storage publication.
    pub fn commit_validated(
        self,
        validate: impl FnOnce(&BTreeMap<String, TensorData>) -> Result<(), String>,
    ) -> Result<CommitInfo, DurableError> {
        #[cfg(feature = "durability-qualification")]
        {
            self.commit_inner(None, validate)
        }
        #[cfg(not(feature = "durability-qualification"))]
        {
            self.commit_inner(validate)
        }
    }

    /// Commits with one deterministic simulated crash boundary.
    ///
    /// # Errors
    ///
    /// Always returns [`DurableError::InjectedCrash`] when the selected boundary
    /// is reached; earlier failures retain their specific error.
    #[cfg(feature = "durability-qualification")]
    pub fn commit_with_fault(self, fault: CommitFault) -> Result<CommitInfo, DurableError> {
        self.commit_inner(Some(fault), |_| Ok(()))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the ordered commit protocol and its terminal observation remain linear for auditability"
    )]
    fn commit_inner(
        mut self,
        #[cfg(feature = "durability-qualification")] fault: Option<CommitFault>,
        validate: impl FnOnce(&BTreeMap<String, TensorData>) -> Result<(), String>,
    ) -> Result<CommitInfo, DurableError> {
        let mut observation = CommitObservation::new(
            self.store.shared.observer.clone(),
            self.store.shared.durability,
            self.id,
        );
        self.ensure_active()?;
        let visible = self.merged_view();
        validate(&visible).map_err(DurableError::Validation)?;
        ensure_database_state_within_limit(
            &visible,
            self.store.shared.resource_limits.database_state_bytes,
        )?;
        #[cfg(feature = "durability-qualification")]
        self.inject_commit_fault(fault, CommitFault::BeforeAppend)?;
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
            #[cfg(feature = "durability-qualification")]
            self.inject_commit_fault(fault, CommitFault::AfterAppend)?;
            let mut synchronization = (self.store.shared.durability != DurabilityLevel::Memory)
                .then(|| {
                    SynchronizationObservation::new(
                        self.store.shared.observer.clone(),
                        self.store.shared.durability,
                        self.id,
                    )
                });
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
            if let Some(observation) = &mut synchronization {
                observation.succeed();
            }
            #[cfg(feature = "durability-qualification")]
            self.inject_commit_fault(fault, CommitFault::AfterFlush)?;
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
        #[cfg(feature = "durability-qualification")]
        if let Err(error) = self.inject_commit_fault(fault, CommitFault::AfterPublish) {
            self.finish();
            return Err(error);
        }
        self.finish();
        observation.succeed();
        Ok(info)
    }

    #[cfg(feature = "durability-qualification")]
    fn inject_commit_fault(
        &self,
        configured: Option<CommitFault>,
        boundary: CommitFault,
    ) -> Result<(), DurableError> {
        if configured != Some(boundary) {
            return Ok(());
        }
        if boundary != CommitFault::BeforeAppend {
            self.store.shared.poisoned.store(true, Ordering::Release);
        }
        Err(DurableError::InjectedCrash(boundary))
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

#[derive(Debug)]
struct SnapshotObservation {
    observer: Observer,
    durability: DurabilityLevel,
    span: SpanGuard,
    started: Instant,
    outcome: Outcome,
    info: Option<SnapshotInfo>,
}

impl SnapshotObservation {
    fn new(observer: Observer, durability: DurabilityLevel) -> Self {
        let correlation = current_correlation();
        let span = observer.start_span(
            SpanSpec::new(
                SpanName::StorageSnapshot,
                Layer::Storage,
                Operation::Snapshot,
            )
            .with_durability(observation_durability(durability))
            .with_subject(Subject::Storage),
            correlation,
        );
        Self {
            observer,
            durability,
            span,
            started: Instant::now(),
            outcome: Outcome::Error,
            info: None,
        }
    }

    fn succeed(&mut self, info: SnapshotInfo) {
        self.outcome = Outcome::Success;
        self.info = Some(info);
        self.span.finish(SpanOutcome::Success);
    }
}

impl Drop for SnapshotObservation {
    fn drop(&mut self) {
        let (records, bytes) = self.info.map_or((0, 0), |info| {
            (
                u64::try_from(info.record_count).unwrap_or(u64::MAX),
                info.file_bytes,
            )
        });
        record_observation(
            &self.observer,
            EventName::StorageSnapshot,
            Labels::new(Layer::Storage, Operation::Snapshot, self.outcome)
                .with_durability(observation_durability(self.durability))
                .with_subject(Subject::Storage),
            current_correlation(),
            [
                Measurement::new(MetricName::StorageSnapshots, 1),
                Measurement::new(
                    MetricName::StorageSnapshotDuration,
                    duration_micros(self.started.elapsed()),
                ),
                Measurement::new(MetricName::StorageSnapshotRecords, records),
                Measurement::new(MetricName::StorageSnapshotBytes, bytes),
            ],
        );
    }
}

#[derive(Debug)]
struct SynchronizationObservation {
    observer: Observer,
    durability: DurabilityLevel,
    correlation: Correlation,
    started: Instant,
    outcome: Outcome,
}

impl SynchronizationObservation {
    fn new(observer: Observer, durability: DurabilityLevel, transaction_id: u64) -> Self {
        let transaction = observer.transaction_correlation(transaction_id);
        Self {
            observer,
            durability,
            correlation: current_correlation().with_transaction(transaction),
            started: Instant::now(),
            outcome: Outcome::Error,
        }
    }

    const fn succeed(&mut self) {
        self.outcome = Outcome::Success;
    }
}

impl Drop for SynchronizationObservation {
    fn drop(&mut self) {
        record_observation(
            &self.observer,
            EventName::StorageSynchronization,
            Labels::new(Layer::Storage, Operation::Synchronize, self.outcome)
                .with_durability(observation_durability(self.durability))
                .with_subject(Subject::Storage),
            self.correlation,
            [
                Measurement::new(MetricName::StorageSynchronizations, 1),
                Measurement::new(
                    MetricName::StorageSynchronizationDuration,
                    duration_micros(self.started.elapsed()),
                ),
            ],
        );
    }
}

#[derive(Debug)]
struct CommitObservation {
    observer: Observer,
    durability: DurabilityLevel,
    correlation: Correlation,
    span: SpanGuard,
    started: Instant,
    outcome: Outcome,
}

impl CommitObservation {
    fn new(observer: Observer, durability: DurabilityLevel, transaction_id: u64) -> Self {
        let transaction = observer.transaction_correlation(transaction_id);
        let correlation = current_correlation().with_transaction(transaction);
        let span = observer.start_span(
            SpanSpec::new(SpanName::StorageCommit, Layer::Storage, Operation::Commit)
                .with_durability(observation_durability(durability)),
            correlation,
        );
        Self {
            observer,
            durability,
            correlation,
            span,
            started: Instant::now(),
            outcome: Outcome::Error,
        }
    }

    const fn succeed(&mut self) {
        self.outcome = Outcome::Success;
        self.span.finish(SpanOutcome::Success);
    }
}

impl Drop for CommitObservation {
    fn drop(&mut self) {
        record_observation(
            &self.observer,
            EventName::StorageTransaction,
            Labels::new(Layer::Storage, Operation::Commit, self.outcome)
                .with_durability(observation_durability(self.durability)),
            self.correlation,
            [
                Measurement::new(MetricName::StorageTransactions, 1),
                Measurement::new(
                    MetricName::StorageTransactionDuration,
                    duration_micros(self.started.elapsed()),
                ),
            ],
        );
    }
}

const fn observation_durability(durability: DurabilityLevel) -> ObservationDurability {
    match durability {
        DurabilityLevel::Memory => ObservationDurability::Memory,
        DurabilityLevel::Flush => ObservationDurability::Flush,
        DurabilityLevel::Sync => ObservationDurability::Sync,
    }
}

fn record_observation<const N: usize>(
    observer: &Observer,
    event: EventName,
    labels: Labels,
    correlation: Correlation,
    measurements: [Measurement; N],
) {
    if let Ok(observation) =
        Observation::with_measurements(event, labels, correlation, measurements)
    {
        let _delivery = observer.record(observation);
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

fn encode_store_state() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4 + 2 + 1 + CRC_BYTES);
    bytes.extend_from_slice(&STORE_STATE_MAGIC);
    bytes.extend_from_slice(&STORE_STATE_FORMAT_VERSION.to_le_bytes());
    bytes.push(SNAPSHOT_REQUIRED_FLAG);
    let checksum = crc32(&bytes);
    bytes.extend_from_slice(&checksum.to_le_bytes());
    bytes
}

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
fn read_store_state(path: &Path, file_system: &FileSystem) -> Result<bool, DurableError> {
    if !file_system.directory_entry_exists(path, StorageTarget::StoreState)? {
        return Ok(false);
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(DurableError::InvalidStoreState(
            StoreStateCorruption::InvalidMagic,
        ));
    }
    let bytes = fs::read(path)?;
    if bytes.len() != 4 + 2 + 1 + CRC_BYTES {
        return Err(DurableError::InvalidStoreState(
            StoreStateCorruption::InvalidLength,
        ));
    }
    if bytes[..4] != STORE_STATE_MAGIC {
        return Err(DurableError::InvalidStoreState(
            StoreStateCorruption::InvalidMagic,
        ));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != STORE_STATE_FORMAT_VERSION {
        return Err(DurableError::UnsupportedStoreStateVersion {
            found: version,
            supported: STORE_STATE_FORMAT_VERSION,
        });
    }
    if bytes[6] != SNAPSHOT_REQUIRED_FLAG {
        return Err(DurableError::InvalidStoreState(
            StoreStateCorruption::InvalidFlags,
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
        return Err(DurableError::InvalidStoreState(
            StoreStateCorruption::ChecksumMismatch,
        ));
    }
    Ok(true)
}

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
fn cleanup_abandoned_files(
    root: &Path,
    names: &[&str],
    file_system: &FileSystem,
) -> Result<(), DurableError> {
    for name in names {
        let path = root.join(name);
        let target = match *name {
            SNAPSHOT_TEMPORARY_FILE | SNAPSHOT_RECLAIM_FILE => StorageTarget::SnapshotTemporary,
            WAL_RECOVERY_FILE => StorageTarget::WalRecoveryTemporary,
            STORE_STATE_TEMPORARY_FILE => StorageTarget::StoreStateTemporary,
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

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
fn reconcile_snapshot_for_open(
    root: &Path,
    wal_length: u64,
    file_system: &FileSystem,
    maximum_database_state_bytes: u64,
    maximum_wal_bytes_after_recovery_floor: u64,
) -> Result<Option<LoadedSnapshot>, DurableError> {
    let installed_path = root.join(SNAPSHOT_FILE);
    let reclaim_path = root.join(SNAPSHOT_RECLAIM_FILE);
    let installed = read_snapshot(&installed_path, file_system, maximum_database_state_bytes)?;
    match installed {
        Some(snapshot) if snapshot.info.wal_position <= wal_length => {
            ensure_wal_extent_within_limit(
                wal_length,
                snapshot.info.wal_position,
                maximum_wal_bytes_after_recovery_floor,
            )?;
            cleanup_abandoned_files(root, &[SNAPSHOT_RECLAIM_FILE], file_system)?;
            Ok(Some(snapshot))
        }
        Some(snapshot) => {
            let Some(reclaim_snapshot) =
                read_snapshot(&reclaim_path, file_system, maximum_database_state_bytes)?
            else {
                return Err(DurableError::InvalidSnapshotPosition {
                    position: snapshot.info.wal_position,
                    wal_length,
                });
            };
            if reclaim_snapshot.info.wal_position != 0
                || reclaim_snapshot.info.wal_position > wal_length
            {
                return Err(DurableError::InvalidSnapshotPosition {
                    position: snapshot.info.wal_position,
                    wal_length,
                });
            }
            ensure_wal_extent_within_limit(
                wal_length,
                reclaim_snapshot.info.wal_position,
                maximum_wal_bytes_after_recovery_floor,
            )?;
            if let Err(failure) =
                file_system.rename(&reclaim_path, &installed_path, StorageTarget::Snapshot)
            {
                if failure.may_have_modified {
                    return Err(DurableError::LifecyclePublicationUncertain {
                        source: failure.source,
                    });
                }
                return Err(failure.into());
            }
            if let Err(failure) = file_system.sync_directory(root) {
                return Err(DurableError::LifecyclePublicationUncertain {
                    source: failure.source,
                });
            }
            Ok(Some(reclaim_snapshot))
        }
        None => {
            cleanup_abandoned_files(root, &[SNAPSHOT_RECLAIM_FILE], file_system)?;
            Ok(None)
        }
    }
}

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
fn copy_exact_range(
    source: &mut File,
    destination: &mut File,
    expected_bytes: u64,
    file_system: &FileSystem,
) -> Result<(), DurableError> {
    let mut remaining = expected_bytes;
    let mut buffer = [0_u8; 16 * 1024];
    let buffer_length = u64::try_from(buffer.len()).map_err(|_| DurableError::SizeOverflow)?;
    while remaining != 0 {
        let limit = usize::try_from(remaining.min(buffer_length))
            .map_err(|_| DurableError::SizeOverflow)?;
        let read = source.read(&mut buffer[..limit])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WAL changed while preparing its replacement",
            )
            .into());
        }
        file_system.write_all(
            destination,
            StorageTarget::WalRecoveryTemporary,
            &buffer[..read],
        )?;
        remaining = remaining
            .checked_sub(u64::try_from(read).map_err(|_| DurableError::SizeOverflow)?)
            .ok_or(DurableError::SizeOverflow)?;
    }
    Ok(())
}

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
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
    published_at: Option<SystemTime>,
    next_transaction_id: u64,
    records: Vec<(String, TensorData)>,
}

#[cfg_attr(
    not(feature = "durability-qualification"),
    allow(clippy::trivially_copy_pass_by_ref)
)]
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
    let published_at = metadata.modified().ok();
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
        published_at,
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
    /// A store-state marker declares a version this build cannot read.
    #[error("unsupported store-state format version {found}; supported version is {supported}")]
    UnsupportedStoreStateVersion {
        /// Version declared by the marker.
        found: u16,
        /// Version this build can read.
        supported: u16,
    },
    /// A present store-state marker is structurally invalid.
    #[error("invalid store-state marker: {0:?}")]
    InvalidStoreState(StoreStateCorruption),
    /// The durable store-state marker requires an authoritative snapshot.
    #[error("required authoritative snapshot is missing")]
    RequiredSnapshotMissing,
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
    /// Lifecycle maintenance observed a WAL shorter than its captured position.
    #[error("lifecycle WAL position {position} exceeds WAL length {wal_length}")]
    LifecycleWalPosition {
        /// Position captured while the writer slot was held.
        position: u64,
        /// Current WAL length.
        wal_length: u64,
    },
    /// A deterministic crash boundary interrupted commit.
    #[cfg(feature = "durability-qualification")]
    #[error("injected crash at {0:?}")]
    InjectedCrash(CommitFault),
    /// Pre-commit validation rejected the visible state.
    #[error("transaction validation failed: {0}")]
    Validation(String),
    /// Post-recovery application invariants rejected the recovered state.
    #[error("recovery invariant validation failed: {0}")]
    RecoveryValidation(String),
    /// A recovered WAL replacement was renamed but its publication could not
    /// be fully confirmed. Reopening determines the authoritative contents.
    #[error("recovered WAL publication could not be confirmed; reopen required")]
    RecoveryPublicationUncertain {
        /// I/O failure encountered after publication may have begun.
        #[source]
        source: io::Error,
    },
    /// WAL reclamation changed at least one authoritative directory entry but
    /// could not confirm the complete snapshot/WAL pair.
    #[error("lifecycle publication could not be confirmed; reopen required")]
    LifecyclePublicationUncertain {
        /// I/O failure encountered after publication began.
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

        let error = super::DurableStore::open_with_resource_limits(
            directory.path(),
            super::DurabilityLevel::Memory,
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

        let error = super::DurableStore::open_with_resource_limits(
            directory.path(),
            super::DurabilityLevel::Memory,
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

    #[test]
    fn stage_validators_reject_before_append_and_before_handoff() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let (store, _) = super::DurableStore::open(directory.path(), super::DurabilityLevel::Sync)
            .expect("open");
        let mut transaction = store.begin().expect("begin");
        transaction.put("a".into(), record(1)).expect("put");
        let error = transaction
            .commit_validated(|visible| {
                if visible.contains_key("a") {
                    Err("a requires b".to_owned())
                } else {
                    Ok(())
                }
            })
            .expect_err("validator rejects");
        assert!(matches!(error, DurableError::Validation(ref reason) if reason == "a requires b"));
        assert_eq!(store.wal_position(), 0);
        let mut transaction = store.begin().expect("slot released after rejection");
        transaction.put("a".into(), record(1)).expect("put");
        transaction
            .commit_validated(|visible| {
                assert_eq!(visible.len(), 1);
                Ok(())
            })
            .expect("accepted commit");
        drop(store);

        let error = super::DurableStore::open_validated(
            directory.path(),
            super::DurabilityLevel::Sync,
            |_| Err("index mismatch".to_owned()),
        )
        .expect_err("recovery validator rejects");
        assert!(matches!(error, DurableError::RecoveryValidation(_)));
        let (store, _) = super::DurableStore::open_validated(
            directory.path(),
            super::DurabilityLevel::Sync,
            |store| {
                assert_eq!(store.len().map_err(|error| error.to_string())?, 1);
                Ok(())
            },
        )
        .expect("rejected handle released its lease");
        assert_eq!(store.len().expect("length"), 1);
    }
}
