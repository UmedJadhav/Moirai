//! Per-principal authorization and resource admission.
//!
//! Runtime counters are allocated only for configured principals, so
//! authentication attempts cannot grow the gate's state. A gate may be backed
//! by an atomic policy file so successful mutations survive process restarts.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open};

use super::CertificatePrincipal;

const MIN_RESPONSE_BYTES_PER_REQUEST: usize = 512;
/// Maximum number of principals accepted by a runtime policy replacement.
pub const MAX_POLICY_PRINCIPALS: usize = 1_024;
const POLICY_FORMAT_VERSION: u8 = 1;
const MAX_POLICY_FILE_BYTES: usize = 2 * 1024 * 1024;
const POLICY_TEMP_ATTEMPTS: u64 = 16;
const POLICY_MARKER_CONTENT: &[u8] = b"moirai-authorization-policy-v1";
static POLICY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A protected operation at the network boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Check service liveness or readiness.
    Probe,
    /// Execute a query that cannot change durable state.
    ReadQuery,
    /// Execute a query that may change durable state.
    WriteQuery,
    /// Cancel work admitted for the same principal.
    Cancel,
    /// Perform a privileged administrative action.
    Admin,
    /// Read the bounded operational metrics snapshot.
    Monitor,
}

/// A principal's authorization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// May probe, read, and cancel its own work.
    Reader,
    /// May probe, read, write, and cancel its own work.
    Writer,
    /// May perform every protected operation.
    Operator,
}

impl Role {
    /// Reports whether this role permits an operation.
    #[must_use]
    pub const fn allows(self, operation: Operation) -> bool {
        match (self, operation) {
            (Self::Reader, Operation::Probe | Operation::ReadQuery | Operation::Cancel)
            | (
                Self::Writer,
                Operation::Probe | Operation::ReadQuery | Operation::WriteQuery | Operation::Cancel,
            )
            | (Self::Operator, _) => true,
            (Self::Reader, Operation::WriteQuery | Operation::Admin | Operation::Monitor)
            | (Self::Writer, Operation::Admin | Operation::Monitor) => false,
        }
    }
}

/// A measured number of query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResultCount(usize);

impl ResultCount {
    /// Creates a result count.
    #[must_use]
    pub const fn new(value: usize) -> Self {
        Self(value)
    }

    /// Returns the measured count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// A measured encoded response size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResponseByteCount(usize);

impl ResponseByteCount {
    /// Creates an encoded response byte count.
    #[must_use]
    pub const fn new(value: usize) -> Self {
        Self(value)
    }

    /// Returns the measured byte count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Monotonic time supplied to the admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicTime(Duration);

impl MonotonicTime {
    /// Creates a monotonic time value relative to an arbitrary fixed origin.
    #[must_use]
    pub const fn new(since_origin: Duration) -> Self {
        Self(since_origin)
    }

    fn elapsed_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }
}

/// Provides monotonic time for rate-limit windows.
///
/// Implementations must use one stable origin and must not move backwards.
pub trait MonotonicClock: Send + Sync + 'static {
    /// Returns the current monotonic time.
    fn now(&self) -> MonotonicTime;
}

#[derive(Debug)]
struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> MonotonicTime {
        MonotonicTime(self.origin.elapsed())
    }
}

/// Resource limits applied independently to one principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalLimits {
    max_concurrent_requests: NonZeroUsize,
    max_requests_per_window: NonZeroUsize,
    request_window: Duration,
    max_results_per_request: NonZeroUsize,
    max_response_bytes_per_request: NonZeroUsize,
}

impl PrincipalLimits {
    /// Creates validated resource limits.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::InvalidRequestWindow`] when
    /// `request_window` is zero. Returns
    /// [`AuthorizationError::ResponseByteLimitTooSmall`] when the response
    /// budget cannot carry the minimum supported terminal frame.
    pub fn new(
        max_concurrent_requests: NonZeroUsize,
        max_requests_per_window: NonZeroUsize,
        request_window: Duration,
        max_results_per_request: NonZeroUsize,
        max_response_bytes_per_request: NonZeroUsize,
    ) -> Result<Self, AuthorizationError> {
        if request_window.is_zero() {
            return Err(AuthorizationError::InvalidRequestWindow);
        }
        if max_response_bytes_per_request.get() < MIN_RESPONSE_BYTES_PER_REQUEST {
            return Err(AuthorizationError::ResponseByteLimitTooSmall);
        }
        Ok(Self {
            max_concurrent_requests,
            max_requests_per_window,
            request_window,
            max_results_per_request,
            max_response_bytes_per_request,
        })
    }

    /// Returns the concurrent-query limit.
    #[must_use]
    pub const fn max_concurrent_requests(self) -> NonZeroUsize {
        self.max_concurrent_requests
    }

    /// Returns the query count allowed in one window.
    #[must_use]
    pub const fn max_requests_per_window(self) -> NonZeroUsize {
        self.max_requests_per_window
    }

    /// Returns the rate-limit window duration.
    #[must_use]
    pub const fn request_window(self) -> Duration {
        self.request_window
    }

    /// Returns the result-count limit for one request.
    #[must_use]
    pub const fn max_results_per_request(self) -> NonZeroUsize {
        self.max_results_per_request
    }

    /// Returns the encoded response-size limit for one request.
    #[must_use]
    pub const fn max_response_bytes_per_request(self) -> NonZeroUsize {
        self.max_response_bytes_per_request
    }
}

/// One immutable authorization-policy entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyEntry {
    principal: CertificatePrincipal,
    role: Role,
    limits: PrincipalLimits,
}

impl PolicyEntry {
    /// Creates a policy entry for an authenticated certificate principal.
    #[must_use]
    pub const fn new(principal: CertificatePrincipal, role: Role, limits: PrincipalLimits) -> Self {
        Self {
            principal,
            role,
            limits,
        }
    }

    /// Returns the principal named by this entry.
    #[must_use]
    pub const fn principal(self) -> CertificatePrincipal {
        self.principal
    }

    /// Returns the role granted by this entry.
    #[must_use]
    pub const fn role(self) -> Role {
        self.role
    }

    /// Returns the resource limits granted by this entry.
    #[must_use]
    pub const fn limits(self) -> PrincipalLimits {
        self.limits
    }
}

impl fmt::Debug for PolicyEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyEntry")
            .field("role", &self.role)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
struct PrincipalPolicy {
    role: Role,
    limits: PrincipalLimits,
}

/// Immutable, deny-by-default authorization policy.
#[derive(Clone)]
pub struct AuthorizationPolicy {
    principals: BTreeMap<CertificatePrincipal, PrincipalPolicy>,
}

impl AuthorizationPolicy {
    /// Builds a policy, rejecting duplicate principal entries.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::DuplicatePrincipal`] if a principal occurs
    /// more than once.
    pub fn new(entries: impl IntoIterator<Item = PolicyEntry>) -> Result<Self, AuthorizationError> {
        let mut principals = BTreeMap::new();
        for entry in entries {
            match principals.entry(entry.principal) {
                Entry::Vacant(slot) => {
                    slot.insert(PrincipalPolicy {
                        role: entry.role,
                        limits: entry.limits,
                    });
                }
                Entry::Occupied(_) => return Err(AuthorizationError::DuplicatePrincipal),
            }
        }
        Ok(Self { principals })
    }

    /// Returns the number of configured principals.
    #[must_use]
    pub fn configured_principals(&self) -> usize {
        self.principals.len()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPolicy {
    format_version: u8,
    generation: u64,
    principals: Vec<StoredPolicyEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPolicyEntry {
    principal: CertificatePrincipal,
    role: Role,
    max_concurrent_requests: usize,
    max_requests_per_window: usize,
    request_window_millis: u64,
    max_results_per_request: usize,
    max_response_bytes_per_request: usize,
}

impl StoredPolicy {
    fn from_policy(
        generation: u64,
        policy: &AuthorizationPolicy,
    ) -> Result<Self, AuthorizationError> {
        let principals = policy
            .principals
            .iter()
            .map(|(principal, entry)| {
                Ok(StoredPolicyEntry {
                    principal: *principal,
                    role: entry.role,
                    max_concurrent_requests: entry.limits.max_concurrent_requests().get(),
                    max_requests_per_window: entry.limits.max_requests_per_window().get(),
                    request_window_millis: u64::try_from(entry.limits.request_window().as_millis())
                        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?,
                    max_results_per_request: entry.limits.max_results_per_request().get(),
                    max_response_bytes_per_request: entry
                        .limits
                        .max_response_bytes_per_request()
                        .get(),
                })
            })
            .collect::<Result<Vec<_>, AuthorizationError>>()?;
        Ok(Self {
            format_version: POLICY_FORMAT_VERSION,
            generation,
            principals,
        })
    }

    fn into_policy(self) -> Result<(u64, AuthorizationPolicy), AuthorizationError> {
        if self.format_version != POLICY_FORMAT_VERSION || self.generation == 0 {
            return Err(AuthorizationError::InvalidPersistedPolicy);
        }
        if !self
            .principals
            .windows(2)
            .all(|pair| pair[0].principal < pair[1].principal)
        {
            return Err(AuthorizationError::InvalidPersistedPolicy);
        }
        let entries = self
            .principals
            .into_iter()
            .map(|entry| {
                let limits = PrincipalLimits::new(
                    NonZeroUsize::new(entry.max_concurrent_requests)
                        .ok_or(AuthorizationError::InvalidPersistedPolicy)?,
                    NonZeroUsize::new(entry.max_requests_per_window)
                        .ok_or(AuthorizationError::InvalidPersistedPolicy)?,
                    Duration::from_millis(entry.request_window_millis),
                    NonZeroUsize::new(entry.max_results_per_request)
                        .ok_or(AuthorizationError::InvalidPersistedPolicy)?,
                    NonZeroUsize::new(entry.max_response_bytes_per_request)
                        .ok_or(AuthorizationError::InvalidPersistedPolicy)?,
                )
                .map_err(|_| AuthorizationError::InvalidPersistedPolicy)?;
                Ok(PolicyEntry::new(entry.principal, entry.role, limits))
            })
            .collect::<Result<Vec<_>, AuthorizationError>>()?;
        let policy = AuthorizationPolicy::new(entries)
            .map_err(|_| AuthorizationError::InvalidPersistedPolicy)?;
        validate_runtime_policy(&policy).map_err(|_| AuthorizationError::InvalidPersistedPolicy)?;
        Ok((self.generation, policy))
    }
}

struct PolicyFile {
    path: PathBuf,
    marker_path: PathBuf,
    #[cfg(test)]
    fault_plan: PolicyFaultPlan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyPublicationFailure {
    Safe,
    Uncertain,
}

impl PolicyPublicationFailure {
    const fn authorization_error() -> AuthorizationError {
        AuthorizationError::PolicyPersistenceUnavailable
    }

    const fn is_uncertain(self) -> bool {
        matches!(self, Self::Uncertain)
    }
}

impl From<io::Error> for PolicyPublicationFailure {
    fn from(_error: io::Error) -> Self {
        Self::Safe
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyArtifact {
    Marker,
    Policy,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyFaultPoint {
    Permission,
    Write,
    Flush,
    FileSync,
    Rename,
    DirectorySync,
}

#[cfg(test)]
#[derive(Debug, Clone, Default)]
struct PolicyFaultPlan {
    armed: Arc<Mutex<Option<(PolicyArtifact, PolicyFaultPoint)>>>,
}

#[cfg(test)]
impl PolicyFaultPlan {
    fn once(artifact: PolicyArtifact, point: PolicyFaultPoint) -> Self {
        Self {
            armed: Arc::new(Mutex::new(Some((artifact, point)))),
        }
    }

    fn check(&self, artifact: PolicyArtifact, point: PolicyFaultPoint) -> io::Result<()> {
        let mut armed = self
            .armed
            .lock()
            .map_err(|_| io::Error::other("policy fault state unavailable"))?;
        if *armed == Some((artifact, point)) {
            *armed = None;
            return Err(io::Error::other("injected policy persistence fault"));
        }
        Ok(())
    }
}

impl fmt::Debug for PolicyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyFile")
            .field("path", &"[redacted]")
            .finish()
    }
}

impl PolicyFile {
    fn load(
        path: PathBuf,
        configured: AuthorizationPolicy,
    ) -> Result<(Self, u64, AuthorizationPolicy), AuthorizationError> {
        let marker_path = policy_marker_path(&path)?;
        let policy_present = path_exists_without_following(&path)?;
        let marker_present = path_exists_without_following(&marker_path)?;
        let policy_file = Self {
            path,
            marker_path,
            #[cfg(test)]
            fault_plan: PolicyFaultPlan::default(),
        };
        match (marker_present, policy_present) {
            (false, false) => {
                validate_seed_policy(&configured)?;
                return Ok((policy_file, 0, configured));
            }
            (true, false) | (false, true) => {
                return Err(AuthorizationError::InvalidPersistedPolicy);
            }
            (true, true) => {}
        }
        let marker = read_private_file(&policy_file.marker_path, POLICY_MARKER_CONTENT.len())?;
        if marker != POLICY_MARKER_CONTENT {
            return Err(AuthorizationError::InvalidPersistedPolicy);
        }
        let bytes = read_private_file(&policy_file.path, MAX_POLICY_FILE_BYTES)?;
        let stored: StoredPolicy = serde_json::from_slice(&bytes)
            .map_err(|_| AuthorizationError::InvalidPersistedPolicy)?;
        let canonical =
            serde_json::to_vec(&stored).map_err(|_| AuthorizationError::InvalidPersistedPolicy)?;
        if canonical != bytes {
            return Err(AuthorizationError::InvalidPersistedPolicy);
        }
        let (generation, policy) = stored.into_policy()?;
        Ok((policy_file, generation, policy))
    }

    fn publish(
        &self,
        generation: u64,
        policy: &AuthorizationPolicy,
    ) -> Result<(), PolicyPublicationFailure> {
        let stored = StoredPolicy::from_policy(generation, policy)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        let bytes = serde_json::to_vec(&stored).map_err(|_| PolicyPublicationFailure::Safe)?;
        if bytes.len() > MAX_POLICY_FILE_BYTES {
            return Err(PolicyPublicationFailure::Safe);
        }
        let marker_present = path_exists_without_following(&self.marker_path)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        if marker_present {
            let marker = read_private_file(&self.marker_path, POLICY_MARKER_CONTENT.len())
                .map_err(|_| PolicyPublicationFailure::Safe)?;
            if marker != POLICY_MARKER_CONTENT {
                return Err(PolicyPublicationFailure::Safe);
            }
        } else {
            publish_private_file(
                &self.marker_path,
                POLICY_MARKER_CONTENT,
                #[cfg(test)]
                &self.fault_plan,
                #[cfg(test)]
                PolicyArtifact::Marker,
            )?;
        }
        publish_private_file(
            &self.path,
            &bytes,
            #[cfg(test)]
            &self.fault_plan,
            #[cfg(test)]
            PolicyArtifact::Policy,
        )
        .map_err(|failure| {
            if marker_present {
                failure
            } else {
                PolicyPublicationFailure::Uncertain
            }
        })
    }
}

fn policy_marker_path(path: &Path) -> Result<PathBuf, AuthorizationError> {
    let name = path
        .file_name()
        .ok_or(AuthorizationError::PolicyPersistenceUnavailable)?;
    let mut marker_name = name.to_os_string();
    marker_name.push(".initialized");
    Ok(path.with_file_name(marker_name))
}

fn path_exists_without_following(path: &Path) -> Result<bool, AuthorizationError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(AuthorizationError::PolicyPersistenceUnavailable),
    }
}

fn read_private_file(path: &Path, maximum: usize) -> Result<Vec<u8>, AuthorizationError> {
    let link_metadata =
        fs::symlink_metadata(path).map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    if !link_metadata.file_type().is_file() {
        return Err(AuthorizationError::InvalidPersistedPolicy);
    }
    let file = open_policy_file(path)?;
    let metadata = file
        .metadata()
        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    if !metadata.file_type().is_file()
        || !policy_file_is_private(&metadata)
        || metadata.len() > u64::try_from(maximum).unwrap_or(u64::MAX)
    {
        return Err(AuthorizationError::InvalidPersistedPolicy);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(maximum));
    file.take(u64::try_from(maximum.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    if bytes.len() > maximum {
        return Err(AuthorizationError::InvalidPersistedPolicy);
    }
    Ok(bytes)
}

fn publish_private_file(
    path: &Path,
    bytes: &[u8],
    #[cfg(test)] fault_plan: &PolicyFaultPlan,
    #[cfg(test)] artifact: PolicyArtifact,
) -> Result<(), PolicyPublicationFailure> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(PolicyPublicationFailure::Safe)?;
    let mut temporary = None;
    for _ in 0..POLICY_TEMP_ATTEMPTS {
        let sequence = POLICY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".authorization-policy.{}.{}.tmp",
            std::process::id(),
            sequence
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => {
                #[cfg(test)]
                if fault_plan
                    .check(artifact, PolicyFaultPoint::Permission)
                    .is_err()
                {
                    drop(file);
                    let _cleanup = fs::remove_file(&candidate);
                    return Err(PolicyPublicationFailure::Safe);
                }
                if prepare_private_file(&file).is_err() {
                    drop(file);
                    let _cleanup = fs::remove_file(&candidate);
                    return Err(PolicyPublicationFailure::Safe);
                }
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PolicyPublicationFailure::Safe),
        }
    }
    let (temporary_path, mut file) = temporary.ok_or(PolicyPublicationFailure::Safe)?;
    let publication = (|| -> Result<(), PolicyPublicationFailure> {
        #[cfg(test)]
        fault_plan
            .check(artifact, PolicyFaultPoint::Write)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        file.write_all(bytes)?;
        #[cfg(test)]
        fault_plan
            .check(artifact, PolicyFaultPoint::Flush)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        file.flush()?;
        #[cfg(test)]
        fault_plan
            .check(artifact, PolicyFaultPoint::FileSync)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        file.sync_all()?;
        drop(file);
        #[cfg(test)]
        fault_plan
            .check(artifact, PolicyFaultPoint::Rename)
            .map_err(|_| PolicyPublicationFailure::Safe)?;
        fs::rename(&temporary_path, path)?;
        #[cfg(test)]
        fault_plan
            .check(artifact, PolicyFaultPoint::DirectorySync)
            .map_err(|_| PolicyPublicationFailure::Uncertain)?;
        let directory = File::open(parent).map_err(|_| PolicyPublicationFailure::Uncertain)?;
        directory
            .sync_all()
            .map_err(|_| PolicyPublicationFailure::Uncertain)
    })();
    if let Err(failure) = publication {
        let _cleanup = fs::remove_file(&temporary_path);
        return Err(failure);
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_private_file(file: &File) -> Result<(), AuthorizationError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    let metadata = file
        .metadata()
        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err(AuthorizationError::PolicyPersistenceUnavailable);
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_private_file(file: &File) -> Result<(), AuthorizationError> {
    let metadata = file
        .metadata()
        .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)?;
    if !metadata.file_type().is_file() {
        return Err(AuthorizationError::PolicyPersistenceUnavailable);
    }
    Ok(())
}

#[cfg(unix)]
fn open_policy_file(path: &Path) -> Result<File, AuthorizationError> {
    open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)
}

#[cfg(not(unix))]
fn open_policy_file(path: &Path) -> Result<File, AuthorizationError> {
    File::open(path).map_err(|_| AuthorizationError::PolicyPersistenceUnavailable)
}

#[cfg(unix)]
fn policy_file_is_private(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    metadata.uid() == rustix::process::geteuid().as_raw()
        && metadata.permissions().mode() & 0o777 == 0o600
}

#[cfg(not(unix))]
fn policy_file_is_private(_metadata: &fs::Metadata) -> bool {
    true
}

impl fmt::Debug for AuthorizationPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationPolicy")
            .field("configured_principals", &self.principals.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct PrincipalState {
    active_requests: usize,
    window_started: Option<MonotonicTime>,
    requests_in_window: usize,
}

impl PrincipalState {
    const fn new() -> Self {
        Self {
            active_requests: 0,
            window_started: None,
            requests_in_window: 0,
        }
    }
}

struct GateInner {
    policy: RwLock<VersionedPolicy>,
    states: Mutex<BTreeMap<CertificatePrincipal, PrincipalState>>,
    clock: Arc<dyn MonotonicClock>,
    policy_file: Option<PolicyFile>,
    persistence_failed: AtomicBool,
}

#[derive(Clone)]
struct VersionedPolicy {
    generation: u64,
    policy: AuthorizationPolicy,
}

/// Result of one successful runtime policy mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyMutation {
    generation: u64,
    configured_principals: usize,
}

impl PolicyMutation {
    /// Returns the newly installed policy generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }

    /// Returns the number of principals in the newly installed policy.
    #[must_use]
    pub const fn configured_principals(self) -> usize {
        self.configured_principals
    }
}

/// Thread-safe per-principal authorization and resource gate.
#[derive(Clone)]
pub struct AuthorizationGate {
    inner: Arc<GateInner>,
}

impl AuthorizationGate {
    /// Creates a gate backed by the process monotonic clock.
    ///
    /// This constructor has no durable publication target, so policy mutation
    /// is rejected. Use [`Self::open_durable`] for mutable service policy.
    #[must_use]
    pub fn new(policy: AuthorizationPolicy) -> Self {
        Self::with_clock(policy, Arc::new(SystemMonotonicClock::new()))
    }

    /// Creates a gate with an injected monotonic clock.
    ///
    /// This constructor supports deterministic tests without global clock
    /// mutation. It has no durable publication target, so policy mutation is
    /// rejected.
    #[must_use]
    pub fn with_clock(policy: AuthorizationPolicy, clock: Arc<dyn MonotonicClock>) -> Self {
        Self::from_parts(policy, 0, clock, None)
    }

    /// Opens a gate whose successful policy mutations are atomically persisted.
    ///
    /// A present policy file supersedes the configured seed policy. The file is
    /// strictly decoded and must use the canonical encoding produced by this
    /// implementation. Absence selects the configured policy at generation
    /// zero until the first successful mutation. That mutation publishes an
    /// initialization marker before the policy, so later loss of either file
    /// fails closed. Loss of both artifacts is indistinguishable from a never-
    /// initialized store and belongs to the host custody boundary; an actor able
    /// to replace both can replace all policy state owned by the service account.
    ///
    /// # Errors
    ///
    /// Returns an error if a present file is not a bounded regular file, is not
    /// canonical valid policy data, or cannot be read. Startup callers must
    /// treat every error as fatal.
    pub fn open_durable(
        configured: AuthorizationPolicy,
        path: impl Into<PathBuf>,
    ) -> Result<Self, AuthorizationError> {
        Self::open_durable_with_clock(
            configured,
            path.into(),
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    fn open_durable_with_clock(
        configured: AuthorizationPolicy,
        path: PathBuf,
        clock: Arc<dyn MonotonicClock>,
    ) -> Result<Self, AuthorizationError> {
        let (policy_file, generation, policy) = PolicyFile::load(path, configured)?;
        Ok(Self::from_parts(
            policy,
            generation,
            clock,
            Some(policy_file),
        ))
    }

    #[cfg(test)]
    fn open_durable_with_fault_plan(
        configured: AuthorizationPolicy,
        path: PathBuf,
        fault_plan: PolicyFaultPlan,
    ) -> Result<Self, AuthorizationError> {
        let (mut policy_file, generation, policy) = PolicyFile::load(path, configured)?;
        policy_file.fault_plan = fault_plan;
        Ok(Self::from_parts(
            policy,
            generation,
            Arc::new(SystemMonotonicClock::new()),
            Some(policy_file),
        ))
    }

    fn from_parts(
        policy: AuthorizationPolicy,
        generation: u64,
        clock: Arc<dyn MonotonicClock>,
        policy_file: Option<PolicyFile>,
    ) -> Self {
        let states = policy
            .principals
            .keys()
            .copied()
            .map(|principal| (principal, PrincipalState::new()))
            .collect();
        Self {
            inner: Arc::new(GateInner {
                policy: RwLock::new(VersionedPolicy { generation, policy }),
                states: Mutex::new(states),
                clock,
                policy_file,
                persistence_failed: AtomicBool::new(false),
            }),
        }
    }

    /// Authorizes one operation and accounts for query work.
    ///
    /// A query permit releases its principal's query-concurrency slot when
    /// dropped. Query rate-limit accounting is retained for the current
    /// window. Probe and cancellation permits do not consume query allowances.
    ///
    /// # Errors
    ///
    /// Returns an error when the principal or operation is not authorized, a
    /// configured limit is exhausted, time moves backwards, or synchronization
    /// state is unavailable.
    pub fn admit(
        &self,
        principal: &CertificatePrincipal,
        operation: Operation,
    ) -> Result<AdmissionPermit, AuthorizationError> {
        let policy = self
            .inner
            .policy
            .read()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        if self.inner.persistence_failed.load(Ordering::Acquire) {
            return Err(AuthorizationError::PolicyPersistenceUnavailable);
        }
        let principal_policy = policy
            .policy
            .principals
            .get(principal)
            .copied()
            .ok_or(AuthorizationError::UnknownPrincipal)?;
        if !principal_policy.role.allows(operation) {
            return Err(AuthorizationError::OperationDenied);
        }

        // Control traffic remains authenticated, authorized, audited, and
        // bounded by the listener's global connection cap. Keeping it outside
        // query accounting preserves probes and owner cancellation when a
        // principal has saturated its query concurrency or rate allowance.
        if matches!(operation, Operation::Probe | Operation::Cancel) {
            return Ok(AdmissionPermit {
                inner: Arc::clone(&self.inner),
                principal: *principal,
                limits: principal_policy.limits,
                query_slot: false,
            });
        }

        let now = self.inner.clock.now();
        let mut states = self
            .inner
            .states
            .lock()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        let state = states
            .get_mut(principal)
            .ok_or(AuthorizationError::SynchronizationUnavailable)?;

        match state.window_started {
            None => state.window_started = Some(now),
            Some(started) => {
                let elapsed = now
                    .elapsed_since(started)
                    .ok_or(AuthorizationError::ClockMovedBackwards)?;
                if elapsed >= principal_policy.limits.request_window {
                    state.window_started = Some(now);
                    state.requests_in_window = 0;
                }
            }
        }

        if state.active_requests >= principal_policy.limits.max_concurrent_requests.get() {
            return Err(AuthorizationError::ConcurrentRequestLimitExceeded);
        }
        if state.requests_in_window >= principal_policy.limits.max_requests_per_window.get() {
            return Err(AuthorizationError::RequestRateLimitExceeded);
        }

        state.active_requests += 1;
        state.requests_in_window += 1;
        Ok(AdmissionPermit {
            inner: Arc::clone(&self.inner),
            principal: *principal,
            limits: principal_policy.limits,
            query_slot: true,
        })
    }

    /// Returns the fixed number of runtime state entries.
    #[must_use]
    pub fn state_entries(&self) -> usize {
        self.inner.states.lock().map_or_else(
            |_| {
                self.inner
                    .policy
                    .read()
                    .map_or(0, |policy| policy.policy.principals.len())
            },
            |states| states.len(),
        )
    }

    /// Returns the currently installed runtime policy generation.
    ///
    /// # Errors
    ///
    /// Returns an error if synchronization state is unavailable.
    pub fn generation(&self) -> Result<u64, AuthorizationError> {
        let policy = self
            .inner
            .policy
            .read()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        if self.inner.persistence_failed.load(Ordering::Acquire) {
            return Err(AuthorizationError::PolicyPersistenceUnavailable);
        }
        Ok(policy.generation)
    }

    /// Atomically replaces the runtime authorization policy.
    ///
    /// Existing quota state is retained for principals that remain present,
    /// preventing a policy refresh from resetting their current counters.
    /// Already-admitted work keeps its permit; every later admission, including
    /// one on an established TLS session, observes the replacement.
    ///
    /// # Errors
    ///
    /// Fails closed if the expected generation is stale, the replacement is
    /// empty, too large, contains no operator, overflows the generation, or
    /// synchronization state is unavailable. Any publication failure poisons
    /// new admission until restart; restart reloads whichever complete policy
    /// file the filesystem made authoritative.
    pub fn replace_policy(
        &self,
        expected_generation: u64,
        replacement: AuthorizationPolicy,
    ) -> Result<PolicyMutation, AuthorizationError> {
        validate_runtime_policy(&replacement)?;
        let mut policy = self
            .inner
            .policy
            .write()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        if self.inner.persistence_failed.load(Ordering::Acquire) {
            return Err(AuthorizationError::PolicyPersistenceUnavailable);
        }
        if policy.generation != expected_generation {
            return Err(AuthorizationError::PolicyGenerationMismatch);
        }
        let generation = policy
            .generation
            .checked_add(1)
            .ok_or(AuthorizationError::PolicyGenerationExhausted)?;
        let mut states = self
            .inner
            .states
            .lock()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        let policy_file = self
            .inner
            .policy_file
            .as_ref()
            .ok_or(AuthorizationError::PolicyPersistenceUnavailable)?;
        if let Err(failure) = policy_file.publish(generation, &replacement) {
            if failure.is_uncertain() {
                self.inner.persistence_failed.store(true, Ordering::Release);
            }
            return Err(PolicyPublicationFailure::authorization_error());
        }
        let replacement_states = replacement
            .principals
            .keys()
            .copied()
            .map(|principal| {
                let state = states
                    .get(&principal)
                    .copied()
                    .unwrap_or_else(PrincipalState::new);
                (principal, state)
            })
            .collect();
        let configured_principals = replacement.principals.len();
        *states = replacement_states;
        *policy = VersionedPolicy {
            generation,
            policy: replacement,
        };
        Ok(PolicyMutation {
            generation,
            configured_principals,
        })
    }

    /// Atomically removes one principal from the runtime authorization policy.
    ///
    /// The removed certificate may still complete its TLS handshake when it
    /// chains to a trusted root, but all later application requests fail policy
    /// admission, including requests sent on an established TLS session.
    /// Already-admitted work is not interrupted.
    ///
    /// # Errors
    ///
    /// Fails closed if the expected generation is stale, the principal is not
    /// present, removal would leave no operator, the generation is exhausted,
    /// or synchronization state is unavailable. Any publication failure
    /// poisons new admission until restart; restart reloads whichever complete
    /// policy file the filesystem made authoritative.
    pub fn revoke_principal(
        &self,
        expected_generation: u64,
        principal: &CertificatePrincipal,
    ) -> Result<PolicyMutation, AuthorizationError> {
        let mut policy = self
            .inner
            .policy
            .write()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        if self.inner.persistence_failed.load(Ordering::Acquire) {
            return Err(AuthorizationError::PolicyPersistenceUnavailable);
        }
        if policy.generation != expected_generation {
            return Err(AuthorizationError::PolicyGenerationMismatch);
        }
        if !policy.policy.principals.contains_key(principal) {
            return Err(AuthorizationError::UnknownPrincipal);
        }
        let remaining_operator = policy
            .policy
            .principals
            .iter()
            .any(|(candidate, entry)| candidate != principal && entry.role == Role::Operator);
        if !remaining_operator {
            return Err(AuthorizationError::PolicyRequiresOperator);
        }
        let generation = policy
            .generation
            .checked_add(1)
            .ok_or(AuthorizationError::PolicyGenerationExhausted)?;
        let mut states = self
            .inner
            .states
            .lock()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        let mut replacement = policy.policy.clone();
        replacement.principals.remove(principal);
        let policy_file = self
            .inner
            .policy_file
            .as_ref()
            .ok_or(AuthorizationError::PolicyPersistenceUnavailable)?;
        if let Err(failure) = policy_file.publish(generation, &replacement) {
            if failure.is_uncertain() {
                self.inner.persistence_failed.store(true, Ordering::Release);
            }
            return Err(PolicyPublicationFailure::authorization_error());
        }
        policy.policy.principals.remove(principal);
        states.remove(principal);
        policy.generation = generation;
        Ok(PolicyMutation {
            generation,
            configured_principals: policy.policy.principals.len(),
        })
    }
}

fn validate_runtime_policy(policy: &AuthorizationPolicy) -> Result<(), AuthorizationError> {
    validate_seed_policy(policy)?;
    if !policy
        .principals
        .values()
        .any(|entry| entry.role == Role::Operator)
    {
        return Err(AuthorizationError::PolicyRequiresOperator);
    }
    Ok(())
}

fn validate_seed_policy(policy: &AuthorizationPolicy) -> Result<(), AuthorizationError> {
    if policy.principals.is_empty() {
        return Err(AuthorizationError::EmptyPolicy);
    }
    if policy.principals.len() > MAX_POLICY_PRINCIPALS {
        return Err(AuthorizationError::TooManyPrincipals);
    }
    if policy.principals.values().any(|entry| {
        entry.limits.max_concurrent_requests().get() > super::MAX_POLICY_CONCURRENT_REQUESTS
            || entry.limits.max_requests_per_window().get() > super::MAX_POLICY_REQUESTS_PER_WINDOW
            || entry.limits.request_window() > super::MAX_POLICY_REQUEST_WINDOW
            || entry.limits.max_results_per_request().get() > super::MAX_POLICY_RESULTS_PER_REQUEST
            || entry.limits.max_response_bytes_per_request().get()
                > super::MAX_RESPONSE_STREAM_BYTES
    }) {
        return Err(AuthorizationError::PolicyLimitOutOfRange);
    }
    Ok(())
}

impl fmt::Debug for AuthorizationGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let configured_principals = self
            .inner
            .policy
            .read()
            .map_or(0, |policy| policy.policy.principals.len());
        formatter
            .debug_struct("AuthorizationGate")
            .field("configured_principals", &configured_principals)
            .finish_non_exhaustive()
    }
}

/// An admitted operation's optional query slot and output limits.
#[must_use = "dropping the permit immediately releases the admission"]
pub struct AdmissionPermit {
    inner: Arc<GateInner>,
    principal: CertificatePrincipal,
    limits: PrincipalLimits,
    query_slot: bool,
}

impl AdmissionPermit {
    /// Checks a measured result count against this request's policy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::ResultLimitExceeded`] when the count is
    /// above the configured per-request limit.
    pub fn check_result_count(&self, count: ResultCount) -> Result<(), AuthorizationError> {
        if count.get() > self.limits.max_results_per_request.get() {
            return Err(AuthorizationError::ResultLimitExceeded);
        }
        Ok(())
    }

    /// Checks an encoded response size against this request's policy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::ResponseByteLimitExceeded`] when the size
    /// is above the configured per-request limit.
    pub fn check_response_bytes(&self, bytes: ResponseByteCount) -> Result<(), AuthorizationError> {
        if bytes.get() > self.limits.max_response_bytes_per_request.get() {
            return Err(AuthorizationError::ResponseByteLimitExceeded);
        }
        Ok(())
    }
}

impl fmt::Debug for AdmissionPermit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionPermit")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if !self.query_slot {
            return;
        }
        let Ok(mut states) = self.inner.states.lock() else {
            return;
        };
        let Some(state) = states.get_mut(&self.principal) else {
            return;
        };
        state.active_requests = state.active_requests.saturating_sub(1);
    }
}

/// A policy construction or admission failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthorizationError {
    /// A policy listed one identity more than once.
    #[error("authorization policy contains a duplicate principal")]
    DuplicatePrincipal,
    /// A runtime replacement did not name any identities.
    #[error("authorization policy must contain a principal")]
    EmptyPolicy,
    /// A runtime replacement exceeded the fixed principal bound.
    #[error("authorization policy contains too many principals")]
    TooManyPrincipals,
    /// A runtime mutation would leave no operator able to recover policy control.
    #[error("authorization policy must retain an operator")]
    PolicyRequiresOperator,
    /// One policy quota exceeds the supported runtime envelope.
    #[error("authorization policy limit is outside the supported envelope")]
    PolicyLimitOutOfRange,
    /// The caller based a mutation on an out-of-date policy generation.
    #[error("authorization policy generation does not match")]
    PolicyGenerationMismatch,
    /// The policy generation cannot be advanced without wrapping.
    #[error("authorization policy generation is exhausted")]
    PolicyGenerationExhausted,
    /// Durable policy state was missing after initialization, malformed,
    /// noncanonical, or unsafe.
    #[error("persisted authorization policy is invalid")]
    InvalidPersistedPolicy,
    /// Durable policy state could not be read or atomically published.
    #[error("authorization policy persistence is unavailable")]
    PolicyPersistenceUnavailable,
    /// A configured request-rate window was zero.
    #[error("request-rate window must be non-zero")]
    InvalidRequestWindow,
    /// A response budget could not carry the minimum supported terminal frame.
    #[error("response byte limit is below the supported minimum")]
    ResponseByteLimitTooSmall,
    /// The authenticated identity has no policy entry.
    #[error("principal is not authorized")]
    UnknownPrincipal,
    /// The principal's role does not allow the requested operation.
    #[error("operation is not authorized")]
    OperationDenied,
    /// The principal is already using every concurrency slot.
    #[error("concurrent-request limit exceeded")]
    ConcurrentRequestLimitExceeded,
    /// The principal used every request admission in the current window.
    #[error("request-rate limit exceeded")]
    RequestRateLimitExceeded,
    /// A response contained too many results.
    #[error("result limit exceeded")]
    ResultLimitExceeded,
    /// An encoded response exceeded its byte limit.
    #[error("response byte limit exceeded")]
    ResponseByteLimitExceeded,
    /// The injected monotonic clock moved backwards.
    #[error("monotonic clock moved backwards")]
    ClockMovedBackwards,
    /// Internal synchronization state is unavailable, so admission failed closed.
    #[error("authorization synchronization unavailable")]
    SynchronizationUnavailable,
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroUsize,
        panic::{AssertUnwindSafe, catch_unwind},
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
        time::Duration,
    };

    use super::*;

    #[derive(Debug, Default)]
    struct ManualClock {
        nanoseconds: AtomicU64,
    }

    impl ManualClock {
        fn advance(&self, duration: Duration) {
            let nanoseconds = u64::try_from(duration.as_nanos())
                .expect("test duration must fit in u64 nanoseconds");
            self.nanoseconds.fetch_add(nanoseconds, Ordering::Relaxed);
        }

        fn set(&self, duration: Duration) {
            let nanoseconds = u64::try_from(duration.as_nanos())
                .expect("test duration must fit in u64 nanoseconds");
            self.nanoseconds.store(nanoseconds, Ordering::Relaxed);
        }
    }

    impl MonotonicClock for ManualClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::new(Duration::from_nanos(
                self.nanoseconds.load(Ordering::Relaxed),
            ))
        }
    }

    fn principal(value: u8) -> CertificatePrincipal {
        CertificatePrincipal([value; 32])
    }

    fn nonzero(value: usize) -> NonZeroUsize {
        NonZeroUsize::new(value).expect("test limits are non-zero")
    }

    fn limits(concurrent: usize, rate: usize) -> PrincipalLimits {
        PrincipalLimits::new(
            nonzero(concurrent),
            nonzero(rate),
            Duration::from_secs(10),
            nonzero(3),
            nonzero(512),
        )
        .expect("test limits are valid")
    }

    fn gate(
        entries: impl IntoIterator<Item = PolicyEntry>,
    ) -> (AuthorizationGate, Arc<ManualClock>) {
        let policy = AuthorizationPolicy::new(entries).expect("test policy is valid");
        let clock = Arc::new(ManualClock::default());
        let gate = AuthorizationGate::with_clock(policy, clock.clone());
        (gate, clock)
    }

    fn durable_gate(
        entries: impl IntoIterator<Item = PolicyEntry>,
    ) -> (AuthorizationGate, Arc<ManualClock>, tempfile::TempDir) {
        let policy = AuthorizationPolicy::new(entries).expect("test policy is valid");
        let clock = Arc::new(ManualClock::default());
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let gate = AuthorizationGate::open_durable_with_clock(
            policy,
            directory.path().join("authorization-policy.json"),
            clock.clone(),
        )
        .expect("durable test gate");
        (gate, clock, directory)
    }

    #[test]
    fn role_operation_matrix_is_exhaustive() {
        let cases = [
            (Role::Reader, Operation::Probe, true),
            (Role::Reader, Operation::ReadQuery, true),
            (Role::Reader, Operation::WriteQuery, false),
            (Role::Reader, Operation::Cancel, true),
            (Role::Reader, Operation::Admin, false),
            (Role::Reader, Operation::Monitor, false),
            (Role::Writer, Operation::Probe, true),
            (Role::Writer, Operation::ReadQuery, true),
            (Role::Writer, Operation::WriteQuery, true),
            (Role::Writer, Operation::Cancel, true),
            (Role::Writer, Operation::Admin, false),
            (Role::Writer, Operation::Monitor, false),
            (Role::Operator, Operation::Probe, true),
            (Role::Operator, Operation::ReadQuery, true),
            (Role::Operator, Operation::WriteQuery, true),
            (Role::Operator, Operation::Cancel, true),
            (Role::Operator, Operation::Admin, true),
            (Role::Operator, Operation::Monitor, true),
        ];
        for (role, operation, expected) in cases {
            assert_eq!(role.allows(operation), expected, "{role:?} {operation:?}");
        }
    }

    #[test]
    fn unknown_principals_and_denied_operations_fail_closed() {
        let known = principal(1);
        let (gate, _) = gate([PolicyEntry::new(known, Role::Reader, limits(1, 2))]);

        assert!(matches!(
            gate.admit(&principal(2), Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert!(matches!(
            gate.admit(&known, Operation::WriteQuery),
            Err(AuthorizationError::OperationDenied)
        ));
    }

    #[test]
    fn concurrency_is_released_by_raii() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 3))]);
        let permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("first request is admitted");
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
        drop(permit);
        let _permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("dropping the permit releases its slot");
    }

    #[test]
    fn control_operations_do_not_consume_or_depend_on_query_allowances() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let _query = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("query uses the only slot and rate allowance");

        let probe = gate
            .admit(&identity, Operation::Probe)
            .expect("probe bypasses query saturation");
        let cancel = gate
            .admit(&identity, Operation::Cancel)
            .expect("cancel bypasses query saturation");
        drop((probe, cancel));
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
    }

    #[test]
    fn rate_limit_rolls_over_at_window_boundary() {
        let identity = principal(1);
        let (gate, clock) = gate([PolicyEntry::new(identity, Role::Reader, limits(2, 2))]);
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("request one"),
        );
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("request two"),
        );
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::RequestRateLimitExceeded)
        ));
        clock.advance(Duration::from_secs(10));
        let _permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("a new window restores admission");
    }

    #[test]
    fn output_limits_use_distinct_measurement_types() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("request is admitted");

        assert_eq!(permit.check_result_count(ResultCount::new(3)), Ok(()));
        assert_eq!(
            permit.check_result_count(ResultCount::new(4)),
            Err(AuthorizationError::ResultLimitExceeded)
        );
        assert_eq!(
            permit.check_response_bytes(ResponseByteCount::new(512)),
            Ok(())
        );
        assert_eq!(
            permit.check_response_bytes(ResponseByteCount::new(513)),
            Err(AuthorizationError::ResponseByteLimitExceeded)
        );
    }

    #[test]
    fn exhaustion_is_isolated_between_principals() {
        let first = principal(1);
        let second = principal(2);
        let (gate, _) = gate([
            PolicyEntry::new(first, Role::Reader, limits(1, 1)),
            PolicyEntry::new(second, Role::Reader, limits(1, 1)),
        ]);
        let _first_permit = gate
            .admit(&first, Operation::ReadQuery)
            .expect("first admitted");
        assert!(matches!(
            gate.admit(&first, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
        let _second_permit = gate
            .admit(&second, Operation::ReadQuery)
            .expect("second principal is independent");
    }

    #[test]
    fn untrusted_identities_cannot_grow_runtime_state() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        assert_eq!(gate.state_entries(), 1);
        for value in 2..=100 {
            assert!(matches!(
                gate.admit(&principal(value), Operation::Probe),
                Err(AuthorizationError::UnknownPrincipal)
            ));
        }
        assert_eq!(gate.state_entries(), 1);
    }

    #[test]
    fn duplicate_policy_entries_are_rejected() {
        let identity = principal(1);
        let entry = PolicyEntry::new(identity, Role::Reader, limits(1, 1));
        assert!(matches!(
            AuthorizationPolicy::new([entry, entry]),
            Err(AuthorizationError::DuplicatePrincipal)
        ));
    }

    #[test]
    fn policy_replacement_is_atomic_versioned_and_preserves_quota_state() {
        let operator = principal(1);
        let reader = principal(2);
        let newcomer = principal(3);
        let (gate, _, _directory) = durable_gate([
            PolicyEntry::new(operator, Role::Operator, limits(2, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 1)),
        ]);
        drop(
            gate.admit(&reader, Operation::ReadQuery)
                .expect("reader consumes its rate allowance"),
        );
        let replacement = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(2, 10)),
            PolicyEntry::new(reader, Role::Writer, limits(1, 1)),
            PolicyEntry::new(newcomer, Role::Reader, limits(1, 1)),
        ])
        .expect("replacement policy");
        let mutation = gate
            .replace_policy(0, replacement)
            .expect("matching generation replaces policy");
        assert_eq!(mutation.generation(), 1);
        assert_eq!(mutation.configured_principals(), 3);
        assert_eq!(gate.generation(), Ok(1));
        assert!(matches!(
            gate.admit(&reader, Operation::WriteQuery),
            Err(AuthorizationError::RequestRateLimitExceeded)
        ));
        assert!(gate.admit(&newcomer, Operation::ReadQuery).is_ok());

        let stale = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(2, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 1)),
        ])
        .expect("stale replacement");
        assert!(matches!(
            gate.replace_policy(0, stale),
            Err(AuthorizationError::PolicyGenerationMismatch)
        ));
        assert_eq!(gate.generation(), Ok(1));
        assert!(gate.admit(&newcomer, Operation::Probe).is_ok());
    }

    #[test]
    fn revocation_denies_later_admission_without_invalidating_existing_permit() {
        let operator = principal(1);
        let reader = principal(2);
        let (gate, _, _directory) = durable_gate([
            PolicyEntry::new(operator, Role::Operator, limits(2, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ]);
        let admitted = gate
            .admit(&reader, Operation::ReadQuery)
            .expect("request admitted before revocation");
        let mutation = gate.revoke_principal(0, &reader).expect("reader revoked");
        assert_eq!(mutation.generation(), 1);
        assert_eq!(mutation.configured_principals(), 1);
        assert!(matches!(
            gate.admit(&reader, Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert_eq!(admitted.check_result_count(ResultCount::new(1)), Ok(()));
        drop(admitted);
        assert_eq!(gate.state_entries(), 1);
    }

    #[test]
    fn self_revocation_succeeds_only_when_another_operator_remains() {
        let first_operator = principal(1);
        let second_operator = principal(2);
        let (gate, _, _directory) = durable_gate([
            PolicyEntry::new(first_operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(second_operator, Role::Operator, limits(1, 10)),
        ]);

        let mutation = gate
            .revoke_principal(0, &first_operator)
            .expect("another operator keeps policy control available");
        assert_eq!(mutation.generation(), 1);
        assert!(matches!(
            gate.admit(&first_operator, Operation::Admin),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert!(gate.admit(&second_operator, Operation::Admin).is_ok());
        assert!(matches!(
            gate.revoke_principal(1, &second_operator),
            Err(AuthorizationError::PolicyRequiresOperator)
        ));
        assert_eq!(gate.generation(), Ok(1));
    }

    #[test]
    fn durable_policy_replacement_and_revocation_survive_reconstruction() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory.path().join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let writer = principal(3);
        let configured_policy = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let gate = AuthorizationGate::open_durable(configured_policy.clone(), &path)
            .expect("absent policy file selects configured policy");
        let replacement = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            PolicyEntry::new(writer, Role::Writer, limits(2, 4)),
        ])
        .expect("replacement policy");
        gate.replace_policy(0, replacement)
            .expect("replacement is durably published");
        drop(gate);

        let reconstructed = AuthorizationGate::open_durable(configured_policy.clone(), &path)
            .expect("published replacement loads");
        assert_eq!(reconstructed.generation(), Ok(1));
        assert!(reconstructed.admit(&writer, Operation::WriteQuery).is_ok());
        reconstructed
            .revoke_principal(1, &reader)
            .expect("revocation is durably published");
        drop(reconstructed);

        let reconstructed = AuthorizationGate::open_durable(configured_policy, &path)
            .expect("published revocation loads");
        assert_eq!(reconstructed.generation(), Ok(2));
        assert!(matches!(
            reconstructed.admit(&reader, Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert!(reconstructed.admit(&writer, Operation::WriteQuery).is_ok());
    }

    #[test]
    fn initialized_policy_store_rejects_a_missing_policy() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory.path().join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let configured = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let gate = AuthorizationGate::open_durable(configured.clone(), &path)
            .expect("uninitialized store uses configured policy");
        gate.revoke_principal(0, &reader)
            .expect("revocation initializes durable policy state");
        drop(gate);

        let marker = policy_marker_path(&path).expect("marker path");
        assert!(marker.is_file());
        std::fs::remove_file(&path).expect("simulate policy loss");
        assert!(matches!(
            AuthorizationGate::open_durable(configured, &path),
            Err(AuthorizationError::InvalidPersistedPolicy)
        ));
    }

    #[test]
    fn initialized_policy_store_rejects_missing_or_corrupt_marker() {
        for corrupt in [false, true] {
            let directory = tempfile::tempdir().expect("temporary policy directory");
            let path = directory.path().join("authorization-policy.json");
            let operator = principal(1);
            let reader = principal(2);
            let configured = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy");
            let gate = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("uninitialized store uses configured policy");
            gate.revoke_principal(0, &reader)
                .expect("revocation initializes durable policy state");
            drop(gate);

            let marker = policy_marker_path(&path).expect("marker path");
            if corrupt {
                std::fs::write(&marker, b"invalid-marker").expect("corrupt marker");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))
                        .expect("restore private marker permissions");
                }
            } else {
                std::fs::remove_file(&marker).expect("remove marker");
            }
            assert!(matches!(
                AuthorizationGate::open_durable(configured, &path),
                Err(AuthorizationError::InvalidPersistedPolicy)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_publication_sets_exact_permissions_under_restrictive_umask() {
        const CHILD_DIRECTORY: &str = "MOIRAI_POLICY_UMASK_TEST_DIRECTORY";

        let directory = tempfile::tempdir().expect("temporary policy directory");
        let output = Command::new(std::env::current_exe().expect("current test executable"))
            .arg("--exact")
            .arg("security::tests::restrictive_umask_publication_child")
            .arg("--nocapture")
            .env(CHILD_DIRECTORY, directory.path())
            .output()
            .expect("run isolated umask test");
        assert!(
            output.status.success(),
            "isolated umask test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn restrictive_umask_publication_child() {
        use std::os::unix::fs::PermissionsExt;

        const CHILD_DIRECTORY: &str = "MOIRAI_POLICY_UMASK_TEST_DIRECTORY";
        let Some(directory) = std::env::var_os(CHILD_DIRECTORY) else {
            return;
        };
        let _previous = rustix::process::umask(Mode::from_bits_retain(0o777));
        let path = PathBuf::from(directory).join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let configured = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let gate =
            AuthorizationGate::open_durable(configured.clone(), &path).expect("open policy store");
        gate.revoke_principal(0, &reader)
            .expect("publish under restrictive umask");
        drop(gate);

        let marker = policy_marker_path(&path).expect("marker path");
        for published in [&marker, &path] {
            let metadata = std::fs::metadata(published).expect("published metadata");
            assert!(metadata.file_type().is_file());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        let reopened =
            AuthorizationGate::open_durable(configured, &path).expect("published policy reopens");
        assert_eq!(reopened.generation(), Ok(1));
        assert!(matches!(
            reopened.admit(&reader, Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
    }

    #[test]
    fn durable_policy_startup_rejects_noncanonical_and_unsafe_files() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory.path().join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let configured =
            AuthorizationPolicy::new([PolicyEntry::new(operator, Role::Operator, limits(1, 10))])
                .expect("configured policy");
        let gate = AuthorizationGate::open_durable(
            AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("seed policy"),
            &path,
        )
        .expect("open policy store");
        gate.revoke_principal(0, &reader)
            .expect("publish canonical policy");
        drop(gate);
        let canonical = std::fs::read(&path).expect("read canonical policy");
        let mut noncanonical = canonical.clone();
        noncanonical.push(b'\n');
        std::fs::write(&path, noncanonical).expect("write noncanonical policy");
        assert!(matches!(
            AuthorizationGate::open_durable(configured.clone(), &path),
            Err(AuthorizationError::InvalidPersistedPolicy)
        ));

        std::fs::remove_file(&path).expect("remove invalid policy");
        std::fs::write(&path, &canonical).expect("write policy with unsafe permissions");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let mut permissions = std::fs::metadata(&path)
                .expect("policy metadata")
                .permissions();
            permissions.set_mode(0o644);
            std::fs::set_permissions(&path, permissions).expect("set unsafe permissions");
            assert!(matches!(
                AuthorizationGate::open_durable(configured.clone(), &path),
                Err(AuthorizationError::InvalidPersistedPolicy)
            ));
            std::fs::remove_file(&path).expect("remove unsafe policy");
            let target = directory.path().join("policy-target.json");
            std::fs::write(&target, &canonical).expect("write symlink target");
            symlink(&target, &path).expect("create policy symlink");
            assert!(matches!(
                AuthorizationGate::open_durable(configured.clone(), &path),
                Err(AuthorizationError::InvalidPersistedPolicy)
            ));
            std::fs::remove_file(&path).expect("remove policy symlink");
        }
        #[cfg(not(unix))]
        std::fs::remove_file(&path).expect("remove policy fixture");
        std::fs::create_dir(&path).expect("create unsafe policy path");
        assert!(matches!(
            AuthorizationGate::open_durable(configured, &path),
            Err(AuthorizationError::InvalidPersistedPolicy)
        ));
    }

    #[test]
    fn safe_prepublication_failure_keeps_the_prior_policy_usable() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory
            .path()
            .join("missing-parent")
            .join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let configured = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let gate = AuthorizationGate::open_durable(configured, &path)
            .expect("missing file selects configured policy");
        assert!(matches!(
            gate.revoke_principal(0, &reader),
            Err(AuthorizationError::PolicyPersistenceUnavailable)
        ));
        assert_eq!(gate.generation(), Ok(0));
        assert!(gate.admit(&operator, Operation::Admin).is_ok());
        assert!(gate.admit(&reader, Operation::Probe).is_ok());

        std::fs::create_dir(path.parent().expect("policy parent"))
            .expect("make publication destination available");
        let configured = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let restarted = AuthorizationGate::open_durable(configured, &path)
            .expect("restart recovers the last certain policy");
        assert_eq!(restarted.generation(), Ok(0));
        assert!(restarted.admit(&reader, Operation::Probe).is_ok());
    }

    #[test]
    fn established_policy_prepublication_faults_preserve_the_prior_generation() {
        let safe_points = [
            PolicyFaultPoint::Permission,
            PolicyFaultPoint::Write,
            PolicyFaultPoint::Flush,
            PolicyFaultPoint::FileSync,
            PolicyFaultPoint::Rename,
        ];
        for point in safe_points {
            let directory = tempfile::tempdir().expect("temporary policy directory");
            let path = directory.path().join("authorization-policy.json");
            let operator = principal(1);
            let reader = principal(2);
            let configured = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy");
            let gate = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("open policy store");
            gate.replace_policy(0, configured.clone())
                .expect("establish generation one");
            drop(gate);

            let gate = AuthorizationGate::open_durable_with_fault_plan(
                configured.clone(),
                path.clone(),
                PolicyFaultPlan::once(PolicyArtifact::Policy, point),
            )
            .expect("open faulted policy store");
            let error = gate
                .revoke_principal(1, &reader)
                .expect_err("prepublication fault rejects mutation");
            assert_eq!(
                error.to_string(),
                "authorization policy persistence is unavailable"
            );
            assert_eq!(gate.generation(), Ok(1), "fault point {point:?}");
            assert!(gate.admit(&reader, Operation::Probe).is_ok());
            drop(gate);

            let restarted = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("prior generation reopens");
            assert_eq!(restarted.generation(), Ok(1), "fault point {point:?}");
            assert!(restarted.admit(&reader, Operation::Probe).is_ok());
        }
    }

    #[test]
    fn policy_directory_sync_fault_poisoning_recovers_the_published_generation() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory.path().join("authorization-policy.json");
        let operator = principal(1);
        let reader = principal(2);
        let configured = AuthorizationPolicy::new([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ])
        .expect("configured policy");
        let gate =
            AuthorizationGate::open_durable(configured.clone(), &path).expect("open policy store");
        gate.replace_policy(0, configured.clone())
            .expect("establish generation one");
        drop(gate);

        let gate = AuthorizationGate::open_durable_with_fault_plan(
            configured.clone(),
            path.clone(),
            PolicyFaultPlan::once(PolicyArtifact::Policy, PolicyFaultPoint::DirectorySync),
        )
        .expect("open faulted policy store");
        assert!(matches!(
            gate.revoke_principal(1, &reader),
            Err(AuthorizationError::PolicyPersistenceUnavailable)
        ));
        assert!(matches!(
            gate.generation(),
            Err(AuthorizationError::PolicyPersistenceUnavailable)
        ));
        assert!(matches!(
            gate.admit(&operator, Operation::Admin),
            Err(AuthorizationError::PolicyPersistenceUnavailable)
        ));
        drop(gate);

        let restarted = AuthorizationGate::open_durable(configured, &path)
            .expect("complete renamed policy reopens");
        assert_eq!(restarted.generation(), Ok(2));
        assert!(matches!(
            restarted.admit(&reader, Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
    }

    #[test]
    fn replacement_faults_preserve_or_publish_one_complete_generation() {
        for (point, expected_generation) in [
            (PolicyFaultPoint::Write, 1),
            (PolicyFaultPoint::DirectorySync, 2),
        ] {
            let directory = tempfile::tempdir().expect("temporary policy directory");
            let path = directory.path().join("authorization-policy.json");
            let operator = principal(1);
            let reader = principal(2);
            let writer = principal(3);
            let configured = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy");
            let gate = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("open policy store");
            gate.replace_policy(0, configured.clone())
                .expect("establish generation one");
            drop(gate);

            let replacement = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(writer, Role::Writer, limits(1, 10)),
            ])
            .expect("replacement policy");
            let gate = AuthorizationGate::open_durable_with_fault_plan(
                configured.clone(),
                path.clone(),
                PolicyFaultPlan::once(PolicyArtifact::Policy, point),
            )
            .expect("open faulted policy store");
            assert!(matches!(
                gate.replace_policy(1, replacement),
                Err(AuthorizationError::PolicyPersistenceUnavailable)
            ));
            if point == PolicyFaultPoint::Write {
                assert_eq!(gate.generation(), Ok(1));
                assert!(gate.admit(&reader, Operation::Probe).is_ok());
            } else {
                assert!(matches!(
                    gate.generation(),
                    Err(AuthorizationError::PolicyPersistenceUnavailable)
                ));
            }
            drop(gate);

            let restarted = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("one complete generation reopens");
            assert_eq!(restarted.generation(), Ok(expected_generation));
            if expected_generation == 1 {
                assert!(restarted.admit(&reader, Operation::Probe).is_ok());
                assert!(matches!(
                    restarted.admit(&writer, Operation::WriteQuery),
                    Err(AuthorizationError::UnknownPrincipal)
                ));
            } else {
                assert!(matches!(
                    restarted.admit(&reader, Operation::Probe),
                    Err(AuthorizationError::UnknownPrincipal)
                ));
                assert!(restarted.admit(&writer, Operation::WriteQuery).is_ok());
            }
        }
    }

    #[test]
    fn initialization_faults_never_partially_activate_a_policy() {
        let safe_points = [
            PolicyFaultPoint::Permission,
            PolicyFaultPoint::Write,
            PolicyFaultPoint::Flush,
            PolicyFaultPoint::FileSync,
            PolicyFaultPoint::Rename,
        ];
        for point in safe_points {
            let directory = tempfile::tempdir().expect("temporary policy directory");
            let path = directory.path().join("authorization-policy.json");
            let operator = principal(1);
            let reader = principal(2);
            let configured = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy");
            let gate = AuthorizationGate::open_durable_with_fault_plan(
                configured.clone(),
                path.clone(),
                PolicyFaultPlan::once(PolicyArtifact::Marker, point),
            )
            .expect("open uninitialized policy store");
            assert!(matches!(
                gate.revoke_principal(0, &reader),
                Err(AuthorizationError::PolicyPersistenceUnavailable)
            ));
            assert_eq!(gate.generation(), Ok(0), "fault point {point:?}");
            assert!(gate.admit(&reader, Operation::Probe).is_ok());
            drop(gate);

            let restarted = AuthorizationGate::open_durable(configured.clone(), &path)
                .expect("configured generation remains authoritative");
            assert_eq!(restarted.generation(), Ok(0), "fault point {point:?}");
            assert!(restarted.admit(&reader, Operation::Probe).is_ok());
        }
    }

    #[test]
    fn initialization_uncertainty_fails_closed_until_restart_resolution() {
        for (artifact, point, restart_generation) in [
            (
                PolicyArtifact::Marker,
                PolicyFaultPoint::DirectorySync,
                None,
            ),
            (PolicyArtifact::Policy, PolicyFaultPoint::Write, None),
            (
                PolicyArtifact::Policy,
                PolicyFaultPoint::DirectorySync,
                Some(1),
            ),
        ] {
            let directory = tempfile::tempdir().expect("temporary policy directory");
            let path = directory.path().join("authorization-policy.json");
            let operator = principal(1);
            let reader = principal(2);
            let configured = AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy");
            let gate = AuthorizationGate::open_durable_with_fault_plan(
                configured.clone(),
                path.clone(),
                PolicyFaultPlan::once(artifact, point),
            )
            .expect("open faulted policy store");
            assert!(matches!(
                gate.revoke_principal(0, &reader),
                Err(AuthorizationError::PolicyPersistenceUnavailable)
            ));
            assert!(matches!(
                gate.admit(&operator, Operation::Admin),
                Err(AuthorizationError::PolicyPersistenceUnavailable)
            ));
            drop(gate);

            match restart_generation {
                Some(generation) => {
                    let restarted = AuthorizationGate::open_durable(configured, &path)
                        .expect("complete published policy reopens");
                    assert_eq!(restarted.generation(), Ok(generation));
                    assert!(matches!(
                        restarted.admit(&reader, Operation::Probe),
                        Err(AuthorizationError::UnknownPrincipal)
                    ));
                }
                None => assert!(matches!(
                    AuthorizationGate::open_durable(configured, &path),
                    Err(AuthorizationError::InvalidPersistedPolicy)
                )),
            }
        }
    }

    #[test]
    fn policy_mutations_reject_lockout_and_invalid_targets_without_change() {
        let operator = principal(1);
        let reader = principal(2);
        let (gate, _) = gate([
            PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
            PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
        ]);
        let without_operator =
            AuthorizationPolicy::new([PolicyEntry::new(reader, Role::Writer, limits(1, 10))])
                .expect("structurally valid replacement");
        assert!(matches!(
            gate.replace_policy(0, without_operator),
            Err(AuthorizationError::PolicyRequiresOperator)
        ));
        assert!(matches!(
            gate.revoke_principal(0, &operator),
            Err(AuthorizationError::PolicyRequiresOperator)
        ));
        assert!(matches!(
            gate.revoke_principal(0, &principal(9)),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert_eq!(gate.generation(), Ok(0));
        assert!(gate.admit(&operator, Operation::Admin).is_ok());
        assert!(gate.admit(&reader, Operation::ReadQuery).is_ok());
    }

    #[test]
    fn policy_mutation_requires_a_durable_publication_target() {
        let operator = principal(1);
        let reader = principal(2);
        let gate = AuthorizationGate::new(
            AuthorizationPolicy::new([
                PolicyEntry::new(operator, Role::Operator, limits(1, 10)),
                PolicyEntry::new(reader, Role::Reader, limits(1, 10)),
            ])
            .expect("configured policy"),
        );
        assert!(matches!(
            gate.revoke_principal(0, &reader),
            Err(AuthorizationError::PolicyPersistenceUnavailable)
        ));
        assert_eq!(gate.generation(), Ok(0));
        assert!(gate.admit(&reader, Operation::Probe).is_ok());
    }

    #[test]
    fn durable_seed_without_operator_remains_compatible_but_cannot_be_persisted() {
        let directory = tempfile::tempdir().expect("temporary policy directory");
        let path = directory.path().join("authorization-policy.json");
        let reader = principal(2);
        let configured =
            AuthorizationPolicy::new([PolicyEntry::new(reader, Role::Reader, limits(1, 10))])
                .expect("configured seed policy");
        let gate = AuthorizationGate::open_durable(configured.clone(), &path)
            .expect("operator-free configured seed remains supported");
        assert!(gate.admit(&reader, Operation::Probe).is_ok());
        assert!(matches!(
            gate.replace_policy(0, configured),
            Err(AuthorizationError::PolicyRequiresOperator)
        ));
        assert!(!path.exists());
        assert!(!policy_marker_path(&path).expect("marker path").exists());
    }

    #[test]
    fn runtime_policy_size_and_empty_bounds_are_enforced_before_mutation() {
        let operator = principal(1);
        let (gate, _) = gate([PolicyEntry::new(operator, Role::Operator, limits(1, 10))]);
        let empty = AuthorizationPolicy::new([]).expect("empty structural policy");
        assert!(matches!(
            gate.replace_policy(0, empty),
            Err(AuthorizationError::EmptyPolicy)
        ));

        let entries = (0..=MAX_POLICY_PRINCIPALS).map(|value| {
            let mut digest = [0_u8; 32];
            digest[..8].copy_from_slice(
                &u64::try_from(value)
                    .expect("test index fits u64")
                    .to_be_bytes(),
            );
            PolicyEntry::new(CertificatePrincipal(digest), Role::Operator, limits(1, 10))
        });
        let oversized = AuthorizationPolicy::new(entries).expect("unique oversized policy");
        assert!(matches!(
            gate.replace_policy(0, oversized),
            Err(AuthorizationError::TooManyPrincipals)
        ));
        assert_eq!(gate.generation(), Ok(0));
        assert_eq!(gate.state_entries(), 1);
    }

    #[test]
    fn backwards_clock_fails_closed() {
        let identity = principal(1);
        let (gate, clock) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 2))]);
        clock.set(Duration::from_secs(5));
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("first request"),
        );
        clock.set(Duration::from_secs(4));
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ClockMovedBackwards)
        ));
    }

    #[test]
    fn poisoned_state_fails_closed() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let inner = Arc::clone(&gate.inner);
        let poison = catch_unwind(AssertUnwindSafe(|| {
            let _guard = inner.states.lock().expect("state lock starts healthy");
            panic!("poison test lock");
        }));
        assert!(poison.is_err());
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::SynchronizationUnavailable)
        ));
    }

    #[test]
    fn zero_rate_window_is_rejected() {
        assert_eq!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::ZERO,
                nonzero(1),
                nonzero(1),
            ),
            Err(AuthorizationError::InvalidRequestWindow)
        );
    }

    #[test]
    fn response_byte_limit_enforces_minimum_frame_boundary() {
        assert_eq!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::from_secs(1),
                nonzero(1),
                nonzero(511),
            ),
            Err(AuthorizationError::ResponseByteLimitTooSmall)
        );
        assert!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::from_secs(1),
                nonzero(1),
                nonzero(512),
            )
            .is_ok()
        );
    }
}
