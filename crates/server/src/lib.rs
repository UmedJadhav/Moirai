//! Validated lifecycle orchestration for the deployable service process.

#![forbid(unsafe_code)]

pub mod config;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use config::{ConfigError, SecretProvider, SecretProviderError, TlsConfig};
use moirai_backup::{BackupOptions, create_backup_from_open_store, validate_operator_directory};
use moirai_core_types::TensorData;
use moirai_durable_store::{
    DurableError, DurableStore, LifecycleOutcome, LifecyclePolicy, SnapshotTrigger,
};
use moirai_network::{
    Administration, AdministrationError, AdministrationRequest, AdministrationResponse,
    NetworkError, ReloadableServerTlsConfig, ServerTlsConfig, ServiceLifecycle, ServiceState,
    ShutdownReport as NetworkShutdownReport, security::AuthorizationError,
};
use moirai_observability::{
    Correlation, EventName, Labels, Layer, Measurement, MetricName, Observation, Observer,
    Operation, Outcome, SpanName, SpanOutcome, SpanSpec, Subject,
};
use moirai_store_validator::{ValidationPolicy, validate_store_with_observer};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
use rustls_pki_types::pem::{PemObject, SectionKind};
use thiserror::Error;

const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

#[expect(dead_code, reason = "course: used when RunningServer startup lands")]
#[derive(Debug)]
struct ServerAdministration {
    state: ServiceState,
    store: DurableStore,
    database_directory: PathBuf,
    backup_root: PathBuf,
    observer: Observer,
    exclusive: Arc<Mutex<()>>,
}

#[expect(dead_code, reason = "course: used when RunningServer startup lands")]
impl ServerAdministration {
    fn new(
        state: ServiceState,
        store: DurableStore,
        database_directory: PathBuf,
        observer: Observer,
        exclusive: Arc<Mutex<()>>,
    ) -> Self {
        let backup_root = database_directory
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("moirai-backups");
        Self {
            state,
            store,
            database_directory,
            backup_root,
            observer,
            exclusive,
        }
    }

    fn require_quiescent(&self) -> Result<(), AdministrationError> {
        if self
            .state
            .lifecycle()
            .map_err(|_| AdministrationError::Failed)?
            != ServiceLifecycle::Draining
            || self.state.active_requests() != 0
        {
            return Err(AdministrationError::NotQuiescent);
        }
        Ok(())
    }

    fn prepare_backup_directories(&self) -> Result<(), AdministrationError> {
        validate_operator_directory(&self.database_directory)
            .map_err(|_| AdministrationError::Failed)?;
        let backup_parent = self
            .backup_root
            .parent()
            .ok_or(AdministrationError::Failed)?;
        validate_operator_directory(backup_parent).map_err(|_| AdministrationError::Failed)?;
        match fs::symlink_metadata(&self.backup_root) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_backup_root(&self.backup_root)?;
            }
            Err(_) => return Err(AdministrationError::Failed),
        }
        validate_operator_directory(&self.backup_root).map_err(|_| AdministrationError::Failed)
    }

    fn status(&self) -> Result<AdministrationResponse, AdministrationError> {
        Ok(AdministrationResponse::Status {
            lifecycle: self
                .state
                .lifecycle()
                .map_err(|_| AdministrationError::Failed)?,
            active_requests: self.state.active_requests(),
            storage_poisoned: self.store.is_poisoned(),
        })
    }
}

impl Administration for ServerAdministration {
    fn execute(
        &self,
        request: AdministrationRequest,
    ) -> Result<AdministrationResponse, AdministrationError> {
        if matches!(request, AdministrationRequest::Status {}) {
            return self.status();
        }
        let _exclusive = self
            .exclusive
            .try_lock()
            .map_err(|_| AdministrationError::Busy)?;
        match request {
            AdministrationRequest::Status {} => self.status(),
            AdministrationRequest::Drain {} => {
                self.state
                    .begin_drain()
                    .map_err(|_| AdministrationError::Failed)?;
                Ok(AdministrationResponse::Drain {
                    lifecycle: ServiceLifecycle::Draining,
                })
            }
            AdministrationRequest::Snapshot {} => {
                let wal_position = self
                    .store
                    .create_snapshot()
                    .map_err(|_| AdministrationError::Failed)?;
                Ok(AdministrationResponse::Snapshot { wal_position })
            }
            AdministrationRequest::Validate {} => {
                self.require_quiescent()?;
                let report = validate_store_with_observer(
                    &self.store,
                    &ValidationPolicy::all(),
                    &self.observer,
                )
                .map_err(|_| AdministrationError::Failed)?;
                Ok(AdministrationResponse::Validate {
                    issues: report.issues().len(),
                    issues_truncated: report.issues_truncated(),
                })
            }
            AdministrationRequest::Backup { name } => {
                self.require_quiescent()?;
                self.prepare_backup_directories()?;
                self.store
                    .create_snapshot()
                    .map_err(|_| AdministrationError::Failed)?;
                let destination = self.backup_root.join(name.as_str());
                let summary = create_backup_from_open_store(
                    &self.store,
                    &self.database_directory,
                    &destination,
                    &BackupOptions::default(),
                )
                .map_err(|_| AdministrationError::Failed)?;
                Ok(AdministrationResponse::Backup {
                    records: summary.record_count(),
                    payload_files: summary.payload_files(),
                    payload_bytes: summary.payload_bytes(),
                    operation_id: None,
                    artifact_id: Some(summary.artifact_id()),
                })
            }
            AdministrationRequest::AuthorizationPolicyStatus {}
            | AdministrationRequest::ReplaceAuthorizationPolicy { .. }
            | AdministrationRequest::RevokePrincipal { .. } => {
                Err(AdministrationError::InvalidArgument)
            }
        }
    }
}

#[cfg(unix)]
fn create_private_backup_root(path: &Path) -> Result<(), AdministrationError> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| AdministrationError::Failed),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(AdministrationError::Failed),
    }
}

#[cfg(not(unix))]
fn create_private_backup_root(path: &Path) -> Result<(), AdministrationError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err(AdministrationError::Failed),
    }
}

#[derive(Clone)]
struct IdentityReloader {
    certificate_chain_path: std::path::PathBuf,
    client_trust_root_path: std::path::PathBuf,
    private_key_reference: config::SecretReference,
    provider: Arc<dyn SecretProvider>,
    transport: ReloadableServerTlsConfig,
}

/// Cloneable control handle for identity reload outside the server's main
/// health and termination loop.
#[derive(Clone)]
pub struct IdentityReloadHandle {
    inner: IdentityReloader,
}

impl fmt::Debug for IdentityReloadHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityReloadHandle")
            .field("generation", &self.inner.transport.generation())
            .finish_non_exhaustive()
    }
}

impl IdentityReloadHandle {
    /// Resolves and atomically publishes a complete identity bundle.
    ///
    /// Callers should execute this potentially blocking filesystem operation
    /// outside their health, signal, or termination control loop.
    ///
    /// # Errors
    ///
    /// Returns a typed, secret-free error without changing the active bundle.
    pub fn reload(&self) -> Result<u64, IdentityReloadError> {
        self.inner.reload()
    }

    /// Returns the active identity generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.transport.generation()
    }
}

impl fmt::Debug for IdentityReloader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityReloader")
            .field("certificate_chain_path", &self.certificate_chain_path)
            .field("client_trust_root_path", &self.client_trust_root_path)
            .field("private_key_reference", &"[redacted]")
            .field("generation", &self.transport.generation())
            .finish_non_exhaustive()
    }
}

impl IdentityReloader {
    #[expect(dead_code, reason = "course: used when RunningServer startup lands")]
    fn initial(
        config: &TlsConfig,
        provider: Arc<dyn SecretProvider>,
    ) -> Result<Self, IdentityMaterialError> {
        let material = build_tls_config(config, config.private_key().expose_secret())?;
        Ok(Self {
            certificate_chain_path: config.certificate_chain_path().to_path_buf(),
            client_trust_root_path: config.client_trust_root_path().to_path_buf(),
            private_key_reference: config.private_key_reference().clone(),
            provider,
            transport: ReloadableServerTlsConfig::new(material),
        })
    }

    fn reload(&self) -> Result<u64, IdentityReloadError> {
        let key = self
            .provider
            .resolve(&self.private_key_reference)
            .map_err(IdentityReloadError::SecretProvider)?;
        let material = build_tls_config_from_paths(
            &self.certificate_chain_path,
            &self.client_trust_root_path,
            key.expose_secret(),
        )?;
        self.transport
            .reload(material)
            .map_err(IdentityReloadError::Network)
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when RunningServer startup lands")
)]
#[derive(Debug, Clone)]
struct AdmissionStore {
    inner: DurableStore,
    state: ServiceState,
    #[cfg(feature = "process-qualification")]
    qualification_gate: Option<QualificationGate>,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when RunningServer startup lands")
)]
impl AdmissionStore {
    fn new(inner: DurableStore, state: ServiceState) -> Self {
        Self {
            inner,
            state,
            #[cfg(feature = "process-qualification")]
            qualification_gate: QualificationGate::from_environment(),
        }
    }

    fn before_operation(&self) -> Result<(), StoreError> {
        #[cfg(feature = "process-qualification")]
        if let Some(gate) = &self.qualification_gate {
            gate.wait_if_armed();
        }
        if self.inner.is_poisoned() {
            let _ = self.state.mark_poisoned();
            Err(StoreError::DurabilityFailure)
        } else {
            Ok(())
        }
    }

    fn after_operation<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.is_err() && self.inner.is_poisoned() {
            let _ = self.state.mark_poisoned();
        }
        result
    }
}

#[cfg(feature = "process-qualification")]
const QUALIFICATION_GATE_DIRECTORY: &str = "MOIRAI_QUALIFICATION_GATE_DIRECTORY";
#[cfg(feature = "process-qualification")]
const QUALIFICATION_GATE_MAX_WAIT: Duration = Duration::from_secs(30);

/// File-coordinated execution gate compiled only into explicit qualification builds.
#[cfg(feature = "process-qualification")]
#[derive(Debug, Clone)]
struct QualificationGate {
    directory: PathBuf,
}

#[cfg(feature = "process-qualification")]
impl QualificationGate {
    fn from_environment() -> Option<Self> {
        std::env::var_os(QUALIFICATION_GATE_DIRECTORY)
            .map(PathBuf::from)
            .map(|directory| Self { directory })
    }

    fn wait_if_armed(&self) {
        if !self.directory.join("arm").is_file() {
            return;
        }
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.directory.join("claimed"))
            .is_err()
        {
            return;
        }
        if std::fs::write(self.directory.join("entered"), []).is_err() {
            return;
        }
        let deadline = Instant::now() + QUALIFICATION_GATE_MAX_WAIT;
        while !self.directory.join("release").is_file() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl KeyValueStore for AdmissionStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.before_operation()?;
        self.after_operation(self.inner.get(key))
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.before_operation()?;
        self.after_operation(self.inner.put(key, value))
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.before_operation()?;
        self.after_operation(self.inner.delete(key))
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.before_operation()?;
        self.after_operation(self.inner.scan_prefix(prefix))
    }

    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        self.before_operation()?;
        self.after_operation(self.inner.apply_batch(mutations))
    }
}

/// Point-in-time counters for the bounded automatic storage lifecycle worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleSchedulerStatus {
    /// Checks that acquired the durable writer slot and evaluated the policy.
    pub attempts: u64,
    /// Checks deferred because another writer or administrative operation was active.
    pub deferred: u64,
    /// Checks skipped because the configured WAL threshold was not reached.
    pub skipped: u64,
    /// Snapshots successfully published by the worker.
    pub snapshots: u64,
    /// Terminal worker failures. This value is zero or one.
    pub failures: u64,
    /// Whether the worker has not yet terminated.
    pub running: bool,
}

#[derive(Debug, Default)]
struct LifecycleSchedulerCounters {
    attempts: AtomicU64,
    deferred: AtomicU64,
    skipped: AtomicU64,
    snapshots: AtomicU64,
    failures: AtomicU64,
    running: AtomicBool,
}

impl LifecycleSchedulerCounters {
    fn status(&self) -> LifecycleSchedulerStatus {
        // A terminal failure publishes preceding accounting and admission
        // closure. Read it first so those observations cannot precede it.
        let failures = self.failures.load(Ordering::Acquire);
        LifecycleSchedulerStatus {
            attempts: self.attempts.load(Ordering::Relaxed),
            deferred: self.deferred.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            snapshots: self.snapshots.load(Ordering::Relaxed),
            failures,
            running: self.running.load(Ordering::Acquire),
        }
    }

    fn publish_failure(&self, state: &ServiceState) {
        // An already-stopping or lock-poisoned state also rejects admission.
        // Never advertise terminal failure before attempting this transition.
        let _ = state.mark_poisoned();
        self.failures.store(1, Ordering::Release);
    }

    fn increment(counter: &AtomicU64) {
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1))
        });
    }
}

#[expect(dead_code, reason = "course: used when RunningServer startup lands")]
#[derive(Debug)]
struct LifecycleScheduler {
    stop: mpsc::SyncSender<()>,
    completion: Mutex<mpsc::Receiver<()>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<LifecycleSchedulerCounters>,
}

#[expect(dead_code, reason = "course: used when RunningServer startup lands")]
impl LifecycleScheduler {
    fn start(
        store: DurableStore,
        state: ServiceState,
        exclusive: Arc<Mutex<()>>,
        schedule: config::LifecycleSchedule,
        observer: Observer,
    ) -> Result<Self, std::io::Error> {
        let (stop, stop_receiver) = mpsc::sync_channel(1);
        let (completion_sender, completion) = mpsc::sync_channel(1);
        let counters = Arc::new(LifecycleSchedulerCounters::default());
        counters.running.store(true, Ordering::Release);
        let worker_counters = Arc::clone(&counters);
        let policy =
            LifecyclePolicy::reclaiming(SnapshotTrigger::WalBytes(schedule.wal_threshold_bytes()));
        let worker = thread::Builder::new()
            .name("moirai-storage-lifecycle".to_owned())
            .spawn(move || {
                run_lifecycle_scheduler(LifecycleSchedulerRun {
                    store: &store,
                    state: &state,
                    exclusive: &exclusive,
                    interval: schedule.interval(),
                    policy: &policy,
                    stop: &stop_receiver,
                    counters: &worker_counters,
                    observer: &observer,
                });
                worker_counters.running.store(false, Ordering::Release);
                let _ = completion_sender.send(());
            })?;
        Ok(Self {
            stop,
            completion: Mutex::new(completion),
            worker: Mutex::new(Some(worker)),
            counters,
        })
    }

    fn request_stop(&self) {
        match self.stop.try_send(()) {
            Ok(()) | Err(mpsc::TrySendError::Full(()) | mpsc::TrySendError::Disconnected(())) => {}
        }
    }

    fn stop_until(&self, deadline: Instant) -> Result<(), SchedulerStopError> {
        self.request_stop();
        if self.counters.running.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SchedulerStopError::DeadlineExceeded);
            }
            let completion = self
                .completion
                .lock()
                .map_err(|_| SchedulerStopError::Synchronization)?;
            match completion.recv_timeout(remaining) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(SchedulerStopError::DeadlineExceeded);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if self.counters.running.load(Ordering::Acquire) {
                        return Err(SchedulerStopError::WorkerStopped);
                    }
                }
            }
        }
        let mut worker = self
            .worker
            .lock()
            .map_err(|_| SchedulerStopError::Synchronization)?;
        if let Some(worker) = worker.take() {
            worker
                .join()
                .map_err(|_| SchedulerStopError::WorkerStopped)?;
        }
        Ok(())
    }

    fn status(&self) -> LifecycleSchedulerStatus {
        self.counters.status()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchedulerStopError {
    DeadlineExceeded,
    Synchronization,
    WorkerStopped,
}

#[derive(Clone, Copy)]
struct LifecycleSchedulerRun<'a> {
    store: &'a DurableStore,
    state: &'a ServiceState,
    exclusive: &'a Mutex<()>,
    interval: Duration,
    policy: &'a LifecyclePolicy,
    stop: &'a mpsc::Receiver<()>,
    counters: &'a LifecycleSchedulerCounters,
    observer: &'a Observer,
}

fn run_lifecycle_scheduler(run: LifecycleSchedulerRun<'_>) {
    let LifecycleSchedulerRun {
        store,
        state,
        exclusive,
        interval,
        policy,
        stop,
        counters,
        observer,
    } = run;
    loop {
        match stop.recv_timeout(interval) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        match state.lifecycle() {
            Ok(ServiceLifecycle::Ready) => {}
            Ok(ServiceLifecycle::Starting | ServiceLifecycle::Recovering) => continue,
            Ok(
                ServiceLifecycle::Draining
                | ServiceLifecycle::Poisoned
                | ServiceLifecycle::Stopping,
            )
            | Err(_) => break,
        }
        let mut span = observer.start_span(
            SpanSpec::new(
                SpanName::StorageMaintenance,
                Layer::Storage,
                Operation::Snapshot,
            )
            .with_subject(Subject::Storage),
            Correlation::none(),
        );
        let _exclusive = match exclusive.try_lock() {
            Ok(exclusive) => exclusive,
            Err(std::sync::TryLockError::WouldBlock) => {
                LifecycleSchedulerCounters::increment(&counters.deferred);
                span.finish(SpanOutcome::Rejected);
                continue;
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                counters.publish_failure(state);
                break;
            }
        };
        match store.run_lifecycle(policy) {
            Ok(LifecycleOutcome::Skipped { .. }) => {
                LifecycleSchedulerCounters::increment(&counters.attempts);
                LifecycleSchedulerCounters::increment(&counters.skipped);
                span.finish(SpanOutcome::Success);
            }
            Ok(LifecycleOutcome::SnapshotCreated { .. }) => {
                LifecycleSchedulerCounters::increment(&counters.attempts);
                LifecycleSchedulerCounters::increment(&counters.snapshots);
                span.finish(SpanOutcome::Success);
            }
            Err(DurableError::TransactionBusy) => {
                LifecycleSchedulerCounters::increment(&counters.deferred);
                span.finish(SpanOutcome::Rejected);
            }
            Err(_) => {
                LifecycleSchedulerCounters::increment(&counters.attempts);
                counters.publish_failure(state);
                break;
            }
        }
    }
}

#[expect(dead_code, reason = "course: used when RunningServer startup lands")]
fn record_lifecycle(observer: &Observer, operation: Operation, outcome: Outcome) {
    let observation = Observation::with_measurements(
        EventName::ServiceLifecycle,
        Labels::new(Layer::Server, operation, outcome),
        Correlation::none(),
        [Measurement::new(MetricName::ServiceLifecycleTransitions, 1)],
    )
    .expect("service lifecycle observations have a fixed bounded schema");
    let _delivery = observer.record(observation);
}

fn build_tls_config(
    config: &TlsConfig,
    private_key_pem: &[u8],
) -> Result<ServerTlsConfig, IdentityMaterialError> {
    build_tls_config_from_paths(
        config.certificate_chain_path(),
        config.client_trust_root_path(),
        private_key_pem,
    )
}

fn build_tls_config_from_paths(
    certificate_chain_path: &Path,
    client_trust_root_path: &Path,
    private_key_pem: &[u8],
) -> Result<ServerTlsConfig, IdentityMaterialError> {
    let certificate_chain = read_certificates(certificate_chain_path, IdentityFile::Certificate)?;
    let client_trust_roots =
        read_certificates(client_trust_root_path, IdentityFile::ClientTrustRoot)?;
    let private_key = read_private_key(private_key_pem)?;
    ServerTlsConfig::new(client_trust_roots, certificate_chain, private_key)
        .map_err(IdentityMaterialError::Network)
}

fn read_identity_file(path: &Path, kind: IdentityFile) -> Result<Vec<u8>, IdentityMaterialError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if !metadata.file_type().is_file() {
        return Err(IdentityMaterialError::NotRegularFile { kind });
    }
    let mut options = OpenOptions::new();
    options.read(true);
    configure_identity_open(&mut options);
    let file = options
        .open(path)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    let opened_metadata = file
        .metadata()
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if !opened_metadata.file_type().is_file() {
        return Err(IdentityMaterialError::NotRegularFile { kind });
    }
    validate_identity_permissions(&opened_metadata, kind)?;
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityMaterialError::TooLarge { kind });
    }
    Ok(bytes)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_identity_open(options: &mut OpenOptions) {
    const O_CLOEXEC: i32 = 0x0008_0000;
    const O_NOFOLLOW: i32 = 0x0002_0000;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn configure_identity_open(options: &mut OpenOptions) {
    const O_CLOEXEC: i32 = 0x0100_0000;
    const O_NOFOLLOW: i32 = 0x0000_0100;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn configure_identity_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn validate_identity_permissions(
    metadata: &std::fs::Metadata,
    kind: IdentityFile,
) -> Result<(), IdentityMaterialError> {
    if metadata.permissions().mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(IdentityMaterialError::InsecurePermissions { kind })
    }
}

#[cfg(not(unix))]
fn validate_identity_permissions(
    _metadata: &std::fs::Metadata,
    _kind: IdentityFile,
) -> Result<(), IdentityMaterialError> {
    Ok(())
}

fn read_certificates(
    path: &Path,
    kind: IdentityFile,
) -> Result<Vec<Vec<u8>>, IdentityMaterialError> {
    let bytes = read_identity_file(path, kind)?;
    let items = <(SectionKind, Vec<u8>) as PemObject>::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IdentityMaterialError::InvalidPem { kind })?;
    let mut certificates = Vec::new();
    for (section, der) in items {
        match section {
            SectionKind::Certificate => certificates.push(der),
            _ => return Err(IdentityMaterialError::UnexpectedPemItem { kind }),
        }
    }
    if certificates.is_empty() {
        Err(IdentityMaterialError::MissingCertificate { kind })
    } else {
        Ok(certificates)
    }
}

fn read_private_key(bytes: &[u8]) -> Result<Vec<u8>, IdentityMaterialError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityMaterialError::TooLarge {
            kind: IdentityFile::PrivateKey,
        });
    }
    let items = <(SectionKind, Vec<u8>) as PemObject>::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IdentityMaterialError::InvalidPem {
            kind: IdentityFile::PrivateKey,
        })?;
    let mut private_key = None;
    for (section, der) in items {
        match section {
            SectionKind::RsaPrivateKey | SectionKind::PrivateKey | SectionKind::EcPrivateKey => {
                if private_key.replace(der).is_some() {
                    return Err(IdentityMaterialError::UnexpectedPemItem {
                        kind: IdentityFile::PrivateKey,
                    });
                }
            }
            _ => {
                return Err(IdentityMaterialError::UnexpectedPemItem {
                    kind: IdentityFile::PrivateKey,
                });
            }
        }
    }
    private_key.ok_or(IdentityMaterialError::MissingPrivateKey)
}

/// Evidence returned only after a clean network drain and final snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Network drain evidence.
    pub network: NetworkShutdownReport,
    /// Authenticated monitoring-listener shutdown evidence when configured.
    pub monitoring: Option<moirai_network::OpenMetricsShutdownReport>,
    /// WAL position represented by the final synchronized snapshot.
    pub snapshot_wal_position: u64,
}

/// Deadline stage that did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShutdownStage {
    /// Listener and admitted network work.
    NetworkDrain,
    /// Automatic snapshot and WAL maintenance worker termination.
    LifecycleMaintenance,
    /// Final synchronized durable snapshot.
    FinalSnapshot,
}

/// Failure while constructing the process service.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StartupError {
    /// Configuration loading or validation failed before startup side effects.
    #[error("configuration rejected: {0}")]
    Config(#[from] ConfigError),
    /// TLS identity material was unavailable or invalid before storage or
    /// listener side effects.
    #[error("identity startup failed: {0}")]
    Identity(#[from] IdentityMaterialError),
    /// An authorized configuration was started without a required audit sink.
    #[error("security audit destination is required by the active configuration")]
    AuditRequired,
    /// A monitored configuration was started without its accumulator.
    #[error("OpenMetrics accumulator is required by the active configuration")]
    MonitoringRequired,
    /// A metrics accumulator was supplied without an explicit endpoint configuration.
    #[error("OpenMetrics accumulator is not accepted by the active configuration")]
    UnexpectedMonitoringSink,
    /// A validated authorization policy could not be represented at runtime.
    #[error("authorization policy cannot be represented at runtime")]
    InvalidAuthorizationPolicy,
    /// Authorization controls could not be constructed.
    #[error("authorization startup failed: {0}")]
    Authorization(#[from] AuthorizationError),
    /// Durable recovery or whole-store validation failed before readiness.
    #[error("storage startup failed: {0}")]
    Storage(#[from] DurableError),
    /// Listener creation or lifecycle publication failed.
    #[error("service startup failed: {0}")]
    Network(#[from] NetworkError),
    /// The automatic storage lifecycle worker could not be created.
    #[error("storage lifecycle worker could not start: {0}")]
    MaintenanceWorker(#[source] std::io::Error),
}

/// Identity input category safe to include in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityFile {
    /// Server certificate chain.
    Certificate,
    /// Client-certificate trust roots.
    ClientTrustRoot,
    /// Server private key.
    PrivateKey,
}

/// Secret-free failure while constructing one complete TLS identity bundle.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityMaterialError {
    /// An identity input could not be read.
    #[error("could not read {kind:?} identity input")]
    Read {
        /// Input category.
        kind: IdentityFile,
        /// Underlying I/O failure. Paths are intentionally excluded from the
        /// display message.
        #[source]
        source: std::io::Error,
    },
    /// An identity input exceeded its bounded size.
    #[error("{kind:?} identity input exceeds the supported size")]
    TooLarge {
        /// Input category.
        kind: IdentityFile,
    },
    /// An identity path was a symbolic link, directory, device, pipe, or
    /// another unsupported file type.
    #[error("{kind:?} identity input is not a regular file")]
    NotRegularFile {
        /// Input category.
        kind: IdentityFile,
    },
    /// An identity file can be modified by the Unix group or other users.
    #[error("{kind:?} identity input has insecure write permissions")]
    InsecurePermissions {
        /// Input category.
        kind: IdentityFile,
    },
    /// A PEM document was malformed.
    #[error("{kind:?} identity input is not valid PEM")]
    InvalidPem {
        /// Input category.
        kind: IdentityFile,
    },
    /// A PEM input contained material not allowed for its role.
    #[error("{kind:?} identity input contains an unexpected PEM item")]
    UnexpectedPemItem {
        /// Input category.
        kind: IdentityFile,
    },
    /// A certificate PEM document contained no certificate.
    #[error("{kind:?} identity input contains no certificate")]
    MissingCertificate {
        /// Input category.
        kind: IdentityFile,
    },
    /// The secret provider returned no supported private key block.
    #[error("private-key identity input contains no supported key")]
    MissingPrivateKey,
    /// Rustls rejected the complete identity bundle.
    #[error("TLS identity bundle is invalid")]
    Network(#[source] NetworkError),
}

/// Secret-free failure while reloading secure transport identity.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityReloadError {
    /// The active configuration has no reloadable TLS identity.
    #[error("identity reload is unavailable for the active security mode")]
    NotConfigured,
    /// The private-key provider could not resolve replacement material.
    #[error("private-key reload failed: {0}")]
    SecretProvider(SecretProviderError),
    /// Replacement identity inputs were unavailable or invalid.
    #[error("replacement identity rejected: {0}")]
    Material(#[from] IdentityMaterialError),
    /// The validated replacement could not be published.
    #[error("replacement identity could not be published")]
    Network(#[source] NetworkError),
}

/// Runtime health failure that withdraws readiness.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RuntimeHealthError {
    /// The listener stopped after an unrecoverable accept failure.
    #[error("network listener stopped unexpectedly")]
    ListenerFailed,
    /// The configured metrics listener stopped unexpectedly.
    #[error("monitoring listener stopped unexpectedly")]
    MonitoringListenerFailed,
    /// Automatic storage lifecycle maintenance failed and admission closed.
    #[error("automatic storage lifecycle maintenance failed")]
    LifecycleMaintenanceFailed,
    /// Durable storage became unusable.
    #[error("storage is not usable: {0}")]
    Storage(DurableError),
    /// Lifecycle state could not be published.
    #[error("service lifecycle failed: {0}")]
    Network(#[from] NetworkError),
}

/// Failure during bounded graceful shutdown.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ShutdownError {
    /// Network drain or lifecycle shutdown failed.
    #[error("network shutdown failed: {0}")]
    Network(#[from] NetworkError),
    /// The authenticated monitoring listener did not stop cleanly.
    #[error("monitoring shutdown failed: {0}")]
    Monitoring(NetworkError),
    /// The final snapshot returned a storage error.
    #[error("final durable snapshot failed: {0}")]
    FinalSnapshot(DurableError),
    /// The shutdown deadline elapsed during the named stage.
    #[error(
        "shutdown deadline exceeded during {stage:?} with {active_connections} active connections and {active_requests} active requests"
    )]
    DeadlineExceeded {
        /// Stage that exhausted the deadline.
        stage: ShutdownStage,
        /// Connection handlers still running at the deadline.
        active_connections: usize,
        /// Admitted execution requests still running at the deadline.
        active_requests: usize,
    },
    /// The maintenance worker could not be created.
    #[error("final durable snapshot worker could not start: {0}")]
    MaintenanceWorker(#[source] std::io::Error),
    /// The maintenance worker exited without reporting an outcome.
    #[error("final durable snapshot worker stopped without a result")]
    MaintenanceWorkerStopped,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn stage_identity_pem_parsers_reject_missing_or_malformed_material() {
        assert!(matches!(
            read_private_key(b"not a key"),
            Err(IdentityMaterialError::MissingPrivateKey)
        ));
        assert!(matches!(
            read_private_key(&vec![
                0_u8;
                usize::try_from(MAX_IDENTITY_FILE_BYTES).unwrap() + 1
            ]),
            Err(IdentityMaterialError::TooLarge {
                kind: IdentityFile::PrivateKey
            })
        ));

        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            read_identity_file(&missing, IdentityFile::ClientTrustRoot),
            Err(IdentityMaterialError::Read {
                kind: IdentityFile::ClientTrustRoot,
                ..
            })
        ));
        let empty = dir.path().join("empty.pem");
        fs::write(&empty, b"not a pem").expect("write");
        assert!(matches!(
            read_certificates(&empty, IdentityFile::Certificate),
            Err(IdentityMaterialError::MissingCertificate {
                kind: IdentityFile::Certificate
            })
        ));
    }

    #[test]
    fn stage_admission_store_delegates_to_healthy_durable_store() {
        let dir = TempDir::new().expect("tempdir");
        let (store, _) =
            DurableStore::open(dir.path(), moirai_durable_store::DurabilityLevel::Sync)
                .expect("open store");
        let state = ServiceState::new(ServiceLifecycle::Starting);
        state.mark_ready().expect("mark ready");
        let admission = AdmissionStore::new(store, state);

        let v = TensorData::new();
        admission
            .put("k".to_owned(), v.clone())
            .expect("put succeeds on healthy store");
        assert_eq!(admission.get("k").expect("get succeeds"), Some(v));
    }
}
