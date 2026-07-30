//! Validated lifecycle orchestration for the deployable service process.

pub mod config;
pub mod operator;
pub mod traffic;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Read,
    net::SocketAddr,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use config::{
    ConfigError, ConfiguredDurability, EffectiveConfig, ProcessEnvironment, ProcessSecretProvider,
    SecretProvider, SecretProviderError, SecurityConfig, TlsConfig,
    load_config_with_environment_and_secret_provider,
};
use moirai_backup::{BackupOptions, create_backup_from_open_store, validate_operator_directory};
use moirai_core_types::TensorData;
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, LifecycleOutcome, LifecyclePolicy, RecoveryReport,
    SnapshotTrigger,
};
use moirai_network::{
    Administration, AdministrationError, AdministrationRequest, AdministrationResponse,
    CertificatePrincipal, ListenerStatus, NetworkError, OpenMetricsServerConfig,
    OpenMetricsServerHandle, ReloadableServerTlsConfig, SecureRequestControls, ServerActivity,
    ServerConfig as NetworkConfig, ServerHandle, ServerTlsConfig, ServiceLifecycle, ServiceState,
    ShutdownReport as NetworkShutdownReport,
    security::{
        AuthorizationError, AuthorizationGate, AuthorizationPolicy, PolicyEntry, PrincipalLimits,
        Role,
    },
    start_controlled_tls_server_with_administration, start_openmetrics_server,
    start_server_with_state_and_observer, start_tls_server_with_state_and_observer,
};
use moirai_observability::{
    Correlation, EventName, Labels, Layer, Measurement, MetricName, Observation, Observer,
    OpenMetricsSink, Operation, Outcome, SpanGuard, SpanName, SpanOutcome, SpanSpec, Subject,
};
use moirai_query_router::{ExecutionLimits, QueryRouter};
use moirai_security_audit::AuditSink;
use moirai_store_validator::{ValidationPolicy, validate_store_with_observer};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
use rustls_pki_types::pem::{PemObject, SectionKind};
use thiserror::Error;

const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
struct ServerAdministration {
    state: ServiceState,
    store: DurableStore,
    database_directory: PathBuf,
    backup_root: PathBuf,
    observer: Observer,
    exclusive: Arc<Mutex<()>>,
}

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

#[derive(Debug, Clone)]
struct AdmissionStore {
    inner: DurableStore,
    state: ServiceState,
    #[cfg(feature = "process-qualification")]
    qualification_gate: Option<QualificationGate>,
}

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

#[derive(Debug)]
struct LifecycleScheduler {
    stop: mpsc::SyncSender<()>,
    completion: Mutex<mpsc::Receiver<()>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<LifecycleSchedulerCounters>,
}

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

/// A running, validated service together with its durable owner lease.
#[derive(Debug)]
pub struct RunningServer {
    network: ServerHandle,
    monitoring: Option<OpenMetricsServerHandle>,
    store: DurableStore,
    recovery: RecoveryReport,
    shutdown_timeout: Duration,
    identity: Option<IdentityReloader>,
    observer: Observer,
    lifecycle_scheduler: LifecycleScheduler,
}

impl RunningServer {
    /// Returns the concrete address selected by the listener.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.network.local_addr()
    }

    /// Returns the dedicated authenticated monitoring address when configured.
    #[must_use]
    pub fn monitoring_addr(&self) -> Option<SocketAddr> {
        self.monitoring
            .as_ref()
            .map(OpenMetricsServerHandle::local_addr)
    }

    /// Returns the recovery evidence collected before readiness.
    #[must_use]
    pub const fn recovery_report(&self) -> RecoveryReport {
        self.recovery
    }

    /// Returns a clone of the shared service lifecycle.
    #[must_use]
    pub fn service_state(&self) -> ServiceState {
        self.network.service_state()
    }

    /// Returns the currently tracked bounded work counts.
    #[must_use]
    pub fn activity(&self) -> ServerActivity {
        self.network.activity()
    }

    /// Returns bounded counters from the automatic storage lifecycle worker.
    #[must_use]
    pub fn lifecycle_scheduler_status(&self) -> LifecycleSchedulerStatus {
        self.lifecycle_scheduler.status()
    }

    /// Rechecks listener and durable-store usability and closes execution
    /// admission on error.
    ///
    /// # Errors
    ///
    /// Returns a listener or storage failure after publishing the poisoned
    /// lifecycle state. A lifecycle synchronization failure is returned first.
    pub fn refresh_runtime_health(&self) -> Result<(), RuntimeHealthError> {
        if self.network.listener_status() == ListenerStatus::Failed {
            return Err(RuntimeHealthError::ListenerFailed);
        }
        if self
            .monitoring
            .as_ref()
            .is_some_and(|monitoring| monitoring.listener_status() == ListenerStatus::Failed)
        {
            self.service_state().mark_poisoned()?;
            return Err(RuntimeHealthError::MonitoringListenerFailed);
        }
        if self.lifecycle_scheduler.status().failures != 0 {
            self.service_state().mark_poisoned()?;
            return Err(RuntimeHealthError::LifecycleMaintenanceFailed);
        }
        if let Err(source) = self.store.lifecycle_diagnostics() {
            self.service_state().mark_poisoned()?;
            return Err(RuntimeHealthError::Storage(source));
        }
        Ok(())
    }

    /// Stops admitting execution while retaining lifecycle probes.
    ///
    /// # Errors
    ///
    /// Returns an error when the shared lifecycle cannot enter draining.
    pub fn begin_drain(&self) -> Result<(), NetworkError> {
        self.lifecycle_scheduler.request_stop();
        let result = self.network.begin_drain();
        record_lifecycle(
            &self.observer,
            Operation::Drain,
            if result.is_ok() {
                Outcome::Success
            } else {
                Outcome::Error
            },
        );
        result
    }

    /// Atomically reloads the certificate chain, private key, and client trust
    /// roots used for future TLS handshakes.
    ///
    /// Existing connections retain the identity established by their original
    /// handshake. The last valid bundle remains active if this operation fails.
    ///
    /// # Errors
    ///
    /// Returns a typed, secret-free error when secure transport is inactive or
    /// replacement material cannot be resolved, read, parsed, or published.
    pub fn reload_identity(&self) -> Result<u64, IdentityReloadError> {
        self.identity
            .as_ref()
            .ok_or(IdentityReloadError::NotConfigured)?
            .reload()
    }

    /// Returns the active identity generation for secure transport.
    #[must_use]
    pub fn identity_generation(&self) -> Option<u64> {
        self.identity
            .as_ref()
            .map(|identity| identity.transport.generation())
    }

    /// Returns a cloneable secure-identity reload handle when TLS is active.
    ///
    /// The handle permits a process controller to perform blocking provider and
    /// filesystem work on a dedicated, single-flight worker.
    #[must_use]
    pub fn identity_reload_handle(&self) -> Option<IdentityReloadHandle> {
        self.identity
            .clone()
            .map(|inner| IdentityReloadHandle { inner })
    }

    /// Drains the network and publishes a final synchronized snapshot within
    /// one configured deadline.
    ///
    /// # Errors
    ///
    /// Returns a typed network, maintenance, or deadline failure. A failed
    /// result must not be treated as a clean shutdown. Because filesystem
    /// synchronization cannot be cancelled safely, a timed-out final snapshot
    /// may retain the database lease until its worker returns. Process callers
    /// must exit after that error rather than retrying startup in-process.
    #[allow(clippy::too_many_lines)]
    pub fn shutdown(mut self) -> Result<ShutdownReport, ShutdownError> {
        let mut observation = LifecycleObservation::new(
            self.observer.clone(),
            Operation::Shutdown,
            SpanName::ServiceShutdown,
        );
        let Some(deadline) = Instant::now().checked_add(self.shutdown_timeout) else {
            let activity = self.network.activity();
            return Err(ShutdownError::DeadlineExceeded {
                stage: ShutdownStage::NetworkDrain,
                active_connections: activity.active_connections,
                active_requests: activity.active_requests,
            });
        };
        let lifecycle = self.service_state().lifecycle()?;
        let drain_in_progress = match lifecycle {
            ServiceLifecycle::Ready => {
                self.network.begin_drain()?;
                true
            }
            ServiceLifecycle::Draining => true,
            _ => false,
        };
        if drain_in_progress {
            self.lifecycle_scheduler.request_stop();
            loop {
                let activity = self.network.activity();
                let now = Instant::now();
                if activity.active_requests == 0 {
                    break;
                }
                if now >= deadline {
                    return Err(ShutdownError::DeadlineExceeded {
                        stage: ShutdownStage::NetworkDrain,
                        active_connections: activity.active_connections,
                        active_requests: activity.active_requests,
                    });
                }
                thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(2)),
                );
            }
        }
        let monitoring = if let Some(monitoring) = self.monitoring.as_mut() {
            Some(
                monitoring
                    .shutdown_until(deadline)
                    .map_err(ShutdownError::Monitoring)?,
            )
        } else {
            None
        };
        let network = self
            .network
            .shutdown_until(deadline)
            .map_err(ShutdownError::Network)?;
        self.lifecycle_scheduler
            .stop_until(deadline)
            .map_err(|error| match error {
                SchedulerStopError::DeadlineExceeded => ShutdownError::DeadlineExceeded {
                    stage: ShutdownStage::LifecycleMaintenance,
                    active_connections: 0,
                    active_requests: 0,
                },
                SchedulerStopError::Synchronization | SchedulerStopError::WorkerStopped => {
                    ShutdownError::MaintenanceWorkerStopped
                }
            })?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ShutdownError::DeadlineExceeded {
                stage: ShutdownStage::FinalSnapshot,
                active_connections: 0,
                active_requests: 0,
            });
        }

        let store = self.store.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("moirai-final-snapshot".to_owned())
            .spawn(move || {
                let _ = sender.send(store.create_snapshot());
            })
            .map_err(ShutdownError::MaintenanceWorker)?;
        let snapshot_wal_position = match receiver.recv_timeout(remaining) {
            Ok(Ok(position)) => position,
            Ok(Err(source)) => return Err(ShutdownError::FinalSnapshot(source)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(ShutdownError::DeadlineExceeded {
                    stage: ShutdownStage::FinalSnapshot,
                    active_connections: 0,
                    active_requests: 0,
                });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(ShutdownError::MaintenanceWorkerStopped);
            }
        };
        let report = ShutdownReport {
            network,
            monitoring,
            snapshot_wal_position,
        };
        observation.succeed();
        Ok(report)
    }
}

/// Starts a service after loading and validating one configuration document.
///
/// Configuration loading and secret resolution complete before the database is
/// opened or a listener is bound.
///
/// # Errors
///
/// Returns a configuration, recovery, validation, listener, or lifecycle error.
pub fn start_from_path(path: impl AsRef<Path>) -> Result<RunningServer, StartupError> {
    let provider: Arc<dyn SecretProvider> = Arc::new(ProcessSecretProvider);
    let config = load_config_with_environment_and_secret_provider(
        path,
        &ProcessEnvironment,
        provider.as_ref(),
    )?;
    start_with_secret_provider(&config, provider)
}

/// Checks effective configuration and initial transport identity without starting
/// the service or opening its database, persisted policy, audit ledger, or listeners.
///
/// Uses the current process environment and secret provider exactly as startup
/// does. This does not prove storage compatibility, recovery, certificate peer
/// acceptance, address availability, or service readiness. Inputs can change
/// after this check; startup always validates them again.
///
/// # Errors
///
/// Returns a configuration or TLS identity-material error.
pub fn check_config_from_path(path: impl AsRef<Path>) -> Result<(), StartupError> {
    let config = config::load_config(path)?;
    if let SecurityConfig::MutualTls(tls) = config.security() {
        build_tls_config(tls, tls.private_key().expose_secret())?;
    }
    Ok(())
}

/// Starts a service from an already validated effective configuration.
///
/// Durable recovery and complete validation finish before the listener can
/// report readiness or admit execution.
///
/// # Errors
///
/// Returns a recovery, validation, listener, or lifecycle error.
pub fn start(config: &EffectiveConfig) -> Result<RunningServer, StartupError> {
    start_with_secret_provider(config, Arc::new(ProcessSecretProvider))
}

/// Starts a service with a provider retained for atomic identity reload.
///
/// The effective configuration contains the initially resolved private key.
/// The supplied provider is consulted only by later reload operations.
///
/// # Errors
///
/// Returns a configuration, identity, recovery, validation, listener, or
/// lifecycle error.
pub fn start_with_secret_provider(
    config: &EffectiveConfig,
    provider: Arc<dyn SecretProvider>,
) -> Result<RunningServer, StartupError> {
    start_with_dependencies(config, provider, None, Observer::default(), None)
}

/// Starts a service with explicit secret and security-audit dependencies.
///
/// Configurations with an authorization policy require this entry point so
/// every admitted and rejected request has a structured audit destination.
/// Dependency and policy construction complete before storage or listener side
/// effects.
///
/// # Errors
///
/// Returns a configuration, identity, authorization, audit, recovery,
/// validation, listener, or lifecycle error.
pub fn start_with_secret_provider_and_audit(
    config: &EffectiveConfig,
    provider: Arc<dyn SecretProvider>,
    audit: Arc<dyn AuditSink>,
) -> Result<RunningServer, StartupError> {
    start_with_dependencies(config, provider, Some(audit), Observer::default(), None)
}

/// Starts a service with explicit security-audit and operational observers.
///
/// Observation delivery is best effort and cannot alter startup or request
/// correctness. Security-audit delivery retains its fail-closed semantics.
///
/// # Errors
///
/// Returns the same errors as [`start_with_secret_provider_and_audit`].
pub fn start_with_secret_provider_audit_and_observer(
    config: &EffectiveConfig,
    provider: Arc<dyn SecretProvider>,
    audit: Arc<dyn AuditSink>,
    observer: Observer,
) -> Result<RunningServer, StartupError> {
    start_with_dependencies(config, provider, Some(audit), observer, None)
}

/// Starts a service with explicit audit, observation, and metrics dependencies.
///
/// Configuration `5` requires `openmetrics`; older configurations reject an
/// unexpected metrics dependency so process assembly cannot silently expose an
/// unconfigured listener.
///
/// # Errors
///
/// Returns the same failures as [`start_with_secret_provider_audit_and_observer`]
/// plus [`StartupError::MonitoringRequired`] or
/// [`StartupError::UnexpectedMonitoringSink`] for dependency mismatch.
pub fn start_with_secret_provider_audit_observer_and_metrics(
    config: &EffectiveConfig,
    provider: Arc<dyn SecretProvider>,
    audit: Arc<dyn AuditSink>,
    observer: Observer,
    openmetrics: Arc<OpenMetricsSink>,
) -> Result<RunningServer, StartupError> {
    start_with_dependencies(config, provider, Some(audit), observer, Some(openmetrics))
}

#[allow(
    clippy::too_many_lines,
    reason = "startup ordering remains linear so readiness cannot precede validated dependencies"
)]
fn start_with_dependencies(
    config: &EffectiveConfig,
    provider: Arc<dyn SecretProvider>,
    audit: Option<Arc<dyn AuditSink>>,
    observer: Observer,
    openmetrics: Option<Arc<OpenMetricsSink>>,
) -> Result<RunningServer, StartupError> {
    let mut startup_observation = LifecycleObservation::new(
        observer.clone(),
        Operation::Startup,
        SpanName::ServiceStartup,
    );
    let identity = match config.security() {
        SecurityConfig::LoopbackSharedToken { .. } => None,
        SecurityConfig::MutualTls(tls) => Some(IdentityReloader::initial(tls, provider)?),
    };
    let secure_controls = build_configured_secure_request_controls(config, audit)?;
    match (config.monitoring(), openmetrics.is_some()) {
        (Some(_), false) => return Err(StartupError::MonitoringRequired),
        (None, true) => return Err(StartupError::UnexpectedMonitoringSink),
        (Some(_), true) | (None, false) => {}
    }
    let state = ServiceState::new(ServiceLifecycle::Starting);
    state.begin_recovery()?;

    let durability = match config.durability() {
        ConfiguredDurability::Sync => DurabilityLevel::Sync,
    };
    let policy = ValidationPolicy::all();
    let mut recovery_span = observer.start_span(
        SpanSpec::new(
            SpanName::StorageRecovery,
            Layer::Storage,
            Operation::Recovery,
        )
        .with_subject(Subject::Storage),
        Correlation::none(),
    );
    let recovered = DurableStore::open_validated_with_observer(
        config.database_directory(),
        durability,
        &observer,
        |store| {
            validate_store_with_observer(store, &policy, &observer)
                .map(|_| ())
                .map_err(|error| error.to_string())
        },
    );
    if recovered.is_ok() {
        recovery_span.finish(SpanOutcome::Success);
    }
    let (store, recovery) = recovered?;
    drop(recovery_span);

    let limits = config.network_limits();
    let timeouts = config.timeouts();
    let router = QueryRouter::with_limits_and_observer(
        AdmissionStore::new(store.clone(), state.clone()),
        ExecutionLimits {
            max_results: limits.max_results(),
            max_elapsed: timeouts.execution(),
        },
        observer.clone(),
    )
    .with_spatial_policy(match config.service_profile() {
        config::ServiceProfile::Oss => moirai_query_router::SpatialQueryPolicy::Enabled,
        config::ServiceProfile::SaasV1 => moirai_query_router::SpatialQueryPolicy::Disabled,
    });
    let authentication_token = match config.security() {
        SecurityConfig::LoopbackSharedToken { secret, .. } => secret.expose_secret().to_owned(),
        SecurityConfig::MutualTls(_) => String::new(),
    };
    let network_config = NetworkConfig {
        authentication_token,
        max_message_bytes: limits.max_frame_bytes(),
        max_results: limits.max_results(),
        stream_chunk_size: limits.stream_chunk_size(),
        max_connections: limits.max_connections(),
        read_timeout: timeouts.read(),
        write_timeout: timeouts.write(),
    };
    let maintenance_exclusive = Arc::new(Mutex::new(()));
    let administration: Arc<dyn Administration> = Arc::new(ServerAdministration::new(
        state.clone(),
        store.clone(),
        config.database_directory().to_path_buf(),
        observer.clone(),
        Arc::clone(&maintenance_exclusive),
    ));
    let mut monitoring = match (
        config.monitoring(),
        identity.as_ref(),
        secure_controls.as_ref(),
        openmetrics,
    ) {
        (Some(monitoring), Some(identity), Some(controls), Some(sink)) => {
            let endpoint = OpenMetricsServerConfig {
                max_request_bytes: monitoring.max_request_bytes().get(),
                max_response_bytes: monitoring.max_response_bytes().get(),
                max_connections: monitoring.max_connections().get(),
                read_timeout: monitoring.read_timeout(),
                write_timeout: monitoring.write_timeout(),
            };
            Some(start_openmetrics_server(
                monitoring.bind_address(),
                endpoint,
                state.clone(),
                identity.transport.clone(),
                controls.clone(),
                sink,
            )?)
        }
        (None, _, _, None) => None,
        _ => return Err(StartupError::MonitoringRequired),
    };
    let network_result = match &identity {
        None => start_server_with_state_and_observer(
            router,
            config.bind_address(),
            network_config,
            state.clone(),
            observer.clone(),
        ),
        Some(identity) => match secure_controls.as_ref() {
            Some(controls) => start_controlled_tls_server_with_administration(
                router,
                config.bind_address(),
                network_config,
                state.clone(),
                identity.transport.clone(),
                controls.clone(),
                observer.clone(),
                Some(administration),
            ),
            None => start_tls_server_with_state_and_observer(
                router,
                config.bind_address(),
                network_config,
                state.clone(),
                identity.transport.clone(),
                observer.clone(),
            ),
        },
    };
    let mut network = match network_result {
        Ok(network) => network,
        Err(error) => {
            let deadline = Instant::now()
                .checked_add(timeouts.shutdown())
                .unwrap_or_else(Instant::now);
            if let Some(server) = monitoring.as_mut() {
                let _ = server.shutdown_until(deadline);
            }
            return Err(StartupError::Network(error));
        }
    };
    let lifecycle_scheduler = match LifecycleScheduler::start(
        store.clone(),
        state.clone(),
        maintenance_exclusive,
        config.lifecycle_schedule(),
        observer.clone(),
    ) {
        Ok(scheduler) => scheduler,
        Err(error) => {
            let deadline = Instant::now()
                .checked_add(timeouts.shutdown())
                .unwrap_or_else(Instant::now);
            if let Some(server) = monitoring.as_mut() {
                let _ = server.shutdown_until(deadline);
            }
            let _ = network.shutdown_until(deadline);
            return Err(StartupError::MaintenanceWorker(error));
        }
    };
    if let Err(error) = state.mark_ready() {
        let deadline = Instant::now()
            .checked_add(timeouts.shutdown())
            .unwrap_or_else(Instant::now);
        let _ = lifecycle_scheduler.stop_until(deadline);
        if let Some(server) = monitoring.as_mut() {
            let _ = server.shutdown_until(deadline);
        }
        let _ = network.shutdown_until(deadline);
        return Err(error.into());
    }
    record_lifecycle(&observer, Operation::Ready, Outcome::Success);
    startup_observation.succeed();
    Ok(RunningServer {
        network,
        monitoring,
        store,
        recovery,
        shutdown_timeout: timeouts.shutdown(),
        identity,
        observer,
        lifecycle_scheduler,
    })
}

#[derive(Debug)]
struct LifecycleObservation {
    observer: Observer,
    span: SpanGuard,
    operation: Operation,
    outcome: Outcome,
}

impl LifecycleObservation {
    fn new(observer: Observer, operation: Operation, span_name: SpanName) -> Self {
        let span = observer.start_span(
            SpanSpec::new(span_name, Layer::Server, operation),
            Correlation::none(),
        );
        Self {
            observer,
            span,
            operation,
            outcome: Outcome::Error,
        }
    }

    fn succeed(&mut self) {
        self.outcome = Outcome::Success;
        self.span.finish(SpanOutcome::Success);
    }
}

impl Drop for LifecycleObservation {
    fn drop(&mut self) {
        record_lifecycle(&self.observer, self.operation, self.outcome);
    }
}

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

fn build_secure_request_controls(
    authorization: &config::AuthorizationConfig,
    audit: Arc<dyn AuditSink>,
    database_directory: &Path,
) -> Result<SecureRequestControls, StartupError> {
    let entries = authorization
        .principals()
        .map(|(fingerprint, policy)| {
            let quotas = policy.quotas();
            let limits = PrincipalLimits::new(
                required_nonzero(quotas.concurrent_requests())?,
                required_nonzero(quotas.requests_per_window())?,
                quotas.request_window(),
                required_nonzero(quotas.results_per_request())?,
                required_nonzero(quotas.response_bytes_per_request())?,
            )?;
            let role = match policy.role() {
                config::AuthorizationRole::Reader => Role::Reader,
                config::AuthorizationRole::Writer => Role::Writer,
                config::AuthorizationRole::Operator => Role::Operator,
            };
            Ok(PolicyEntry::new(
                CertificatePrincipal::from_fingerprint(*fingerprint.as_bytes()),
                role,
                limits,
            ))
        })
        .collect::<Result<Vec<_>, StartupError>>()?;
    let gate = AuthorizationGate::open_durable(
        AuthorizationPolicy::new(entries)?,
        database_directory.join("authorization-policy.json"),
    )?;
    SecureRequestControls::new(gate, audit).map_err(StartupError::Network)
}

fn build_configured_secure_request_controls(
    config: &EffectiveConfig,
    audit: Option<Arc<dyn AuditSink>>,
) -> Result<Option<SecureRequestControls>, StartupError> {
    let Some(authorization) = config.authorization() else {
        return Ok(None);
    };
    let audit = audit.ok_or(StartupError::AuditRequired)?;
    build_secure_request_controls(authorization, audit, config.database_directory()).map(Some)
}

fn required_nonzero(value: usize) -> Result<NonZeroUsize, StartupError> {
    NonZeroUsize::new(value).ok_or(StartupError::InvalidAuthorizationPolicy)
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
    use super::*;
    use moirai_durable_store::{
        StorageFailure, StorageFaultEffect, StorageFaultPlan, StorageFaultPoint, StorageOperation,
        StorageTarget,
    };
    use moirai_observability::{InMemorySink, SpanBoundary};
    use tempfile::TempDir;

    const CERTIFICATE_PEM: &[u8] =
        b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
    const PRIVATE_KEY_PEM: &[u8] =
        b"-----BEGIN PRIVATE KEY-----\nBAUG\n-----END PRIVATE KEY-----\n";

    #[cfg(unix)]
    const PERMISSIVE_UMASK_TEST_ROOT: &str = "MOIRAI_PERMISSIVE_UMASK_TEST_ROOT";

    fn wait_for_scheduler(
        scheduler: &LifecycleScheduler,
        predicate: impl Fn(LifecycleSchedulerStatus) -> bool,
    ) -> LifecycleSchedulerStatus {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = scheduler.status();
            if predicate(status) {
                return status;
            }
            assert!(Instant::now() < deadline, "scheduler did not make progress");
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn lifecycle_scheduler_reclaims_wal_and_stops_cleanly() {
        let directory = TempDir::new().expect("temporary directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open durable store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("write record");
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let schedule = config::LifecycleSchedule::from_validated(
            Duration::from_millis(10),
            std::num::NonZeroU64::new(1).expect("one is nonzero"),
        );
        let sink = Arc::new(InMemorySink::new(
            NonZeroUsize::new(32).expect("non-zero capacity"),
        ));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let scheduler = LifecycleScheduler::start(
            store.clone(),
            state.clone(),
            Arc::new(Mutex::new(())),
            schedule,
            observer,
        )
        .expect("start scheduler");

        let status = wait_for_scheduler(&scheduler, |status| status.snapshots == 1);
        assert_eq!(status.failures, 0);
        assert_eq!(
            store
                .lifecycle_diagnostics()
                .expect("diagnostics")
                .wal_bytes,
            0
        );
        scheduler
            .stop_until(Instant::now() + Duration::from_secs(1))
            .expect("stop scheduler");
        assert!(!scheduler.status().running);
        assert!(
            sink.observations()
                .expect("span snapshot")
                .iter()
                .any(|observation| {
                    observation.labels().outcome() == Outcome::Success
                        && observation.span().is_some_and(|span| {
                            span.name() == SpanName::StorageMaintenance
                                && span.boundary() == SpanBoundary::Finished
                        })
                })
        );
        assert_eq!(
            state.lifecycle().expect("service state"),
            ServiceLifecycle::Ready
        );
    }

    #[test]
    fn lifecycle_scheduler_counters_saturate() {
        let counters = LifecycleSchedulerCounters::default();
        counters.attempts.store(u64::MAX, Ordering::Relaxed);
        LifecycleSchedulerCounters::increment(&counters.attempts);
        assert_eq!(counters.status().attempts, u64::MAX);
    }

    #[test]
    fn terminal_scheduler_failure_publishes_accounting_after_admission_closes() {
        for initial in [
            ServiceLifecycle::Ready,
            ServiceLifecycle::Draining,
            ServiceLifecycle::Stopping,
        ] {
            let state = ServiceState::new(initial);
            let counters = LifecycleSchedulerCounters::default();
            thread::scope(|scope| {
                scope.spawn(|| {
                    LifecycleSchedulerCounters::increment(&counters.attempts);
                    counters.publish_failure(&state);
                });
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let status = counters.status();
                    if status.failures != 0 {
                        assert_eq!(status.attempts, 1);
                        assert!(matches!(
                            state.lifecycle().unwrap(),
                            ServiceLifecycle::Poisoned | ServiceLifecycle::Stopping
                        ));
                        break;
                    }
                    assert!(Instant::now() < deadline, "failure was not published");
                    thread::yield_now();
                }
            });
        }
    }

    #[test]
    fn lifecycle_scheduler_failure_closes_admission_and_is_observable() {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().once(
            StorageFaultPoint::new(StorageOperation::Write, StorageTarget::SnapshotTemporary),
            StorageFaultEffect::Error(StorageFailure::InputOutput),
        );
        let (store, _) =
            DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
                .expect("open durable store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("write record");
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let schedule = config::LifecycleSchedule::from_validated(
            Duration::from_millis(10),
            std::num::NonZeroU64::new(1).expect("one is nonzero"),
        );
        let scheduler = LifecycleScheduler::start(
            store,
            state.clone(),
            Arc::new(Mutex::new(())),
            schedule,
            Observer::default(),
        )
        .expect("start scheduler");

        let status = wait_for_scheduler(&scheduler, |status| status.failures == 1);
        assert_eq!(status.attempts, 1);
        assert_eq!(status.snapshots, 0);
        assert_eq!(
            state.lifecycle().expect("service state"),
            ServiceLifecycle::Poisoned
        );
        scheduler
            .stop_until(Instant::now() + Duration::from_secs(1))
            .expect("join failed scheduler");
    }

    #[test]
    fn certificate_parser_accepts_only_certificate_sections() {
        let directory = TempDir::new().expect("temporary directory");
        let path = directory.path().join("certificate.pem");
        std::fs::write(&path, [CERTIFICATE_PEM, CERTIFICATE_PEM].concat())
            .expect("write certificate chain");

        assert_eq!(
            read_certificates(&path, IdentityFile::Certificate).expect("parse certificate chain"),
            vec![vec![1, 2, 3], vec![1, 2, 3]]
        );

        std::fs::write(&path, [CERTIFICATE_PEM, PRIVATE_KEY_PEM].concat())
            .expect("write mixed PEM material");
        assert!(matches!(
            read_certificates(&path, IdentityFile::Certificate),
            Err(IdentityMaterialError::UnexpectedPemItem {
                kind: IdentityFile::Certificate
            })
        ));
    }

    #[test]
    fn private_key_parser_requires_exactly_one_key_section() {
        assert_eq!(
            read_private_key(PRIVATE_KEY_PEM).expect("parse private key"),
            vec![4, 5, 6]
        );

        assert!(matches!(
            read_private_key(&[PRIVATE_KEY_PEM, PRIVATE_KEY_PEM].concat()),
            Err(IdentityMaterialError::UnexpectedPemItem {
                kind: IdentityFile::PrivateKey
            })
        ));
        assert!(matches!(
            read_private_key(&[PRIVATE_KEY_PEM, CERTIFICATE_PEM].concat()),
            Err(IdentityMaterialError::UnexpectedPemItem {
                kind: IdentityFile::PrivateKey
            })
        ));
        assert!(matches!(
            read_private_key(b"not PEM"),
            Err(IdentityMaterialError::MissingPrivateKey)
        ));
    }

    #[test]
    fn pem_parser_rejects_malformed_sections() {
        let malformed = b"-----BEGIN PRIVATE KEY-----\nBAUG\n";

        assert!(matches!(
            read_private_key(malformed),
            Err(IdentityMaterialError::InvalidPem {
                kind: IdentityFile::PrivateKey
            })
        ));
    }

    #[test]
    fn administration_enforces_lifecycle_success_and_non_destructive_rejection() {
        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let (store, _) = DurableStore::open(&database, DurabilityLevel::Sync).expect("open store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("seed record");
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let administration = ServerAdministration::new(
            state.clone(),
            store,
            database,
            Observer::default(),
            Arc::new(Mutex::new(())),
        );

        assert!(matches!(
            administration.execute(AdministrationRequest::Status {}),
            Ok(AdministrationResponse::Status {
                lifecycle: ServiceLifecycle::Ready,
                active_requests: 0,
                storage_poisoned: false,
            })
        ));
        assert!(matches!(
            administration.execute(AdministrationRequest::Snapshot {}),
            Ok(AdministrationResponse::Snapshot { .. })
        ));

        let rejected_destination = directory.path().join("moirai-backups").join("rejected");
        assert_eq!(
            administration.execute(AdministrationRequest::Validate {}),
            Err(AdministrationError::NotQuiescent)
        );
        assert_eq!(
            administration.execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("rejected").expect("backup name"),
            }),
            Err(AdministrationError::NotQuiescent)
        );
        assert!(!rejected_destination.exists());

        assert_eq!(
            administration.execute(AdministrationRequest::Drain {}),
            Ok(AdministrationResponse::Drain {
                lifecycle: ServiceLifecycle::Draining,
            })
        );
        assert!(matches!(
            administration.execute(AdministrationRequest::Validate {}),
            Ok(AdministrationResponse::Validate {
                issues: 0,
                issues_truncated: false,
            })
        ));
        let destination = directory.path().join("moirai-backups").join("complete");
        let backup = administration
            .execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("complete").expect("backup name"),
            })
            .expect("backup");
        assert!(matches!(
            backup,
            AdministrationResponse::Backup {
                records: 1,
                operation_id: None,
                artifact_id: Some(_),
                ..
            }
        ));
        assert!(destination.join("manifest.json").is_file());
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(directory.path().join("moirai-backups"))
                .expect("inspect created backup root")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn permissive_umask_store_creation_supports_backup() {
        let directory = TempDir::new().expect("temporary directory");
        let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .arg("--exact")
            .arg("tests::permissive_umask_store_creation_supports_backup_child")
            .arg("--nocapture")
            .env(PERMISSIVE_UMASK_TEST_ROOT, directory.path())
            .status()
            .expect("run isolated umask test");
        assert!(status.success(), "isolated umask test failed: {status}");
    }

    #[cfg(unix)]
    #[test]
    fn permissive_umask_store_creation_supports_backup_child() {
        use rustix::fs::Mode;

        let Some(root) = std::env::var_os(PERMISSIVE_UMASK_TEST_ROOT) else {
            return;
        };
        let _previous = rustix::process::umask(Mode::from_bits_retain(0o002));
        let root = PathBuf::from(root);
        let database = root.join("database");
        let (store, _) =
            DurableStore::open(&database, DurabilityLevel::Sync).expect("create store");
        store
            .put("record".to_owned(), TensorData::new())
            .expect("seed record");
        assert_eq!(
            fs::metadata(&database)
                .expect("inspect database")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let administration = ServerAdministration::new(
            ServiceState::new(ServiceLifecycle::Draining),
            store,
            database,
            Observer::default(),
            Arc::new(Mutex::new(())),
        );
        let response = administration
            .execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("umask-backup").expect("backup name"),
            })
            .expect("create backup");
        assert!(matches!(response, AdministrationResponse::Backup { .. }));
        let backup_root = root.join("moirai-backups");
        assert_eq!(
            fs::metadata(&backup_root)
                .expect("inspect backup root")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(backup_root.join("umask-backup/manifest.json").is_file());
    }

    #[test]
    fn administration_rejects_conflicting_work_before_side_effects() {
        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let (store, _) = DurableStore::open(&database, DurabilityLevel::Sync).expect("open store");
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let administration = ServerAdministration::new(
            state.clone(),
            store,
            database,
            Observer::default(),
            Arc::new(Mutex::new(())),
        );
        let _active = administration
            .exclusive
            .lock()
            .expect("exclusive test lock");

        assert_eq!(
            administration.execute(AdministrationRequest::Drain {}),
            Err(AdministrationError::Busy)
        );
        assert_eq!(
            state.lifecycle().expect("lifecycle"),
            ServiceLifecycle::Ready
        );
    }

    #[cfg(unix)]
    #[test]
    fn administration_rejects_symlinked_backup_root() {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let outside = directory.path().join("outside");
        std::fs::create_dir(&outside).expect("outside directory");
        symlink(&outside, directory.path().join("moirai-backups")).expect("backup-root symlink");
        let (store, _) = DurableStore::open(&database, DurabilityLevel::Sync).expect("open store");
        let state = ServiceState::new(ServiceLifecycle::Draining);
        let administration = ServerAdministration::new(
            state,
            store,
            database,
            Observer::default(),
            Arc::new(Mutex::new(())),
        );

        assert_eq!(
            administration.execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("escaped").expect("backup name"),
            }),
            Err(AdministrationError::Failed)
        );
        assert!(!outside.join("escaped").exists());
    }

    #[test]
    fn administration_rejects_nondirectory_backup_root_before_snapshot() {
        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let backup_root = directory.path().join("moirai-backups");
        fs::write(&backup_root, b"not a directory").expect("write backup-root file");
        let (store, _) = DurableStore::open(&database, DurabilityLevel::Sync).expect("open store");
        let administration = ServerAdministration::new(
            ServiceState::new(ServiceLifecycle::Draining),
            store,
            database.clone(),
            Observer::default(),
            Arc::new(Mutex::new(())),
        );

        assert_eq!(
            administration.execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("rejected").expect("backup name"),
            }),
            Err(AdministrationError::Failed)
        );
        assert!(!database.join("snapshot.bin").exists());
        assert_eq!(
            fs::read(&backup_root).expect("read unchanged root"),
            b"not a directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn administration_rejects_publicly_writable_backup_root_before_snapshot() {
        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let backup_root = directory.path().join("moirai-backups");
        fs::create_dir(&backup_root).expect("create backup root");
        fs::set_permissions(&backup_root, fs::Permissions::from_mode(0o777))
            .expect("expose backup root");
        let (store, _) = DurableStore::open(&database, DurabilityLevel::Sync).expect("open store");
        let administration = ServerAdministration::new(
            ServiceState::new(ServiceLifecycle::Draining),
            store,
            database.clone(),
            Observer::default(),
            Arc::new(Mutex::new(())),
        );

        assert_eq!(
            administration.execute(AdministrationRequest::Backup {
                name: moirai_network::BackupName::new("rejected").expect("backup name"),
            }),
            Err(AdministrationError::Failed)
        );
        assert!(!database.join("snapshot.bin").exists());
        assert!(
            fs::read_dir(&backup_root)
                .expect("read unchanged backup root")
                .next()
                .is_none()
        );
        assert_eq!(
            fs::metadata(&backup_root)
                .expect("inspect unchanged backup root")
                .permissions()
                .mode()
                & 0o777,
            0o777
        );
    }

    #[test]
    fn poisoned_storage_closes_readiness_and_rejects_follow_up_work() {
        let directory = TempDir::new().expect("temporary directory");
        let plan = StorageFaultPlan::new().once(
            StorageFaultPoint::new(StorageOperation::Write, StorageTarget::Wal),
            StorageFaultEffect::PartialWrite {
                bytes: 1,
                failure: StorageFailure::DiskFull,
            },
        );
        let inner = DurableStore::open_with_faults(directory.path(), DurabilityLevel::Sync, plan)
            .expect("open fault-injected store")
            .0;
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let store = AdmissionStore::new(inner, state.clone());

        assert_eq!(
            store.put("poison".to_owned(), TensorData::new()),
            Err(StoreError::DurabilityFailure)
        );
        assert_eq!(
            state.lifecycle().expect("read lifecycle"),
            ServiceLifecycle::Poisoned
        );
        assert!(!state.is_ready().expect("read readiness"));
        assert_eq!(store.scan_prefix(""), Err(StoreError::DurabilityFailure));
    }
}
