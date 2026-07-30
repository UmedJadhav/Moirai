//! Signal-driven entry point for the validated single-node service.

use std::{
    env,
    io::{self, Write},
    num::NonZeroUsize,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

use moirai_observability::{
    ExporterConfig, ExporterHealth, ExporterHealthSnapshotError, ExporterShutdownError,
    ExporterShutdownReport, JsonLinesDestination, JsonLinesExporter, Observation, ObservationSink,
    Observer, OpenMetricsConfig, OpenMetricsSink, SinkError,
};
use moirai_security_audit::{
    Action, Actor, AuditEvent, AuditSink, AuditSinkError, DurableAuditSink, EventTimestamp,
    Outcome, SystemActor, Target, TargetId, TargetKind,
};
#[cfg(test)]
use moirai_server::start_with_secret_provider_and_audit;
use moirai_server::{
    StartupError,
    config::{EffectiveConfig, LogDestination, ProcessSecretProvider, load_config},
    start_with_secret_provider_audit_and_observer,
    start_with_secret_provider_audit_observer_and_metrics,
};
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGTERM},
    flag,
};

const EXIT_USAGE_OR_CONFIG: u8 = 2;
const EXIT_STORAGE: u8 = 3;
const EXIT_SERVICE: u8 = 4;
const EXIT_SHUTDOWN: u8 = 5;
const OBSERVATION_QUEUE_CAPACITY: usize = 1_024;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(300);

fn main() -> ExitCode {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("traffic")) {
        return ExitCode::from(moirai_server::traffic::run(env::args_os().skip(2)));
    }
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("operator")) {
        return ExitCode::from(moirai_server::operator::run(env::args_os().skip(2)));
    }
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("check-config")) {
        return ExitCode::from(check_process_config(env::args_os().skip(2)));
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn check_process_config(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    let mut arguments = arguments.into_iter();
    let Some(path) = arguments.next() else {
        eprintln!("moirai-server: usage: moirai-server check-config CONFIG_PATH");
        return EXIT_USAGE_OR_CONFIG;
    };
    if arguments.next().is_some() {
        eprintln!("moirai-server: usage: moirai-server check-config CONFIG_PATH");
        return EXIT_USAGE_OR_CONFIG;
    }
    let report = if path == "--help" {
        b"Usage: moirai-server check-config CONFIG_PATH\nChecks effective configuration and initial identity only; does not start the service.\n".as_slice()
    } else {
        if moirai_server::check_config_from_path(PathBuf::from(path)).is_err() {
            // Parsing and provider errors can carry paths or input fragments.
            eprintln!("moirai-server: configuration or identity rejected");
            return EXIT_USAGE_OR_CONFIG;
        }
        b"{\"schema_version\":1,\"operation\":\"check-config\",\"status\":\"succeeded\",\"scope\":\"configuration_and_identity\"}\n".as_slice()
    };
    let mut output = io::stdout().lock();
    if output
        .write_all(report)
        .and_then(|()| output.flush())
        .is_ok()
    {
        0
    } else {
        3
    }
}

fn run() -> Result<(), u8> {
    let config = load_process_config()?;
    run_configured(config)
}

fn load_process_config() -> Result<EffectiveConfig, u8> {
    let mut arguments = env::args_os();
    let _program = arguments.next();
    let Some(config_path) = arguments.next() else {
        eprintln!("moirai-server: usage: moirai-server CONFIG_PATH");
        return Err(EXIT_USAGE_OR_CONFIG);
    };
    if arguments.next().is_some() {
        eprintln!("moirai-server: usage: moirai-server CONFIG_PATH");
        return Err(EXIT_USAGE_OR_CONFIG);
    }

    match load_config(PathBuf::from(config_path)) {
        Ok(config) => Ok(config),
        Err(error) => {
            eprintln!("moirai-server: configuration rejected: {error}");
            Err(EXIT_USAGE_OR_CONFIG)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_configured(config: EffectiveConfig) -> Result<(), u8> {
    let service_profile = config.service_profile();
    let output = Arc::new(ProcessOutput::open(&config));
    let mut diagnostics = DiagnosticSink::new(Arc::clone(&output));
    let audit_sink = open_audit_sink(&config, output, &mut diagnostics)?;
    let runtime_audit = match RuntimeAudit::new(Arc::clone(&audit_sink)) {
        Ok(audit) => audit,
        Err(error) => {
            diagnostics.record(&format!("event=startup_failed error={error}"));
            return Err(EXIT_USAGE_OR_CONFIG);
        }
    };
    let terminate = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    if let Err(error) = install_signal_handlers(&terminate, &reload) {
        diagnostics.record(&format!(
            "event=shutdown_failed category=signal error={error}"
        ));
        return Err(EXIT_SHUTDOWN);
    }

    let observation_shutdown_timeout = config.timeouts().shutdown();
    let (observation_exporter, observer, openmetrics) =
        start_observation_exporter(&config, observation_shutdown_timeout, &mut diagnostics)?;
    let server = match start_server_with_deadline(
        config,
        audit_sink,
        observer,
        openmetrics,
        STARTUP_TIMEOUT,
        &terminate,
    ) {
        Ok(server) => server,
        Err(StartupDeadlineError::Service(error)) => {
            let code = startup_exit_code(&error);
            diagnostics.record(&format!("event=startup_failed error={error}"));
            finish_observation_exporter(
                observation_exporter,
                observation_shutdown_timeout,
                &mut diagnostics,
            );
            return Err(code);
        }
        Err(StartupDeadlineError::DeadlineExceeded) => {
            diagnostics.record("event=startup_failed error=startup_deadline_exceeded");
            finish_observation_exporter(
                observation_exporter,
                observation_shutdown_timeout,
                &mut diagnostics,
            );
            return Err(EXIT_STORAGE);
        }
        Err(StartupDeadlineError::WorkerStart) => {
            diagnostics.record("event=startup_failed error=startup_worker_could_not_start");
            finish_observation_exporter(
                observation_exporter,
                observation_shutdown_timeout,
                &mut diagnostics,
            );
            return Err(EXIT_SERVICE);
        }
        Err(StartupDeadlineError::WorkerStopped) => {
            diagnostics.record("event=startup_failed error=startup_worker_stopped");
            finish_observation_exporter(
                observation_exporter,
                observation_shutdown_timeout,
                &mut diagnostics,
            );
            return Err(EXIT_SERVICE);
        }
        Err(StartupDeadlineError::Interrupted) => {
            diagnostics.record("event=startup_failed error=startup_interrupted");
            finish_observation_exporter(
                observation_exporter,
                observation_shutdown_timeout,
                &mut diagnostics,
            );
            return Err(EXIT_SHUTDOWN);
        }
    };
    let recovery = server.recovery_report();
    let monitoring_address = server
        .monitoring_addr()
        .map_or_else(|| "disabled".to_owned(), |address| address.to_string());
    diagnostics.record(&format!(
        "event=ready address={} monitoring_address={} snapshot_records={} replayed_transactions={} wal_bytes={} service_profile={}",
        server.local_addr(),
        monitoring_address,
        recovery.snapshot_records,
        recovery.replayed_transactions,
        recovery.valid_wal_bytes,
        service_profile.as_str()
    ));

    let service_result = if let Err(code) = run_control_loop(
        &server,
        &terminate,
        &reload,
        &mut diagnostics,
        &runtime_audit,
    ) {
        let _ = server.shutdown();
        Err(code)
    } else {
        shutdown_server(server, &mut diagnostics, &runtime_audit)
    };
    finish_observation_exporter(
        observation_exporter,
        observation_shutdown_timeout,
        &mut diagnostics,
    );
    enforce_diagnostic_delivery(service_result, &diagnostics)
}

fn enforce_diagnostic_delivery(
    service_result: Result<(), u8>,
    diagnostics: &DiagnosticSink,
) -> Result<(), u8> {
    if diagnostics.has_failed_delivery() {
        Err(EXIT_SHUTDOWN)
    } else {
        service_result
    }
}

#[derive(Debug)]
enum StartupDeadlineError {
    Service(StartupError),
    DeadlineExceeded,
    WorkerStart,
    WorkerStopped,
    Interrupted,
}

fn start_server_with_deadline(
    config: EffectiveConfig,
    audit_sink: Arc<dyn AuditSink>,
    observer: Observer,
    openmetrics: Option<Arc<OpenMetricsSink>>,
    timeout: Duration,
    interrupt: &AtomicBool,
) -> Result<moirai_server::RunningServer, StartupDeadlineError> {
    run_with_deadline(
        "moirai-startup",
        timeout,
        interrupt,
        move || match openmetrics {
            Some(openmetrics) => start_with_secret_provider_audit_observer_and_metrics(
                &config,
                Arc::new(ProcessSecretProvider),
                audit_sink,
                observer,
                openmetrics,
            ),
            None => start_with_secret_provider_audit_and_observer(
                &config,
                Arc::new(ProcessSecretProvider),
                audit_sink,
                observer,
            ),
        },
    )
}

fn run_with_deadline<T, F>(
    worker_name: &'static str,
    timeout: Duration,
    interrupt: &AtomicBool,
    operation: F,
) -> Result<T, StartupDeadlineError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StartupError> + Send + 'static,
{
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name(worker_name.to_owned())
        .spawn(move || {
            let _ = sender.send(operation());
        })
        .map_err(|_| StartupDeadlineError::WorkerStart)?;
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return Err(StartupDeadlineError::DeadlineExceeded);
    };
    loop {
        if interrupt.load(Ordering::Acquire) {
            return Err(StartupDeadlineError::Interrupted);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(StartupDeadlineError::DeadlineExceeded);
        }
        match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(error)) => return Err(StartupDeadlineError::Service(error)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(StartupDeadlineError::WorkerStopped);
            }
        }
    }
}

fn open_audit_sink(
    config: &EffectiveConfig,
    output: Arc<ProcessOutput>,
    diagnostics: &mut DiagnosticSink,
) -> Result<Arc<dyn AuditSink>, u8> {
    let sink: Arc<dyn AuditSink> = match config.audit_ledger() {
        Some(audit) => match DurableAuditSink::open(audit.path(), audit.maximum_bytes()) {
            Ok((sink, recovery)) => {
                let reconciliation = match sink.reconciliation_progress() {
                    Ok(progress) => progress,
                    Err(error) => {
                        diagnostics.record(&format!("event=startup_failed error={error}"));
                        return Err(EXIT_STORAGE);
                    }
                };
                diagnostics.record(&format!(
                    "event=audit_ledger_ready entries={} valid_bytes={} truncated_tail={} reconciliation_records={} reconciliation_valid_bytes={}",
                    recovery.entries(),
                    recovery.valid_bytes(),
                    recovery.truncated_tail(),
                    reconciliation.entries(),
                    reconciliation.valid_bytes()
                ));
                Arc::new(sink)
            }
            Err(error) => {
                diagnostics.record(&format!("event=startup_failed error={error}"));
                return Err(EXIT_STORAGE);
            }
        },
        None => output,
    };
    Ok(sink)
}

fn start_observation_exporter(
    config: &EffectiveConfig,
    shutdown_timeout: Duration,
    diagnostics: &mut DiagnosticSink,
) -> Result<(JsonLinesExporter, Observer, Option<Arc<OpenMetricsSink>>), u8> {
    let queue_capacity = NonZeroUsize::new(OBSERVATION_QUEUE_CAPACITY)
        .expect("the fixed observation queue capacity is nonzero");
    let observation_exporter = match JsonLinesExporter::start(ExporterConfig::new(
        JsonLinesDestination::Stderr,
        queue_capacity,
    )) {
        Ok(exporter) => exporter,
        Err(error) => {
            diagnostics.record(&format!("event=startup_failed error={error}"));
            return Err(EXIT_SERVICE);
        }
    };
    let openmetrics = config.monitoring().map(|monitoring| {
        let snapshot_bytes = monitoring.max_response_bytes().get().saturating_sub(512);
        Arc::new(OpenMetricsSink::with_exporter_health(
            OpenMetricsConfig::new(
                monitoring.max_series(),
                NonZeroUsize::new(snapshot_bytes)
                    .expect("validated monitoring response capacity exceeds HTTP overhead"),
            ),
            observation_exporter.health_provider(),
        ))
    });
    let sink: Arc<dyn ObservationSink> = match &openmetrics {
        Some(openmetrics) => Arc::new(DualObservationSink {
            primary: observation_exporter.sink(),
            metrics: Arc::clone(openmetrics),
        }),
        None => observation_exporter.sink(),
    };
    match Observer::new(sink) {
        Ok(observer) => Ok((observation_exporter, observer, openmetrics)),
        Err(error) => {
            diagnostics.record(&format!("event=startup_failed error={error}"));
            finish_observation_exporter(observation_exporter, shutdown_timeout, diagnostics);
            Err(EXIT_SERVICE)
        }
    }
}

struct DualObservationSink {
    primary: Arc<dyn ObservationSink>,
    metrics: Arc<OpenMetricsSink>,
}

impl ObservationSink for DualObservationSink {
    fn record(&self, observation: Observation) -> Result<(), SinkError> {
        let primary = self.primary.record(observation.clone());
        let metrics = self.metrics.record(observation);
        primary.and(metrics)
    }
}

fn finish_observation_exporter(
    exporter: JsonLinesExporter,
    timeout: Duration,
    diagnostics: &mut DiagnosticSink,
) {
    record_observation_exporter_shutdown(exporter.shutdown(timeout), diagnostics);
}

fn record_observation_exporter_shutdown(
    result: Result<ExporterShutdownReport, ExporterShutdownError>,
    diagnostics: &mut DiagnosticSink,
) {
    match result {
        Ok(report) => record_observation_exporter_terminal(
            ExporterTerminalStatus::Stopped,
            Some(report.health()),
            diagnostics,
        ),
        Err(ExporterShutdownError::DeadlineExceeded { health }) => {
            record_observation_exporter_terminal(
                ExporterTerminalStatus::DeadlineExceeded,
                Some(health),
                diagnostics,
            );
        }
        Err(ExporterShutdownError::DestinationUnavailable { health }) => {
            record_observation_exporter_terminal(
                ExporterTerminalStatus::DestinationUnavailable,
                Some(health),
                diagnostics,
            );
        }
        Err(ExporterShutdownError::WorkerStopped { health }) => {
            record_observation_exporter_terminal(
                ExporterTerminalStatus::WorkerStopped,
                Some(health),
                diagnostics,
            );
        }
        Err(ExporterShutdownError::HealthUnavailable(error)) => {
            record_observation_exporter_terminal(
                ExporterTerminalStatus::HealthUnavailable(error),
                None,
                diagnostics,
            );
        }
        Err(_) => record_observation_exporter_terminal(
            ExporterTerminalStatus::ShutdownErrorUnclassified,
            None,
            diagnostics,
        ),
    }
}

#[derive(Debug, Clone, Copy)]
enum ExporterTerminalStatus {
    Stopped,
    DeadlineExceeded,
    DestinationUnavailable,
    WorkerStopped,
    HealthUnavailable(ExporterHealthSnapshotError),
    ShutdownErrorUnclassified,
}

fn record_observation_exporter_terminal(
    status: ExporterTerminalStatus,
    health: Option<ExporterHealth>,
    diagnostics: &mut DiagnosticSink,
) {
    let (event, error) = match status {
        ExporterTerminalStatus::Stopped => ("observation_exporter_stopped", None),
        ExporterTerminalStatus::DeadlineExceeded => {
            ("observation_exporter_degraded", Some("deadline_exceeded"))
        }
        ExporterTerminalStatus::DestinationUnavailable => (
            "observation_exporter_degraded",
            Some("destination_unavailable"),
        ),
        ExporterTerminalStatus::WorkerStopped => {
            ("observation_exporter_degraded", Some("worker_stopped"))
        }
        ExporterTerminalStatus::HealthUnavailable(error) => {
            diagnostics.record(&format!(
                "event=observation_exporter_degraded health=unavailable error={}",
                exporter_health_snapshot_error_name(error)
            ));
            return;
        }
        ExporterTerminalStatus::ShutdownErrorUnclassified => {
            diagnostics.record(
                "event=observation_exporter_degraded health=unavailable error=shutdown_error_unclassified",
            );
            return;
        }
    };
    let health = health.expect("health-carrying terminal status must include health");
    let error = error.map_or_else(String::new, |error| format!(" error={error}"));
    diagnostics.record(&format!(
        "event={event}{error} accepted={} delivered={} dropped={} overflow={} destination_failures={} rejected_after_close={} shutdown_timeouts={} pending={} destination_healthy={} worker_running={}",
        health.accepted,
        health.delivered,
        health.dropped,
        health.queue_overflow,
        health.destination_failures,
        health.rejected_after_close,
        health.shutdown_timeouts,
        health.pending,
        health.destination_healthy,
        health.worker_running
    ));
}

fn exporter_health_snapshot_error_name(error: ExporterHealthSnapshotError) -> &'static str {
    match error {
        ExporterHealthSnapshotError::Contended => "health_snapshot_contended",
        ExporterHealthSnapshotError::Synchronization => "health_snapshot_synchronization",
        _ => "health_snapshot_unavailable",
    }
}

fn run_control_loop(
    server: &moirai_server::RunningServer,
    terminate: &AtomicBool,
    reload: &AtomicBool,
    diagnostics: &mut DiagnosticSink,
    audit: &RuntimeAudit,
) -> Result<(), u8> {
    let identity_reload = server.identity_reload_handle();
    let mut pending_reload = None;
    while !terminate.load(Ordering::Acquire) {
        if diagnostics.has_failed_delivery() {
            return Err(EXIT_SHUTDOWN);
        }
        if let Err(error) = poll_identity_reload(&mut pending_reload, diagnostics, audit) {
            diagnostics.record(&format!(
                "event=runtime_failed error=security_audit_unavailable detail={error}"
            ));
            return Err(EXIT_SHUTDOWN);
        }
        if pending_reload.is_none() && reload.swap(false, Ordering::AcqRel) {
            let Some(handle) = identity_reload.clone() else {
                diagnostics
                    .record("event=identity_reload_failed error=identity_reload_not_configured");
                continue;
            };
            if let Err(error) = audit.record(
                Action::IdentityReload,
                Outcome::Allowed,
                RuntimeTarget::Identity,
            ) {
                diagnostics.record(&format!(
                    "event=identity_reload_failed error=security_audit_unavailable detail={error}"
                ));
                continue;
            }
            let (sender, receiver) = mpsc::sync_channel(1);
            match thread::Builder::new()
                .name("moirai-identity-reload".to_owned())
                .spawn(move || {
                    let _ = sender.send(handle.reload());
                }) {
                Ok(_) => pending_reload = Some(receiver),
                Err(error) => {
                    diagnostics.record(&format!(
                        "event=identity_reload_failed error=worker_start_failed detail={error}"
                    ));
                    if let Err(audit_error) = audit.record(
                        Action::IdentityReload,
                        Outcome::Failed,
                        RuntimeTarget::Identity,
                    ) {
                        diagnostics.record(&format!(
                            "event=runtime_failed error=security_audit_unavailable detail={audit_error}"
                        ));
                        return Err(EXIT_SHUTDOWN);
                    }
                }
            }
        }
        if let Err(error) = server.refresh_runtime_health() {
            diagnostics.record(&format!("event=runtime_failed error={error}"));
            return Err(EXIT_SHUTDOWN);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn shutdown_server(
    server: moirai_server::RunningServer,
    diagnostics: &mut DiagnosticSink,
    audit: &RuntimeAudit,
) -> Result<(), u8> {
    let mut audit_failed = false;
    if let Err(error) = audit.record(Action::Drain, Outcome::Allowed, RuntimeTarget::Service) {
        diagnostics.record(&format!(
            "event=shutdown_failed category=audit error={error}"
        ));
        audit_failed = true;
    }
    if let Err(error) = server.begin_drain() {
        diagnostics.record(&format!(
            "event=shutdown_failed category=drain error={error}"
        ));
        let _ = audit.record(Action::Drain, Outcome::Failed, RuntimeTarget::Service);
        return Err(EXIT_SHUTDOWN);
    }
    if let Err(error) = audit.record(Action::Drain, Outcome::Succeeded, RuntimeTarget::Service) {
        diagnostics.record(&format!(
            "event=shutdown_failed category=audit error={error}"
        ));
        audit_failed = true;
    }
    diagnostics.record("event=draining");
    if let Err(error) = audit.record(Action::Shutdown, Outcome::Allowed, RuntimeTarget::Service) {
        diagnostics.record(&format!(
            "event=shutdown_failed category=audit error={error}"
        ));
        audit_failed = true;
    }
    match server.shutdown() {
        Ok(report) => {
            if let Err(error) =
                audit.record(Action::Shutdown, Outcome::Succeeded, RuntimeTarget::Service)
            {
                diagnostics.record(&format!(
                    "event=shutdown_failed category=audit error={error}"
                ));
                audit_failed = true;
            }
            diagnostics.record(&format!(
                "event=stopped active_connections={} active_requests={} monitoring_connections={} snapshot_wal_position={}",
                report.network.final_activity.active_connections,
                report.network.final_activity.active_requests,
                report.monitoring.map_or(0, |metrics| metrics.active_connections),
                report.snapshot_wal_position
            ));
            if audit_failed {
                Err(EXIT_SHUTDOWN)
            } else {
                Ok(())
            }
        }
        Err(error) => {
            diagnostics.record(&format!("event=shutdown_failed error={error}"));
            let _ = audit.record(Action::Shutdown, Outcome::Failed, RuntimeTarget::Service);
            Err(EXIT_SHUTDOWN)
        }
    }
}

fn poll_identity_reload(
    pending: &mut Option<Receiver<Result<u64, moirai_server::IdentityReloadError>>>,
    diagnostics: &mut DiagnosticSink,
    audit: &RuntimeAudit,
) -> Result<(), AuditSinkError> {
    let Some(receiver) = pending else {
        return Ok(());
    };
    match receiver.try_recv() {
        Ok(Ok(generation)) => {
            audit.record(
                Action::IdentityReload,
                Outcome::Succeeded,
                RuntimeTarget::Identity,
            )?;
            diagnostics.record(&format!("event=identity_reloaded generation={generation}"));
            *pending = None;
        }
        Ok(Err(error)) => {
            audit.record(
                Action::IdentityReload,
                Outcome::Failed,
                RuntimeTarget::Identity,
            )?;
            diagnostics.record(&format!("event=identity_reload_failed error={error}"));
            *pending = None;
        }
        Err(TryRecvError::Empty) => {}
        Err(TryRecvError::Disconnected) => {
            audit.record(
                Action::IdentityReload,
                Outcome::Failed,
                RuntimeTarget::Identity,
            )?;
            diagnostics.record("event=identity_reload_failed error=worker_stopped");
            *pending = None;
        }
    }
    Ok(())
}

fn install_signal_handlers(
    terminate: &Arc<AtomicBool>,
    reload: &Arc<AtomicBool>,
) -> io::Result<()> {
    flag::register(SIGINT, Arc::clone(terminate))?;
    flag::register(SIGTERM, Arc::clone(terminate))?;
    flag::register(SIGHUP, Arc::clone(reload))?;
    Ok(())
}

fn startup_exit_code(error: &StartupError) -> u8 {
    match error {
        StartupError::Config(_)
        | StartupError::Identity(_)
        | StartupError::AuditRequired
        | StartupError::MonitoringRequired
        | StartupError::UnexpectedMonitoringSink
        | StartupError::InvalidAuthorizationPolicy
        | StartupError::Authorization(_) => EXIT_USAGE_OR_CONFIG,
        StartupError::Storage(_) => EXIT_STORAGE,
        _ => EXIT_SERVICE,
    }
}

enum OutputDestination {
    Stderr,
    Stdout,
}

struct ProcessOutput {
    destination: OutputDestination,
    lock: Mutex<()>,
}

impl ProcessOutput {
    fn open(config: &EffectiveConfig) -> Self {
        let destination = match config.log_destination() {
            LogDestination::Stderr => OutputDestination::Stderr,
            LogDestination::Stdout => OutputDestination::Stdout,
        };
        Self {
            destination,
            lock: Mutex::new(()),
        }
    }

    fn write_line(&self, bytes: &[u8]) -> Result<(), AuditSinkError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?;
        let result = match self.destination {
            OutputDestination::Stderr => {
                let mut destination = io::stderr().lock();
                destination
                    .write_all(bytes)
                    .and_then(|()| destination.flush())
            }
            OutputDestination::Stdout => {
                let mut destination = io::stdout().lock();
                destination
                    .write_all(bytes)
                    .and_then(|()| destination.flush())
            }
        };
        result.map_err(|_| AuditSinkError::Unavailable)
    }
}

impl AuditSink for ProcessOutput {
    fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError> {
        let encoded = event
            .to_json_line()
            .map_err(|_| AuditSinkError::Unavailable)?;
        self.write_line(&encoded)
    }
}

trait DiagnosticOutput: Send + Sync {
    fn write_line(&self, bytes: &[u8]) -> Result<(), AuditSinkError>;
}

impl DiagnosticOutput for ProcessOutput {
    fn write_line(&self, bytes: &[u8]) -> Result<(), AuditSinkError> {
        Self::write_line(self, bytes)
    }
}

struct DiagnosticSink {
    output: Arc<dyn DiagnosticOutput>,
    failed_writes: u64,
}

impl DiagnosticSink {
    fn new<T>(output: Arc<T>) -> Self
    where
        T: DiagnosticOutput + 'static,
    {
        Self {
            output,
            failed_writes: 0,
        }
    }

    fn record(&mut self, message: &str) {
        let line = format!("moirai-server: {message}\n");
        if self.output.write_line(line.as_bytes()).is_err() {
            self.failed_writes = self.failed_writes.saturating_add(1);
        }
    }

    fn has_failed_delivery(&self) -> bool {
        self.failed_writes != 0
    }
}

#[derive(Clone, Copy)]
enum RuntimeTarget {
    Service,
    Identity,
}

struct RuntimeAudit {
    sink: Arc<dyn AuditSink>,
    service: Target,
    identity: Target,
}

impl RuntimeAudit {
    fn new(sink: Arc<dyn AuditSink>) -> Result<Self, moirai_security_audit::ValidationError> {
        Ok(Self {
            sink,
            service: Target::new(TargetKind::Service, TargetId::new("service-runtime")?),
            identity: Target::new(TargetKind::Identity, TargetId::new("serving-identity")?),
        })
    }

    fn record(
        &self,
        action: Action,
        outcome: Outcome,
        target: RuntimeTarget,
    ) -> Result<(), AuditSinkError> {
        let target = match target {
            RuntimeTarget::Service => self.service.clone(),
            RuntimeTarget::Identity => self.identity.clone(),
        };
        self.sink.record(AuditEvent::new(
            system_timestamp(),
            Actor::System(SystemActor::Runtime),
            action,
            target,
            outcome,
            None,
        ))
    }
}

fn system_timestamp() -> EventTimestamp {
    use std::time::{SystemTime, UNIX_EPOCH};

    let milliseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    EventTimestamp::from_unix_millis(milliseconds)
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};

    use moirai_server::config::{Environment, load_config_with_environment};
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    struct TestEnvironment;

    impl Environment for TestEnvironment {
        fn value(&self, name: &str) -> Option<OsString> {
            (name == "MOIRAI_TEST_PROCESS_SECRET")
                .then(|| OsStr::new("test-secret-without-production-value").to_owned())
        }
    }

    struct FailingAuditSink;

    impl AuditSink for FailingAuditSink {
        fn record(&self, _event: AuditEvent) -> Result<(), AuditSinkError> {
            Err(AuditSinkError::Unavailable)
        }
    }

    struct FailingDiagnosticOutput;

    impl DiagnosticOutput for FailingDiagnosticOutput {
        fn write_line(&self, _bytes: &[u8]) -> Result<(), AuditSinkError> {
            Err(AuditSinkError::Unavailable)
        }
    }

    #[derive(Default)]
    struct RecordingDiagnosticOutput(Mutex<Vec<u8>>);

    impl RecordingDiagnosticOutput {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("diagnostic lock").clone())
                .expect("diagnostics are UTF-8")
        }
    }

    impl DiagnosticOutput for RecordingDiagnosticOutput {
        fn write_line(&self, bytes: &[u8]) -> Result<(), AuditSinkError> {
            self.0
                .lock()
                .map_err(|_| AuditSinkError::Synchronization)?
                .extend_from_slice(bytes);
            Ok(())
        }
    }

    fn degraded_exporter_health() -> ExporterHealth {
        ExporterHealth {
            accepted: 11,
            delivered: 7,
            dropped: 5,
            queue_overflow: 1,
            destination_failures: 3,
            rejected_after_close: 1,
            shutdown_timeouts: 1,
            pending: 1,
            destination_healthy: false,
            worker_running: true,
        }
    }

    #[test]
    fn diagnostic_delivery_failure_is_sticky_and_changes_successful_exit() {
        let mut diagnostics = DiagnosticSink::new(Arc::new(FailingDiagnosticOutput));
        assert!(!diagnostics.has_failed_delivery());

        diagnostics.record("event=ready");
        diagnostics.record("event=stopped");

        assert!(diagnostics.has_failed_delivery());
        assert_eq!(diagnostics.failed_writes, 2);
        assert_eq!(
            enforce_diagnostic_delivery(Ok(()), &diagnostics),
            Err(EXIT_SHUTDOWN)
        );
    }

    #[test]
    fn degraded_exporter_terminal_diagnostics_retain_complete_health() {
        for (status, expected_error) in [
            (
                ExporterTerminalStatus::DeadlineExceeded,
                "error=deadline_exceeded",
            ),
            (
                ExporterTerminalStatus::DestinationUnavailable,
                "error=destination_unavailable",
            ),
        ] {
            let output = Arc::new(RecordingDiagnosticOutput::default());
            let mut diagnostics = DiagnosticSink::new(Arc::clone(&output));

            record_observation_exporter_terminal(
                status,
                Some(degraded_exporter_health()),
                &mut diagnostics,
            );

            let text = output.text();
            assert!(text.contains("event=observation_exporter_degraded"));
            assert!(text.contains(expected_error));
            assert!(text.contains("accepted=11"));
            assert!(text.contains("delivered=7"));
            assert!(text.contains("dropped=5"));
            assert!(text.contains("overflow=1"));
            assert!(text.contains("destination_failures=3"));
            assert!(text.contains("rejected_after_close=1"));
            assert!(text.contains("shutdown_timeouts=1"));
            assert!(text.contains("pending=1"));
            assert!(text.contains("destination_healthy=false"));
            assert!(text.contains("worker_running=true"));
            assert!(!diagnostics.has_failed_delivery());
        }
    }

    #[test]
    fn unavailable_exporter_health_has_a_typed_terminal_diagnostic() {
        for (error, expected) in [
            (
                ExporterHealthSnapshotError::Contended,
                "error=health_snapshot_contended",
            ),
            (
                ExporterHealthSnapshotError::Synchronization,
                "error=health_snapshot_synchronization",
            ),
        ] {
            let output = Arc::new(RecordingDiagnosticOutput::default());
            let mut diagnostics = DiagnosticSink::new(Arc::clone(&output));

            record_observation_exporter_terminal(
                ExporterTerminalStatus::HealthUnavailable(error),
                None,
                &mut diagnostics,
            );

            let text = output.text();
            assert!(text.contains("event=observation_exporter_degraded"));
            assert!(text.contains("health=unavailable"));
            assert!(text.contains(expected));
            assert!(!text.contains("accepted="));
            assert!(!diagnostics.has_failed_delivery());
        }
    }

    #[test]
    fn startup_deadline_returns_completed_and_typed_failure_results() {
        let interrupt = AtomicBool::new(false);
        assert_eq!(
            run_with_deadline(
                "test-startup-success",
                Duration::from_secs(1),
                &interrupt,
                || { Ok::<_, StartupError>(7_u8) }
            )
            .expect("completed startup"),
            7
        );
        assert!(matches!(
            run_with_deadline(
                "test-startup-failure",
                Duration::from_secs(1),
                &interrupt,
                || { Err::<(), _>(StartupError::AuditRequired) }
            ),
            Err(StartupDeadlineError::Service(StartupError::AuditRequired))
        ));
    }

    #[test]
    fn startup_deadline_bounds_a_stalled_worker() {
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let (finished_sender, finished_receiver) = mpsc::sync_channel(1);
        let interrupt = AtomicBool::new(false);
        let result = run_with_deadline(
            "test-startup-timeout",
            Duration::from_millis(10),
            &interrupt,
            move || {
                let _ = release_receiver.recv();
                let _ = finished_sender.send(());
                Ok::<_, StartupError>(())
            },
        );
        assert!(matches!(
            result,
            Err(StartupDeadlineError::DeadlineExceeded)
        ));
        release_sender.send(()).expect("release timed-out worker");
        finished_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("timed-out worker exits after release");
    }

    #[test]
    fn startup_wait_is_interruptible_before_the_deadline() {
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let (finished_sender, finished_receiver) = mpsc::sync_channel(1);
        let interrupt = AtomicBool::new(true);
        let result = run_with_deadline(
            "test-startup-interrupt",
            Duration::from_secs(1),
            &interrupt,
            move || {
                let _ = release_receiver.recv();
                let _ = finished_sender.send(());
                Ok::<_, StartupError>(())
            },
        );
        assert!(matches!(result, Err(StartupDeadlineError::Interrupted)));
        release_sender.send(()).expect("release interrupted worker");
        finished_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("interrupted worker exits after release");
    }

    #[test]
    fn audit_failure_does_not_skip_graceful_shutdown_snapshot() {
        let directory = TempDir::new().expect("temporary directory");
        let database = directory.path().join("database");
        let configuration = directory.path().join("service.json");
        std::fs::write(
            &configuration,
            serde_json::to_vec(&json!({
                "version": 1,
                "bind_address": "127.0.0.1:0",
                "database_directory": database,
                "durability": "sync",
                "transport": "loopback_plaintext",
                "authentication": {
                    "secret_environment_variable": "MOIRAI_TEST_PROCESS_SECRET"
                },
                "limits": {
                    "max_frame_bytes": 1_048_576,
                    "max_results": 1_000,
                    "stream_chunk_size": 64,
                    "max_connections": 64
                },
                "timeouts": {
                    "read_millis": 1_000,
                    "write_millis": 1_000,
                    "execution_millis": 1_000,
                    "shutdown_millis": 1_000
                },
                "log": { "kind": "stdout" }
            }))
            .expect("configuration encodes"),
        )
        .expect("configuration writes");
        let config = load_config_with_environment(&configuration, &TestEnvironment)
            .expect("configuration loads");
        let output = Arc::new(ProcessOutput::open(&config));
        let mut diagnostics = DiagnosticSink::new(output);
        let server = start_with_secret_provider_and_audit(
            &config,
            Arc::new(ProcessSecretProvider),
            Arc::new(FailingAuditSink),
        )
        .expect("server starts");
        let audit = RuntimeAudit::new(Arc::new(FailingAuditSink)).expect("fixed targets are valid");

        assert_eq!(
            shutdown_server(server, &mut diagnostics, &audit),
            Err(EXIT_SHUTDOWN)
        );
        assert!(database.join("snapshot.bin").is_file());
    }
}
