//! Bounded JSON-lines delivery owned by the service application.

use std::{
    fs::OpenOptions,
    io::{self, Write},
    num::NonZeroUsize,
    path::PathBuf,
    sync::{
        Arc, Mutex, TryLockError,
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use serde_json::{Map, Value};
use thiserror::Error;

use crate::{Observation, ObservationSink, SinkError};

/// A structured JSON-lines destination selected by the owning application.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonLinesDestination {
    /// Write records to the process standard-error stream.
    Stderr,
    /// Append records to a file, creating it when it does not exist.
    File(PathBuf),
}

/// Validated construction settings for a JSON-lines exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExporterConfig {
    destination: JsonLinesDestination,
    queue_capacity: NonZeroUsize,
}

impl ExporterConfig {
    /// Creates exporter settings with an explicit fixed queue capacity.
    #[must_use]
    pub const fn new(destination: JsonLinesDestination, queue_capacity: NonZeroUsize) -> Self {
        Self {
            destination,
            queue_capacity,
        }
    }

    /// Returns the configured destination.
    #[must_use]
    pub const fn destination(&self) -> &JsonLinesDestination {
        &self.destination
    }

    /// Returns the maximum number of pending observations and controls.
    #[must_use]
    pub const fn queue_capacity(&self) -> NonZeroUsize {
        self.queue_capacity
    }
}

/// A point-in-time snapshot of exporter delivery health.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExporterHealth {
    /// Observations accepted into the bounded queue.
    pub accepted: u64,
    /// Observations fully written to the destination.
    pub delivered: u64,
    /// Total observations rejected or discarded by this exporter.
    pub dropped: u64,
    /// Observations rejected because the queue was full.
    pub queue_overflow: u64,
    /// Accepted observations discarded after a destination failure.
    pub destination_failures: u64,
    /// Observations rejected after exporter closure.
    pub rejected_after_close: u64,
    /// Shutdown operations that exceeded their deadline.
    pub shutdown_timeouts: u64,
    /// Observations currently pending in the queue or worker.
    pub pending: u64,
    /// Whether the destination has accepted every attempted write and flush.
    pub destination_healthy: bool,
    /// Whether the dedicated worker is still running.
    pub worker_running: bool,
}

impl ExporterHealth {
    /// Returns whether delivery is currently running without observed loss or
    /// destination failure.
    #[must_use]
    pub const fn healthy(self) -> bool {
        self.dropped == 0
            && self.queue_overflow == 0
            && self.destination_failures == 0
            && self.rejected_after_close == 0
            && self.shutdown_timeouts == 0
            && self.destination_healthy
            && self.worker_running
    }
}

#[derive(Debug)]
struct HealthCounters {
    state: Mutex<ExporterHealth>,
}

/// Read-only, nonblocking access to one exporter's live delivery health.
///
/// Reading it uses one nonblocking lock attempt, never communicates with the
/// delivery worker or its destination, and cannot keep the worker alive.
#[derive(Debug, Clone)]
pub struct ExporterHealthProvider {
    health: Arc<HealthCounters>,
}

impl ExporterHealthProvider {
    /// Returns one coherent exporter-health snapshot without waiting for an
    /// in-progress counter transition.
    ///
    /// # Errors
    ///
    /// Returns a typed error immediately when a transition currently owns the
    /// health state or after synchronization poisoning.
    pub fn snapshot(&self) -> Result<ExporterHealth, ExporterHealthSnapshotError> {
        self.health.snapshot()
    }
}

/// Failure to obtain one coherent nonblocking exporter-health snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExporterHealthSnapshotError {
    /// A counter transition was in progress.
    #[error("observation exporter health snapshot is contended")]
    Contended,
    /// Exporter health synchronization state was poisoned.
    #[error("observation exporter health synchronization failed")]
    Synchronization,
}

impl HealthCounters {
    fn running() -> Self {
        Self {
            state: Mutex::new(ExporterHealth {
                destination_healthy: true,
                worker_running: true,
                ..ExporterHealth::default()
            }),
        }
    }

    fn snapshot(&self) -> Result<ExporterHealth, ExporterHealthSnapshotError> {
        self.state
            .try_lock()
            .map(|health| *health)
            .map_err(|error| match error {
                TryLockError::WouldBlock => ExporterHealthSnapshotError::Contended,
                TryLockError::Poisoned(_) => ExporterHealthSnapshotError::Synchronization,
            })
    }

    fn update(&self, update: impl FnOnce(&mut ExporterHealth)) -> Result<(), SinkError> {
        let mut health = self.state.lock().map_err(|_| SinkError::Synchronization)?;
        update(&mut health);
        Ok(())
    }
}

fn saturating_increment(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn saturating_decrement(counter: &mut u64) {
    *counter = counter.saturating_sub(1);
}

enum Command {
    Observation(Observation),
    Flush(SyncSender<Result<(), SinkError>>),
}

struct ExporterSink {
    sender: Mutex<Option<SyncSender<Command>>>,
    health: Arc<HealthCounters>,
}

struct WorkerRunningGuard<'a>(&'a HealthCounters);

impl Drop for WorkerRunningGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.update(|health| health.worker_running = false);
    }
}

impl ExporterSink {
    fn close(&self) {
        if let Ok(mut sender) = self.sender.lock() {
            *sender = None;
        }
    }

    fn send_control(&self, command: Command) -> Result<(), ExporterControlError> {
        let sender = self
            .sender
            .lock()
            .map_err(|_| ExporterControlError::Synchronization)?;
        let sender = sender.as_ref().ok_or(ExporterControlError::Closed)?;
        sender.try_send(command).map_err(|error| match error {
            TrySendError::Full(_) => ExporterControlError::CapacityExhausted,
            TrySendError::Disconnected(_) => ExporterControlError::Closed,
        })
    }
}

impl ObservationSink for ExporterSink {
    fn record(&self, observation: Observation) -> Result<(), SinkError> {
        let sender = self.sender.lock().map_err(|_| SinkError::Synchronization)?;
        let Some(sender) = sender.as_ref() else {
            self.health.update(|health| {
                saturating_increment(&mut health.dropped);
                saturating_increment(&mut health.rejected_after_close);
            })?;
            return Err(SinkError::Unavailable);
        };
        let mut health = self
            .health
            .state
            .lock()
            .map_err(|_| SinkError::Synchronization)?;
        match sender.try_send(Command::Observation(observation)) {
            Ok(()) => {
                saturating_increment(&mut health.accepted);
                saturating_increment(&mut health.pending);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                saturating_increment(&mut health.dropped);
                saturating_increment(&mut health.queue_overflow);
                Err(SinkError::CapacityExhausted)
            }
            Err(TrySendError::Disconnected(_)) => {
                saturating_increment(&mut health.dropped);
                saturating_increment(&mut health.rejected_after_close);
                Err(SinkError::Unavailable)
            }
        }
    }
}

/// Failure to create the destination or dedicated exporter worker.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExporterStartError {
    /// The file destination could not be opened.
    #[error("observation destination cannot be opened")]
    Open(#[source] io::Error),
    /// The dedicated worker could not be started.
    #[error("observation worker cannot be started")]
    Worker(#[source] io::Error),
}

/// Failure of a bounded exporter control operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExporterControlError {
    /// The bounded queue had no room for the control request.
    #[error("observation exporter queue capacity is exhausted")]
    CapacityExhausted,
    /// The exporter is already closed.
    #[error("observation exporter is closed")]
    Closed,
    /// Exporter synchronization state was poisoned.
    #[error("observation exporter synchronization failed")]
    Synchronization,
    /// The requested deadline elapsed.
    #[error("observation exporter control deadline exceeded")]
    DeadlineExceeded,
    /// The destination could not flush pending bytes.
    #[error("observation destination is unavailable")]
    DestinationUnavailable,
}

/// Successful bounded exporter shutdown evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExporterShutdownReport {
    health: ExporterHealth,
}

impl ExporterShutdownReport {
    /// Returns the final delivery-health snapshot.
    #[must_use]
    pub const fn health(self) -> ExporterHealth {
        self.health
    }
}

/// Bounded exporter shutdown failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExporterShutdownError {
    /// The worker did not stop within the caller's deadline.
    #[error("observation exporter shutdown deadline exceeded")]
    DeadlineExceeded {
        /// Health observed when the deadline elapsed.
        health: ExporterHealth,
    },
    /// The worker stopped but its final destination flush failed.
    #[error("observation destination final flush failed")]
    DestinationUnavailable {
        /// Final exporter health.
        health: ExporterHealth,
    },
    /// The worker completion channel disconnected unexpectedly.
    #[error("observation exporter worker stopped without a report")]
    WorkerStopped {
        /// Health observed after worker disconnection.
        health: ExporterHealth,
    },
    /// Final exporter health could not be read coherently.
    #[error("observation exporter final health is unavailable")]
    HealthUnavailable(#[source] ExporterHealthSnapshotError),
}

/// An owned bounded exporter and its dedicated delivery worker.
///
/// Dropping this value closes admission without blocking the caller. Call
/// [`JsonLinesExporter::shutdown`] to obtain deterministic final delivery
/// evidence.
#[must_use = "the exporter must be retained and shut down to preserve lifecycle evidence"]
pub struct JsonLinesExporter {
    sink: Arc<ExporterSink>,
    completion: Receiver<Result<(), SinkError>>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for JsonLinesExporter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JsonLinesExporter")
            .field("health", &self.health())
            .finish_non_exhaustive()
    }
}

impl JsonLinesExporter {
    /// Opens the configured destination and starts one dedicated worker.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the destination cannot be opened or the
    /// worker cannot be started. The error never includes destination paths.
    pub fn start(config: ExporterConfig) -> Result<Self, ExporterStartError> {
        let writer: Box<dyn Write + Send> = match config.destination {
            JsonLinesDestination::Stderr => Box::new(io::stderr()),
            JsonLinesDestination::File(path) => Box::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(ExporterStartError::Open)?,
            ),
        };
        Self::start_with_writer(config.queue_capacity, writer)
    }

    fn start_with_writer(
        queue_capacity: NonZeroUsize,
        writer: Box<dyn Write + Send>,
    ) -> Result<Self, ExporterStartError> {
        let (sender, receiver) = mpsc::sync_channel(queue_capacity.get());
        let (completion_sender, completion) = mpsc::sync_channel(1);
        let health = Arc::new(HealthCounters::running());
        let sink = Arc::new(ExporterSink {
            sender: Mutex::new(Some(sender)),
            health: Arc::clone(&health),
        });
        let worker_health = Arc::clone(&health);
        let worker = thread::Builder::new()
            .name("moirai-observation-export".to_owned())
            .spawn(move || {
                let running = WorkerRunningGuard(&worker_health);
                let result = run_worker(&receiver, writer, &worker_health);
                drop(running);
                let _ = completion_sender.send(result);
            })
            .map_err(|error| {
                let _ = health.update(|health| health.worker_running = false);
                ExporterStartError::Worker(error)
            })?;
        Ok(Self {
            sink,
            completion,
            worker: Some(worker),
        })
    }

    /// Returns a backend-neutral sink for constructing an [`crate::Observer`].
    #[must_use]
    pub fn sink(&self) -> Arc<dyn ObservationSink> {
        self.sink.clone()
    }

    /// Returns current nonblocking delivery-health counters.
    /// Returns one coherent nonblocking delivery-health snapshot.
    ///
    /// # Errors
    ///
    /// Returns a typed error immediately during a concurrent counter
    /// transition or after synchronization poisoning.
    pub fn health(&self) -> Result<ExporterHealth, ExporterHealthSnapshotError> {
        self.sink.health.snapshot()
    }

    /// Returns a read-only provider for runtime monitoring bridges.
    #[must_use]
    pub fn health_provider(&self) -> ExporterHealthProvider {
        ExporterHealthProvider {
            health: Arc::clone(&self.sink.health),
        }
    }

    /// Requests a destination flush and waits no longer than `timeout`.
    ///
    /// This does not close observation admission. Observations accepted after
    /// the flush marker are not covered by its successful result.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the queue is full or closed, synchronization
    /// fails, the destination fails, or the deadline elapses.
    pub fn flush(&self, timeout: Duration) -> Result<(), ExporterControlError> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.sink.send_control(Command::Flush(sender))?;
        match receiver.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(ExporterControlError::DestinationUnavailable),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ExporterControlError::DeadlineExceeded),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ExporterControlError::Closed),
        }
    }

    /// Closes admission, drains accepted observations, flushes, and waits no
    /// longer than `timeout` for worker termination.
    ///
    /// # Errors
    ///
    /// Returns final health with a typed deadline, destination, or unexpected
    /// worker failure. A deadline never blocks application shutdown.
    pub fn shutdown(
        mut self,
        timeout: Duration,
    ) -> Result<ExporterShutdownReport, ExporterShutdownError> {
        self.sink.close();
        let (outcome, completed) = match self.completion.recv_timeout(timeout) {
            Ok(Ok(())) => (Ok(()), true),
            Ok(Err(_)) => (Err(ExporterControlError::DestinationUnavailable), true),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if self
                    .sink
                    .health
                    .update(|health| saturating_increment(&mut health.shutdown_timeouts))
                    .is_err()
                {
                    return Err(ExporterShutdownError::HealthUnavailable(
                        ExporterHealthSnapshotError::Synchronization,
                    ));
                }
                (Err(ExporterControlError::DeadlineExceeded), false)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => (Err(ExporterControlError::Closed), true),
        };
        if completed
            || self
                .worker
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
        {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
        let health = self
            .health()
            .map_err(ExporterShutdownError::HealthUnavailable)?;
        match outcome {
            Ok(()) => Ok(ExporterShutdownReport { health }),
            Err(ExporterControlError::DestinationUnavailable) => {
                Err(ExporterShutdownError::DestinationUnavailable { health })
            }
            Err(ExporterControlError::DeadlineExceeded) => {
                Err(ExporterShutdownError::DeadlineExceeded { health })
            }
            Err(ExporterControlError::Closed) => {
                Err(ExporterShutdownError::WorkerStopped { health })
            }
            Err(
                ExporterControlError::CapacityExhausted | ExporterControlError::Synchronization,
            ) => Err(ExporterShutdownError::HealthUnavailable(
                ExporterHealthSnapshotError::Synchronization,
            )),
        }
    }
}

impl Drop for JsonLinesExporter {
    fn drop(&mut self) {
        self.sink.close();
        if self
            .worker
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
        {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

fn run_worker(
    receiver: &Receiver<Command>,
    writer: Box<dyn Write + Send>,
    health: &HealthCounters,
) -> Result<(), SinkError> {
    let mut writer = writer;
    let mut destination_failed = false;
    while let Ok(command) = receiver.recv() {
        match command {
            Command::Observation(observation) => {
                let failed = destination_failed
                    || write_observation(&mut writer, &observation).is_err()
                    || writer.flush().is_err();
                if failed {
                    destination_failed = true;
                }
                health.update(|health| {
                    if failed {
                        health.destination_healthy = false;
                        saturating_increment(&mut health.dropped);
                        saturating_increment(&mut health.destination_failures);
                    } else {
                        saturating_increment(&mut health.delivered);
                    }
                    saturating_decrement(&mut health.pending);
                })?;
            }
            Command::Flush(reply) => {
                let result = if destination_failed || writer.flush().is_err() {
                    destination_failed = true;
                    health.update(|health| health.destination_healthy = false)?;
                    Err(SinkError::Unavailable)
                } else {
                    Ok(())
                };
                let _ = reply.send(result);
            }
        }
    }
    if destination_failed || writer.flush().is_err() {
        health.update(|health| health.destination_healthy = false)?;
        Err(SinkError::Unavailable)
    } else {
        Ok(())
    }
}

fn write_observation(writer: &mut impl Write, observation: &Observation) -> io::Result<()> {
    let labels = observation.labels();
    let correlation = observation.correlation();
    let mut record = Map::new();
    record.insert(
        "event".to_owned(),
        Value::String(observation.event().as_str().to_owned()),
    );
    record.insert(
        "layer".to_owned(),
        Value::String(labels.layer().as_str().to_owned()),
    );
    record.insert(
        "operation".to_owned(),
        Value::String(labels.operation().as_str().to_owned()),
    );
    record.insert(
        "outcome".to_owned(),
        Value::String(labels.outcome().as_str().to_owned()),
    );
    record.insert(
        "durability".to_owned(),
        Value::String(labels.durability().as_str().to_owned()),
    );
    record.insert(
        "subject".to_owned(),
        Value::String(labels.subject().as_str().to_owned()),
    );
    if let Some(request) = correlation.request_id() {
        record.insert(
            "request_correlation".to_owned(),
            Value::String(request.to_string()),
        );
    }
    if let Some(transaction) = correlation.transaction_id() {
        record.insert(
            "transaction_correlation".to_owned(),
            Value::String(transaction.to_string()),
        );
    }
    if let Some(span) = observation.span() {
        let context = span.context();
        record.insert(
            "span_name".to_owned(),
            Value::String(span.name().as_str().to_owned()),
        );
        record.insert(
            "span_boundary".to_owned(),
            Value::String(span.boundary().as_str().to_owned()),
        );
        record.insert(
            "span_id".to_owned(),
            Value::String(context.span_id().to_string()),
        );
        if let Some(parent) = context.parent_span_id() {
            record.insert(
                "parent_span_id".to_owned(),
                Value::String(parent.to_string()),
            );
        }
    }
    let measurements = observation
        .measurements()
        .iter()
        .map(|measurement| {
            let mut sample = Map::new();
            sample.insert(
                "name".to_owned(),
                Value::String(measurement.name().as_str().to_owned()),
            );
            sample.insert(
                "unit".to_owned(),
                Value::String(measurement.unit().as_str().to_owned()),
            );
            sample.insert("value".to_owned(), Value::from(measurement.value()));
            Value::Object(sample)
        })
        .collect();
    record.insert("measurements".to_owned(), Value::Array(measurements));
    let mut encoded = Vec::with_capacity(512);
    serde_json::to_writer(&mut encoded, &Value::Object(record))?;
    encoded.push(b'\n');
    writer.write_all(&encoded)
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Condvar, MutexGuard},
        time::Instant,
    };

    use crate::{
        Correlation, Delivery, EventName, Labels, Layer, Measurement, MetricName, Observer,
        OpenMetricsConfig, OpenMetricsSink, OpenMetricsSnapshotError, Operation, Outcome,
        SpanBoundary, SpanName, SpanOutcome, SpanSpec, Subject,
    };

    use super::*;

    fn capacity(value: usize) -> NonZeroUsize {
        NonZeroUsize::new(value).expect("test capacities are nonzero")
    }

    fn observation(operation: Operation, value: u64) -> Observation {
        Observation::with_measurements(
            EventName::ServiceLifecycle,
            Labels::new(Layer::Server, operation, Outcome::Success).with_subject(Subject::Storage),
            Correlation::none(),
            [Measurement::new(
                MetricName::ServiceLifecycleTransitions,
                value,
            )],
        )
        .expect("one measurement is valid")
    }

    #[derive(Clone, Default)]
    struct SharedBytes(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBytes {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn exporter_delivers_valid_json_lines_in_acceptance_order() {
        let destination = SharedBytes::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(8), Box::new(destination.clone()))
                .expect("worker starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");

        assert_eq!(
            observer.record(observation(Operation::Startup, 1)),
            Delivery::Recorded
        );
        assert_eq!(
            observer.record(observation(Operation::Ready, 2)),
            Delivery::Recorded
        );
        exporter
            .flush(Duration::from_secs(1))
            .expect("flush completes");
        drop(observer);
        let report = exporter
            .shutdown(Duration::from_secs(1))
            .expect("shutdown completes");

        let bytes = destination.0.lock().expect("destination lock");
        let lines = std::str::from_utf8(&bytes)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON"))
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["operation"], "startup");
        assert_eq!(lines[0]["subject"], "storage");
        assert_eq!(lines[1]["operation"], "ready");
        assert_eq!(report.health().accepted, 2);
        assert_eq!(report.health().delivered, 2);
        assert_eq!(report.health().dropped, 0);
        assert_eq!(report.health().pending, 0);
        assert!(!report.health().worker_running);
    }

    #[test]
    fn file_destination_appends_complete_json_lines() {
        let directory = tempfile::TempDir::new().expect("temporary directory");
        let path = directory.path().join("observations.jsonl");
        let exporter = JsonLinesExporter::start(ExporterConfig::new(
            JsonLinesDestination::File(path.clone()),
            capacity(2),
        ))
        .expect("file exporter starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        assert_eq!(
            observer.record(observation(Operation::Ready, 7)),
            Delivery::Recorded
        );
        drop(observer);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("file exporter shuts down");

        let bytes = std::fs::read(path).expect("destination is readable");
        let text = std::str::from_utf8(&bytes).expect("UTF-8");
        assert!(text.ends_with('\n'));
        let record: Value = serde_json::from_str(text.trim()).expect("valid JSON");
        assert_eq!(record["operation"], "ready");
        assert_eq!(record["measurements"][0]["value"], 7);
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("injected destination failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("injected destination failure"))
        }
    }

    #[test]
    fn destination_failure_is_health_only_and_does_not_reach_observer_callers() {
        let exporter = JsonLinesExporter::start_with_writer(capacity(8), Box::new(FailingWriter))
            .expect("worker starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");

        assert_eq!(
            observer.record(observation(Operation::Startup, 1)),
            Delivery::Recorded
        );
        assert!(matches!(
            exporter.flush(Duration::from_secs(1)),
            Err(ExporterControlError::DestinationUnavailable)
        ));
        assert_eq!(observer.dropped(), 0);
        drop(observer);
        let error = exporter
            .shutdown(Duration::from_secs(1))
            .expect_err("final flush fails");
        let health = match error {
            ExporterShutdownError::DestinationUnavailable { health } => health,
            other => panic!("unexpected shutdown result: {other:?}"),
        };
        assert_eq!(health.accepted, 1);
        assert_eq!(health.dropped, 1);
        assert_eq!(health.destination_failures, 1);
        assert!(!health.destination_healthy);
    }

    #[test]
    fn destination_failure_is_visible_in_live_pull_health_before_shutdown() {
        let exporter = JsonLinesExporter::start_with_writer(capacity(8), Box::new(FailingWriter))
            .expect("worker starts");
        let metrics = OpenMetricsSink::with_exporter_health(
            OpenMetricsConfig::new(capacity(8), capacity(32 * 1024)),
            exporter.health_provider(),
        );
        let observer = Observer::new(exporter.sink()).expect("entropy is available");

        assert_eq!(
            observer.record(observation(Operation::Startup, 1)),
            Delivery::Recorded
        );
        assert_eq!(
            exporter.flush(Duration::from_secs(1)),
            Err(ExporterControlError::DestinationUnavailable)
        );

        let snapshot = metrics.snapshot().expect("live health snapshot");
        let text = snapshot.as_str();
        assert!(text.contains("moirai_exporter_dropped_total 1\n"));
        assert!(text.contains("moirai_exporter_destination_failures_total 1\n"));
        assert!(text.contains("moirai_exporter_pending 0\n"));
        assert!(text.contains("moirai_exporter_destination_healthy 0\n"));
        assert!(text.contains("moirai_exporter_worker_running 1\n"));
        assert!(text.contains("moirai_exporter_healthy 0\n"));

        assert_eq!(
            observer.record(observation(Operation::Ready, 2)),
            Delivery::Recorded,
            "asynchronous destination failure must not change application correctness"
        );
        assert_eq!(observer.dropped(), 0);
        drop(observer);
        assert!(matches!(
            exporter.shutdown(Duration::from_secs(1)),
            Err(ExporterShutdownError::DestinationUnavailable { .. })
        ));
    }

    #[derive(Default)]
    struct GateState {
        entered: bool,
        released: bool,
    }

    #[derive(Clone, Default)]
    struct BlockingWriter(Arc<(Mutex<GateState>, Condvar)>);

    impl BlockingWriter {
        fn wait_until_entered(&self) {
            let (lock, condition) = &*self.0;
            let mut state = lock.lock().expect("gate lock");
            while !state.entered {
                state = condition.wait(state).expect("gate wait");
            }
        }

        fn release(&self) {
            let (lock, condition) = &*self.0;
            let mut state = lock.lock().expect("gate lock");
            state.released = true;
            condition.notify_all();
        }
    }

    impl Write for BlockingWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let (lock, condition) = &*self.0;
            let mut state = lock.lock().map_err(|_| io::Error::other("poisoned"))?;
            state.entered = true;
            condition.notify_all();
            while !state.released {
                state = condition
                    .wait(state)
                    .map_err(|_| io::Error::other("poisoned"))?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn saturation_is_bounded_and_counted_without_blocking_recording() {
        let destination = BlockingWriter::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(1), Box::new(destination.clone()))
                .expect("worker starts");
        let metrics = OpenMetricsSink::with_exporter_health(
            OpenMetricsConfig::new(capacity(8), capacity(32 * 1024)),
            exporter.health_provider(),
        );
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        assert_eq!(
            observer.record(observation(Operation::Startup, 1)),
            Delivery::Recorded
        );
        destination.wait_until_entered();
        assert_eq!(
            observer.record(observation(Operation::Ready, 2)),
            Delivery::Recorded
        );

        let started = Instant::now();
        assert_eq!(
            observer.record(observation(Operation::Drain, 3)),
            Delivery::Dropped(SinkError::CapacityExhausted)
        );
        assert!(started.elapsed() < Duration::from_millis(100));
        let health = exporter.health().expect("coherent health");
        assert_eq!(health.queue_overflow, 1);
        assert_eq!(health.dropped, 1);
        assert_eq!(observer.dropped(), 1);
        let snapshot = metrics.snapshot().expect("live backlog snapshot");
        assert!(
            snapshot
                .as_str()
                .contains("moirai_exporter_queue_overflow_total 1\n")
        );
        assert!(
            snapshot
                .as_str()
                .contains("moirai_exporter_dropped_total 1\n")
        );
        assert!(snapshot.as_str().contains("moirai_exporter_pending 2\n"));
        assert!(snapshot.as_str().contains("moirai_exporter_healthy 0\n"));

        destination.release();
        drop(observer);
        let report = exporter
            .shutdown(Duration::from_secs(1))
            .expect("worker drains");
        assert_eq!(report.health().accepted, 2);
        assert_eq!(report.health().delivered, 2);
    }

    #[test]
    fn live_health_snapshots_are_coherent_under_concurrent_delivery() {
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(4_096), Box::new(SharedBytes::default()))
                .expect("worker starts");
        let provider = exporter.health_provider();
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        let mut workers = Vec::new();
        for worker in 0..4 {
            let observer = observer.clone();
            workers.push(thread::spawn(move || {
                for value in 0..250 {
                    assert_eq!(
                        observer.record(observation(Operation::Execute, worker * 250 + value)),
                        Delivery::Recorded
                    );
                }
            }));
        }

        let mut coherent_snapshots = 0;
        while workers.iter().any(|worker| !worker.is_finished()) {
            if let Ok(health) = provider.snapshot() {
                assert_eq!(
                    health.accepted,
                    health
                        .delivered
                        .saturating_add(health.destination_failures)
                        .saturating_add(health.pending)
                );
                assert_eq!(
                    health.dropped,
                    health
                        .queue_overflow
                        .saturating_add(health.destination_failures)
                        .saturating_add(health.rejected_after_close)
                );
                coherent_snapshots += 1;
            }
            thread::yield_now();
        }
        for worker in workers {
            worker.join().expect("recording worker finishes");
        }
        exporter
            .flush(Duration::from_secs(1))
            .expect("delivery flushes");
        let final_health = provider.snapshot().expect("final coherent health");
        assert!(coherent_snapshots > 0);
        assert_eq!(final_health.accepted, 1_000);
        assert_eq!(final_health.delivered, 1_000);
        assert_eq!(final_health.pending, 0);
        assert_eq!(final_health.dropped, 0);

        drop(observer);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("exporter shuts down");
    }

    #[test]
    fn health_provider_returns_contention_without_waiting() {
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(1), Box::new(SharedBytes::default()))
                .expect("worker starts");
        let provider = exporter.health_provider();
        let metrics = OpenMetricsSink::with_exporter_health(
            OpenMetricsConfig::new(capacity(1), capacity(32 * 1024)),
            provider.clone(),
        );
        let guard = exporter.sink.health.state.lock().expect("health lock");

        let started = Instant::now();
        assert_eq!(
            provider.snapshot(),
            Err(ExporterHealthSnapshotError::Contended)
        );
        assert_eq!(
            metrics.snapshot(),
            Err(OpenMetricsSnapshotError::ExporterHealthUnavailable)
        );
        assert!(started.elapsed() < Duration::from_millis(100));

        drop(guard);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("exporter shuts down");
    }

    #[test]
    fn shutdown_deadline_is_bounded_and_worker_exits_after_destination_recovers() {
        let destination = BlockingWriter::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(1), Box::new(destination.clone()))
                .expect("worker starts");
        let health = Arc::clone(&exporter.sink.health);
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        assert_eq!(
            observer.record(observation(Operation::Shutdown, 1)),
            Delivery::Recorded
        );
        destination.wait_until_entered();
        drop(observer);

        let started = Instant::now();
        let error = exporter
            .shutdown(Duration::from_millis(20))
            .expect_err("blocked destination exceeds deadline");
        assert!(started.elapsed() < Duration::from_millis(200));
        assert!(matches!(
            error,
            ExporterShutdownError::DeadlineExceeded { .. }
        ));
        destination.release();
        let deadline = Instant::now() + Duration::from_secs(1);
        while !health.snapshot().is_ok_and(|health| !health.worker_running) {
            assert!(Instant::now() < deadline, "worker stops before deadline");
            thread::yield_now();
        }
    }

    #[test]
    fn flush_deadline_is_bounded_while_destination_is_stalled() {
        let destination = BlockingWriter::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(2), Box::new(destination.clone()))
                .expect("worker starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        assert_eq!(
            observer.record(observation(Operation::Startup, 1)),
            Delivery::Recorded
        );
        destination.wait_until_entered();

        let started = Instant::now();
        assert_eq!(
            exporter.flush(Duration::from_millis(20)),
            Err(ExporterControlError::DeadlineExceeded)
        );
        assert!(started.elapsed() < Duration::from_millis(200));

        destination.release();
        drop(observer);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("worker drains and exits");
    }

    #[test]
    fn dropping_without_shutdown_closes_admission_and_worker_exits() {
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(1), Box::new(SharedBytes::default()))
                .expect("worker starts");
        let health = Arc::clone(&exporter.sink.health);

        drop(exporter);

        let deadline = Instant::now() + Duration::from_secs(1);
        while !health.snapshot().is_ok_and(|health| !health.worker_running) {
            assert!(Instant::now() < deadline, "worker stops before deadline");
            thread::yield_now();
        }
    }

    #[test]
    fn output_schema_has_no_channel_for_sensitive_values() {
        let destination = SharedBytes::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(2), Box::new(destination.clone()))
                .expect("worker starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        let request = observer.next_request_correlation();
        let transaction = observer.transaction_correlation(42);
        let record = Observation::new(
            EventName::StorageTransaction,
            Labels::new(Layer::Storage, Operation::Commit, Outcome::Success),
            Correlation::request(request).with_transaction(transaction),
        );
        assert_eq!(observer.record(record), Delivery::Recorded);
        drop(observer);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("shutdown completes");

        let bytes: MutexGuard<'_, Vec<u8>> = destination.0.lock().expect("destination lock");
        let text = std::str::from_utf8(&bytes).expect("UTF-8");
        assert!(!text.contains("query"));
        assert!(!text.contains("credential"));
        assert!(!text.contains("filesystem"));
        assert!(!text.contains("record_content"));
        let value: Value = serde_json::from_str(text.trim()).expect("valid JSON");
        let object = value.as_object().expect("object record");
        assert!(object.keys().all(|key| matches!(
            key.as_str(),
            "event"
                | "layer"
                | "operation"
                | "outcome"
                | "durability"
                | "subject"
                | "request_correlation"
                | "transaction_correlation"
                | "span_name"
                | "span_boundary"
                | "span_id"
                | "parent_span_id"
                | "measurements"
        )));
    }

    #[test]
    fn exporter_serializes_only_typed_span_fields() {
        let destination = SharedBytes::default();
        let exporter =
            JsonLinesExporter::start_with_writer(capacity(2), Box::new(destination.clone()))
                .expect("worker starts");
        let observer = Observer::new(exporter.sink()).expect("entropy is available");
        {
            let mut span = observer.start_span(
                SpanSpec::new(
                    SpanName::StorageRecovery,
                    Layer::Storage,
                    Operation::Recovery,
                )
                .with_subject(Subject::Storage),
                Correlation::none(),
            );
            span.finish(SpanOutcome::Success);
        }
        drop(observer);
        exporter
            .shutdown(Duration::from_secs(1))
            .expect("shutdown completes");

        let bytes = destination.0.lock().expect("destination lock");
        let records = std::str::from_utf8(&bytes)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["span_name"], SpanName::StorageRecovery.as_str());
        assert_eq!(records[0]["span_boundary"], SpanBoundary::Started.as_str());
        assert_eq!(records[0]["outcome"], Outcome::InProgress.as_str());
        assert_eq!(records[1]["span_boundary"], SpanBoundary::Finished.as_str());
        assert_eq!(records[1]["outcome"], Outcome::Success.as_str());
        assert_eq!(records[0]["span_id"], records[1]["span_id"]);
        assert!(records[0].get("parent_span_id").is_none());
        assert_eq!(records[0]["measurements"], Value::Array(Vec::new()));
        assert_eq!(
            records[1]["measurements"][0]["name"],
            "moirai.span.duration"
        );
        assert_eq!(records[1]["measurements"][0]["unit"], "us");
    }
}
