//! Structured JSON-lines encoding and coherent exporter health.

use std::{
    io::{self, Write},
    num::NonZeroUsize,
    path::PathBuf,
    sync::{Arc, Mutex, TryLockError},
};

use serde_json::{Map, Value};

use thiserror::Error;

use crate::{Observation, SinkError};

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
    use std::{num::NonZeroUsize, sync::Arc};

    use crate::{
        Correlation, EventName, InMemorySink, Labels, Layer, Measurement, MetricName, Observer,
        Operation, Outcome, SpanName, SpanOutcome, SpanSpec,
    };

    use super::*;

    #[test]
    fn encoder_emits_complete_lines_with_closed_schema_and_opaque_correlations() {
        let observer = Observer::default();
        let request = observer.next_request_correlation();
        let transaction = observer.transaction_correlation(42);
        let observation = Observation::with_measurements(
            EventName::StorageTransaction,
            Labels::new(Layer::Storage, Operation::Commit, Outcome::Success),
            Correlation::request(request).with_transaction(transaction),
            [Measurement::new(MetricName::SpanDuration, 17)],
        )
        .expect("bounded measurement");
        let mut bytes = Vec::new();
        write_observation(&mut bytes, &observation).expect("encode first line");
        write_observation(&mut bytes, &observation).expect("encode second line");
        assert_eq!(bytes.last(), Some(&b'\n'));
        let text = std::str::from_utf8(&bytes).expect("UTF-8");
        let records = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("complete JSON"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0], records[1]);
        let object = records[0].as_object().expect("object");
        let keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                "durability",
                "event",
                "layer",
                "measurements",
                "operation",
                "outcome",
                "request_correlation",
                "subject",
                "transaction_correlation",
            ]
        );
        assert_eq!(records[0]["event"], "moirai.storage.transaction");
        assert_eq!(records[0]["layer"], "storage");
        assert_eq!(records[0]["operation"], "commit");
        assert_eq!(records[0]["outcome"], "success");
        assert_eq!(records[0]["request_correlation"], request.to_string());
        assert_eq!(
            records[0]["transaction_correlation"],
            transaction.to_string()
        );
        assert_eq!(
            records[0]["measurements"],
            serde_json::json!([
                {"name": "moirai.span.duration", "unit": "us", "value": 17}
            ])
        );
        for forbidden in ["query", "credential", "filesystem", "record_content"] {
            assert!(!text.contains(forbidden));
        }
    }

    #[test]
    fn encoder_omits_absent_correlations_and_preserves_nested_span_identity() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(4).expect("nonzero")));
        let observer = Observer::new(sink.clone()).expect("namespace");
        let spec = SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup);
        let mut parent = observer.start_span(spec, Correlation::none());
        let parent_id = parent.context().span_id().to_string();
        {
            let mut child = observer.start_span(spec, Correlation::none());
            child.finish(SpanOutcome::Success);
        }
        parent.finish(SpanOutcome::Success);
        drop(parent);
        let mut bytes = Vec::new();
        for observation in sink.observations().expect("snapshot") {
            write_observation(&mut bytes, &observation).expect("encode");
        }
        let records = std::str::from_utf8(&bytes)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0]["span_id"], parent_id);
        assert_eq!(records[3]["span_id"], parent_id);
        assert_eq!(records[1]["parent_span_id"], parent_id);
        assert_eq!(records[1]["span_id"], records[2]["span_id"]);
        assert_ne!(records[0]["span_id"], records[1]["span_id"]);
        assert!(records[0].get("parent_span_id").is_none());
        assert_eq!(records[0]["span_boundary"], "started");
        assert_eq!(records[2]["span_boundary"], "finished");
        assert_eq!(records[0]["measurements"], serde_json::json!([]));
        assert_eq!(records[2]["measurements"][0]["unit"], "us");
        for record in records {
            assert!(record.get("request_correlation").is_none());
            assert!(record.get("transaction_correlation").is_none());
            assert_eq!(record["span_name"], "moirai.service.startup");
        }
    }

    #[test]
    fn encoder_propagates_write_failure_without_retrying() {
        struct FailingWriter(usize);
        impl Write for FailingWriter {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = FailingWriter(0);
        let observation = Observation::new(
            EventName::ServiceLifecycle,
            Labels::new(Layer::Server, Operation::Startup, Outcome::Success),
            Correlation::none(),
        );
        assert_eq!(
            write_observation(&mut writer, &observation)
                .expect_err("failure")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(writer.0, 1);
    }
}

#[cfg(test)]
mod stage_health {
    use super::*;

    #[test]
    fn config_preserves_explicit_bounds_and_health_rejects_each_loss_signal() {
        let destination = JsonLinesDestination::File(PathBuf::from("course-observations.jsonl"));
        let capacity = NonZeroUsize::new(3).expect("nonzero");
        let config = ExporterConfig::new(destination.clone(), capacity);
        assert_eq!(config.destination(), &destination);
        assert_eq!(config.queue_capacity(), capacity);
        assert!(!ExporterHealth::default().healthy());
        let health = ExporterHealth {
            destination_healthy: true,
            worker_running: true,
            ..ExporterHealth::default()
        };
        assert!(health.healthy());
        for unhealthy in [
            ExporterHealth {
                dropped: 1,
                ..health
            },
            ExporterHealth {
                queue_overflow: 1,
                ..health
            },
            ExporterHealth {
                destination_failures: 1,
                ..health
            },
            ExporterHealth {
                rejected_after_close: 1,
                ..health
            },
            ExporterHealth {
                shutdown_timeouts: 1,
                ..health
            },
            ExporterHealth {
                destination_healthy: false,
                ..health
            },
            ExporterHealth {
                worker_running: false,
                ..health
            },
        ] {
            assert!(!unhealthy.healthy());
        }
    }

    #[test]
    fn health_provider_observes_whole_transitions_and_never_waits_for_a_lock() {
        let health = Arc::new(HealthCounters::running());
        let provider = ExporterHealthProvider {
            health: Arc::clone(&health),
        };
        assert!(provider.snapshot().expect("running").healthy());
        health
            .update(|health| {
                health.accepted = 3;
                health.delivered = 1;
                health.pending = 2;
            })
            .expect("transition");
        assert_eq!(provider.snapshot().expect("snapshot").accepted, 3);
        let guard = health.state.lock().expect("lock");
        assert_eq!(
            provider.clone().snapshot(),
            Err(ExporterHealthSnapshotError::Contended)
        );
        drop(guard);
        assert_eq!(provider.snapshot().expect("snapshot").pending, 2);
        drop(health);
        assert_eq!(Arc::strong_count(&provider.health), 1);
        assert_eq!(
            provider
                .snapshot()
                .expect("provider owns counters")
                .delivered,
            1
        );
    }

    #[test]
    fn poisoned_health_is_typed_and_does_not_recover_untrusted_counters() {
        let health = Arc::new(HealthCounters::running());
        let provider = ExporterHealthProvider {
            health: Arc::clone(&health),
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = health.state.lock().expect("lock");
            panic!("test-only health poisoning");
        }));
        assert!(result.is_err());
        assert_eq!(
            provider.snapshot(),
            Err(ExporterHealthSnapshotError::Synchronization)
        );
        assert_eq!(
            health.update(|health| health.accepted = 99),
            Err(SinkError::Synchronization)
        );
    }
}
