//! Bounded pull-based aggregation using the `OpenMetrics` text format.

use std::{
    cmp::Ordering as CmpOrdering,
    fmt::{self, Write as _},
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
};

use thiserror::Error;

use crate::{Labels, MetricName, Unit};

/// Validated resource bounds for an `OpenMetrics` accumulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenMetricsConfig {
    max_series: NonZeroUsize,
    max_snapshot_bytes: NonZeroUsize,
}

impl OpenMetricsConfig {
    /// Creates explicit fixed bounds for retained series and encoded snapshots.
    #[must_use]
    pub const fn new(max_series: NonZeroUsize, max_snapshot_bytes: NonZeroUsize) -> Self {
        Self {
            max_series,
            max_snapshot_bytes,
        }
    }

    /// Returns the maximum number of label-distinct metric groups retained.
    /// A duration group emits 25 bucket samples plus its sum and count.
    #[must_use]
    pub const fn max_series(self) -> NonZeroUsize {
        self.max_series
    }

    /// Returns the maximum encoded snapshot size in bytes.
    #[must_use]
    pub const fn max_snapshot_bytes(self) -> NonZeroUsize {
        self.max_snapshot_bytes
    }
}

/// Point-in-time adapter health and resource use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenMetricsHealth {
    /// Observations incorporated atomically into the accumulator.
    pub observations_accepted: u64,
    /// Observations rejected without a partial update.
    pub observations_dropped: u64,
    /// Individual measurements incorporated into retained series.
    pub measurements_recorded: u64,
    /// Observations rejected because they would exceed the series bound.
    pub series_overflow: u64,
    /// Observations rejected because another operation held the accumulator.
    pub lock_contention: u64,
    /// Operations rejected after synchronization state was poisoned.
    pub synchronization_failures: u64,
    /// Additions that reached `u64::MAX` instead of wrapping.
    pub arithmetic_saturations: u64,
    /// Snapshot encoding attempts.
    pub snapshot_attempts: u64,
    /// Snapshot attempts that failed.
    pub snapshot_failures: u64,
    /// Label-distinct series currently retained.
    pub series: usize,
}

impl OpenMetricsHealth {
    /// Returns whether the adapter has avoided loss and saturation so far.
    #[must_use]
    pub const fn healthy(self) -> bool {
        self.observations_dropped == 0
            && self.synchronization_failures == 0
            && self.arithmetic_saturations == 0
            && self.snapshot_failures == 0
    }
}

#[derive(Debug, Default)]
struct HealthCounters {
    observations_accepted: AtomicU64,
    observations_dropped: AtomicU64,
    measurements_recorded: AtomicU64,
    series_overflow: AtomicU64,
    lock_contention: AtomicU64,
    synchronization_failures: AtomicU64,
    arithmetic_saturations: AtomicU64,
    snapshot_attempts: AtomicU64,
    snapshot_failures: AtomicU64,
}

impl HealthCounters {
    fn snapshot(&self, series: usize) -> OpenMetricsHealth {
        OpenMetricsHealth {
            observations_accepted: self.observations_accepted.load(Ordering::Relaxed),
            observations_dropped: self.observations_dropped.load(Ordering::Relaxed),
            measurements_recorded: self.measurements_recorded.load(Ordering::Relaxed),
            series_overflow: self.series_overflow.load(Ordering::Relaxed),
            lock_contention: self.lock_contention.load(Ordering::Relaxed),
            synchronization_failures: self.synchronization_failures.load(Ordering::Relaxed),
            arithmetic_saturations: self.arithmetic_saturations.load(Ordering::Relaxed),
            snapshot_attempts: self.snapshot_attempts.load(Ordering::Relaxed),
            snapshot_failures: self.snapshot_failures.load(Ordering::Relaxed),
            series,
        }
    }
}

fn increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}

fn add(counter: &AtomicU64, amount: usize) {
    let amount = u64::try_from(amount).unwrap_or(u64::MAX);
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(amount))
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeriesKey {
    metric: MetricName,
    labels: Labels,
}

impl Ord for SeriesKey {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        let left = self.labels;
        let right = other.labels;
        (
            self.metric.as_str(),
            left.layer().as_str(),
            left.operation().as_str(),
            left.outcome().as_str(),
            left.durability().as_str(),
            left.subject().as_str(),
        )
            .cmp(&(
                other.metric.as_str(),
                right.layer().as_str(),
                right.operation().as_str(),
                right.outcome().as_str(),
                right.durability().as_str(),
                right.subject().as_str(),
            ))
    }
}

impl PartialOrd for SeriesKey {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetricKind {
    Counter,
    Gauge,
    Summary,
    Histogram,
}

// Inclusive microsecond boundaries include the documented latency objectives
// and paging thresholds. The implicit +Inf bucket is the total count.
const DURATION_BUCKETS: [u64; 24] = [
    0,
    100,
    500,
    1_000,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    150_000,
    200_000,
    300_000,
    400_000,
    500_000,
    1_000_000,
    2_000_000,
    4_000_000,
    10_000_000,
    30_000_000,
    60_000_000,
    120_000_000,
    300_000_000,
    600_000_000,
    1_800_000_000,
];

fn metric_kind(metric: MetricName) -> MetricKind {
    match metric {
        MetricName::ServiceLifecycleTransitions
        | MetricName::NetworkRequests
        | MetricName::NetworkCancellations
        | MetricName::RouterExecutions
        | MetricName::StorageRecoveries
        | MetricName::StorageTransactions
        | MetricName::StorageSnapshots
        | MetricName::StorageSynchronizations
        | MetricName::EngineValidations
        | MetricName::StoreValidations
        | MetricName::DerivedIndexRebuilds
        | MetricName::ApproximateSearches
        | MetricName::ApproximateSearchRecallSamples => MetricKind::Counter,
        MetricName::StorageSnapshotPresent
        | MetricName::StorageSnapshotAge
        | MetricName::ActiveWork
        | MetricName::ActiveWorkers => MetricKind::Gauge,
        MetricName::SpanDuration
        | MetricName::NetworkRequestDuration
        | MetricName::RouterExecutionDuration
        | MetricName::StorageRecoveryDuration
        | MetricName::StorageTransactionDuration
        | MetricName::StorageSnapshotDuration
        | MetricName::StorageSynchronizationDuration
        | MetricName::EngineValidationDuration
        | MetricName::StoreValidationDuration
        | MetricName::DerivedIndexRebuildDuration
        | MetricName::ApproximateSearchDuration => MetricKind::Histogram,
        MetricName::NetworkResponseBytes
        | MetricName::StorageWalBytes
        | MetricName::StorageReplayedTransactions
        | MetricName::StorageSnapshotRecords
        | MetricName::StorageSnapshotBytes
        | MetricName::ValidationIssues
        | MetricName::ValidationEngines
        | MetricName::ValidationLiveIndexes
        | MetricName::DerivedIndexEntries
        | MetricName::ApproximateSearchVisited
        | MetricName::ApproximateSearchResults
        | MetricName::ApproximateSearchRecall => MetricKind::Summary,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SeriesValue {
    value: u64,
    count: u64,
    buckets: [u64; DURATION_BUCKETS.len()],
}

impl SeriesValue {
    fn update(&mut self, kind: MetricKind, value: u64, health: &HealthCounters) {
        if kind == MetricKind::Gauge {
            self.value = value;
            return;
        }
        self.value = self.value.checked_add(value).unwrap_or_else(|| {
            increment(&health.arithmetic_saturations);
            u64::MAX
        });
        if matches!(kind, MetricKind::Summary | MetricKind::Histogram) {
            self.count = self.count.checked_add(1).unwrap_or_else(|| {
                increment(&health.arithmetic_saturations);
                u64::MAX
            });
        }
        if kind == MetricKind::Histogram {
            for (bound, count) in DURATION_BUCKETS.iter().zip(&mut self.buckets) {
                if value <= *bound {
                    *count = count.checked_add(1).unwrap_or_else(|| {
                        increment(&health.arithmetic_saturations);
                        u64::MAX
                    });
                }
            }
        }
    }
}

/// Complete `OpenMetrics` text returned by a successful bounded snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenMetricsSnapshot(Box<str>);

impl OpenMetricsSnapshot {
    /// Borrows the complete encoded payload.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the snapshot and returns its owned payload.
    #[must_use]
    pub fn into_boxed_str(self) -> Box<str> {
        self.0
    }
}

/// Failure to produce a complete bounded snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OpenMetricsSnapshotError {
    /// Accumulator synchronization state was poisoned.
    #[error("OpenMetrics accumulator synchronization failed")]
    Synchronization,
    /// The configured byte bound cannot contain the complete snapshot.
    #[error("OpenMetrics snapshot exceeds its configured byte limit")]
    OutputLimitExceeded,
    /// A coherent exporter-health snapshot was momentarily unavailable.
    #[error("JSON-lines exporter health snapshot is unavailable")]
    ExporterHealthUnavailable,
}

impl From<fmt::Error> for OpenMetricsSnapshotError {
    fn from(_: fmt::Error) -> Self {
        Self::OutputLimitExceeded
    }
}

#[derive(Debug)]
struct BoundedText {
    value: String,
    limit: usize,
}

impl BoundedText {
    fn new(limit: usize) -> Self {
        Self {
            value: String::with_capacity(limit.min(4096)),
            limit,
        }
    }

    fn finish(self) -> String {
        self.value
    }
}

impl fmt::Write for BoundedText {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.value.len().saturating_add(value.len()) > self.limit {
            return Err(fmt::Error);
        }
        self.value.push_str(value);
        Ok(())
    }
}

fn kind_name(kind: MetricKind) -> &'static str {
    match kind {
        MetricKind::Counter => "counter",
        MetricKind::Gauge => "gauge",
        MetricKind::Summary => "summary",
        MetricKind::Histogram => "histogram",
    }
}

fn openmetrics_name(metric: MetricName) -> &'static str {
    match metric {
        MetricName::SpanDuration => "moirai_span_duration_microseconds",
        MetricName::ServiceLifecycleTransitions => "moirai_service_lifecycle_transitions",
        MetricName::NetworkRequests => "moirai_network_requests",
        MetricName::NetworkRequestDuration => "moirai_network_request_duration_microseconds",
        MetricName::NetworkResponseBytes => "moirai_network_response_bytes",
        MetricName::NetworkCancellations => "moirai_network_cancellations",
        MetricName::RouterExecutions => "moirai_router_executions",
        MetricName::RouterExecutionDuration => "moirai_router_execution_duration_microseconds",
        MetricName::StorageRecoveries => "moirai_storage_recoveries",
        MetricName::StorageRecoveryDuration => "moirai_storage_recovery_duration_microseconds",
        MetricName::StorageWalBytes => "moirai_storage_wal_bytes",
        MetricName::StorageReplayedTransactions => "moirai_storage_replayed_transactions",
        MetricName::StorageTransactions => "moirai_storage_transactions",
        MetricName::StorageTransactionDuration => {
            "moirai_storage_transaction_duration_microseconds"
        }
        MetricName::StorageSnapshots => "moirai_storage_snapshots",
        MetricName::StorageSnapshotDuration => "moirai_storage_snapshot_duration_microseconds",
        MetricName::StorageSnapshotRecords => "moirai_storage_snapshot_records",
        MetricName::StorageSnapshotBytes => "moirai_storage_snapshot_bytes",
        MetricName::StorageSnapshotPresent => "moirai_storage_snapshot_present",
        MetricName::StorageSnapshotAge => "moirai_storage_snapshot_age_seconds",
        MetricName::StorageSynchronizations => "moirai_storage_synchronizations",
        MetricName::StorageSynchronizationDuration => {
            "moirai_storage_synchronization_duration_microseconds"
        }
        MetricName::EngineValidations => "moirai_engine_validations",
        MetricName::EngineValidationDuration => "moirai_engine_validation_duration_microseconds",
        MetricName::ValidationIssues => "moirai_validation_issues",
        MetricName::StoreValidations => "moirai_store_validations",
        MetricName::StoreValidationDuration => "moirai_store_validation_duration_microseconds",
        MetricName::ValidationEngines => "moirai_store_validation_engines",
        MetricName::ValidationLiveIndexes => "moirai_store_validation_live_indexes",
        MetricName::DerivedIndexRebuilds => "moirai_index_rebuilds",
        MetricName::DerivedIndexRebuildDuration => "moirai_index_rebuild_duration_microseconds",
        MetricName::DerivedIndexEntries => "moirai_index_entries",
        MetricName::ApproximateSearches => "moirai_index_approximate_searches",
        MetricName::ApproximateSearchDuration => {
            "moirai_index_approximate_search_duration_microseconds"
        }
        MetricName::ApproximateSearchVisited => "moirai_index_approximate_search_visited",
        MetricName::ApproximateSearchResults => "moirai_index_approximate_search_results",
        MetricName::ApproximateSearchRecallSamples => {
            "moirai_index_approximate_search_recall_samples"
        }
        MetricName::ApproximateSearchRecall => {
            "moirai_index_approximate_search_recall_basis_points"
        }
        MetricName::ActiveWork => "moirai_work_active",
        MetricName::ActiveWorkers => "moirai_workers_active",
    }
}

fn openmetrics_unit(metric: MetricName) -> Option<&'static str> {
    match metric.unit() {
        Unit::Count => None,
        Unit::Microseconds => Some("microseconds"),
        Unit::Bytes => Some("bytes"),
        Unit::Transactions => Some("transactions"),
        Unit::Seconds => Some("seconds"),
        Unit::BasisPoints => Some("basis_points"),
    }
}

fn write_series(output: &mut BoundedText, key: SeriesKey, value: SeriesValue) -> fmt::Result {
    let name = openmetrics_name(key.metric);
    let labels = key.labels;
    let suffixes: &[(&str, u64)] = match metric_kind(key.metric) {
        MetricKind::Counter => &[("_total", value.value)],
        MetricKind::Gauge => &[("", value.value)],
        MetricKind::Summary | MetricKind::Histogram => {
            &[("_sum", value.value), ("_count", value.count)]
        }
    };
    if metric_kind(key.metric) == MetricKind::Histogram {
        for (bound, count) in DURATION_BUCKETS.iter().zip(value.buckets) {
            write_bucket(output, name, labels, *bound, count)?;
        }
        write_bucket(output, name, labels, "+Inf", value.count)?;
    }
    for (suffix, sample) in suffixes {
        writeln!(
            output,
            "{name}{suffix}{{layer=\"{}\",operation=\"{}\",outcome=\"{}\",durability=\"{}\",subject=\"{}\"}} {sample}",
            labels.layer().as_str(),
            labels.operation().as_str(),
            labels.outcome().as_str(),
            labels.durability().as_str(),
            labels.subject().as_str(),
        )?;
    }
    Ok(())
}

fn write_bucket(
    output: &mut BoundedText,
    name: &str,
    labels: Labels,
    bound: impl fmt::Display,
    count: u64,
) -> fmt::Result {
    writeln!(
        output,
        "{name}_bucket{{layer=\"{}\",operation=\"{}\",outcome=\"{}\",durability=\"{}\",subject=\"{}\",le=\"{bound}\"}} {count}",
        labels.layer().as_str(),
        labels.operation().as_str(),
        labels.outcome().as_str(),
        labels.durability().as_str(),
        labels.subject().as_str(),
    )
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{Layer, Operation, Outcome, Unit};

    #[test]
    fn stage_text_limit_preserves_bytes_and_typed_failure() {
        let mut output = BoundedText::new(6);
        output.write_str("# EOF\n").unwrap();
        assert!(output.write_str("x").is_err());
        let snapshot = OpenMetricsSnapshot(output.finish().into_boxed_str());
        assert_eq!(snapshot.as_str(), "# EOF\n");
        assert_eq!(&*snapshot.into_boxed_str(), "# EOF\n");
        assert_eq!(
            OpenMetricsSnapshotError::from(fmt::Error),
            OpenMetricsSnapshotError::OutputLimitExceeded
        );
        for (kind, name) in [
            (MetricKind::Counter, "counter"),
            (MetricKind::Gauge, "gauge"),
            (MetricKind::Summary, "summary"),
            (MetricKind::Histogram, "histogram"),
        ] {
            assert_eq!(kind_name(kind), name);
        }
        for metric in MetricName::ALL {
            assert_eq!(
                openmetrics_unit(*metric).is_none(),
                metric.unit() == Unit::Count
            );
        }
    }

    #[test]
    fn stage_series_encoder_has_exact_closed_labels_and_samples() {
        let labels = Labels::new(Layer::Network, Operation::Execute, Outcome::Success);
        let mut output = BoundedText::new(16 * 1024);
        let health = HealthCounters::default();
        for metric in [
            MetricName::NetworkRequests,
            MetricName::ActiveWork,
            MetricName::NetworkResponseBytes,
            MetricName::NetworkRequestDuration,
        ] {
            let mut value = SeriesValue::default();
            for sample in [7, 11] {
                value.update(metric_kind(metric), sample, &health);
            }
            write_series(&mut output, SeriesKey { metric, labels }, value).unwrap();
        }
        let text = output.finish();
        let labels = "{layer=\"network\",operation=\"execute\",outcome=\"success\",durability=\"none\",subject=\"none\"}";
        for (name, value) in [
            ("moirai_network_requests_total", 18),
            ("moirai_work_active", 11),
            ("moirai_network_response_bytes_sum", 18),
            ("moirai_network_response_bytes_count", 2),
        ] {
            assert!(text.contains(&format!("{name}{labels} {value}\n")));
        }
        assert!(text.contains("le=\"0\"} 0\n"));
        assert!(text.contains("le=\"100\"} 2\n"));
        assert!(text.contains("le=\"+Inf\"} 2\n"));
        assert_eq!(text.lines().count(), 31);
        let mut tiny = BoundedText::new(32);
        assert!(
            write_series(
                &mut tiny,
                SeriesKey {
                    metric: MetricName::NetworkRequests,
                    labels: Labels::new(Layer::Network, Operation::Execute, Outcome::Success),
                },
                SeriesValue::default()
            )
            .is_err()
        );
    }

    #[test]
    fn every_catalog_metric_has_a_stable_valid_name_and_kind() {
        for metric in MetricName::ALL {
            let name = openmetrics_name(*metric);
            assert!(name.starts_with("moirai_"));
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            );
            assert_eq!(
                metric_kind(*metric) == MetricKind::Histogram,
                metric.unit() == Unit::Microseconds,
            );
        }
    }

    #[test]
    fn stage_bounds_health_and_ordered_keys_are_explicit() {
        let config = OpenMetricsConfig::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096).unwrap(),
        );
        assert_eq!(config.max_series().get(), 8);
        assert_eq!(config.max_snapshot_bytes().get(), 4096);
        let health = HealthCounters::default();
        increment(&health.observations_accepted);
        add(&health.measurements_recorded, 2);
        let snapshot = health.snapshot(2);
        assert_eq!(snapshot.observations_accepted, 1);
        assert_eq!(snapshot.measurements_recorded, 2);
        assert_eq!(snapshot.series, 2);
        assert!(snapshot.healthy());
        increment(&health.observations_dropped);
        assert!(!health.snapshot(2).healthy());
        let labels = Labels::new(Layer::Network, Operation::Execute, Outcome::Success);
        let left = SeriesKey {
            metric: MetricName::NetworkRequests,
            labels,
        };
        let right = SeriesKey {
            metric: MetricName::NetworkResponseBytes,
            labels,
        };
        assert!(left < right);
        assert_eq!(left.partial_cmp(&right), Some(left.cmp(&right)));
        for metric in MetricName::ALL {
            assert_eq!(
                metric_kind(*metric) == MetricKind::Histogram,
                metric.unit() == Unit::Microseconds
            );
        }
    }

    #[test]
    fn stage_metric_kinds_preserve_independent_expected_values() {
        let health = HealthCounters::default();
        let mut counter = SeriesValue::default();
        let mut gauge = SeriesValue::default();
        let mut summary = SeriesValue::default();
        let mut histogram = SeriesValue::default();
        for value in [7, 11] {
            counter.update(MetricKind::Counter, value, &health);
            gauge.update(MetricKind::Gauge, value, &health);
            summary.update(MetricKind::Summary, value, &health);
            histogram.update(MetricKind::Histogram, value, &health);
        }
        assert_eq!((counter.value, counter.count), (18, 0));
        assert_eq!((gauge.value, gauge.count), (11, 0));
        assert_eq!((summary.value, summary.count), (18, 2));
        assert_eq!((histogram.value, histogram.count), (18, 2));
        assert_eq!(histogram.buckets[0], 0);
        assert!(histogram.buckets[1..].iter().all(|count| *count == 2));
        assert!(health.snapshot(4).healthy());
    }

    #[test]
    fn stage_histogram_boundaries_match_exhaustive_counts() {
        assert_eq!(std::mem::size_of::<SeriesValue>(), 208);
        assert!(DURATION_BUCKETS.windows(2).all(|pair| pair[0] < pair[1]));
        let health = HealthCounters::default();
        let mut aggregate = SeriesValue::default();
        let mut samples = vec![0, u64::MAX];
        for bound in DURATION_BUCKETS {
            samples.extend([bound.saturating_sub(1), bound, bound + 1]);
        }
        for sample in &samples {
            aggregate.update(MetricKind::Histogram, *sample, &health);
        }
        assert_eq!(aggregate.count, u64::try_from(samples.len()).unwrap());
        for (bound, count) in DURATION_BUCKETS.iter().zip(aggregate.buckets) {
            assert_eq!(
                count,
                u64::try_from(samples.iter().filter(|s| *s <= bound).count()).unwrap()
            );
        }
        assert_eq!(aggregate.value, u64::MAX);
        assert!(!health.snapshot(1).healthy());
    }

    #[test]
    fn histogram_count_and_buckets_saturate_together() {
        let health = HealthCounters::default();
        let mut aggregate = SeriesValue {
            count: u64::MAX - 1,
            buckets: [u64::MAX - 1; DURATION_BUCKETS.len()],
            ..SeriesValue::default()
        };
        aggregate.update(MetricKind::Histogram, 0, &health);
        assert!(health.snapshot(1).healthy());
        aggregate.update(MetricKind::Histogram, 0, &health);
        assert_eq!(aggregate.count, u64::MAX);
        assert_eq!(aggregate.buckets, [u64::MAX; DURATION_BUCKETS.len()]);
        assert_eq!(health.snapshot(1).arithmetic_saturations, 25);
    }
}
