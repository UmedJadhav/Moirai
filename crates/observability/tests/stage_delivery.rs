//! Temporary course exercises for bounded construction and ordered delivery.

use std::num::NonZeroUsize;

use moirai_observability::{
    Correlation, EventName, InMemorySink, Labels, Layer, MAX_MEASUREMENTS_PER_OBSERVATION,
    Measurement, MetricName, NoopSink, Observation, ObservationError, ObservationSink, Operation,
    Outcome, SinkError,
};

fn observation(value: u64) -> Observation {
    Observation::with_measurements(
        EventName::StorageTransaction,
        Labels::new(Layer::Storage, Operation::Commit, Outcome::Success),
        Correlation::none(),
        vec![Measurement::new(
            MetricName::StorageTransactionDuration,
            value,
        )],
    )
    .expect("bounded observation")
}

#[test]
fn construction_accepts_zero_and_eight_samples_but_rejects_nine() {
    let labels = Labels::new(Layer::Storage, Operation::Commit, Outcome::Success);
    let empty = Observation::new(EventName::StorageTransaction, labels, Correlation::none());
    assert!(empty.measurements().is_empty());
    assert_eq!(MAX_MEASUREMENTS_PER_OBSERVATION, 8);
    let samples = vec![Measurement::new(MetricName::StorageTransactionDuration, 17); 8];
    let full = Observation::with_measurements(
        EventName::StorageTransaction,
        labels,
        Correlation::none(),
        samples.clone(),
    )
    .expect("eight accepted");
    assert_eq!(full.event(), EventName::StorageTransaction);
    assert_eq!(full.labels(), labels);
    assert_eq!(full.correlation(), Correlation::none());
    assert_eq!(full.measurements(), samples);
    let rejected = Observation::with_measurements(
        EventName::StorageTransaction,
        labels,
        Correlation::none(),
        vec![Measurement::new(MetricName::StorageTransactionDuration, 17); 9],
    );
    assert_eq!(rejected, Err(ObservationError::TooManyMeasurements));
}

#[test]
fn overflow_preserves_delivery_order_and_owned_snapshots() {
    let sink = InMemorySink::new(NonZeroUsize::new(2).expect("nonzero"));
    let first = observation(11);
    let second = observation(22);
    sink.record(first.clone()).expect("first delivery");
    let snapshot = sink.observations().expect("snapshot");
    sink.record(second.clone()).expect("second delivery");
    assert_eq!(
        sink.record(observation(33)),
        Err(SinkError::CapacityExhausted)
    );
    assert_eq!(snapshot, vec![first.clone()]);
    assert_eq!(sink.observations().expect("snapshot"), vec![first, second]);
}

#[test]
fn noop_is_an_object_safe_destination_that_accepts_delivery() {
    let sink: &dyn ObservationSink = &NoopSink;
    assert_eq!(sink.record(observation(17)), Ok(()));
}
