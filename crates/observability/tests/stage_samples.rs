//! Temporary course exercise for typed labels and measurements.

use std::time::Duration;

use moirai_observability::{
    Durability, Labels, Layer, Measurement, MetricName, Operation, Outcome, Subject, Unit,
    duration_micros,
};

#[test]
fn label_builders_preserve_all_closed_dimensions() {
    let labels = Labels::new(Layer::Storage, Operation::Commit, Outcome::Success);
    assert_eq!(labels.durability(), Durability::NotApplicable);
    assert_eq!(labels.subject(), Subject::None);
    let labels = labels
        .with_durability(Durability::Sync)
        .with_subject(Subject::Storage);
    assert_eq!(labels.layer(), Layer::Storage);
    assert_eq!(labels.operation(), Operation::Commit);
    assert_eq!(labels.outcome(), Outcome::Success);
    assert_eq!(labels.durability().as_str(), "sync");
    assert_eq!(labels.subject(), Subject::Storage);
}

#[test]
fn measurements_preserve_values_and_duration_conversion_saturates() {
    let measurement = Measurement::new(MetricName::StorageTransactionDuration, 17);
    assert_eq!(measurement.name(), MetricName::StorageTransactionDuration);
    assert_eq!(measurement.value(), 17);
    assert_eq!(measurement.unit(), Unit::Microseconds);
    assert_eq!(duration_micros(Duration::ZERO), 0);
    assert_eq!(duration_micros(Duration::from_nanos(1999)), 1);
    assert_eq!(duration_micros(Duration::MAX), u64::MAX);
}
