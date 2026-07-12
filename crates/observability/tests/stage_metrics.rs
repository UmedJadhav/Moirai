//! Temporary course exercise for metric units.

use std::collections::BTreeSet;

use moirai_observability::{MetricName, Unit};

#[test]
fn all_metrics_have_unique_names_and_fixed_units() {
    let names = MetricName::ALL
        .iter()
        .map(|metric| metric.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(names.len(), 40);
    assert_eq!(names.len(), MetricName::ALL.len());
    assert_eq!(
        MetricName::NetworkRequestDuration.as_str(),
        "moirai.network.request.duration"
    );
    assert_eq!(
        MetricName::NetworkRequestDuration.unit(),
        Unit::Microseconds
    );
    assert_eq!(MetricName::StorageSnapshotAge.unit(), Unit::Seconds);
    assert_eq!(MetricName::StorageSnapshotBytes.unit(), Unit::Bytes);
    assert_eq!(
        MetricName::StorageReplayedTransactions.unit(),
        Unit::Transactions
    );
    assert_eq!(MetricName::ActiveWork.unit(), Unit::Count);
    assert_eq!(
        MetricName::ApproximateSearchRecall.unit(),
        Unit::BasisPoints
    );
    let spellings = Unit::ALL
        .iter()
        .map(|unit| unit.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        spellings,
        BTreeSet::from(["1", "us", "By", "transactions", "s", "bp"])
    );
}
