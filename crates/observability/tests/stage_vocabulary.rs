//! Temporary course exercises for the closed telemetry vocabulary.

use std::collections::BTreeSet;

use moirai_observability::{EventName, Layer, Operation, Outcome, Subject};

#[test]
fn event_catalog_matches_the_independent_expected_vocabulary() {
    let expected = BTreeSet::from([
        "moirai.span.lifecycle",
        "moirai.service.lifecycle",
        "moirai.network.request",
        "moirai.router.execution",
        "moirai.storage.recovery",
        "moirai.storage.transaction",
        "moirai.storage.snapshot",
        "moirai.storage.snapshot.status",
        "moirai.storage.synchronization",
        "moirai.engine.validation",
        "moirai.store.validation",
        "moirai.index.rebuild",
        "moirai.index.approximate_search",
        "moirai.work.activity",
    ]);
    let actual = EventName::ALL
        .iter()
        .map(|event| event.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    assert_eq!(EventName::ALL.len(), expected.len());
}

#[test]
fn labels_have_fixed_non_payload_spellings() {
    assert_eq!(Layer::Storage.as_str(), "storage");
    assert_eq!(Operation::Commit.as_str(), "commit");
    assert_eq!(Outcome::Rejected.as_str(), "rejected");
    assert_eq!(Outcome::Cancelled.as_str(), "cancelled");
    assert_eq!(Subject::VectorHnswIndex.as_str(), "vector_hnsw_index");
    let subjects = Subject::ALL
        .iter()
        .map(|subject| subject.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(subjects.len(), 13);
    assert_eq!(subjects.len(), Subject::ALL.len());
}
