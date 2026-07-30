#![allow(missing_docs)]

use std::{num::NonZeroUsize, sync::Arc};

use moirai_core_types::TensorData;
use moirai_observability::{
    EventName, InMemorySink, MetricName, Observer, Outcome, SpanBoundary, SpanName, Subject,
};
use moirai_store_validator::{ValidationPolicy, validate_store_with_observer};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn metric(observation: &moirai_observability::Observation, name: MetricName) -> u64 {
    observation
        .measurements()
        .iter()
        .find(|measurement| measurement.name() == name)
        .expect("expected metric")
        .value()
}

#[test]
fn observed_validation_emits_bounded_engine_and_store_outcomes() {
    let store = MemoryStore::new();
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");

    validate_store_with_observer(&store, &ValidationPolicy::all(), &observer)
        .expect("empty store is valid");

    let observations = sink.observations().expect("observation snapshot");
    let subjects = observations
        .iter()
        .filter(|observation| observation.event() == EventName::EngineValidation)
        .map(|observation| observation.labels().subject())
        .collect::<Vec<_>>();
    assert_eq!(
        subjects,
        [
            Subject::Storage,
            Subject::Relational,
            Subject::Graph,
            Subject::Vector,
            Subject::Unified,
        ]
    );
    assert!(
        observations
            .iter()
            .filter(|observation| observation.event() != EventName::SpanLifecycle)
            .all(|observation| {
                observation.labels().outcome() == Outcome::Success
                    && observation.measurements().len()
                        <= moirai_observability::MAX_MEASUREMENTS_PER_OBSERVATION
            })
    );
    let terminal = observations.last().expect("whole-store observation");
    assert_eq!(
        terminal.span().expect("span finish").name(),
        SpanName::StoreValidation
    );
    assert_eq!(
        terminal.span().expect("span finish").boundary(),
        SpanBoundary::Finished
    );
    assert_eq!(terminal.labels().outcome(), Outcome::Success);
    let aggregate = observations
        .iter()
        .find(|observation| observation.event() == EventName::StoreValidation)
        .expect("whole-store observation");
    assert_eq!(metric(aggregate, MetricName::StoreValidations), 1);
}

#[test]
fn engine_failures_remain_observable_after_the_report_limit_is_reached() {
    let store = MemoryStore::new();
    store
        .put(
            "table:missing:row:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("insert malformed relational record");
    store
        .put(
            "vector:missing:item:00000000000000000001".to_owned(),
            TensorData::new(),
        )
        .expect("insert malformed vector record");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let policy = ValidationPolicy::all().with_issue_limit(NonZeroUsize::MIN);

    validate_store_with_observer(&store, &policy, &observer)
        .expect_err("malformed state fails validation");

    let observations = sink.observations().expect("observation snapshot");
    for subject in [Subject::Relational, Subject::Vector] {
        let observation = observations
            .iter()
            .find(|observation| {
                observation.event() == EventName::EngineValidation
                    && observation.labels().subject() == subject
            })
            .expect("engine observation");
        assert_eq!(observation.labels().outcome(), Outcome::Error);
        assert!(metric(observation, MetricName::ValidationIssues) > 0);
    }
    let aggregate = observations
        .iter()
        .find(|observation| observation.event() == EventName::StoreValidation)
        .expect("whole-store observation");
    assert_eq!(aggregate.labels().outcome(), Outcome::Error);
    let terminal = observations.last().expect("span finish");
    assert_eq!(
        terminal.span().expect("span metadata").name(),
        SpanName::StoreValidation
    );
    assert_eq!(terminal.labels().outcome(), Outcome::Error);
}

#[test]
fn span_delivery_failure_does_not_change_validation_result() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(1).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink).expect("observer namespace");

    let report =
        validate_store_with_observer(&MemoryStore::new(), &ValidationPolicy::all(), &observer)
            .expect("validation survives a full sink");

    assert!(report.is_valid());
    assert!(observer.dropped() >= 1);
}
