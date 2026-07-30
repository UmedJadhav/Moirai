#![allow(missing_docs)]

use std::{num::NonZeroUsize, sync::Arc};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_observability::{
    Correlation, CorrelationScope, EventName, InMemorySink, MetricName, Observer, Outcome,
    SpanBoundary, SpanName, Subject,
};
use tempfile::tempdir;

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid record");
    data
}

#[test]
fn recovery_and_commit_emit_correlated_terminal_observations() {
    let directory = tempdir().expect("temporary directory");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(16).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let (store, _) =
        DurableStore::open_with_observer(directory.path(), DurabilityLevel::Memory, &observer)
            .expect("open store");
    let request = observer.next_request_correlation();
    let _scope = CorrelationScope::enter(Correlation::request(request));
    let mut transaction = store.begin().expect("begin");
    let transaction_id = transaction.id();
    transaction
        .put("key".to_owned(), record(1))
        .expect("store value");
    transaction.commit().expect("commit");
    store.create_snapshot().expect("snapshot");

    let observations = sink.observations().expect("observation snapshot");
    assert_eq!(observations[0].event(), EventName::StorageRecovery);
    assert_eq!(observations[0].labels().outcome(), Outcome::Success);
    let commit = observations
        .iter()
        .find(|observation| observation.event() == EventName::StorageTransaction)
        .expect("commit observation");
    assert_eq!(commit.labels().outcome(), Outcome::Success);
    assert_eq!(commit.correlation().request_id(), Some(request));
    assert_eq!(
        commit.correlation().transaction_id(),
        Some(observer.transaction_correlation(transaction_id))
    );
    let snapshot = observations
        .iter()
        .find(|observation| observation.event() == EventName::StorageSnapshot)
        .expect("snapshot observation");
    assert_eq!(snapshot.labels().outcome(), Outcome::Success);
    assert_eq!(snapshot.labels().subject(), Subject::Storage);
    assert_eq!(
        snapshot
            .measurements()
            .iter()
            .find(|measurement| measurement.name() == MetricName::StorageSnapshotRecords)
            .expect("snapshot record measurement")
            .value(),
        1
    );
    let spans = observations
        .iter()
        .filter_map(|observation| observation.span().map(|span| (observation, span)))
        .collect::<Vec<_>>();
    assert_eq!(spans.len(), 4);
    for name in [SpanName::StorageCommit, SpanName::StorageSnapshot] {
        let pair = spans
            .iter()
            .filter(|(_, span)| span.name() == name)
            .collect::<Vec<_>>();
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0].1.boundary(), SpanBoundary::Started);
        assert_eq!(pair[1].1.boundary(), SpanBoundary::Finished);
        assert_eq!(pair[0].1.context().span_id(), pair[1].1.context().span_id());
        assert_eq!(pair[1].0.labels().outcome(), Outcome::Success);
    }
    let commit_start = spans
        .iter()
        .find(|(_, span)| {
            span.name() == SpanName::StorageCommit && span.boundary() == SpanBoundary::Started
        })
        .expect("commit span start")
        .0;
    assert_eq!(commit_start.correlation().request_id(), Some(request));
    assert_eq!(
        commit_start.correlation().transaction_id(),
        Some(observer.transaction_correlation(transaction_id))
    );
}

#[test]
fn durable_commit_emits_one_successful_synchronization() {
    let directory = tempdir().expect("temporary directory");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let (store, _) =
        DurableStore::open_with_observer(directory.path(), DurabilityLevel::Flush, &observer)
            .expect("open store");
    let mut transaction = store.begin().expect("begin");
    transaction
        .put("key".to_owned(), record(3))
        .expect("store value");
    transaction.commit().expect("commit");

    let observations = sink.observations().expect("observation snapshot");
    let synchronization = observations
        .iter()
        .find(|observation| observation.event() == EventName::StorageSynchronization)
        .expect("synchronization observation");
    assert_eq!(synchronization.labels().outcome(), Outcome::Success);
    assert_eq!(synchronization.labels().subject(), Subject::Storage);
    assert_eq!(
        synchronization
            .measurements()
            .iter()
            .find(|measurement| measurement.name() == MetricName::StorageSynchronizations)
            .expect("synchronization count")
            .value(),
        1
    );
}

#[test]
fn sink_exhaustion_does_not_change_commit_outcome() {
    let directory = tempdir().expect("temporary directory");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(2).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink).expect("observer namespace");
    let (store, _) =
        DurableStore::open_with_observer(directory.path(), DurabilityLevel::Memory, &observer)
            .expect("open store");
    let mut transaction = store.begin().expect("begin");
    transaction
        .put("key".to_owned(), record(2))
        .expect("store value");
    transaction.commit().expect("commit despite full sink");
    assert!(observer.dropped() >= 1);
}

#[test]
fn open_and_snapshot_publication_emit_bounded_snapshot_status() {
    let directory = tempdir().expect("temporary directory");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let (store, _) =
        DurableStore::open_with_observer(directory.path(), DurabilityLevel::Memory, &observer)
            .expect("open store");

    store
        .lifecycle_diagnostics()
        .expect("side-effect-free empty diagnostics");
    store.create_snapshot().expect("snapshot");
    store
        .lifecycle_diagnostics()
        .expect("side-effect-free snapshot diagnostics");

    let observations = sink.observations().expect("observation snapshot");
    let statuses = observations
        .iter()
        .filter(|observation| observation.event() == EventName::StorageSnapshotStatus)
        .collect::<Vec<_>>();
    assert_eq!(statuses.len(), 2);
    assert!(statuses.iter().all(|status| {
        status.labels().outcome() == Outcome::Success
            && status.labels().subject() == Subject::Storage
            && status.measurements().len() == 2
    }));
    let presence = |status: &&moirai_observability::Observation| {
        status
            .measurements()
            .iter()
            .find(|measurement| measurement.name() == MetricName::StorageSnapshotPresent)
            .expect("snapshot presence")
            .value()
    };
    assert_eq!(presence(&statuses[0]), 0);
    assert_eq!(presence(&statuses[1]), 1);
    assert!(
        statuses[1]
            .measurements()
            .iter()
            .any(|measurement| measurement.name() == MetricName::StorageSnapshotAge)
    );
}

#[test]
fn snapshot_status_delivery_failure_does_not_change_diagnostics() {
    let directory = tempdir().expect("temporary directory");
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(1).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink).expect("observer namespace");
    let (store, _) =
        DurableStore::open_with_observer(directory.path(), DurabilityLevel::Memory, &observer)
            .expect("open store");

    store.create_snapshot().expect("snapshot despite full sink");
    let diagnostics = store
        .lifecycle_diagnostics()
        .expect("diagnostics survive full sink");
    assert!(diagnostics.last_successful_snapshot.is_some());
    assert!(observer.dropped() >= 1);
}
