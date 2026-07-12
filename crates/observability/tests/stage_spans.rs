//! Span lifecycle exercises; original cases move to lib.rs at closure.

use std::{num::NonZeroUsize, sync::Arc};

use moirai_observability::*;

#[test]
fn span_guards_close_with_success_error_rejection_and_cancellation() {
    let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(10).expect("non-zero")));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    for outcome in [
        SpanOutcome::Success,
        SpanOutcome::Error,
        SpanOutcome::Rejected,
        SpanOutcome::Cancelled,
    ] {
        let mut span = observer.start_span(
            SpanSpec::new(SpanName::NetworkRequest, Layer::Network, Operation::Execute)
                .with_subject(Subject::NetworkRequest),
            Correlation::none(),
        );
        span.finish(outcome);
    }
    drop(observer.start_span(
        SpanSpec::new(
            SpanName::StorageRecovery,
            Layer::Storage,
            Operation::Recovery,
        ),
        Correlation::none(),
    ));

    let observations = sink.observations().expect("snapshot");
    assert_eq!(observations.len(), 10);
    for (pair, outcome) in observations.chunks_exact(2).zip([
        Outcome::Success,
        Outcome::Error,
        Outcome::Rejected,
        Outcome::Cancelled,
        Outcome::Error,
    ]) {
        let opened = pair[0].span().expect("span start metadata");
        let closed = pair[1].span().expect("span finish metadata");
        assert_eq!(opened.boundary(), SpanBoundary::Started);
        assert_eq!(pair[0].labels().outcome(), Outcome::InProgress);
        assert_eq!(closed.boundary(), SpanBoundary::Finished);
        assert_eq!(pair[1].labels().outcome(), outcome);
        assert_eq!(opened.context(), closed.context());
        assert!(pair[0].measurements().is_empty());
        assert_eq!(pair[1].measurements().len(), 1);
        assert_eq!(pair[1].measurements()[0].name(), MetricName::SpanDuration);
        assert_eq!(pair[1].measurements()[0].unit(), Unit::Microseconds);
    }
}

#[test]
fn nested_span_context_is_bounded_and_restored() {
    let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(4).expect("non-zero")));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let parent = observer.start_span(
        SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup),
        Correlation::none(),
    );
    let parent_id = parent.context().span_id();
    {
        let child = observer.start_span(
            SpanSpec::new(
                SpanName::StorageRecovery,
                Layer::Storage,
                Operation::Recovery,
            )
            .with_subject(Subject::Storage),
            Correlation::none(),
        );
        assert_eq!(child.context().parent_span_id(), Some(parent_id));
    }
    drop(parent);

    let observations = sink.observations().expect("snapshot");
    assert_eq!(observations.len(), 4);
    assert_eq!(
        observations[1]
            .span()
            .expect("child start")
            .context()
            .parent_span_id(),
        Some(parent_id)
    );
}

#[test]
fn span_sink_failure_cannot_change_guarded_work() {
    let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(1).expect("non-zero")));
    let observer = Observer::new(sink).expect("observer namespace");
    let result = {
        let mut span = observer.start_span(
            SpanSpec::new(
                SpanName::StorageMaintenance,
                Layer::Storage,
                Operation::Snapshot,
            ),
            Correlation::none(),
        );
        span.finish(SpanOutcome::Success);
        42_u64
    };

    assert_eq!(result, 42);
    assert_eq!(observer.dropped(), 1);
}

#[test]
fn finish_defers_delivery_and_siblings_restore_parent_after_unwinding() {
    let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(8).expect("nonzero")));
    let observer = Observer::new(sink.clone()).expect("namespace");
    let spec = SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup)
        .with_durability(Durability::Sync)
        .with_subject(Subject::Storage);
    let correlation = Correlation::request(observer.next_request_correlation());
    let mut parent = observer.start_span(spec, correlation);
    parent.finish(SpanOutcome::Success);
    assert_eq!(sink.observations().expect("snapshot").len(), 1);
    let parent_id = parent.context().span_id();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let child = observer.start_span(spec, correlation);
        assert_eq!(child.context().parent_span_id(), Some(parent_id));
        panic!("test-only unwind");
    }));
    assert!(result.is_err());
    let sibling = observer.clone().start_span(spec, correlation);
    assert_eq!(sibling.context().parent_span_id(), Some(parent_id));
    assert_ne!(sibling.context().span_id(), parent_id);
    drop(sibling);
    drop(parent);
    let root = observer.start_span(spec, correlation);
    assert_eq!(root.context().parent_span_id(), None);
    drop(root);
    let observations = sink.observations().expect("snapshot");
    assert_eq!(observations.len(), 8);
    assert_eq!(observations[2].labels().outcome(), Outcome::Error);
    assert_eq!(observations[5].labels().outcome(), Outcome::Success);
    for observation in observations {
        assert_eq!(observation.event(), EventName::SpanLifecycle);
        assert_eq!(observation.correlation(), correlation);
        assert_eq!(observation.labels().durability(), Durability::Sync);
        assert_eq!(observation.labels().subject(), Subject::Storage);
        assert_eq!(
            observation.span().expect("metadata").name(),
            SpanName::ServiceStartup
        );
    }
}

#[test]
fn synchronous_parent_does_not_cross_a_thread_boundary() {
    let observer = Observer::default();
    let spec = SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup);
    let parent = observer.start_span(spec, Correlation::none());
    let clone = observer.clone();
    std::thread::spawn(move || {
        let root = clone.start_span(spec, Correlation::none());
        assert_eq!(root.context().parent_span_id(), None);
    })
    .join()
    .expect("thread");
    let child = observer.start_span(spec, Correlation::none());
    assert_eq!(
        child.context().parent_span_id(),
        Some(parent.context().span_id())
    );
}
