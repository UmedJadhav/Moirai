#![allow(missing_docs)]

use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use moirai_observability::{
    Correlation, CorrelationScope, EventName, InMemorySink, Observer, Outcome, SpanBoundary,
    SpanName,
};
use moirai_query_language::parse;
use moirai_query_router::{ExecutionLimits, QueryResult, QueryRouter, RouterError};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn setup_router() -> QueryRouter<MemoryStore> {
    QueryRouter::new(MemoryStore::new())
}

#[test]
fn source_engine_errors_remain_typed() {
    let router = setup_router();
    router
        .execute_text("CREATE TABLE people (name STRING NOT NULL)")
        .expect("first create");
    let error = router
        .execute_text("CREATE TABLE people (name STRING NOT NULL)")
        .expect_err("duplicate table");
    assert!(matches!(error, RouterError::Relational(_)));
    assert!(error.to_string().contains("already exists"));
}

#[test]
fn textual_and_programmatic_execution_are_equivalent() {
    let router = setup_router();
    router
        .execute_text("CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("table");
    for value in [1, 2, 3] {
        router
            .execute_text(&format!("INSERT INTO numbers (value) VALUES ({value})"))
            .expect("insert");
    }
    let source = "SELECT * FROM numbers WHERE value >= 2";
    let ast = parse(source).expect("parse");
    assert_eq!(
        router.execute(&ast).expect("programmatic"),
        router.execute_text(source).expect("textual")
    );
}

#[test]
fn expired_write_admission_does_not_mutate_storage() {
    let store = MemoryStore::new();
    let immediate = QueryRouter::with_limits(
        store.clone(),
        ExecutionLimits {
            max_results: 1,
            max_elapsed: Duration::ZERO,
        },
    );

    assert!(matches!(
        immediate.execute_text("NODE CREATE 'user:late' LABEL person"),
        Err(RouterError::TimeLimitExceeded { .. })
    ));
    assert!(
        store
            .scan_prefix("unified/entity/")
            .expect("inspect store")
            .is_empty()
    );
}

#[test]
fn select_materialization_is_bounded_by_router_limit() {
    let router = QueryRouter::with_limits(
        MemoryStore::new(),
        ExecutionLimits {
            max_results: 2,
            max_elapsed: Duration::from_secs(1),
        },
    );
    router
        .execute_text("CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("table");
    for value in 0..10 {
        router
            .execute_text(&format!("INSERT INTO numbers (value) VALUES ({value})"))
            .expect("insert");
    }
    let QueryResult::Rows(rows) = router
        .execute_text("SELECT * FROM numbers")
        .expect("select")
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 2);
}

#[test]
fn router_emits_bounded_terminal_observations_with_request_correlation() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let correlation = Correlation::request(observer.next_request_correlation());
    let router = QueryRouter::with_limits_and_observer(
        MemoryStore::new(),
        ExecutionLimits::default(),
        observer,
    );
    let _scope = CorrelationScope::enter(correlation);

    router
        .execute_text("CREATE TABLE measurements (value INTEGER NOT NULL)")
        .expect("successful route");
    assert!(router.execute_text("not a statement").is_err());

    let observations = sink.observations().expect("observation snapshot");
    let executions = observations
        .iter()
        .filter(|observation| observation.event() == EventName::RouterExecution)
        .collect::<Vec<_>>();
    assert_eq!(executions.len(), 2);
    assert_eq!(executions[0].labels().outcome(), Outcome::Success);
    assert_eq!(executions[0].correlation(), correlation);
    assert_eq!(executions[1].labels().outcome(), Outcome::Rejected);
    assert_eq!(executions[1].measurements().len(), 2);
    let spans = observations
        .iter()
        .filter_map(|observation| observation.span().map(|span| (observation, span)))
        .collect::<Vec<_>>();
    assert_eq!(spans.len(), 4);
    assert!(
        spans
            .iter()
            .all(|(_, span)| span.name() == SpanName::RouterExecution)
    );
    assert_eq!(spans[0].1.boundary(), SpanBoundary::Started);
    assert_eq!(spans[1].1.boundary(), SpanBoundary::Finished);
    assert_eq!(
        spans[0].1.context().span_id(),
        spans[1].1.context().span_id()
    );
    assert_eq!(spans[1].0.labels().outcome(), Outcome::Success);
    assert_eq!(spans[3].0.labels().outcome(), Outcome::Rejected);
}

#[test]
fn span_delivery_failure_does_not_change_router_result() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(1).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink).expect("observer namespace");
    let router = QueryRouter::with_limits_and_observer(
        MemoryStore::new(),
        ExecutionLimits::default(),
        observer.clone(),
    );

    assert!(matches!(
        router.execute_text("CREATE TABLE telemetry (item INTEGER NOT NULL)"),
        Ok(QueryResult::EmptyWrite)
    ));
    assert!(observer.dropped() >= 1);
}
