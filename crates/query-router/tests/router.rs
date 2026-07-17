#![allow(missing_docs)]

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use moirai_observability::{
    Correlation, CorrelationScope, EventName, InMemorySink, Observer, Outcome, SpanBoundary,
    SpanName,
};
use moirai_query_language::parse;
use moirai_query_router::{
    ExecutionLimits, MonotonicClock, PlanStageKind, QueryResult, QueryRouter, RouterError,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn setup_router() -> QueryRouter<MemoryStore> {
    QueryRouter::new(MemoryStore::new())
}

#[derive(Debug, Default)]
struct StepClock {
    ticks: AtomicU64,
}

impl MonotonicClock for StepClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.ticks.fetch_add(1, Ordering::Relaxed))
    }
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
fn north_star_query_is_deterministic_and_explain_shows_stage_order() {
    let router = setup_router();
    for source in [
        "NODE CREATE 'user:alice' LABEL person SET role = 'engineer'",
        "NODE CREATE 'user:bob' LABEL person SET role = 'manager'",
        "NODE CREATE 'user:carol' LABEL person SET role = 'engineer'",
        "NODE CREATE 'user:dave' LABEL person SET role = 'engineer'",
        "EMBED STORE 'user:alice' [1, 0]",
        "EMBED STORE 'user:bob' [0, 1]",
        "EMBED STORE 'user:carol' [0.9, 0.1]",
        "EMBED STORE 'user:dave' [0.8, 0.2]",
        "EDGE CREATE 'user:bob' TO 'user:carol' LABEL knows DIRECTED",
        "EDGE CREATE 'user:bob' TO 'user:dave' LABEL knows DIRECTED",
    ] {
        router.execute_text(source).expect(source);
    }
    let source = "FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:alice' CONNECTED TO 'user:bob' LIMIT 5";
    let statement = parse(source).expect("query");
    let first = router.execute(&statement).expect("first");
    let second = router.execute_text(source).expect("second");
    assert_eq!(first, second);
    let QueryResult::Unified(results) = first else {
        panic!("expected unified results");
    };
    assert_eq!(
        results
            .iter()
            .map(|result| result.entity().key().as_str())
            .collect::<Vec<_>>(),
        vec!["user:carol", "user:dave"]
    );

    let plain = router.explain(&statement, false).expect("plain plan");
    let optimized = router.explain(&statement, true).expect("optimized plan");
    assert_eq!(
        plain.stages.first().map(|stage| &stage.kind),
        Some(&PlanStageKind::ScanLabel("person".to_owned()))
    );
    assert!(
        plain
            .stages
            .iter()
            .all(|stage| stage.estimated_cardinality <= 4)
    );
    assert_eq!(
        plain.stages.last().map(|stage| &stage.kind),
        Some(&PlanStageKind::Limit(5))
    );
    assert_eq!(
        router
            .execute_planned(&statement, false)
            .expect("plain semantics"),
        router
            .execute_planned(&statement, true)
            .expect("optimized semantics")
    );
    assert_eq!(optimized.stages.len(), plain.stages.len());
}

#[test]
fn explain_materialization_observes_injected_deadline() {
    let store = MemoryStore::new();
    let setup = QueryRouter::new(store.clone());
    for name in ["one", "two", "three", "four"] {
        setup
            .execute_text(&format!("NODE CREATE 'user:{name}' LABEL person"))
            .expect("entity");
    }
    let router = QueryRouter::with_limits_observer_and_clock(
        store,
        ExecutionLimits {
            max_results: 10,
            max_elapsed: Duration::from_millis(5),
        },
        Observer::default(),
        Arc::new(StepClock::default()),
    );

    let result = router.execute_text(
        "EXPLAIN FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:one' CONNECTED TO 'user:two' LIMIT 5",
    );

    assert!(matches!(result, Err(RouterError::TimeLimitExceeded { .. })));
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

#[test]
fn planned_execution_observes_rejection_without_replacing_router_errors() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(8).expect("non-zero capacity"),
    ));
    let router = QueryRouter::with_limits_and_observer(
        MemoryStore::new(),
        ExecutionLimits {
            max_results: 1,
            max_elapsed: Duration::from_secs(1),
        },
        Observer::new(sink.clone()).expect("observer namespace"),
    );
    let not_plannable = parse("SELECT * FROM missing").expect("valid statement");
    assert!(matches!(
        router.execute_planned(&not_plannable, true),
        Err(RouterError::NotPlannable)
    ));
    assert!(matches!(
        router.execute(&not_plannable),
        Err(RouterError::Relational(_))
    ));
    let observations = sink.observations().expect("observation snapshot");
    let executions = observations
        .iter()
        .filter(|observation| observation.event() == EventName::RouterExecution)
        .collect::<Vec<_>>();
    assert_eq!(executions[0].labels().outcome(), Outcome::Rejected);
    assert_eq!(executions[1].labels().outcome(), Outcome::Error);
}
