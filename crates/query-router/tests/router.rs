#![allow(missing_docs)]

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use moirai_core_types::{ScalarValue, TensorData};
use moirai_observability::{
    Correlation, CorrelationScope, EventName, InMemorySink, Layer, Observer, Operation, Outcome,
    SpanBoundary, SpanName, SpanOutcome, SpanSpec,
};
use moirai_query_language::parse;
use moirai_query_router::{
    ExecutionLimits, MonotonicClock, PlanStageKind, QueryResult, QueryRouter, RouterError,
    SpatialQueryPolicy,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError, StoreMutation};
use moirai_unified_engine::{EntityKey, UnifiedEngine};

fn setup_router() -> QueryRouter<MemoryStore> {
    QueryRouter::new(MemoryStore::new())
}

#[derive(Debug, Clone)]
struct InaccessibleStore;

impl KeyValueStore for InaccessibleStore {
    fn get(&self, _: &str) -> Result<Option<TensorData>, StoreError> {
        panic!("disabled capability accessed storage")
    }

    fn put(&self, _: String, _: TensorData) -> Result<Option<TensorData>, StoreError> {
        panic!("disabled capability accessed storage")
    }

    fn delete(&self, _: &str) -> Result<Option<TensorData>, StoreError> {
        panic!("disabled capability accessed storage")
    }

    fn scan_prefix(&self, _: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        panic!("disabled capability accessed storage")
    }
}

#[test]
fn disabled_spatial_queries_never_access_storage_through_any_entry_point() {
    let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(128).expect("capacity")));
    let router = QueryRouter::with_limits_and_observer(
        InaccessibleStore,
        ExecutionLimits::default(),
        Observer::new(sink.clone()).expect("observer"),
    )
    .with_spatial_policy(SpatialQueryPolicy::Disabled);
    let spatial =
        "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 5";
    for prefix in ["", "EXPLAIN ", "EXPLAIN EXPLAIN "] {
        let source = format!("{prefix}{spatial}");
        let statement = parse(&source).expect("valid spatial syntax");
        for result in [
            router.execute_text(&source),
            router.execute(&statement),
            router.clone().execute(&statement),
            router.execute_planned(&statement, false),
            router.execute_planned(&statement, true),
        ] {
            assert!(matches!(result, Err(RouterError::SpatialQueriesDisabled)));
        }
        for optimized in [false, true] {
            assert!(matches!(
                router.explain(&statement, optimized),
                Err(RouterError::SpatialQueriesDisabled)
            ));
        }
    }
    let observations = sink.observations().expect("observations");
    let executions: Vec<_> = observations
        .iter()
        .filter(|event| event.event() == EventName::RouterExecution)
        .collect();
    assert_eq!(executions.len(), 15);
    assert!(
        executions
            .iter()
            .all(|event| event.labels().outcome() == Outcome::Rejected)
    );
}

#[test]
fn spatial_policy_preserves_oss_queries_and_non_spatial_service_work() {
    let spatial =
        "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 5";
    setup_router()
        .execute_text(spatial)
        .expect("OSS spatial query");
    let router = setup_router().with_spatial_policy(SpatialQueryPolicy::Disabled);
    router
        .execute_text("CREATE TABLE spatial_records (value INTEGER NOT NULL)")
        .expect("create table");
    router
        .execute_text("INSERT INTO spatial_records (value) VALUES (42)")
        .expect("insert");
    router
        .execute_text("SELECT * FROM spatial_records")
        .expect("identifier is not a capability");
}

#[derive(Debug, Default)]
struct ScanGateState {
    armed: bool,
    captured: bool,
    released: bool,
}

#[derive(Debug, Clone, Default)]
struct GatedStore {
    inner: MemoryStore,
    gate: Arc<(Mutex<ScanGateState>, Condvar)>,
}

impl GatedStore {
    fn arm(&self) {
        let (state, _) = self.gate.as_ref();
        let mut state = state.lock().expect("scan gate");
        state.armed = true;
        state.captured = false;
        state.released = false;
    }

    fn wait_until_captured(&self) {
        let (state, changed) = self.gate.as_ref();
        let mut state = state.lock().expect("scan gate");
        while !state.captured {
            state = changed.wait(state).expect("scan gate wait");
        }
    }

    fn release(&self) {
        let (state, changed) = self.gate.as_ref();
        let mut state = state.lock().expect("scan gate");
        state.released = true;
        changed.notify_all();
    }
}

impl KeyValueStore for GatedStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }

    fn scan_prefix_with_cancellation(
        &self,
        prefix: &str,
        should_cancel: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<(String, TensorData)>>, StoreError> {
        if should_cancel() {
            return Ok(None);
        }
        let records = self.inner.scan_prefix(prefix)?;
        if prefix == "unified/entity/" {
            let (state, changed) = self.gate.as_ref();
            let mut state = state.lock().map_err(|_| StoreError::LockPoisoned)?;
            if state.armed {
                state.armed = false;
                state.captured = true;
                changed.notify_all();
                while !state.released {
                    state = changed.wait(state).map_err(|_| StoreError::LockPoisoned)?;
                }
            }
        }
        Ok((!should_cancel()).then_some(records))
    }

    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        self.inner.apply_batch(mutations)
    }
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
fn every_statement_form_reaches_its_engine_operation() {
    let router = setup_router();
    assert!(matches!(
        router.execute_text("CREATE TABLE people (name STRING NOT NULL, age INTEGER NULL)"),
        Ok(QueryResult::EmptyWrite)
    ));
    assert!(matches!(
        router.execute_text("INSERT INTO people (name, age) VALUES ('Ada', 37)"),
        Ok(QueryResult::Count(1))
    ));
    assert!(matches!(
        router.execute_text("SELECT * FROM people WHERE age >= 21"),
        Ok(QueryResult::Rows(rows)) if rows.len() == 1
    ));
    assert!(matches!(
        router.execute_text("NODE CREATE 'user:alice' LABEL person SET role = 'engineer'"),
        Ok(QueryResult::Nodes(nodes)) if nodes.len() == 1
    ));
    router
        .execute_text("NODE CREATE 'user:bob' LABEL person SET role = 'manager'")
        .expect("bob");
    router
        .execute_text("NODE CREATE 'user:carol' LABEL person SET role = 'engineer'")
        .expect("carol");
    for source in [
        "EMBED STORE 'user:alice' [1, 0]",
        "EMBED STORE 'user:bob' [0, 1]",
        "EMBED STORE 'user:carol' [0.9, 0.1]",
    ] {
        assert!(matches!(
            router.execute_text(source),
            Ok(QueryResult::EmptyWrite)
        ));
    }
    assert!(matches!(
        router.execute_text("EDGE CREATE 'user:bob' TO 'user:carol' LABEL knows DIRECTED"),
        Ok(QueryResult::Count(1))
    ));
    assert!(matches!(
        router.execute_text("NEIGHBORS 'user:bob'"),
        Ok(QueryResult::Nodes(nodes)) if nodes.len() == 1
    ));
    assert!(matches!(
        router.execute_text("SIMILAR 'user:alice' TOP 2"),
        Ok(QueryResult::SimilarItems(items)) if items.len() == 2
    ));
    router
        .execute_text("NODE CREATE 'shape:point' LABEL shape SET x = 1, y = 1")
        .expect("point geometry");
    router
        .execute_text(
            "NODE CREATE 'shape:box' LABEL shape SET min_x = 2, min_y = 0, max_x = 3, max_y = 1",
        )
        .expect("box geometry");
    assert!(matches!(
        router.execute_text(
            "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 5"
        ),
        Ok(QueryResult::Nodes(items))
            if items.iter().map(|item| item.key().as_str()).collect::<Vec<_>>()
                == vec!["shape:box", "shape:point"]
    ));
    let query = "FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:alice' CONNECTED TO 'user:bob' LIMIT 5";
    assert!(matches!(
        router.execute_text(query),
        Ok(QueryResult::Unified(items)) if items.len() == 1
    ));
    assert!(matches!(
        router.execute_text(&format!("EXPLAIN {query}")),
        Ok(QueryResult::Plan(plan)) if plan.stages.len() == 5
    ));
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
fn invalid_spatial_fields_and_bounds_are_typed_without_scanning() {
    let router = setup_router();
    for source in [
        "SPATIAL INTERSECTS USING x, x, min_x, min_y, max_x, max_y BOUNDS [0, 0, 1, 1] LIMIT 1",
        "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [2, 0, 1, 1] LIMIT 1",
    ] {
        assert!(matches!(
            router.execute_text(source),
            Err(RouterError::InvalidSpatialQuery(_))
        ));
    }
}

#[test]
fn spatial_rebuild_span_is_nested_under_router_execution() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(32).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let router = QueryRouter::with_limits_and_observer(
        MemoryStore::new(),
        ExecutionLimits::default(),
        observer.clone(),
    );
    router
        .execute_text("NODE CREATE 'shape:point' LABEL shape SET x = 1, y = 1")
        .expect("point geometry");

    let correlation = Correlation::request(observer.next_request_correlation());
    let _correlation = CorrelationScope::enter(correlation);
    let mut request = observer.start_span(
        SpanSpec::new(SpanName::NetworkRequest, Layer::Network, Operation::Execute),
        correlation,
    );
    let request_id = request.context().span_id();
    router
        .execute_text(
            "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 5",
        )
        .expect("spatial query");
    request.finish(SpanOutcome::Success);
    drop(request);

    let observations = sink.observations().expect("observation snapshot");
    let router_start = observations
        .iter()
        .filter_map(moirai_observability::Observation::span)
        .find(|span| {
            span.name() == SpanName::RouterExecution
                && span.boundary() == SpanBoundary::Started
                && span.context().parent_span_id() == Some(request_id)
        })
        .expect("router child span");
    let rebuild = observations
        .iter()
        .filter_map(moirai_observability::Observation::span)
        .filter(|span| span.name() == SpanName::DerivedIndexRebuild)
        .collect::<Vec<_>>();
    assert_eq!(rebuild.len(), 2);
    assert_eq!(rebuild[0].boundary(), SpanBoundary::Started);
    assert_eq!(rebuild[1].boundary(), SpanBoundary::Finished);
    assert_eq!(
        rebuild[0].context().span_id(),
        rebuild[1].context().span_id()
    );
    assert_eq!(
        rebuild[0].context().parent_span_id(),
        Some(router_start.context().span_id())
    );
}

#[test]
fn spatial_queries_materialize_the_same_snapshot_used_by_the_derived_index() {
    let store = GatedStore::default();
    let router = QueryRouter::new(store.clone());
    router
        .execute_text("NODE CREATE 'shape:point' LABEL shape SET x = 0, y = 0")
        .expect("point");
    router
        .execute_text(
            "NODE CREATE 'shape:box' LABEL shape SET min_x = -1, min_y = -1, max_x = 1, max_y = 1",
        )
        .expect("box");

    for (key, replacement, expected_field, expected_value) in [
        (
            "shape:point",
            BTreeMap::from([
                ("x".to_owned(), ScalarValue::Int(50)),
                ("y".to_owned(), ScalarValue::Int(50)),
            ]),
            "x",
            ScalarValue::Int(0),
        ),
        (
            "shape:box",
            BTreeMap::from([
                ("min_x".to_owned(), ScalarValue::Int(40)),
                ("min_y".to_owned(), ScalarValue::Int(40)),
                ("max_x".to_owned(), ScalarValue::Int(45)),
                ("max_y".to_owned(), ScalarValue::Int(45)),
            ]),
            "min_x",
            ScalarValue::Int(-1),
        ),
    ] {
        store.arm();
        thread::scope(|scope| {
            let query = scope.spawn(|| {
                router.execute_text(
                    "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [-2, -2, 2, 2] LIMIT 5",
                )
            });
            store.wait_until_captured();
            UnifiedEngine::new(store.clone())
                .update_properties(&EntityKey::new(key).expect("key"), replacement)
                .expect("concurrent geometry update");
            store.release();
            let result = query.join().expect("query thread").expect("spatial query");
            let QueryResult::Nodes(nodes) = result else {
                panic!("expected spatial nodes");
            };
            let entity = nodes
                .iter()
                .find(|entity| entity.key().as_str() == key)
                .expect("snapshot match");
            assert_eq!(
                entity.properties().get(expected_field),
                Some(&expected_value)
            );
        });
    }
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
fn result_and_time_limits_are_structured_errors() {
    let store = MemoryStore::new();
    let bounded = QueryRouter::with_limits(
        store.clone(),
        ExecutionLimits {
            max_results: 1,
            max_elapsed: Duration::from_secs(1),
        },
    );
    bounded
        .execute_text("NODE CREATE 'user:a' LABEL person")
        .expect("entity");
    bounded
        .execute_text("EMBED STORE 'user:a' [1, 0]")
        .expect("embedding");
    assert!(matches!(
        bounded.execute_text("SIMILAR 'user:a' TOP 2"),
        Err(RouterError::ResultLimitExceeded {
            requested: 2,
            limit: 1
        })
    ));
    assert!(matches!(
        bounded.execute_text(
            "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 1, 1] LIMIT 2"
        ),
        Err(RouterError::ResultLimitExceeded {
            requested: 2,
            limit: 1
        })
    ));

    let immediate = QueryRouter::with_limits(
        store,
        ExecutionLimits {
            max_results: 1,
            max_elapsed: Duration::ZERO,
        },
    );
    assert!(matches!(
        immediate.execute_text("NEIGHBORS 'user:a'"),
        Err(RouterError::TimeLimitExceeded { .. })
    ));
    assert!(matches!(
        immediate.execute_text(
            "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 1, 1] LIMIT 1"
        ),
        Err(RouterError::TimeLimitExceeded { .. })
    ));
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
