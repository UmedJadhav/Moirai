//! End-to-end transport contract tests.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    num::NonZeroUsize,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use moirai_core_types::TensorData;
use moirai_network::{
    BackupName, CURRENT_PROTOCOL_VERSION, Client, ListenerStatus, NetworkError, ProtocolVersion,
    Request, RequestEnvelope, ResponseEnvelope, ResponseFrame, SUPPORTED_PROTOCOL_VERSIONS,
    ServerConfig, ServiceLifecycle, ServiceState, StatusCode, start_server,
    start_server_with_state, start_server_with_state_and_observer,
};
use moirai_observability::{
    EventName, InMemorySink, MetricName, Observer, Operation as ObservationOperation,
    Outcome as ObservationOutcome, SpanBoundary, SpanName, Subject,
};
use moirai_query_router::QueryRouter;
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError, StoreMutation};
use serde::{Serialize, de::DeserializeOwned};

fn config() -> ServerConfig {
    ServerConfig {
        authentication_token: "test-secret".to_owned(),
        max_message_bytes: 8 * 1024,
        max_results: 100,
        stream_chunk_size: 2,
        max_connections: 8,
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
    }
}

fn client(address: SocketAddr, token: &str, max_results: usize) -> Client {
    Client::new(
        address,
        token.to_owned(),
        Duration::from_secs(2),
        8 * 1024,
        max_results,
    )
}

fn write_json<T: Serialize>(stream: &mut TcpStream, value: &T) {
    let payload = serde_json::to_vec(value).expect("encode request");
    let length = u32::try_from(payload.len()).expect("small fixture");
    stream.write_all(&length.to_be_bytes()).expect("header");
    stream.write_all(&payload).expect("payload");
}

fn read_json<T: DeserializeOwned>(stream: &mut TcpStream) -> T {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).expect("response header");
    let length = usize::try_from(u32::from_be_bytes(header)).expect("frame length");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).expect("response payload");
    serde_json::from_slice(&payload).expect("decode response")
}

fn read_response(stream: &mut TcpStream) -> ResponseFrame {
    let envelope: ResponseEnvelope = read_json(stream);
    assert_eq!(envelope.protocol_version, CURRENT_PROTOCOL_VERSION);
    envelope.response
}

fn assert_v1_probe_contract(address: SocketAddr) {
    let mut health = TcpStream::connect(address).expect("v1 connection");
    write_json(
        &mut health,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V1,
            authentication_token: "test-secret".to_owned(),
            request: Request::Health {
                request_id: "v1-health".to_owned(),
            },
        },
    );
    let health_response: ResponseEnvelope = read_json(&mut health);
    assert_eq!(health_response.protocol_version, ProtocolVersion::V1);
    assert!(matches!(
        health_response.response,
        ResponseFrame::Health {
            request_id,
            healthy: true,
        } if request_id == "v1-health"
    ));

    let mut readiness = TcpStream::connect(address).expect("v1 probe connection");
    write_json(
        &mut readiness,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V1,
            authentication_token: "test-secret".to_owned(),
            request: Request::Readiness {
                request_id: "v1-readiness".to_owned(),
            },
        },
    );
    let readiness_response: ResponseEnvelope = read_json(&mut readiness);
    assert_eq!(readiness_response.protocol_version, ProtocolVersion::V1);
    assert!(matches!(
        readiness_response.response,
        ResponseFrame::Error {
            request_id: Some(request_id),
            code: StatusCode::InvalidArgument,
            message,
        } if request_id == "v1-readiness"
            && message == "request is not supported by the selected protocol version"
    ));
}

#[test]
fn supported_protocol_fixtures_round_trip_deterministically() {
    const REQUESTS_V1: &[&str] = &[
        r#"{"protocol_version":1,"authentication_token":"test-secret","request":{"kind":"health","request_id":"health-1"}}"#,
        r#"{"protocol_version":1,"authentication_token":"test-secret","request":{"kind":"execute","request_id":"execute-1","query":"SELECT * FROM values"}}"#,
        r#"{"protocol_version":1,"authentication_token":"test-secret","request":{"kind":"cancel","request_id":"execute-1"}}"#,
    ];
    const RESPONSES_V1: &[&str] = &[
        r#"{"protocol_version":1,"response":{"kind":"health","request_id":"health-1","healthy":true}}"#,
        r#"{"protocol_version":1,"response":{"kind":"chunk","request_id":"execute-1","sequence":0,"items":[],"done":true}}"#,
        r#"{"protocol_version":1,"response":{"kind":"error","request_id":null,"code":"unsupported_protocol_version","message":"unsupported protocol version"}}"#,
        r#"{"protocol_version":1,"response":{"kind":"cancelled","request_id":"execute-1"}}"#,
    ];

    const REQUESTS_V2: &[&str] = &[
        r#"{"protocol_version":2,"authentication_token":"test-secret","request":{"kind":"liveness","request_id":"live-1"}}"#,
        r#"{"protocol_version":2,"authentication_token":"test-secret","request":{"kind":"readiness","request_id":"ready-1"}}"#,
    ];
    const RESPONSES_V2: &[&str] = &[
        r#"{"protocol_version":2,"response":{"kind":"liveness","request_id":"live-1","live":true,"lifecycle":"draining"}}"#,
        r#"{"protocol_version":2,"response":{"kind":"readiness","request_id":"ready-1","ready":false,"lifecycle":"recovering"}}"#,
    ];

    const REQUEST_V3: &str = r#"{"protocol_version":3,"authentication_token":"","request":{"kind":"administration","request_id":"status-1","operation":{"operation":"status"}}}"#;
    const RESPONSE_V3: &str = r#"{"protocol_version":3,"response":{"kind":"administration","request_id":"status-1","result":{"operation":"status","lifecycle":"ready","active_requests":0,"storage_poisoned":false}}}"#;

    assert_eq!(
        SUPPORTED_PROTOCOL_VERSIONS,
        &[
            ProtocolVersion::V1,
            ProtocolVersion::V2,
            ProtocolVersion::V3,
            ProtocolVersion::V4,
        ]
    );

    for fixture in REQUESTS_V1 {
        let request: RequestEnvelope =
            serde_json::from_str(fixture).expect("decode request fixture");
        assert_eq!(request.protocol_version, ProtocolVersion::V1);
        assert_eq!(
            serde_json::to_string(&request).expect("encode request fixture"),
            *fixture
        );
    }
    for fixture in RESPONSES_V1 {
        let response: ResponseEnvelope =
            serde_json::from_str(fixture).expect("decode response fixture");
        assert_eq!(response.protocol_version, ProtocolVersion::V1);
        assert_eq!(
            serde_json::to_string(&response).expect("encode response fixture"),
            *fixture
        );
    }
    for fixture in REQUESTS_V2 {
        let request: RequestEnvelope =
            serde_json::from_str(fixture).expect("decode request fixture");
        assert_eq!(request.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            serde_json::to_string(&request).expect("encode request fixture"),
            *fixture
        );
    }
    for fixture in RESPONSES_V2 {
        let response: ResponseEnvelope =
            serde_json::from_str(fixture).expect("decode response fixture");
        assert_eq!(response.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            serde_json::to_string(&response).expect("encode response fixture"),
            *fixture
        );
    }
    let request: RequestEnvelope = serde_json::from_str(REQUEST_V3).expect("decode v3 request");
    assert_eq!(request.protocol_version, ProtocolVersion::V3);
    assert_eq!(
        serde_json::to_string(&request).expect("encode v3 request"),
        REQUEST_V3
    );
    let response: ResponseEnvelope = serde_json::from_str(RESPONSE_V3).expect("decode v3 response");
    assert_eq!(response.protocol_version, ProtocolVersion::V3);
    assert_eq!(
        serde_json::to_string(&response).expect("encode v3 response"),
        RESPONSE_V3
    );

    assert!(serde_json::from_str::<RequestEnvelope>(
        r#"{"protocol_version":3,"authentication_token":"","request":{"kind":"administration","request_id":"status-1","operation":{"operation":"status","unexpected":true}}}"#
    )
    .is_err());
    for invalid in ["/absolute", "../escape", "nested/name", ".", "..", "UPPER"] {
        assert!(BackupName::new(invalid).is_err(), "accepted {invalid}");
    }
    assert!(serde_json::from_str::<RequestEnvelope>(
        r#"{"protocol_version":3,"authentication_token":"","request":{"kind":"administration","request_id":"backup-1","operation":{"operation":"backup","name":"../escape"}}}"#
    )
    .is_err());
}

#[test]
fn debug_output_redacts_authentication_tokens() {
    let secret = "debug-must-not-contain-this-token";
    let mut server_config = config();
    server_config.authentication_token = secret.to_owned();
    assert!(!format!("{server_config:?}").contains(secret));

    let request = RequestEnvelope {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        authentication_token: secret.to_owned(),
        request: Request::Liveness {
            request_id: "redacted".to_owned(),
        },
    };
    assert!(!format!("{request:?}").contains(secret));

    let client = Client::new(
        "127.0.0.1:1".parse().expect("socket address"),
        secret.to_owned(),
        Duration::from_secs(1),
        1_024,
        1,
    );
    assert!(!format!("{client:?}").contains(secret));
}

#[test]
fn unsupported_version_is_rejected_before_query_routing() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
    )
    .expect("start server");
    let address = server.local_addr();
    let mut raw = TcpStream::connect(address).expect("raw connection");
    write_json(
        &mut raw,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::new(65_535),
            authentication_token: "test-secret".to_owned(),
            request: Request::Execute {
                request_id: "unsupported".to_owned(),
                query: "CREATE TABLE untouched (value INTEGER NOT NULL)".to_owned(),
            },
        },
    );

    let response = read_response(&mut raw);
    assert!(matches!(
        response,
        ResponseFrame::Error {
            request_id: None,
            code: StatusCode::UnsupportedProtocolVersion,
            message,
        } if message == "unsupported protocol version"
    ));

    let mut incompatible = TcpStream::connect(address).expect("incompatible connection");
    write_json(
        &mut incompatible,
        &serde_json::json!({
            "protocol_version": 65_535,
            "future_payload": { "shape": "unknown" }
        }),
    );
    assert!(matches!(
        read_response(&mut incompatible),
        ResponseFrame::Error {
            request_id: None,
            code: StatusCode::UnsupportedProtocolVersion,
            message,
        } if message == "unsupported protocol version"
    ));

    let client = client(address, "test-secret", 100);
    assert!(matches!(
        client
            .clone()
            .with_protocol_version(ProtocolVersion::new(65_535)),
        Err(NetworkError::UnsupportedProtocolVersion { version: 65_535 })
    ));
    let client = client
        .with_protocol_version(ProtocolVersion::V1)
        .expect("supported client version");
    assert!(client.health("still-supported").expect("health"));
    client
        .execute(
            "create-after-rejection",
            "CREATE TABLE untouched (value INTEGER NOT NULL)",
        )
        .expect("unsupported request did not reach router");
    server.shutdown().expect("shutdown");
}

#[test]
fn terminal_network_outcomes_are_bounded_correlated_and_measure_response_bytes() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(32).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let server = start_server_with_state_and_observer(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
        ServiceState::new(ServiceLifecycle::Ready),
        observer,
    )
    .expect("start observed server");
    let address = server.local_addr();
    assert!(
        client(address, "test-secret", 100)
            .health("probe-success")
            .expect("health")
    );
    assert!(matches!(
        client(address, "wrong-secret", 100).execute("auth-rejected", "SELECT * FROM missing"),
        Err(NetworkError::Remote {
            code: StatusCode::Unauthenticated,
            ..
        })
    ));
    assert!(matches!(
        client(address, "test-secret", 100).execute("router-error", "SELECT * FROM missing"),
        Err(NetworkError::Remote {
            code: StatusCode::Internal,
            ..
        })
    ));
    server.shutdown().expect("shutdown");

    let observations = sink.observations().expect("observation snapshot");
    let terminal = observations
        .iter()
        .filter(|observation| observation.event() == EventName::NetworkRequest)
        .collect::<Vec<_>>();
    assert_eq!(terminal.len(), 3);
    assert_eq!(
        terminal[0].labels().operation(),
        ObservationOperation::Probe
    );
    assert_eq!(terminal[0].labels().outcome(), ObservationOutcome::Success);
    assert_eq!(terminal[1].labels().outcome(), ObservationOutcome::Rejected);
    assert_eq!(terminal[2].labels().outcome(), ObservationOutcome::Error);
    let request_correlation = terminal[2]
        .correlation()
        .request_id()
        .expect("opaque request correlation");
    assert_eq!(request_correlation.to_string().len(), 64);
    assert!(!request_correlation.to_string().contains("router-error"));
    assert!(terminal.iter().all(|observation| {
        observation
            .measurements()
            .iter()
            .any(|measurement| measurement.value() > 0)
    }));
    let finished_spans = observations
        .iter()
        .filter(|observation| {
            observation.span().is_some_and(|span| {
                span.name() == SpanName::NetworkRequest && span.boundary() == SpanBoundary::Finished
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(finished_spans.len(), 3);
    assert_eq!(
        finished_spans
            .iter()
            .map(|observation| observation.labels().outcome())
            .collect::<Vec<_>>(),
        [
            ObservationOutcome::Success,
            ObservationOutcome::Rejected,
            ObservationOutcome::Error,
        ]
    );
    assert!(finished_spans.iter().zip(&terminal).all(|(span, event)| {
        span.correlation() == event.correlation()
            && span
                .span()
                .is_some_and(|metadata| metadata.context().parent_span_id().is_none())
    }));
    let active_workers = observations
        .iter()
        .filter(|observation| observation.labels().subject() == Subject::NetworkWorker)
        .map(|observation| {
            observation
                .measurements()
                .iter()
                .find(|measurement| measurement.name() == MetricName::ActiveWorkers)
                .expect("active-worker measurement")
                .value()
        })
        .collect::<Vec<_>>();
    assert_eq!(active_workers.len(), 6);
    assert_eq!(active_workers.first(), Some(&1));
    assert_eq!(active_workers.last(), Some(&0));
    assert!(active_workers.iter().all(|active| *active <= 3));
}

#[test]
fn exhausted_observation_sink_does_not_change_network_responses() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(1).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink).expect("observer namespace");
    let server = start_server_with_state_and_observer(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
        ServiceState::new(ServiceLifecycle::Ready),
        observer.clone(),
    )
    .expect("start observed server");
    let protocol_client = client(server.local_addr(), "test-secret", 100);
    assert!(protocol_client.health("first").expect("first health"));
    assert!(protocol_client.health("second").expect("second health"));
    server.shutdown().expect("shutdown");
    assert!(observer.dropped() > 0);
}

#[derive(Clone)]
struct BlockingStore {
    inner: MemoryStore,
    armed: Arc<AtomicBool>,
    entered: Arc<Barrier>,
    release: Arc<Barrier>,
}

impl KeyValueStore for BlockingStore {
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
        if self.armed.swap(false, Ordering::AcqRel) {
            self.entered.wait();
            self.release.wait();
        }
        self.inner.scan_prefix(prefix)
    }

    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        self.inner.apply_batch(mutations)
    }
}

#[test]
fn health_authentication_and_graceful_shutdown() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
    )
    .expect("start server");
    let address = server.local_addr();
    assert!(
        client(address, "test-secret", 100)
            .health("health-1")
            .expect("health")
    );
    assert!(matches!(
        client(address, "wrong", 100).health("health-2"),
        Err(NetworkError::Remote {
            code: StatusCode::Unauthenticated,
            ..
        })
    ));
    server.shutdown().expect("shutdown");
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
}

#[test]
fn executes_writes_and_collects_ordered_stream_chunks() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
    )
    .expect("start server");
    let client = client(server.local_addr(), "test-secret", 100);
    client
        .execute("create", "CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create table");
    for value in 0..5 {
        client
            .execute(
                format!("insert-{value}"),
                format!("INSERT INTO numbers (value) VALUES ({value})"),
            )
            .expect("insert");
    }
    let rows = client
        .execute("select", "SELECT * FROM numbers")
        .expect("select");
    assert_eq!(rows.len(), 5);
    assert!(rows.windows(2).all(|pair| pair[0].key < pair[1].key));
    assert!(matches!(
        Client::new(
            server.local_addr(),
            "test-secret".to_owned(),
            Duration::from_secs(2),
            8 * 1024,
            2,
        )
        .execute("locally-bounded", "SELECT * FROM numbers"),
        Err(NetworkError::ResultLimitExceeded)
    ));

    let mut raw = TcpStream::connect(server.local_addr()).expect("raw connection");
    write_json(
        &mut raw,
        &RequestEnvelope {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            authentication_token: "test-secret".to_owned(),
            request: Request::Execute {
                request_id: "raw-select".to_owned(),
                query: "SELECT * FROM numbers".to_owned(),
            },
        },
    );
    for expected_sequence in 0..3 {
        let frame = read_response(&mut raw);
        assert!(matches!(
            frame,
            ResponseFrame::Chunk {
                request_id,
                sequence,
                done,
                ..
            } if request_id == "raw-select"
                && sequence == expected_sequence
                && done == (expected_sequence == 2)
        ));
    }
    server.shutdown().expect("shutdown");
}

#[test]
fn spatial_intersection_executes_through_the_network_boundary() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
    )
    .expect("start server");
    let client = client(server.local_addr(), "test-secret", 100);
    for (request, query) in [
        (
            "point",
            "NODE CREATE 'shape:point' LABEL shape SET x = 1, y = 1",
        ),
        (
            "box",
            "NODE CREATE 'shape:box' LABEL shape SET min_x = 2, min_y = 0, max_x = 3, max_y = 1",
        ),
        (
            "outside",
            "NODE CREATE 'shape:outside' LABEL shape SET min_x = 3, min_y = 3, max_x = 4, max_y = 4",
        ),
    ] {
        client.execute(request, query).expect("create geometry");
    }

    let items = client
        .execute(
            "spatial",
            "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 10",
        )
        .expect("spatial query");
    assert_eq!(
        items
            .into_iter()
            .map(|item| item.key.expect("entity key"))
            .collect::<Vec<_>>(),
        vec!["shape:box", "shape:point"]
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn cancellation_and_server_result_limits_are_structured() {
    let mut limits = config();
    limits.max_results = 2;
    let server = start_server(QueryRouter::new(MemoryStore::new()), "127.0.0.1:0", limits)
        .expect("start server");
    let client = client(server.local_addr(), "test-secret", 100);
    client.cancel("cancel-me").expect("cancel");
    assert!(matches!(
        client.execute("cancel-me", "SELECT * FROM missing"),
        Err(NetworkError::Remote {
            code: StatusCode::Internal,
            ..
        })
    ));

    client
        .execute("create", "CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create");
    for value in 0..3 {
        client
            .execute(
                format!("insert-{value}"),
                format!("INSERT INTO numbers (value) VALUES ({value})"),
            )
            .expect("insert");
    }
    assert!(matches!(
        client.execute("too-many", "SELECT * FROM numbers"),
        Err(NetworkError::Remote {
            code: StatusCode::ResourceExhausted,
            ..
        })
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn active_query_can_be_cancelled_while_engine_work_is_in_flight() {
    let sink = Arc::new(InMemorySink::new(
        NonZeroUsize::new(32).expect("non-zero capacity"),
    ));
    let observer = Observer::new(sink.clone()).expect("observer namespace");
    let armed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store = BlockingStore {
        inner: MemoryStore::new(),
        armed: armed.clone(),
        entered: entered.clone(),
        release: release.clone(),
    };
    let router = QueryRouter::new(store);
    router
        .execute_text("CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create");
    armed.store(true, Ordering::Release);
    let server = start_server_with_state_and_observer(
        router,
        "127.0.0.1:0",
        config(),
        ServiceState::new(ServiceLifecycle::Ready),
        observer,
    )
    .expect("start server");
    let address = server.local_addr();
    let executing = std::thread::spawn(move || {
        client(address, "test-secret", 100).execute("active", "SELECT * FROM numbers")
    });
    entered.wait();
    client(server.local_addr(), "test-secret", 100)
        .cancel("active")
        .expect("cancel active query");
    release.wait();
    assert!(matches!(
        executing.join().expect("client thread"),
        Err(NetworkError::Cancelled)
    ));
    server.shutdown().expect("shutdown");

    let observations = sink.observations().expect("observation snapshot");
    let cancellation_total = observations
        .iter()
        .filter(|observation| observation.event() == EventName::NetworkRequest)
        .flat_map(moirai_observability::Observation::measurements)
        .filter(|measurement| measurement.name() == MetricName::NetworkCancellations)
        .map(|measurement| measurement.value())
        .sum::<u64>();
    assert_eq!(cancellation_total, 1);
    assert!(observations.iter().any(|observation| {
        observation.labels().outcome() == ObservationOutcome::Cancelled
            && observation.span().is_some_and(|span| {
                span.name() == SpanName::NetworkRequest && span.boundary() == SpanBoundary::Finished
            })
    }));
}

#[test]
fn oversized_response_is_reported_and_active_workers_finish_on_shutdown() {
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE text_values (value STRING NOT NULL)")
        .expect("create");
    let large = "x".repeat(1_000);
    router
        .execute_text(&format!(
            "INSERT INTO text_values (value) VALUES ('{large}')"
        ))
        .expect("insert");
    let mut limits = config();
    limits.max_message_bytes = 512;
    limits.read_timeout = Duration::from_millis(100);
    let server = start_server(router, "127.0.0.1:0", limits).expect("start server");
    let address = server.local_addr();
    assert!(matches!(
        client(address, "test-secret", 100).execute("large", "SELECT * FROM text_values"),
        Err(NetworkError::Remote {
            code: StatusCode::ResourceExhausted,
            ..
        })
    ));

    let mut incomplete = TcpStream::connect(address).expect("incomplete connection");
    incomplete.write_all(&[0]).expect("partial header");
    std::thread::sleep(Duration::from_millis(20));
    server.shutdown().expect("shutdown joins active worker");
    incomplete
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");
    let mut remaining = Vec::new();
    incomplete
        .read_to_end(&mut remaining)
        .expect("closed worker");
    assert!(!remaining.is_empty());
}

#[test]
fn non_reading_client_is_bounded_by_write_deadline() {
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE payloads (value STRING NOT NULL)")
        .expect("create");
    let payload = "z".repeat(16 * 1024);
    for index in 0..300 {
        router
            .execute_text(&format!(
                "INSERT INTO payloads (value) VALUES ('{payload}')"
            ))
            .unwrap_or_else(|error| panic!("insert {index}: {error}"));
    }
    let mut limits = config();
    limits.max_message_bytes = 32 * 1024;
    limits.max_results = 500;
    limits.stream_chunk_size = 1;
    limits.write_timeout = Duration::from_millis(25);
    let server = start_server(router, "127.0.0.1:0", limits).expect("start server");
    let address = server.local_addr();
    let mut stalled = TcpStream::connect(address).expect("stalled client");
    rustix::net::sockopt::set_socket_recv_buffer_size(&stalled, 1_024)
        .expect("small receive buffer");
    write_json(
        &mut stalled,
        &RequestEnvelope {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            authentication_token: "test-secret".to_owned(),
            request: Request::Execute {
                request_id: "stalled".to_owned(),
                query: "SELECT * FROM payloads".to_owned(),
            },
        },
    );
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        client(address, "test-secret", 100)
            .health("parallel-health")
            .expect("server remains responsive")
    );
    let started = Instant::now();
    server.shutdown().expect("bounded shutdown");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn complete_response_over_global_byte_limit_is_rejected_before_first_chunk() {
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE payloads (value STRING NOT NULL)")
        .expect("create");
    let payload = "g".repeat(17 * 1024);
    for index in 0..1_000 {
        router
            .execute_text(&format!(
                "INSERT INTO payloads (value) VALUES ('{payload}')"
            ))
            .unwrap_or_else(|error| panic!("insert {index}: {error}"));
    }
    let mut limits = config();
    limits.max_message_bytes = 32 * 1024;
    limits.max_results = 1_000;
    limits.stream_chunk_size = 1;
    let server = start_server(router, "127.0.0.1:0", limits).expect("start server");

    let mut stream = TcpStream::connect(server.local_addr()).expect("connect");
    write_json(
        &mut stream,
        &RequestEnvelope {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            authentication_token: "test-secret".to_owned(),
            request: Request::Execute {
                request_id: "global-response-bound".to_owned(),
                query: "SELECT * FROM payloads".to_owned(),
            },
        },
    );
    let first = read_response(&mut stream);
    assert!(matches!(
        first,
        ResponseFrame::Error {
            request_id: Some(request_id),
            code: StatusCode::ResourceExhausted,
            ..
        } if request_id == "global-response-bound"
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn invalid_and_oversized_frames_do_not_destabilize_service() {
    let mut limits = config();
    limits.max_message_bytes = 512;
    let server = start_server(QueryRouter::new(MemoryStore::new()), "127.0.0.1:0", limits)
        .expect("start server");
    let address = server.local_addr();

    let mut invalid = TcpStream::connect(address).expect("connect invalid");
    invalid.write_all(&1_u32.to_be_bytes()).expect("length");
    invalid.write_all(b"{").expect("invalid json");
    let response = read_response(&mut invalid);
    assert!(matches!(
        response,
        ResponseFrame::Error {
            code: StatusCode::InvalidArgument,
            ..
        }
    ));

    let mut oversized = TcpStream::connect(address).expect("connect oversized");
    oversized
        .write_all(&513_u32.to_be_bytes())
        .expect("oversized header");
    let response = read_response(&mut oversized);
    assert!(matches!(
        response,
        ResponseFrame::Error {
            code: StatusCode::ResourceExhausted,
            ..
        }
    ));

    assert!(
        client(address, "test-secret", 100)
            .health("still-live")
            .expect("health")
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn disconnect_mid_response_and_syntax_errors_are_isolated() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
    )
    .expect("start server");
    let address = server.local_addr();
    let mut stream = TcpStream::connect(address).expect("connect");
    write_json(
        &mut stream,
        &RequestEnvelope {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            authentication_token: "test-secret".to_owned(),
            request: Request::Execute {
                request_id: "abandoned".to_owned(),
                query: "EXPLAIN NODE MATCH LABEL person LIMIT 10".to_owned(),
            },
        },
    );
    drop(stream);

    let client = client(address, "test-secret", 100);
    assert!(matches!(
        client.execute("bad-syntax", "THIS IS NOT A QUERY"),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert!(client.health("after-disconnect").expect("health"));
    server.shutdown().expect("shutdown");
}

#[test]
fn lifecycle_probes_gate_execution_and_preserve_v1_behavior() {
    let state = ServiceState::new(ServiceLifecycle::Starting);
    let server = start_server_with_state(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config(),
        state.clone(),
    )
    .expect("start server");
    let authenticated = client(server.local_addr(), "test-secret", 100);

    let liveness = authenticated.liveness("starting-live").expect("liveness");
    assert!(liveness.live);
    assert_eq!(liveness.lifecycle, ServiceLifecycle::Starting);
    let readiness = authenticated
        .readiness("starting-ready")
        .expect("readiness");
    assert!(!readiness.ready);
    assert_eq!(readiness.lifecycle, ServiceLifecycle::Starting);
    assert!(matches!(
        authenticated.execute("starting-execute", "SELECT * FROM numbers"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            message,
        }) if message == "service is not ready"
    ));
    assert!(matches!(
        client(server.local_addr(), "wrong", 100).readiness("unauthenticated-ready"),
        Err(NetworkError::Remote {
            code: StatusCode::Unauthenticated,
            ..
        })
    ));

    state.begin_recovery().expect("begin recovery");
    assert_eq!(
        authenticated
            .readiness("recovering-ready")
            .expect("readiness")
            .lifecycle,
        ServiceLifecycle::Recovering
    );
    state.mark_ready().expect("mark ready");
    assert!(
        authenticated
            .readiness("ready-ready")
            .expect("readiness")
            .ready
    );
    authenticated
        .execute(
            "ready-execute",
            "CREATE TABLE numbers (value INTEGER NOT NULL)",
        )
        .expect("execute while ready");

    assert_v1_probe_contract(server.local_addr());

    state.mark_poisoned().expect("mark poisoned");
    let poisoned = authenticated
        .readiness("poisoned-ready")
        .expect("readiness");
    assert!(!poisoned.ready);
    assert_eq!(poisoned.lifecycle, ServiceLifecycle::Poisoned);
    assert!(
        authenticated
            .liveness("poisoned-live")
            .expect("liveness")
            .live
    );
    assert!(matches!(
        authenticated.execute("poisoned-execute", "SELECT * FROM numbers"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            ..
        })
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn drain_rejects_new_execution_while_admitted_work_finishes() {
    let armed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store = BlockingStore {
        inner: MemoryStore::new(),
        armed: armed.clone(),
        entered: entered.clone(),
        release: release.clone(),
    };
    let router = QueryRouter::new(store);
    router
        .execute_text("CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create table");
    armed.store(true, Ordering::Release);
    let state = ServiceState::new(ServiceLifecycle::Ready);
    let mut server = start_server_with_state(router, "127.0.0.1:0", config(), state.clone())
        .expect("start server");
    assert_eq!(server.listener_status(), ListenerStatus::Running);
    let address = server.local_addr();
    let executing = std::thread::spawn(move || {
        client(address, "test-secret", 100).execute("admitted", "SELECT * FROM numbers")
    });
    entered.wait();
    assert_eq!(server.activity().active_requests, 1);

    server.begin_drain().expect("begin drain");
    let observer = client(server.local_addr(), "test-secret", 100);
    let readiness = observer.readiness("draining-ready").expect("readiness");
    assert!(!readiness.ready);
    assert_eq!(readiness.lifecycle, ServiceLifecycle::Draining);
    assert!(observer.liveness("draining-live").expect("liveness").live);
    assert!(matches!(
        observer.execute("late", "SELECT * FROM numbers"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            ..
        })
    ));

    release.wait();
    executing
        .join()
        .expect("client thread")
        .expect("admitted request finishes");
    let report = server
        .shutdown_until(Instant::now() + Duration::from_secs(1))
        .expect("bounded shutdown");
    assert_eq!(report.final_activity.active_connections, 0);
    assert_eq!(report.final_activity.active_requests, 0);
    assert_eq!(server.listener_status(), ListenerStatus::Stopped);
}

#[test]
fn shutdown_deadline_reports_work_and_drop_does_not_block() {
    let armed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store = BlockingStore {
        inner: MemoryStore::new(),
        armed: armed.clone(),
        entered: entered.clone(),
        release: release.clone(),
    };
    let router = QueryRouter::new(store);
    router
        .execute_text("CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create table");
    armed.store(true, Ordering::Release);
    let mut server = start_server(router, "127.0.0.1:0", config()).expect("start server");
    let address = server.local_addr();
    let executing = std::thread::spawn(move || {
        client(address, "test-secret", 100).execute("blocked", "SELECT * FROM numbers")
    });
    entered.wait();

    let started = Instant::now();
    assert!(matches!(
        server.shutdown_until(Instant::now() + Duration::from_millis(20)),
        Err(NetworkError::ShutdownDeadlineExceeded {
            active_connections: 1,
            active_requests: 1,
        })
    ));
    assert!(started.elapsed() < Duration::from_millis(250));
    assert_eq!(server.activity().active_requests, 1);

    let drop_started = Instant::now();
    drop(server);
    assert!(drop_started.elapsed() < Duration::from_millis(250));
    release.wait();
    executing
        .join()
        .expect("client thread")
        .expect("detached worker completes safely");
}
