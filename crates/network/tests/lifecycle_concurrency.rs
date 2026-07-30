#![allow(missing_docs)]

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use moirai_core_types::TensorData;
use moirai_network::{
    CURRENT_PROTOCOL_VERSION, Client, NetworkError, Request, RequestEnvelope, ResponseEnvelope,
    ResponseFrame, ServerConfig, ServerHandle, ServiceLifecycle, ServiceState, StatusCode,
    start_server,
};
use moirai_query_router::QueryRouter;
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError, StoreMutation};
use serde::{Serialize, de::DeserializeOwned};

const COORDINATION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct GatedStore {
    inner: MemoryStore,
    armed: Arc<AtomicBool>,
    entered: mpsc::SyncSender<()>,
    release: Arc<Mutex<Receiver<()>>>,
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
        if self.armed.swap(false, Ordering::AcqRel) {
            self.entered
                .send(())
                .map_err(|_| StoreError::DurabilityFailure)?;
            self.release
                .lock()
                .map_err(|_| StoreError::DurabilityFailure)?
                .recv_timeout(COORDINATION_TIMEOUT)
                .map_err(|_| StoreError::DurabilityFailure)?;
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

fn config() -> ServerConfig {
    ServerConfig {
        authentication_token: "lifecycle-test-secret".to_owned(),
        max_message_bytes: 64 * 1024,
        max_results: 100,
        stream_chunk_size: 8,
        max_connections: 8,
        read_timeout: COORDINATION_TIMEOUT,
        write_timeout: COORDINATION_TIMEOUT,
    }
}

fn client(address: std::net::SocketAddr) -> Client {
    Client::new(
        address,
        "lifecycle-test-secret".to_owned(),
        COORDINATION_TIMEOUT,
        64 * 1024,
        100,
    )
}

fn encode_frame<T: Serialize>(value: &T) -> Vec<u8> {
    let payload = serde_json::to_vec(value).expect("encode bounded frame");
    let length = u32::try_from(payload.len()).expect("fixture length fits the wire header");
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn held_execute(address: SocketAddr, request_id: &str, query: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(address).expect("connect held request");
    stream
        .set_read_timeout(Some(COORDINATION_TIMEOUT))
        .expect("bound held-request reads");
    stream
        .set_write_timeout(Some(COORDINATION_TIMEOUT))
        .expect("bound held-request writes");
    let frame = encode_frame(&RequestEnvelope {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        authentication_token: "lifecycle-test-secret".to_owned(),
        request: Request::Execute {
            request_id: request_id.to_owned(),
            query: query.to_owned(),
        },
    });
    let (prefix, remainder) = frame.split_at(1);
    stream.write_all(prefix).expect("write incomplete header");
    (stream, remainder.to_vec())
}

fn read_frame<T: DeserializeOwned>(stream: &mut TcpStream) -> T {
    let mut header = [0_u8; 4];
    stream
        .read_exact(&mut header)
        .expect("read response header");
    let length = usize::try_from(u32::from_be_bytes(header)).expect("decode response length");
    assert!(length <= 64 * 1024, "response exceeds the test bound");
    let mut payload = vec![0_u8; length];
    stream
        .read_exact(&mut payload)
        .expect("read complete response payload");
    serde_json::from_slice(&payload).expect("decode strict response envelope")
}

fn read_response(stream: &mut TcpStream) -> ResponseFrame {
    let response: ResponseEnvelope = read_frame(stream);
    assert_eq!(response.protocol_version, CURRENT_PROTOCOL_VERSION);
    response.response
}

fn wait_for_activity(server: &ServerHandle, connections: usize, requests: usize) {
    let deadline = Instant::now() + COORDINATION_TIMEOUT;
    loop {
        let activity = server.activity();
        if activity.active_connections == connections && activity.active_requests == requests {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for activity ({connections}, {requests}); observed ({}, {})",
            activity.active_connections,
            activity.active_requests
        );
        thread::yield_now();
    }
}

#[test]
fn cancellation_before_decode_does_not_leave_a_tombstone() {
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("create table");
    let server = start_server(router, "127.0.0.1:0", config()).expect("start server");
    let (mut held, remainder) = held_execute(
        server.local_addr(),
        "pending-request",
        "SELECT * FROM records",
    );

    wait_for_activity(&server, 1, 0);
    client(server.local_addr())
        .cancel("pending-request")
        .expect("acknowledge cancellation before request registration");
    wait_for_activity(&server, 1, 0);

    held.write_all(&remainder).expect("complete held frame");
    assert!(matches!(
        read_response(&mut held),
        ResponseFrame::Chunk {
            request_id,
            sequence: 0,
            items,
            done: true,
        } if request_id == "pending-request" && items.is_empty()
    ));
    drop(held);
    wait_for_activity(&server, 0, 0);
    server.shutdown().expect("shutdown server");
}

#[test]
fn shutdown_rejects_a_request_completed_after_stopping() {
    let router = QueryRouter::new(MemoryStore::new());
    let verification_router = router.clone();
    let mut server = start_server(router, "127.0.0.1:0", config()).expect("start server");
    let (mut held, remainder) = held_execute(
        server.local_addr(),
        "pending-mutation",
        "CREATE TABLE must_remain_absent (value INTEGER NOT NULL)",
    );

    wait_for_activity(&server, 1, 0);
    assert!(matches!(
        server.shutdown_until(Instant::now() + Duration::from_millis(25)),
        Err(NetworkError::ShutdownDeadlineExceeded {
            active_connections: 1,
            active_requests: 0,
        })
    ));
    assert_eq!(
        server.service_state().lifecycle().expect("read lifecycle"),
        ServiceLifecycle::Stopping
    );

    held.write_all(&remainder).expect("complete held frame");
    assert!(matches!(
        read_response(&mut held),
        ResponseFrame::Error {
            request_id: Some(request_id),
            code: StatusCode::Unavailable,
            message,
        } if request_id == "pending-mutation" && message == "service is not ready"
    ));
    drop(held);

    let report = server
        .shutdown_until(Instant::now() + COORDINATION_TIMEOUT)
        .expect("retry joins the completed worker");
    assert_eq!(report.final_activity.active_connections, 0);
    assert_eq!(report.final_activity.active_requests, 0);
    verification_router
        .execute_text("CREATE TABLE must_remain_absent (value INTEGER NOT NULL)")
        .expect("rejected request did not mutate the store");
}

#[test]
fn cancellation_drain_and_shutdown_have_a_bounded_ordering() {
    let armed = Arc::new(AtomicBool::new(false));
    let (entered_sender, entered_receiver) = mpsc::sync_channel(1);
    let (release_sender, release_receiver) = mpsc::sync_channel(1);
    let store = GatedStore {
        inner: MemoryStore::new(),
        armed: armed.clone(),
        entered: entered_sender,
        release: Arc::new(Mutex::new(release_receiver)),
    };
    let router = QueryRouter::new(store);
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("create table");
    armed.store(true, Ordering::Release);

    let mut server = start_server(router, "127.0.0.1:0", config()).expect("start server");
    let address = server.local_addr();
    let executing =
        thread::spawn(move || client(address).execute("active-request", "SELECT * FROM records"));
    entered_receiver
        .recv_timeout(COORDINATION_TIMEOUT)
        .expect("request reaches the gated store");
    assert_eq!(server.activity().active_requests, 1);

    server.begin_drain().expect("begin drain");
    let control = client(server.local_addr());
    let readiness = control.readiness("draining-readiness").expect("readiness");
    assert!(!readiness.ready);
    assert_eq!(readiness.lifecycle, ServiceLifecycle::Draining);
    assert!(matches!(
        control.execute("late-request", "SELECT * FROM records"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            ..
        })
    ));
    control
        .cancel("active-request")
        .expect("cancellation remains available while draining");

    assert!(matches!(
        server.shutdown_until(Instant::now() + Duration::from_millis(25)),
        Err(NetworkError::ShutdownDeadlineExceeded {
            active_requests: 1,
            ..
        })
    ));
    release_sender.send(()).expect("release gated request");
    assert!(matches!(
        executing.join().expect("join executing client"),
        Err(NetworkError::Cancelled)
    ));

    let report = server
        .shutdown_until(Instant::now() + COORDINATION_TIMEOUT)
        .expect("retry completes after admitted work exits");
    assert_eq!(report.final_activity.active_connections, 0);
    assert_eq!(report.final_activity.active_requests, 0);
}

#[derive(Clone, Copy)]
enum Transition {
    Drain,
    Poison,
    Stop,
}

fn apply(state: &ServiceState, transition: Transition) -> Result<(), NetworkError> {
    match transition {
        Transition::Drain => state.begin_drain(),
        Transition::Poison => state.mark_poisoned(),
        Transition::Stop => state.begin_stopping(),
    }
}

const fn lifecycle(transition: Transition) -> ServiceLifecycle {
    match transition {
        Transition::Drain => ServiceLifecycle::Draining,
        Transition::Poison => ServiceLifecycle::Poisoned,
        Transition::Stop => ServiceLifecycle::Stopping,
    }
}

#[test]
fn competing_terminal_transitions_match_the_lifecycle_model() {
    let schedules = [
        (
            Transition::Drain,
            Transition::Poison,
            ServiceLifecycle::Poisoned,
        ),
        (
            Transition::Drain,
            Transition::Stop,
            ServiceLifecycle::Stopping,
        ),
        (
            Transition::Poison,
            Transition::Stop,
            ServiceLifecycle::Stopping,
        ),
    ];

    for (left, right, expected) in schedules {
        for _ in 0..32 {
            let state = ServiceState::new(ServiceLifecycle::Ready);
            let start = Arc::new(Barrier::new(3));
            let (left_sender, left_receiver) = mpsc::sync_channel(1);
            let (right_sender, right_receiver) = mpsc::sync_channel(1);
            let left_state = state.clone();
            let left_start = start.clone();
            let left_worker = thread::spawn(move || {
                left_start.wait();
                left_sender
                    .send(apply(&left_state, left))
                    .expect("report left result");
            });
            let right_state = state.clone();
            let right_start = start.clone();
            let right_worker = thread::spawn(move || {
                right_start.wait();
                right_sender
                    .send(apply(&right_state, right))
                    .expect("report right result");
            });

            start.wait();
            let left_result = left_receiver
                .recv_timeout(COORDINATION_TIMEOUT)
                .expect("left transition completes");
            let right_result = right_receiver
                .recv_timeout(COORDINATION_TIMEOUT)
                .expect("right transition completes");
            left_worker.join().expect("join left transition");
            right_worker.join().expect("join right transition");

            assert!(right_result.is_ok(), "dominant transition must succeed");
            assert!(
                left_result.is_ok()
                    || matches!(
                        left_result,
                        Err(NetworkError::InvalidServiceTransition { from, to })
                            if from == expected && to == lifecycle(left)
                    )
            );
            assert_eq!(state.lifecycle().expect("read final lifecycle"), expected);
            assert_eq!(state.active_requests(), 0);
        }
    }
}
