#![allow(missing_docs)]

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::Duration,
};

use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_network::{Client, ServiceLifecycle};
use moirai_server::{
    config::{
        Environment, LIFECYCLE_INTERVAL_MILLIS_OVERRIDE, LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE,
        load_config_with_environment,
    },
    start,
};
use serde_json::json;
use tempfile::TempDir;

const SECRET_NAME: &str = "MOIRAI_LIFECYCLE_TEST_SECRET";
const SECRET: &str = "lifecycle-test-secret-with-sufficient-entropy";
const COORDINATION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct TestEnvironment(BTreeMap<String, OsString>);

impl Environment for TestEnvironment {
    fn value(&self, name: &str) -> Option<OsString> {
        self.0.get(name).cloned()
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the test keeps scheduling, concurrent drain, shutdown, and lease evidence in one scenario"
)]
fn concurrent_drain_is_idempotent_and_shutdown_releases_every_owner() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let config_path = directory.path().join("service.json");
    let document = json!({
        "version": 1,
        "bind_address": "127.0.0.1:0",
        "database_directory": database,
        "durability": "sync",
        "transport": "loopback_plaintext",
        "authentication": { "secret_environment_variable": SECRET_NAME },
        "limits": {
            "max_frame_bytes": 65536,
            "max_results": 100,
            "stream_chunk_size": 8,
            "max_connections": 8
        },
        "timeouts": {
            "read_millis": 2000,
            "write_millis": 2000,
            "execution_millis": 2000,
            "shutdown_millis": 2000
        },
        "log": { "kind": "stdout" }
    });
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&document).expect("encode configuration"),
    )
    .expect("write configuration");
    let mut environment = TestEnvironment::default();
    environment
        .0
        .insert(SECRET_NAME.to_owned(), OsString::from(SECRET));
    environment.0.insert(
        LIFECYCLE_INTERVAL_MILLIS_OVERRIDE.to_owned(),
        OsString::from("10"),
    );
    environment.0.insert(
        LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE.to_owned(),
        OsString::from("1"),
    );
    let config = load_config_with_environment(&config_path, &environment).expect("load config");
    let server = Arc::new(start(&config).expect("start service"));
    let address = server.local_addr();
    Client::new(
        address,
        SECRET.to_owned(),
        COORDINATION_TIMEOUT,
        64 * 1024,
        100,
    )
    .execute(
        "create-before-drain",
        "CREATE TABLE records (value INTEGER NOT NULL)",
    )
    .expect("execute before drain");

    let maintenance_deadline = std::time::Instant::now() + COORDINATION_TIMEOUT;
    while server.lifecycle_scheduler_status().snapshots == 0 {
        assert!(
            std::time::Instant::now() < maintenance_deadline,
            "automatic lifecycle maintenance did not run"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let start_gate = Arc::new(Barrier::new(3));
    let (sender, receiver) = mpsc::sync_channel(2);
    let mut workers = Vec::with_capacity(2);
    for _ in 0..2 {
        let server = server.clone();
        let start_gate = start_gate.clone();
        let sender = sender.clone();
        workers.push(thread::spawn(move || {
            start_gate.wait();
            sender
                .send(server.begin_drain())
                .expect("report drain result");
        }));
    }
    drop(sender);
    start_gate.wait();
    for _ in 0..2 {
        receiver
            .recv_timeout(COORDINATION_TIMEOUT)
            .expect("drain call completes")
            .expect("drain succeeds");
    }
    for worker in workers {
        worker.join().expect("join drain worker");
    }
    assert_eq!(
        server.service_state().lifecycle().expect("read lifecycle"),
        ServiceLifecycle::Draining
    );
    let maintenance_deadline = std::time::Instant::now() + COORDINATION_TIMEOUT;
    while server.lifecycle_scheduler_status().running {
        assert!(
            std::time::Instant::now() < maintenance_deadline,
            "automatic lifecycle maintenance did not stop during drain"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let server = Arc::try_unwrap(server).expect("all control owners joined");
    let report = server.shutdown().expect("bounded shutdown");
    assert_eq!(report.network.final_activity.active_connections, 0);
    assert_eq!(report.network.final_activity.active_requests, 0);
    assert!(database.join("snapshot.bin").is_file());

    let (reopened, _) = DurableStore::open(&database, DurabilityLevel::Sync)
        .expect("shutdown releases durable lease");
    assert!(!reopened.is_empty().expect("read reopened service state"));
}
