#![cfg(unix)]

//! Process-level startup, query, lease, readiness, and shutdown contracts.

use std::{
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};

use moirai_network::{
    AdministrationRequest, AdministrationResponse, CertificatePrincipal, Client, ClientTlsConfig,
    NetworkError, ServiceLifecycle, StatusCode,
};
use rustls::{ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const SECRET_NAME: &str = "MOIRAI_PROCESS_TEST_SECRET";
const SECRET: &str = "process-test-secret-without-production-value";
const PROCESS_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_FINGERPRINT: &str = "a3441fcdcc0db531bd7b8102113ab9b062756c0ee203181f8a7a4b60b65b5be2";
const CLIENT2_FINGERPRINT: &str =
    "2446f6203e8d00e33edf3e73abcc8f69370eff686623071fda6dd5446554b9a7";

struct TlsIdentity {
    certificate_chain: PathBuf,
    client_trust_roots: PathBuf,
    private_key: PathBuf,
}

struct ServerProcess {
    child: Child,
    lines: Receiver<String>,
}

impl ServerProcess {
    fn wait_for_ready(&mut self) -> SocketAddr {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("inspect server process") {
                panic!("server exited before readiness with {status}");
            }
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(100)) {
                if let Some(address) = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("address="))
                {
                    return address.parse().expect("ready address");
                }
            }
        }
        panic!("server did not report readiness before timeout");
    }

    fn wait_for_ready_with_monitoring(&mut self) -> (SocketAddr, SocketAddr) {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("inspect server process") {
                panic!("server exited before readiness with {status}");
            }
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(100)) {
                let address = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("address="));
                let monitoring = line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("monitoring_address="));
                if let (Some(address), Some(monitoring)) = (address, monitoring) {
                    return (
                        address.parse().expect("ready address"),
                        monitoring.parse().expect("monitoring address"),
                    );
                }
            }
        }
        panic!("server did not report monitored readiness before timeout");
    }

    fn terminate(&self) {
        self.signal("-TERM");
    }

    fn reload(&self) {
        self.signal("-HUP");
    }

    fn signal(&self, signal: &str) {
        let status = Command::new("kill")
            .arg(signal)
            .arg(self.child.id().to_string())
            .status()
            .expect("send process signal");
        assert!(status.success(), "process signal failed: {status}");
    }

    fn wait_for_event(&self, event: &str) -> String {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(line) = self.lines.recv_timeout(Duration::from_millis(100)) {
                if line.contains(event) {
                    return line;
                }
            }
        }
        panic!("server did not report {event} before timeout");
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + PROCESS_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("inspect server process") {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "server did not exit before timeout"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn available_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve local address");
    listener.local_addr().expect("reserved address")
}

fn document(address: SocketAddr, database: &Path) -> Value {
    json!({
        "version": 1,
        "bind_address": address.to_string(),
        "database_directory": database,
        "durability": "sync",
        "transport": "loopback_plaintext",
        "authentication": {
            "secret_environment_variable": SECRET_NAME
        },
        "limits": {
            "max_frame_bytes": 1_048_576,
            "max_results": 1_000,
            "stream_chunk_size": 64,
            "max_connections": 64
        },
        "timeouts": {
            "read_millis": 1_500,
            "write_millis": 1_500,
            "execution_millis": 5_000,
            "shutdown_millis": 4_000
        },
        "log": { "kind": "stdout" }
    })
}

fn tls_document(address: SocketAddr, database: &Path, identity: &TlsIdentity) -> Value {
    json!({
        "version": 2,
        "bind_address": address.to_string(),
        "database_directory": database,
        "durability": "sync",
        "security": {
            "mode": "mutual_tls",
            "protocol": "tls_1_3",
            "certificate_chain_path": identity.certificate_chain,
            "client_trust_root_path": identity.client_trust_roots,
            "private_key_reference": format!("file:{}", identity.private_key.display())
        },
        "limits": {
            "max_frame_bytes": 1_048_576,
            "max_results": 1_000,
            "stream_chunk_size": 64,
            "max_connections": 64
        },
        "timeouts": {
            "read_millis": 1_500,
            "write_millis": 1_500,
            "execution_millis": 5_000,
            "shutdown_millis": 4_000
        },
        "log": { "kind": "stdout" }
    })
}

fn authorized_tls_document(
    address: SocketAddr,
    database: &Path,
    identity: &TlsIdentity,
    principals: &Value,
) -> Value {
    let mut document = tls_document(address, database, identity);
    document["version"] = json!(3);
    document["authorization"] = json!({ "principals": principals });
    document
}

fn controlled_tls_document(
    address: SocketAddr,
    database: &Path,
    identity: &TlsIdentity,
    principals: &Value,
    audit_ledger: &Path,
) -> Value {
    let mut document = authorized_tls_document(address, database, identity, principals);
    document["version"] = json!(4);
    document["audit"] = json!({
        "path": audit_ledger,
        "maximum_bytes": 1024 * 1024
    });
    document
}

fn monitored_tls_document(
    address: SocketAddr,
    monitoring_address: SocketAddr,
    database: &Path,
    identity: &TlsIdentity,
    principals: &Value,
    audit_ledger: &Path,
) -> Value {
    let mut document =
        controlled_tls_document(address, database, identity, principals, audit_ledger);
    document["version"] = json!(5);
    document["monitoring"] = json!({
        "bind_address": monitoring_address.to_string(),
        "max_series": 256,
        "max_request_bytes": 4096,
        "max_response_bytes": 64 * 1024,
        "max_connections": 4,
        "read_millis": 500,
        "write_millis": 500
    });
    document
}

fn raw_metrics_stream(
    address: SocketAddr,
    certificate: &[u8],
    private_key: &[u8],
) -> StreamOwned<ClientConnection, TcpStream> {
    let ca = include_bytes!("../../network/tests/fixtures/tls/ca.cert.der");
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.to_vec()))
        .expect("server trust root");
    let key = rustls::pki_types::PrivateKeyDer::try_from(private_key.to_vec())
        .expect("client private key");
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(
                certificate.to_vec(),
            )],
            key,
        )
        .expect("client TLS configuration");
    let connection = ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client TLS connection");
    let socket = TcpStream::connect(address).expect("metrics connection");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("metrics read timeout");
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("metrics write timeout");
    let mut stream = StreamOwned::new(connection, socket);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .expect("metrics TLS handshake");
    stream
}

fn scrape_metrics(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let certificate = include_bytes!("../../network/tests/fixtures/tls/client.cert.der");
    let key = include_bytes!("../../network/tests/fixtures/tls/client.key.der");
    let mut stream = raw_metrics_stream(address, certificate, key);
    stream.write_all(request).expect("write metrics request");
    stream.flush().expect("flush metrics request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .expect("read metrics response");
    response
}

fn principal_policy(role: &str, requests_per_window: usize) -> Value {
    json!({
        "role": role,
        "quotas": {
            "max_concurrent_requests": 2,
            "max_requests_per_window": requests_per_window,
            "request_window_millis": 60_000,
            "max_results_per_request": 100,
            "max_response_bytes_per_request": 1_048_576
        }
    })
}

fn tls_fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../network/tests/fixtures/tls")
        .join(name)
}

fn copy_identity(directory: &TempDir, prefix: &str) -> TlsIdentity {
    let certificate_chain = directory.path().join("server-chain.pem");
    let client_trust_roots = directory.path().join("client-roots.pem");
    let private_key = directory.path().join("server-key.pem");
    replace_file(
        &certificate_chain,
        &tls_fixture(&format!("{prefix}server.cert.pem")),
        0o644,
    );
    replace_file(
        &client_trust_roots,
        &tls_fixture(&format!("{prefix}ca.pem")),
        0o644,
    );
    replace_file(
        &private_key,
        &tls_fixture(&format!("{prefix}server.key.pem")),
        0o600,
    );
    TlsIdentity {
        certificate_chain,
        client_trust_roots,
        private_key,
    }
}

fn replace_file(target: &Path, source: &Path, mode: u32) {
    fs::copy(source, target).expect("copy TLS fixture");
    let mut permissions = fs::metadata(target)
        .expect("identity metadata")
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(target, permissions).expect("set identity permissions");
}

fn private_key_marker(path: &Path) -> Vec<u8> {
    fs::read(path)
        .expect("read private-key fixture")
        .split(|byte| *byte == b'\n')
        .find(|line| line.len() >= 32 && !line.starts_with(b"-----"))
        .expect("private-key marker")
        .to_vec()
}

fn assert_bytes_absent(haystack: &[u8], needle: &[u8]) {
    assert!(
        !haystack
            .windows(needle.len())
            .any(|window| window == needle),
        "diagnostic exposed secret bytes"
    );
}

fn write_document(directory: &TempDir, name: &str, document: &Value) -> PathBuf {
    let path = directory.path().join(name);
    fs::write(
        &path,
        serde_json::to_vec_pretty(document).expect("encode configuration"),
    )
    .expect("write configuration");
    path
}

fn spawn(config: &Path) -> ServerProcess {
    spawn_with_environment(config, &[])
}

fn spawn_with_environment(config: &Path, environment: &[(&str, OsString)]) -> ServerProcess {
    let mut command = Command::new(env!("CARGO_BIN_EXE_moirai-server"));
    command.arg(config).env(SECRET_NAME, SECRET);
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn server");
    let stdout = child.stdout.take().expect("capture stdout");
    let stderr = child.stderr.take().expect("capture stderr");
    let (sender, lines) = mpsc::channel();
    let stderr_sender = sender.clone();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else {
                break;
            };
            if stderr_sender.send(line).is_err() {
                break;
            }
        }
    });
    ServerProcess { child, lines }
}

fn client(address: SocketAddr) -> Client {
    Client::new(
        address,
        SECRET.to_owned(),
        Duration::from_secs(2),
        1_048_576,
        1_000,
    )
}

#[cfg(feature = "process-qualification")]
fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    while !path.is_file() {
        assert!(
            Instant::now() < deadline,
            "file was not published: {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(2));
    }
}

fn tls_client(address: SocketAddr, prefix: &str) -> Client {
    let tls = ClientTlsConfig::new(
        vec![
            fs::read(tls_fixture(&format!("{prefix}ca.cert.der"))).expect("read server trust root"),
        ],
        vec![
            fs::read(tls_fixture(&format!("{prefix}client.cert.der")))
                .expect("read client certificate"),
        ],
        fs::read(tls_fixture(&format!("{prefix}client.key.der"))).expect("read client private key"),
        "localhost",
    )
    .expect("construct TLS client");
    Client::new_tls(address, tls, Duration::from_secs(2), 1_048_576, 1_000)
}

fn trusted_tls_client(address: SocketAddr, certificate: &str, key: &str) -> Client {
    let tls = ClientTlsConfig::new(
        vec![fs::read(tls_fixture("ca.cert.der")).expect("read server trust root")],
        vec![fs::read(tls_fixture(certificate)).expect("read client certificate")],
        fs::read(tls_fixture(key)).expect("read client private key"),
        "localhost",
    )
    .expect("construct TLS client");
    Client::new_tls(address, tls, Duration::from_secs(2), 1_048_576, 1_000)
}

fn rejected_tls_client(address: SocketAddr, certificate: &str, key: &str) -> Client {
    let tls = ClientTlsConfig::new(
        vec![fs::read(tls_fixture("ca.cert.der")).expect("read server trust root")],
        vec![fs::read(tls_fixture(certificate)).expect("read rejected client certificate")],
        fs::read(tls_fixture(key)).expect("read rejected client key"),
        "localhost",
    )
    .expect("construct rejected TLS client");
    Client::new_tls(address, tls, Duration::from_secs(2), 1_048_576, 1_000)
}

#[test]
fn invalid_configuration_has_no_listener_or_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory");
    let address = available_address();
    let database = directory.path().join("must-not-exist");
    let mut invalid = document(address, &database);
    invalid["unexpected"] = json!(true);
    let path = write_document(&directory, "invalid.json", &invalid);

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(path)
        .env(SECRET_NAME, SECRET)
        .output()
        .expect("run invalid server");

    assert_eq!(output.status.code(), Some(2));
    assert!(!database.exists());
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    let diagnostics = [output.stdout, output.stderr].concat();
    assert!(
        !diagnostics
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes())
    );
}

#[test]
fn config_preflight_checks_identity_without_opening_runtime_resources() {
    let directory = TempDir::new().unwrap();
    let identity = copy_identity(&directory, "");
    // Both addresses remain occupied: preflight must never bind them.
    let serving = TcpListener::bind("127.0.0.1:0").unwrap();
    let monitoring = TcpListener::bind("127.0.0.1:0").unwrap();
    let database = directory.path().join("database");
    let audit = directory.path().join("audit.ledger");
    let principals = json!({ CLIENT_FINGERPRINT: principal_policy("operator", 100) });
    let mut document = monitored_tls_document(
        serving.local_addr().unwrap(),
        monitoring.local_addr().unwrap(),
        &database,
        &identity,
        &principals,
        &audit,
    );
    document["service_profile"] = json!("saas_v1");
    let config = write_document(&directory, "server.json", &document);
    let invoke = |expected| {
        let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
            .arg("check-config")
            .arg(&config)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        if expected == 0 {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report,
                json!({"schema_version":1, "operation":"check-config",
                "status":"succeeded", "scope":"configuration_and_identity"})
            );
            assert!(output.stderr.is_empty());
        } else {
            assert!(output.stdout.is_empty());
            assert_eq!(
                output.stderr,
                b"moirai-server: configuration or identity rejected\n"
            );
        }
    };
    invoke(0);
    assert!(!database.exists());
    assert!(!audit.exists());
    // A successful check must not be mistaken for durable recovery validation.
    fs::create_dir(&database).unwrap();
    fs::write(database.join("store.wal"), b"not a valid WAL").unwrap();
    fs::write(&audit, b"not a valid audit ledger").unwrap();
    invoke(0);
    assert_eq!(
        fs::read(database.join("store.wal")).unwrap(),
        b"not a valid WAL"
    );
    assert_eq!(fs::read(&audit).unwrap(), b"not a valid audit ledger");
    assert_eq!(fs::read_dir(&database).unwrap().count(), 1);

    replace_file(&identity.private_key, &tls_fixture("client.key.pem"), 0o600);
    invoke(2); // Individually valid but mismatched key/certificate.
    replace_file(&identity.private_key, &tls_fixture("server.key.pem"), 0o644);
    invoke(2); // Exposed secret material.
    replace_file(&identity.private_key, &tls_fixture("server.key.pem"), 0o600);
    fs::write(
        &identity.certificate_chain,
        b"sensitive-invalid-certificate",
    )
    .unwrap();
    invoke(2);
    replace_file(
        &identity.certificate_chain,
        &tls_fixture("server.cert.pem"),
        0o644,
    );
    invoke(0);
    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg("check-config")
        .arg(&config)
        .env("MOIRAI_READ_TIMEOUT_MILLIS", "0")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    document["unexpected_sensitive_marker"] = json!(true);
    write_document(&directory, "server.json", &document);
    invoke(2);
}

#[test]
fn config_preflight_usage_does_not_start_a_service() {
    for (arguments, expected) in [
        (vec!["check-config"], 2),
        (vec!["check-config", "--help"], 0),
        (vec!["check-config", "--help", "extra"], 2),
        (vec!["check-config", "/missing_sensitive_path"], 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected));
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("missing_sensitive_path")
        );
    }
}

#[test]
fn process_becomes_ready_executes_queries_and_drains_cleanly() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let path = write_document(
        &directory,
        "service.json",
        &document(available_address(), &database),
    );
    let mut process = spawn(&path);
    let address = process.wait_for_ready();
    let client = client(address);

    let live = client.liveness("live").expect("liveness response");
    assert!(live.live);
    assert_eq!(live.lifecycle, ServiceLifecycle::Ready);
    let ready = client.readiness("ready").expect("readiness response");
    assert!(ready.ready);
    assert_eq!(ready.lifecycle, ServiceLifecycle::Ready);
    client
        .execute("create", "CREATE TABLE numbers (value INTEGER NOT NULL)")
        .expect("create table");
    client
        .execute("insert", "INSERT INTO numbers (value) VALUES (42)")
        .expect("insert row");
    let rows = client
        .execute("select", "SELECT * FROM numbers")
        .expect("select row");
    assert_eq!(rows.len(), 1);

    process.terminate();
    let _ = process.wait_for_event("event=draining");

    assert!(process.wait().success());
    assert!(database.join("snapshot.bin").is_file());
}

#[test]
fn broken_diagnostic_destination_stops_process_and_releases_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let first_address = available_address();
    let first_path = write_document(
        &directory,
        "broken-output.json",
        &document(first_address, &database),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(first_path)
        .env(SECRET_NAME, SECRET)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server with captured diagnostics");
    drop(child.stdout.take().expect("capture diagnostic destination"));

    let deadline = Instant::now() + PROCESS_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("inspect server process") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "server did not stop after diagnostic delivery failed"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(5));

    let second_address = available_address();
    let second_path = write_document(
        &directory,
        "reopened-output.json",
        &document(second_address, &database),
    );
    let mut reopened = spawn(&second_path);
    assert_eq!(reopened.wait_for_ready(), second_address);
    reopened.terminate();
    assert!(reopened.wait().success());
}

#[test]
fn idle_process_can_shutdown_with_a_small_valid_deadline() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let mut configuration = document(available_address(), &database);
    configuration["timeouts"]["shutdown_millis"] = json!(250);
    let path = write_document(&directory, "small-deadline.json", &configuration);
    let mut process = spawn(&path);
    let _ = process.wait_for_ready();

    process.terminate();
    assert!(process.wait().success());
    assert!(database.join("snapshot.bin").is_file());
}

#[cfg(feature = "process-qualification")]
#[test]
fn draining_process_completes_admitted_work_rejects_new_work_and_releases_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let gate = directory.path().join("execution-gate");
    fs::create_dir(&gate).expect("create execution gate");
    let path = write_document(
        &directory,
        "service.json",
        &document(available_address(), &database),
    );
    let gate_environment = [(
        "MOIRAI_QUALIFICATION_GATE_DIRECTORY",
        gate.clone().into_os_string(),
    )];
    let mut process = spawn_with_environment(&path, &gate_environment);
    let address = process.wait_for_ready();
    client(address)
        .execute("create", "CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("create table");

    fs::write(gate.join("arm"), []).expect("arm execution gate");
    let executing =
        thread::spawn(move || client(address).execute("admitted", "SELECT * FROM records"));
    wait_for_file(&gate.join("entered"));

    process.terminate();
    let _ = process.wait_for_event("event=draining");
    assert!(matches!(
        client(address).execute("late", "SELECT * FROM records"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            ..
        })
    ));
    fs::write(gate.join("release"), []).expect("release admitted request");
    assert!(executing.join().expect("join admitted request").is_ok());
    let stopped = process.wait_for_event("event=stopped");
    assert!(stopped.contains("active_connections=0"));
    assert!(stopped.contains("active_requests=0"));
    assert!(process.wait().success());

    let reopen_path = write_document(
        &directory,
        "reopen.json",
        &document(available_address(), &database),
    );
    let mut reopened = spawn(&reopen_path);
    let _ = reopened.wait_for_ready();
    reopened.terminate();
    assert!(reopened.wait().success());
}

#[cfg(feature = "process-qualification")]
#[test]
fn shutdown_deadline_bounds_unreleased_admitted_work_and_process_releases_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let gate = directory.path().join("execution-gate");
    fs::create_dir(&gate).expect("create execution gate");
    let mut configuration = document(available_address(), &database);
    configuration["timeouts"]["shutdown_millis"] = json!(100);
    let path = write_document(&directory, "service.json", &configuration);
    let gate_environment = [(
        "MOIRAI_QUALIFICATION_GATE_DIRECTORY",
        gate.clone().into_os_string(),
    )];
    let mut process = spawn_with_environment(&path, &gate_environment);
    let address = process.wait_for_ready();
    client(address)
        .execute("create", "CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("create table");

    fs::write(gate.join("arm"), []).expect("arm execution gate");
    let executing =
        thread::spawn(move || client(address).execute("admitted", "SELECT * FROM records"));
    wait_for_file(&gate.join("entered"));
    let shutdown_started = Instant::now();
    process.terminate();
    let _ = process.wait_for_event("event=draining");
    let failed = process.wait_for_event("event=shutdown_failed");
    assert!(failed.contains("1 active requests"));
    assert_eq!(process.wait().code(), Some(5));
    assert!(shutdown_started.elapsed() < Duration::from_secs(2));
    assert!(executing.join().expect("join admitted request").is_err());

    let reopen_path = write_document(
        &directory,
        "reopen.json",
        &document(available_address(), &database),
    );
    let mut reopened = spawn(&reopen_path);
    let _ = reopened.wait_for_ready();
    reopened.terminate();
    assert!(reopened.wait().success());
}

#[cfg(feature = "process-qualification")]
#[test]
fn scheduled_maintenance_failure_poison_closes_process_and_preserves_recovery() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let gate = directory.path().join("execution-gate");
    fs::create_dir(&gate).expect("create execution gate");
    let path = write_document(
        &directory,
        "service.json",
        &document(available_address(), &database),
    );
    let lifecycle_environment = [
        ("MOIRAI_LIFECYCLE_INTERVAL_MILLIS", OsString::from("100")),
        ("MOIRAI_LIFECYCLE_WAL_THRESHOLD_BYTES", OsString::from("1")),
        (
            "MOIRAI_QUALIFICATION_GATE_DIRECTORY",
            gate.clone().into_os_string(),
        ),
    ];
    let mut process = spawn_with_environment(&path, &lifecycle_environment);
    let address = process.wait_for_ready();
    client(address)
        .execute("create", "CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("create table");
    let initial_snapshot = process.wait_for_event("\"event\":\"moirai.storage.snapshot\"");
    assert!(initial_snapshot.contains("\"outcome\":\"success\""));
    fs::create_dir(database.join("snapshot.tmp")).expect("install failing snapshot target");
    fs::write(gate.join("arm"), []).expect("arm execution gate");
    let executing =
        thread::spawn(move || client(address).execute("admitted", "SELECT * FROM records"));
    wait_for_file(&gate.join("entered"));
    client(address)
        .execute("insert", "INSERT INTO records (value) VALUES (42)")
        .expect("append WAL after snapshot target is blocked");

    let snapshot_failure = process.wait_for_event("\"event\":\"moirai.storage.snapshot\"");
    assert!(snapshot_failure.contains("\"outcome\":\"error\""));
    let runtime_failure = process.wait_for_event("event=runtime_failed");
    assert!(runtime_failure.contains("automatic storage lifecycle maintenance failed"));
    assert!(matches!(
        client(address).execute("after-poison", "SELECT * FROM records"),
        Err(NetworkError::Remote {
            code: StatusCode::Unavailable,
            ..
        } | NetworkError::Io(_))
    ));
    fs::write(gate.join("release"), []).expect("release admitted request");
    assert!(executing.join().expect("join admitted request").is_ok());
    assert_eq!(process.wait().code(), Some(5));

    fs::remove_dir(database.join("snapshot.tmp")).expect("remove failing snapshot target");
    let reopen_path = write_document(
        &directory,
        "reopen.json",
        &document(available_address(), &database),
    );
    let mut reopened = spawn(&reopen_path);
    let reopened_address = reopened.wait_for_ready();
    assert_eq!(
        client(reopened_address)
            .execute("select", "SELECT * FROM records")
            .expect("recover committed row")
            .len(),
        1
    );
    reopened.terminate();
    assert!(reopened.wait().success());
}

#[test]
fn second_process_cannot_acquire_the_database_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("database");
    let first_path = write_document(
        &directory,
        "first.json",
        &document(available_address(), &database),
    );
    let second_path = write_document(
        &directory,
        "second.json",
        &document(available_address(), &database),
    );
    let mut first = spawn(&first_path);
    let _ = first.wait_for_ready();

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(second_path)
        .env(SECRET_NAME, SECRET)
        .output()
        .expect("run competing server");
    assert_eq!(output.status.code(), Some(3));
    let diagnostics = [output.stdout, output.stderr].concat();
    assert!(
        !diagnostics
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes())
    );

    first.terminate();
    assert!(first.wait().success());
}

#[test]
fn secure_process_becomes_ready_executes_queries_and_drains_cleanly() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("secure-database");
    let identity = copy_identity(&directory, "");
    let path = write_document(
        &directory,
        "secure-service.json",
        &tls_document(available_address(), &database, &identity),
    );
    let mut process = spawn(&path);
    let address = process.wait_for_ready();
    let client = tls_client(address, "");

    let live = client.liveness("secure-live").expect("secure liveness");
    assert!(live.live);
    assert_eq!(live.lifecycle, ServiceLifecycle::Ready);
    client
        .execute(
            "secure-create",
            "CREATE TABLE secure_numbers (value INTEGER NOT NULL)",
        )
        .expect("create over TLS");
    client
        .execute(
            "secure-insert",
            "INSERT INTO secure_numbers (value) VALUES (42)",
        )
        .expect("insert over TLS");
    assert_eq!(
        client
            .execute("secure-select", "SELECT * FROM secure_numbers")
            .expect("select over TLS")
            .len(),
        1
    );

    process.terminate();
    let _ = process.wait_for_event("event=draining");
    assert!(process.wait().success());
    assert!(database.join("snapshot.bin").is_file());
}

#[test]
fn authorized_process_enforces_roles_isolated_quotas_and_structured_audit() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("authorized-database");
    let identity = copy_identity(&directory, "");
    let query_marker = "audit_query_marker";
    let private_key_marker = private_key_marker(&identity.private_key);
    let principals = json!({
        CLIENT_FINGERPRINT: principal_policy("reader", 1),
        CLIENT2_FINGERPRINT: principal_policy("writer", 20)
    });
    let path = write_document(
        &directory,
        "authorized-service.json",
        &authorized_tls_document(available_address(), &database, &identity, &principals),
    );
    let path_marker = path.display().to_string();
    let mut process = spawn(&path);
    let address = process.wait_for_ready();
    let reader = tls_client(address, "");
    let writer = trusted_tls_client(address, "client2.cert.der", "client2.key.der");

    writer
        .execute(
            "writer-create",
            format!("CREATE TABLE {query_marker} (value INTEGER NOT NULL)"),
        )
        .expect("writer creates table");
    let write_audit = process.wait_for_event("\"action\":\"write\"");
    assert!(write_audit.starts_with('{'));
    assert!(!write_audit.contains(query_marker));
    assert!(!write_audit.contains(SECRET));
    assert!(!write_audit.contains(&path_marker));
    assert_bytes_absent(write_audit.as_bytes(), &private_key_marker);

    assert!(matches!(
        reader.execute(
            "reader-denied",
            format!("INSERT INTO {query_marker} (value) VALUES (1)"),
        ),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    let rows = writer
        .execute(
            "writer-check-empty",
            format!("SELECT * FROM {query_marker}"),
        )
        .expect("denied mutation did not alter data");
    assert!(rows.is_empty());

    reader
        .execute("reader-first", format!("SELECT * FROM {query_marker}"))
        .expect("reader first request");
    assert!(matches!(
        reader.execute("reader-quota", format!("SELECT * FROM {query_marker}")),
        Err(NetworkError::Remote {
            code: StatusCode::ResourceExhausted,
            ..
        })
    ));
    writer
        .execute(
            "writer-after-reader-quota",
            format!("INSERT INTO {query_marker} (value) VALUES (2)"),
        )
        .expect("writer quota remains independent");

    process.terminate();
    let drain_audit = process.wait_for_event("\"action\":\"drain\"");
    assert!(drain_audit.contains("\"actor\":{\"kind\":\"system\",\"id\":\"runtime\"}"));
    assert!(!drain_audit.contains("request_id"));
    let shutdown_audit = process.wait_for_event("\"action\":\"shutdown\"");
    assert!(!shutdown_audit.contains("request_id"));
    assert!(process.wait().success());
}

#[test]
fn controlled_process_persists_and_reopens_the_verified_audit_ledger() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("controlled-database");
    let audit_directory = directory.path().join("audit");
    fs::create_dir(&audit_directory).expect("create audit directory");
    let audit_ledger = audit_directory.join("security.ledger");
    let identity = copy_identity(&directory, "");
    let principals = json!({
        CLIENT2_FINGERPRINT: principal_policy("writer", 20)
    });
    let address = available_address();
    let path = write_document(
        &directory,
        "controlled-service.json",
        &controlled_tls_document(address, &database, &identity, &principals, &audit_ledger),
    );

    let mut first = spawn(&path);
    let _ = first.wait_for_event("event=audit_ledger_ready entries=0");
    let server_address = first.wait_for_ready();
    let writer = trusted_tls_client(server_address, "client2.cert.der", "client2.key.der");
    writer
        .execute(
            "durable-audit-write",
            "CREATE TABLE durable_audit (value INTEGER NOT NULL)",
        )
        .expect("controlled write succeeds");
    first.terminate();
    assert!(first.wait().success());
    assert!(fs::metadata(&audit_ledger).expect("ledger metadata").len() > 0);

    let mut second = spawn(&path);
    let recovery = second.wait_for_event("event=audit_ledger_ready");
    assert!(!recovery.contains("entries=0"));
    let _ = second.wait_for_ready();
    second.terminate();
    assert!(second.wait().success());
}

#[test]
fn operator_help_and_usage_failures_do_not_start_a_service_or_echo_arguments() {
    let help = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .args(["operator", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout).unwrap().contains("TLS-only"));
    for args in [
        vec!["operator"],
        vec![
            "operator",
            "/not-present-sensitive-marker",
            "request",
            "unknown",
        ],
        vec![
            "operator",
            "/not-present-sensitive-marker",
            "bad\nid",
            "backup",
            "x",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("sensitive-marker")
        );
    }
}

#[cfg(feature = "process-qualification")]
#[test]
fn operator_quiesce_waits_for_admitted_work_over_authenticated_transport() {
    let directory = TempDir::new().unwrap();
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let gate = directory.path().join("gate");
    fs::create_dir(&gate).unwrap();
    let principals = json!({
        CLIENT_FINGERPRINT: principal_policy("operator", 100),
        CLIENT2_FINGERPRINT: principal_policy("operator", 100)
    });
    let server_config = write_document(
        &directory,
        "server.json",
        &controlled_tls_document(
            "127.0.0.1:0".parse().unwrap(),
            &database,
            &identity,
            &principals,
            &directory.path().join("audit.ledger"),
        ),
    );
    let mut process = spawn_with_environment(
        &server_config,
        &[(
            "MOIRAI_QUALIFICATION_GATE_DIRECTORY",
            gate.clone().into_os_string(),
        )],
    );
    let address = process.wait_for_ready();
    let writer = trusted_tls_client(address, "client.cert.der", "client.key.der");
    writer
        .execute("create", "CREATE TABLE records (value INTEGER NOT NULL)")
        .unwrap();
    let key = directory.path().join("operator-key.pem");
    replace_file(&key, &tls_fixture("client.key.pem"), 0o600);
    let config = write_document(
        &directory,
        "operator.json",
        &json!({
            "schema_version": 1, "address": address, "server_name": "localhost",
            "trusted_server_roots": tls_fixture("ca.pem").canonicalize().unwrap(),
            "certificate_chain": tls_fixture("client.cert.pem").canonicalize().unwrap(),
            "private_key": key, "timeout_millis": 5000
        }),
    );
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(gate.join("arm"), []).unwrap();
    let executing = thread::spawn(move || writer.execute("admitted", "SELECT * FROM records"));
    wait_for_file(&gate.join("entered"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg("operator")
        .arg(&config)
        .args(["maintenance-quiesce", "quiesce"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Observing the barrier must not compete with the held query and drain
    // command for the same principal's two concurrent request permits.
    let observer = trusted_tls_client(address, "client2.cert.der", "client2.key.der");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let status = observer
            .administer("observe-drain", AdministrationRequest::Status {})
            .unwrap();
        if matches!(
            status,
            AdministrationResponse::Status {
                lifecycle: ServiceLifecycle::Draining,
                active_requests: 1,
                storage_poisoned: false
            }
        ) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "drain did not become visible: {status:?}; operator exit: {:?}",
            command.try_wait().unwrap()
        );
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    assert!(
        command.try_wait().unwrap().is_none(),
        "quiesce returned before admitted work completed"
    );
    fs::write(gate.join("release"), []).unwrap();
    assert!(executing.join().unwrap().is_ok());
    let output = command.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "succeeded");
    assert_eq!(report["result"]["active_requests"], 0);
    assert!(report["result"]["status_checks"].as_u64().unwrap() >= 2);
    process.terminate();
    assert!(process.wait().success());
}

#[test]
fn operator_subcommand_uses_tls_and_creates_a_verified_quiescent_backup() {
    let directory = TempDir::new().unwrap();
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    // Reserve the declared two traffic workers plus one maintenance request,
    // and the request budget for both workloads and subsequent smoke checks.
    let mut policy = principal_policy("operator", 250);
    policy["quotas"]["max_concurrent_requests"] = json!(3);
    let principals = json!({ CLIENT_FINGERPRINT: policy });
    let server_config = write_document(
        &directory,
        "server.json",
        &controlled_tls_document(
            available_address(),
            &database,
            &identity,
            &principals,
            &directory.path().join("audit.ledger"),
        ),
    );
    let mut process = spawn(&server_config);
    let address = process.wait_for_ready();
    let writer = trusted_tls_client(address, "client.cert.der", "client.key.der");
    writer
        .execute(
            "seed-table",
            "CREATE TABLE operator_records (value INTEGER NOT NULL)",
        )
        .unwrap();
    writer
        .execute(
            "seed-row",
            "INSERT INTO operator_records (value) VALUES (7)",
        )
        .unwrap();
    let key = directory.path().join("operator-key.pem");
    replace_file(&key, &tls_fixture("client.key.pem"), 0o600);
    let mut document = json!({
        "schema_version": 1, "address": address, "server_name": "localhost",
        "trusted_server_roots": tls_fixture("ca.pem").canonicalize().unwrap(),
        "certificate_chain": tls_fixture("client.cert.pem").canonicalize().unwrap(),
        "private_key": key, "timeout_millis": 5000
    });
    let config = write_document(&directory, "operator.json", &document);
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let invoke = |operation: &str, argument: Option<&str>, expected: i32| -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_moirai-server"));
        command
            .args(["operator"])
            .arg(&config)
            .arg(format!("test-{operation}"))
            .arg(operation);
        if let Some(argument) = argument {
            command.arg(argument);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["operation"], operation);
        assert_eq!(report["request_id"], format!("test-{operation}"));
        assert!(output.stderr.is_empty());
        report
    };
    for operation in ["health", "liveness", "readiness", "status", "policy-status"] {
        assert_eq!(invoke(operation, None, 0)["status"], "succeeded");
    }
    assert_traffic_generator(&directory, &config, &writer, process.child.id());
    assert_operator_smoke(&directory, &writer, &invoke);
    assert_eq!(
        invoke("backup", Some("before-drain"), 1)["status"],
        "failed_or_uncertain"
    );
    assert!(
        !directory
            .path()
            .join("moirai-backups/before-drain")
            .exists()
    );
    let quiescent = invoke("quiesce", None, 0);
    assert_eq!(quiescent["result"]["active_requests"], 0);
    assert_eq!(quiescent["result"]["storage_poisoned"], false);
    assert_eq!(quiescent["result"]["lifecycle"], "draining");
    invoke("drain", None, 0);
    assert_eq!(invoke("readiness", None, 1)["status"], "predicate_failed");
    assert_eq!(invoke("status", None, 0)["result"]["active_requests"], 0);
    invoke("snapshot", None, 0);
    invoke("validate", None, 0);
    let report = invoke("backup", Some("operator-backup"), 0);
    assert!(report["result"]["records"].as_u64().unwrap() > 0);
    assert_eq!(report["result"]["operation_id"].as_str().unwrap().len(), 32);
    assert_eq!(report["result"]["artifact_id"].as_str().unwrap().len(), 32);
    let backup = directory.path().join("moirai-backups/operator-backup");
    moirai_backup::verify_backup(&backup, &moirai_backup::BackupOptions::default()).unwrap();
    let manifest = fs::read(backup.join("manifest.json")).unwrap();
    invoke("backup", Some("operator-backup"), 1);
    assert_eq!(manifest, fs::read(backup.join("manifest.json")).unwrap());

    // A validly encoded but wrong peer name cannot silently fall back to plaintext.
    document["server_name"] = json!("wrong.example.invalid");
    fs::write(&config, serde_json::to_vec(&document).unwrap()).unwrap();
    invoke("health", None, 1);
    process.terminate();
    assert!(process.wait().success());
}

#[cfg(target_os = "linux")]
#[test]
fn saturation_adapter_rejects_admission_overload_then_recovers_normal_queries() {
    let directory = TempDir::new().unwrap();
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let mut policy = principal_policy("operator", 8);
    policy["quotas"]["request_window_millis"] = json!(1000);
    let server_config = write_document(
        &directory,
        "server.json",
        &controlled_tls_document(
            available_address(),
            &database,
            &identity,
            &json!({CLIENT_FINGERPRINT:policy}),
            &directory.path().join("audit.ledger"),
        ),
    );
    let mut process = spawn(&server_config);
    let address = process.wait_for_ready();
    let writer = trusted_tls_client(address, "client.cert.der", "client.key.der");
    writer
        .execute(
            "seed-table",
            "CREATE TABLE operator_records (value INTEGER NOT NULL)",
        )
        .unwrap();
    writer
        .execute(
            "seed-row",
            "INSERT INTO operator_records (value) VALUES (7)",
        )
        .unwrap();
    let key = directory.path().join("operator-key.pem");
    replace_file(&key, &tls_fixture("client.key.pem"), 0o600);
    let tls = write_document(
        &directory,
        "operator.json",
        &json!({"schema_version":1,
        "address":address,"server_name":"localhost",
        "trusted_server_roots":tls_fixture("ca.pem").canonicalize().unwrap(),
        "certificate_chain":tls_fixture("client.cert.pem").canonicalize().unwrap(),
        "private_key":key,"timeout_millis":2000}),
    );
    let spec = write_document(
        &directory,
        "traffic.json",
        &json!({"schema_version":5,
        "duration_millis":2000,"rate_per_second":20,"concurrency":2,"request_timeout_millis":2000,
        "max_start_lag_millis":500,"queries":[{"category":"read","weight":100,
            "query":"SELECT * FROM operator_records","expected_count":1,
            "expected_sha256":"6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"}],
        "recovery":{"duration_millis":1000,"rate_per_second":2,"concurrency":1,"settle_millis":1100,
            "queries":[{"category":"read","weight":100,"query":"SELECT * FROM operator_records",
                "expected_count":1,"expected_sha256":"6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"}]}}),
    );
    let work = directory.path().join("work");
    fs::create_dir(&work).unwrap();
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();
    let config = write_document(
        &directory,
        "runner.json",
        &json!({"schema_version":1,
        "binary":env!("CARGO_BIN_EXE_moirai-server"),"tls_configuration":tls,
        "traffic_spec":spec,"data_directory":database}),
    );
    for path in [&tls, &spec, &config] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let output = Command::new("python3")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../scripts/load/tests/real_server_saturation.py"),
        )
        .arg(process.child.id().to_string())
        .arg(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(&tls)
        .arg(&database)
        .arg(&config)
        .arg(&work)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"native Linux TLS cleanup verified\n");
    process.terminate();
    assert!(process.wait().success());
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_adapter_observes_a_native_linux_tls_server() {
    let directory = TempDir::new().unwrap();
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let server_config = write_document(
        &directory,
        "server.json",
        &controlled_tls_document(
            available_address(),
            &database,
            &identity,
            &json!({ CLIENT_FINGERPRINT: principal_policy("operator", 50) }),
            &directory.path().join("audit.ledger"),
        ),
    );
    let mut process = spawn(&server_config);
    let address = process.wait_for_ready();
    let key = directory.path().join("operator-key.pem");
    replace_file(&key, &tls_fixture("client.key.pem"), 0o600);
    let tls = write_document(
        &directory,
        "operator.json",
        &json!({
            "schema_version": 1, "address": address, "server_name": "localhost",
            "trusted_server_roots": tls_fixture("ca.pem").canonicalize().unwrap(),
            "certificate_chain": tls_fixture("client.cert.pem").canonicalize().unwrap(),
            "private_key": key, "timeout_millis": 2000
        }),
    );
    fs::set_permissions(&tls, fs::Permissions::from_mode(0o600)).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/load/tests/real_server_cleanup.py")
        .canonicalize()
        .unwrap();
    let output = Command::new("python3")
        .arg(script)
        .arg(process.child.id().to_string())
        .arg(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(tls)
        .arg(database)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, b"native Linux TLS cleanup verified\n");
}

fn assert_traffic_generator(directory: &TempDir, config: &Path, writer: &Client, server_pid: u32) {
    let _ = server_pid; // Linux adapter tests use the process identity below.
    writer
        .execute(
            "traffic-table",
            "CREATE TABLE traffic_writes (value INTEGER NOT NULL)",
        )
        .unwrap();
    let mut spec = json!({"schema_version": 1, "duration_millis": 1000,
        "rate_per_second": 10, "concurrency": 2, "request_timeout_millis": 2000,
        "max_start_lag_millis": 500, "queries": [{"category": "read", "weight": 100,
        "query": "SELECT * FROM operator_records", "expected_count": 1,
        "expected_sha256": "6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"}]});
    let path = write_document(directory, "traffic.json", &spec);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let invoke = |expected| {
        let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
            .arg("traffic")
            .arg(config)
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        assert!(output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("operator_records"));
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let report = invoke(0);
    assert_eq!(report["successful_requests"], 10);
    assert_eq!(report["read_requests"], 10);
    assert_eq!(report["scope"], "client_observations");
    #[cfg(target_os = "linux")]
    {
        assert_load_adapter(directory, config, &path, "normal", server_pid);
        let mut slow = spec.clone();
        slow["schema_version"] = json!(4);
        slow["slow_peer"] = json!({"mode": "tls_partial_frame", "connections": 2,
            "hold_millis": 200, "connect_timeout_millis": 1000});
        let slow_path = write_document(directory, "slow-traffic.json", &slow);
        fs::set_permissions(&slow_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_load_adapter(directory, config, &slow_path, "slow_peer", server_pid);
        let mut churn = spec.clone();
        churn["schema_version"] = json!(3);
        churn["connection_cycles"] = json!(5);
        let churn_path = write_document(directory, "churn-traffic.json", &churn);
        fs::set_permissions(&churn_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_load_adapter(
            directory,
            config,
            &churn_path,
            "connection_churn",
            server_pid,
        );
        let mut snapshot = spec.clone();
        snapshot["schema_version"] = json!(2);
        snapshot["maintenance"] = json!("snapshot");
        let snapshot_path = write_document(directory, "snapshot-traffic.json", &snapshot);
        fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_load_adapter(directory, config, &snapshot_path, "snapshot", server_pid);
    }
    spec["queries"][0]["expected_sha256"] = json!("0".repeat(64));
    write_document(directory, "traffic.json", &spec);
    let report = invoke(1);
    assert_eq!(report["result_mismatches"], 10);
    assert_eq!(report["failed_or_uncertain_requests"], 0);
    let expected = vec![moirai_network::WireItem {
        kind: "count".into(),
        key: None,
        fields: std::collections::BTreeMap::new(),
        score: None,
        text: Some("1".into()),
    }];
    spec["queries"][0]["category"] = json!("write");
    spec["queries"][0]["query"] = json!("INSERT INTO traffic_writes (value) VALUES (7)");
    spec["queries"][0]["expected_sha256"] = json!(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&expected).unwrap())
    ));
    write_document(directory, "traffic.json", &spec);
    let report = invoke(0);
    assert_eq!(report["write_requests"], 10);
    let rows = writer
        .execute("traffic-check", "SELECT * FROM traffic_writes")
        .unwrap();
    assert_eq!(rows.len(), 10, "writes must not be retried");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg("traffic")
        .arg(config)
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[cfg(target_os = "linux")]
fn assert_load_adapter(
    directory: &TempDir,
    tls: &Path,
    traffic: &Path,
    scenario: &str,
    server_pid: u32,
) {
    let workspace = directory.path().join(format!("{scenario}-work"));
    fs::create_dir(&workspace).unwrap();
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
    let config = write_document(
        directory,
        &format!("{scenario}-runner.json"),
        &json!({
            "schema_version": 1, "binary": env!("CARGO_BIN_EXE_moirai-server"),
            "tls_configuration": tls, "traffic_spec": traffic,
            "data_directory": directory.path().join("database")
        }),
    );
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    if scenario == "connection_churn" || scenario == "slow_peer" {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join(if scenario == "connection_churn" {
                "../../scripts/load/tests/real_server_churn.py"
            } else {
                "../../scripts/load/tests/real_server_slow_peer.py"
            });
        let output = Command::new("python3")
            .arg(script)
            .arg(server_pid.to_string())
            .arg(env!("CARGO_BIN_EXE_moirai-server"))
            .arg(tls)
            .arg(directory.path().join("database"))
            .arg(&config)
            .arg(&workspace)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(output.stdout, b"native Linux TLS cleanup verified\n");
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../scripts/load/{scenario}_runner.py"))
        .canonicalize()
        .unwrap();
    let output = Command::new("python3")
        .arg(script)
        .arg(config)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("MOIRAI_LOAD_SCENARIO", scenario)
        .env("MOIRAI_LOAD_DURATION_SECONDS", "2")
        .env("MOIRAI_LOAD_RATE_PER_SECOND", "10")
        .env("MOIRAI_LOAD_CONCURRENCY", "2")
        .env("MOIRAI_LOAD_READ_PERCENT", "100")
        .env("MOIRAI_LOAD_WRITE_PERCENT", "0")
        .env("MOIRAI_LOAD_ANALYTICAL_PERCENT", "0")
        .env(
            "MOIRAI_LOAD_SLOW_PEER_CONNECTIONS",
            if scenario == "slow_peer" { "2" } else { "0" },
        )
        .env(
            "MOIRAI_LOAD_CONNECTION_CYCLES",
            if scenario == "connection_churn" {
                "5"
            } else {
                "0"
            },
        )
        .env(
            "MOIRAI_LOAD_MAINTENANCE",
            if scenario == "snapshot" {
                "snapshot"
            } else {
                "none"
            },
        )
        .env("MOIRAI_LOAD_RESTART_MODE", "none")
        .env("MOIRAI_LOAD_OUTPUT", workspace.join("runner-output.json"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["kind"], "moirai-load-runner-result");
    assert_eq!(report["successful_requests"], 20);
    assert_eq!(report["scenario"], scenario);
    if scenario == "slow_peer" {
        assert_eq!(report["schema_version"], 4);
        assert_eq!(report["slow_peer"]["mode"], "tls_partial_frame");
        assert_eq!(report["slow_peer"]["peak_connections"], 2);
        assert_eq!(
            report["slow_peer"]["opened_connections"],
            report["slow_peer"]["released_connections"]
        );
        assert!(
            report["slow_peer"]["held_during_traffic_micros"]
                .as_u64()
                .unwrap()
                >= 400_000
        );
        assert_eq!(report["events"], json!(["slow_peer_connections_released"]));
    } else if scenario == "connection_churn" {
        assert_eq!(report["schema_version"], 3);
        assert_eq!(report["connection_churn"]["successful_cycles"], 5);
        assert_eq!(report["connection_churn"]["returned_cycles"], 5);
        assert_eq!(
            report["connection_churn"]["scope"],
            "fresh_tls_liveness_client_calls"
        );
        assert_eq!(report["events"], json!(["connections_closed"]));
    } else if scenario == "snapshot" {
        assert_eq!(report["schema_version"], 2);
        assert_eq!(report["events"], json!(["snapshot_completed"]));
        assert!(report["snapshot"]["wal_position"].as_u64().unwrap() > 0);
        assert!(
            report["snapshot"]["successful_before_start"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(report["snapshot"]["successful_at_finish"].as_u64().unwrap() < 20);
        assert!(
            fs::metadata(directory.path().join("database/snapshot.bin"))
                .unwrap()
                .len()
                > 0
        );
        assert!(!directory.path().join("database/snapshot.tmp").exists());
    } else {
        assert_eq!(report["events"], json!(["steady_state_completed"]));
    }
    assert!(report["storage_before_bytes"].as_u64().unwrap() > 0);
    assert_eq!(fs::read_dir(workspace).unwrap().count(), 0);
}

fn assert_operator_smoke(
    directory: &TempDir,
    writer: &Client,
    invoke: &impl Fn(&str, Option<&str>, i32) -> Value,
) {
    // The oracle is explicit fixture data, never captured from the candidate.
    let expected = vec![moirai_network::WireItem {
        kind: "row".to_owned(),
        key: Some("1".to_owned()),
        fields: [("value".to_owned(), moirai_core_types::ScalarValue::Int(7))].into(),
        score: None,
        text: None,
    }];
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&expected).unwrap())
    );
    assert_eq!(
        digest,
        "6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"
    );
    let mut smoke = json!({"schema_version": 1,
        "query": "SELECT * FROM operator_records", "expected_count": 1,
        "expected_sha256": digest});
    let spec = write_document(directory, "smoke.json", &smoke);
    fs::set_permissions(&spec, fs::Permissions::from_mode(0o600)).unwrap();
    let report = invoke("query-smoke", Some(spec.to_str().unwrap()), 0);
    assert_eq!(
        report["result"],
        json!({"operation": "query-smoke", "matched": true})
    );
    smoke["expected_count"] = json!(2);
    write_document(directory, "smoke.json", &smoke);
    assert_eq!(
        invoke("query-smoke", Some(spec.to_str().unwrap()), 1)["status"],
        "predicate_failed"
    );
    smoke["expected_count"] = json!(1);
    smoke["expected_sha256"] = json!("0".repeat(64));
    write_document(directory, "smoke.json", &smoke);
    assert_eq!(
        invoke("query-smoke", Some(spec.to_str().unwrap()), 1)["status"],
        "predicate_failed"
    );
    smoke["query"] = json!("SELECT * FROM missing_sensitive_table");
    write_document(directory, "smoke.json", &smoke);
    assert_eq!(
        invoke("query-smoke", Some(spec.to_str().unwrap()), 1)["result"],
        Value::Null
    );
    // An over-limit response must never be accepted as a passing prefix.
    for index in 0..32 {
        writer
            .execute(
                format!("smoke-limit-{index}"),
                "INSERT INTO operator_records (value) VALUES (8)",
            )
            .unwrap();
    }
    smoke["query"] = json!("SELECT * FROM operator_records");
    write_document(directory, "smoke.json", &smoke);
    assert_eq!(
        invoke("query-smoke", Some(spec.to_str().unwrap()), 1)["status"],
        "failed_or_uncertain"
    );
}

#[test]
fn saas_profile_rejects_spatial_queries_over_mutual_tls() {
    let directory = TempDir::new().expect("temporary directory");
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let audit = directory.path().join("security.ledger");
    let principals = json!({ CLIENT_FINGERPRINT: principal_policy("operator", 100) });
    let mut document = monitored_tls_document(
        available_address(),
        available_address(),
        &database,
        &identity,
        &principals,
        &audit,
    );
    document["service_profile"] = json!("saas_v1");
    let path = write_document(&directory, "saas.json", &document);
    let mut process = spawn(&path);
    let (serving, _) = process.wait_for_ready_with_monitoring();
    let operator = trusted_tls_client(serving, "client.cert.der", "client.key.der");
    operator
        .execute(
            "create",
            "CREATE TABLE spatial_records (value INTEGER NOT NULL)",
        )
        .expect("supported query");
    let spatial =
        "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [0, 0, 2, 2] LIMIT 5";
    for prefix in ["", "EXPLAIN ", "EXPLAIN EXPLAIN "] {
        assert!(matches!(
            operator.execute("excluded", format!("{prefix}{spatial}")),
            Err(NetworkError::Remote {
                code: StatusCode::PermissionDenied,
                ..
            })
        ));
    }
    operator
        .execute("select", "SELECT * FROM spatial_records")
        .expect("still serving");
    process.terminate();
    assert!(process.wait().success());
}

#[test]
fn monitored_process_serves_only_bounded_operator_scrapes_and_withdraws_on_drain() {
    let directory = TempDir::new().expect("temporary directory");
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let audit = directory.path().join("security.ledger");
    let address = available_address();
    let monitoring_address = available_address();
    let principals = json!({ CLIENT_FINGERPRINT: principal_policy("operator", 100) });
    let path = write_document(
        &directory,
        "monitored.json",
        &monitored_tls_document(
            address,
            monitoring_address,
            &database,
            &identity,
            &principals,
            &audit,
        ),
    );
    let mut process = spawn(&path);
    let (serving, monitoring) = process.wait_for_ready_with_monitoring();
    assert_eq!(serving, address);
    assert_eq!(monitoring, monitoring_address);

    let request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAccept: application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.9,text/plain;version=0.0.4;q=0.3\r\nAccept-Encoding: gzip\r\nX-Prometheus-Scrape-Timeout-Seconds: 10.000\r\nUser-Agent: Prometheus/3.5.0\r\nConnection: close\r\n\r\n";
    let response = scrape_metrics(monitoring, request);
    let response = String::from_utf8(response).expect("metrics HTTP response");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.contains("moirai_openmetrics_healthy 1\n"));
    assert!(response.contains("moirai_exporter_pending 0\n"));
    assert!(response.contains("moirai_exporter_destination_healthy 1\n"));
    assert!(response.contains("moirai_exporter_worker_running 1\n"));
    assert!(response.contains("moirai_exporter_healthy 1\n"));
    assert!(response.ends_with("# EOF\n"));

    let malformed = scrape_metrics(
        monitoring,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: forbidden\r\n\r\n",
    );
    assert!(malformed.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    let oversized = scrape_metrics(monitoring, &vec![b'X'; 4096]);
    assert!(oversized.starts_with(b"HTTP/1.1 413 Payload Too Large\r\n"));

    let mut plaintext = TcpStream::connect(monitoring).expect("plaintext monitoring connection");
    plaintext
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("plaintext timeout");
    plaintext.write_all(request).expect("plaintext request");
    let mut plaintext_response = Vec::new();
    let _ = plaintext.read_to_end(&mut plaintext_response);
    assert!(!plaintext_response.starts_with(b"HTTP/1.1 200"));
    assert!(
        rejected_tls_client(
            monitoring,
            "alternate-client.cert.der",
            "alternate-client.key.der",
        )
        .liveness("untrusted-monitor")
        .is_err()
    );

    let operator = trusted_tls_client(serving, "client.cert.der", "client.key.der");
    assert!(matches!(
        operator
            .administer("drain-for-monitoring", AdministrationRequest::Drain {})
            .expect("operator drain"),
        AdministrationResponse::Drain {
            lifecycle: ServiceLifecycle::Draining
        }
    ));
    let draining = scrape_metrics(monitoring, request);
    assert!(draining.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));

    process.terminate();
    assert!(process.wait().success());
    let terminal_exporter = process.wait_for_event("event=observation_exporter_stopped");
    assert!(terminal_exporter.contains("shutdown_timeouts=0"));
    assert!(terminal_exporter.contains("pending=0"));
    assert!(terminal_exporter.contains("destination_healthy=true"));
    assert!(terminal_exporter.contains("worker_running=false"));
    assert!(TcpStream::connect_timeout(&monitoring, Duration::from_millis(50)).is_err());
}

#[test]
fn monitoring_bind_failure_releases_the_database_for_immediate_restart() {
    let directory = TempDir::new().expect("temporary directory");
    let identity = copy_identity(&directory, "");
    let database = directory.path().join("database");
    let audit = directory.path().join("security.ledger");
    let address = available_address();
    let conflict = TcpListener::bind("127.0.0.1:0").expect("monitoring conflict");
    let monitoring_address = conflict.local_addr().expect("conflict address");
    let principals = json!({ CLIENT_FINGERPRINT: principal_policy("operator", 100) });
    let failed_path = write_document(
        &directory,
        "conflicted-monitoring.json",
        &monitored_tls_document(
            address,
            monitoring_address,
            &database,
            &identity,
            &principals,
            &audit,
        ),
    );
    let mut failed = spawn(&failed_path);
    let status = failed.wait();
    assert_eq!(status.code(), Some(4));
    drop(conflict);

    let restart_path = write_document(
        &directory,
        "restart.json",
        &controlled_tls_document(
            available_address(),
            &database,
            &identity,
            &principals,
            &audit,
        ),
    );
    let mut restarted = spawn(&restart_path);
    let _ = restarted.wait_for_ready();
    restarted.terminate();
    assert!(restarted.wait().success());
}

#[test]
fn authorized_process_denies_a_trusted_identity_without_policy() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("unknown-principal-database");
    let identity = copy_identity(&directory, "");
    let principals = json!({
        CLIENT_FINGERPRINT: principal_policy("reader", 10)
    });
    let path = write_document(
        &directory,
        "unknown-principal.json",
        &authorized_tls_document(available_address(), &database, &identity, &principals),
    );
    let mut process = spawn(&path);
    let address = process.wait_for_ready();
    let unknown = trusted_tls_client(address, "client2.cert.der", "client2.key.der");

    assert!(matches!(
        unknown.readiness("unknown-principal"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    let audit = process.wait_for_event("\"outcome\":\"denied\"");
    assert!(audit.contains("\"action\":\"probe\""));

    process.terminate();
    assert!(process.wait().success());
}

#[test]
fn invalid_authorized_policy_has_no_listener_or_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory");
    let address = available_address();
    let database = directory.path().join("must-not-exist");
    let identity = copy_identity(&directory, "");
    let invalid = authorized_tls_document(address, &database, &identity, &json!({}));
    let path = write_document(&directory, "invalid-authorized.json", &invalid);

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(path)
        .output()
        .expect("run invalid authorized server");

    assert_eq!(output.status.code(), Some(2));
    assert!(!database.exists());
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    let diagnostics = [output.stdout, output.stderr].concat();
    assert_bytes_absent(&diagnostics, &private_key_marker(&identity.private_key));
}

#[test]
fn persisted_authorization_policy_is_reloaded_with_its_generation() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("policy-database");
    let identity = copy_identity(&directory, "");
    let principals = json!({
        CLIENT_FINGERPRINT: principal_policy("reader", 10),
        CLIENT2_FINGERPRINT: principal_policy("operator", 20)
    });
    let address = available_address();
    let path = write_document(
        &directory,
        "durable-policy.json",
        &authorized_tls_document(address, &database, &identity, &principals),
    );

    let mut first = spawn(&path);
    let first_address = first.wait_for_ready();
    let operator = trusted_tls_client(first_address, "client2.cert.der", "client2.key.der");
    let revoked = CertificatePrincipal::from_lower_hex(CLIENT_FINGERPRINT)
        .expect("fixture fingerprint is canonical");
    assert!(matches!(
        operator
            .administer(
                "persist-revocation",
                AdministrationRequest::RevokePrincipal {
                    expected_generation: 0,
                    principal: revoked,
                },
            )
            .expect("revocation succeeds"),
        AdministrationResponse::RevokePrincipal {
            generation: 1,
            principals: 1,
        }
    ));
    first.terminate();
    assert!(first.wait().success());

    let policy_path = database.join("authorization-policy.json");
    let metadata = fs::metadata(&policy_path).expect("persisted policy metadata");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let mut second = spawn(&path);
    let second_address = second.wait_for_ready();
    let operator = trusted_tls_client(second_address, "client2.cert.der", "client2.key.der");
    assert!(matches!(
        operator
            .administer(
                "policy-generation-after-restart",
                AdministrationRequest::AuthorizationPolicyStatus {},
            )
            .expect("policy status succeeds"),
        AdministrationResponse::AuthorizationPolicyStatus {
            generation: 1,
            principals: 1,
        }
    ));
    assert!(matches!(
        tls_client(second_address, "").readiness("revoked-after-restart"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    second.terminate();
    assert!(second.wait().success());

    fs::remove_file(&policy_path).expect("simulate durable policy loss");
    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(&path)
        .output()
        .expect("restart server with missing initialized policy");
    assert_eq!(output.status.code(), Some(2));
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    let diagnostics = [output.stdout, output.stderr].concat();
    assert_bytes_absent(&diagnostics, CLIENT_FINGERPRINT.as_bytes());
    assert_bytes_absent(&diagnostics, CLIENT2_FINGERPRINT.as_bytes());
    assert_bytes_absent(&diagnostics, &private_key_marker(&identity.private_key));
}

#[test]
fn invalid_persisted_authorization_policy_fails_before_listener_start() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("invalid-policy-database");
    fs::create_dir(&database).expect("create database directory");
    let policy_path = database.join("authorization-policy.json");
    fs::write(&policy_path, b"{}\n").expect("write invalid policy");
    let mut permissions = fs::metadata(&policy_path)
        .expect("policy metadata")
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(&policy_path, permissions).expect("set policy permissions");
    let identity = copy_identity(&directory, "");
    let address = available_address();
    let principals = json!({
        CLIENT2_FINGERPRINT: principal_policy("operator", 20)
    });
    let path = write_document(
        &directory,
        "invalid-persisted-policy.json",
        &authorized_tls_document(address, &database, &identity, &principals),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(path)
        .output()
        .expect("run server with invalid policy");

    assert_eq!(output.status.code(), Some(2));
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    let diagnostics = [output.stdout, output.stderr].concat();
    assert_bytes_absent(&diagnostics, CLIENT2_FINGERPRINT.as_bytes());
    assert_bytes_absent(&diagnostics, &private_key_marker(&identity.private_key));
}

#[test]
fn secure_process_rejects_plaintext_and_untrusted_or_invalid_clients() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("secure-database");
    let identity = copy_identity(&directory, "");
    let path = write_document(
        &directory,
        "secure-rejection.json",
        &tls_document(available_address(), &database, &identity),
    );
    let mut process = spawn(&path);
    let address = process.wait_for_ready();

    assert!(client(address).liveness("plaintext").is_err());
    for (certificate, key) in [
        ("untrusted-client.cert.der", "untrusted-client.key.der"),
        ("expired-client.cert.der", "expired-client.key.der"),
        ("future-client.cert.der", "future-client.key.der"),
    ] {
        assert!(
            rejected_tls_client(address, certificate, key)
                .liveness("rejected-client")
                .is_err(),
            "server accepted {certificate}"
        );
    }
    assert!(
        tls_client(address, "")
            .readiness("trusted-after-rejections")
            .expect("trusted readiness")
            .ready
    );

    process.terminate();
    assert!(process.wait().success());
}

#[test]
fn identity_rotation_is_atomic_and_failed_reload_retains_last_valid_bundle() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("rotated-database");
    let identity = copy_identity(&directory, "");
    let path = write_document(
        &directory,
        "rotating-service.json",
        &tls_document(available_address(), &database, &identity),
    );
    let mut process = spawn(&path);
    let address = process.wait_for_ready();
    assert!(
        tls_client(address, "")
            .readiness("before-rotation")
            .expect("initial TLS readiness")
            .ready
    );

    replace_file(
        &identity.certificate_chain,
        &tls_fixture("alternate-server.cert.pem"),
        0o644,
    );
    replace_file(
        &identity.client_trust_roots,
        &tls_fixture("alternate-ca.pem"),
        0o644,
    );
    replace_file(
        &identity.private_key,
        &tls_fixture("alternate-server.key.pem"),
        0o600,
    );
    process.reload();
    let reload_audit = process.wait_for_event("\"action\":\"identity_reload\"");
    assert!(!reload_audit.contains("request_id"));
    assert!(reload_audit.contains("\"target\":{\"kind\":\"identity\""));
    let _ = process.wait_for_event("event=identity_reloaded generation=1");

    assert!(
        tls_client(address, "alternate-")
            .readiness("after-rotation")
            .expect("rotated TLS readiness")
            .ready
    );
    assert!(tls_client(address, "").readiness("retired-client").is_err());

    fs::write(&identity.certificate_chain, b"not a certificate")
        .expect("replace certificate with invalid input");
    process.reload();
    let _ = process.wait_for_event("\"action\":\"identity_reload\"");
    let key_marker = private_key_marker(&identity.private_key);
    let reload_failure = process.wait_for_event("event=identity_reload_failed");
    assert_bytes_absent(reload_failure.as_bytes(), &key_marker);
    assert!(
        tls_client(address, "alternate-")
            .readiness("after-failed-reload")
            .expect("last valid identity remains active")
            .ready
    );

    process.terminate();
    assert!(process.wait().success());
}

#[test]
fn invalid_secure_identity_has_no_listener_or_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory");
    let address = available_address();
    let database = directory.path().join("must-not-exist");
    let identity = copy_identity(&directory, "");
    fs::write(&identity.certificate_chain, b"not a certificate")
        .expect("write invalid certificate input");
    let path = write_document(
        &directory,
        "invalid-secure.json",
        &tls_document(address, &database, &identity),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(path)
        .output()
        .expect("run invalid secure server");

    assert_eq!(output.status.code(), Some(2));
    assert!(!database.exists());
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    let diagnostics = [output.stdout, output.stderr].concat();
    assert_bytes_absent(&diagnostics, &private_key_marker(&identity.private_key));
}

#[test]
fn secure_identity_rejects_unsafe_files_before_side_effects() {
    for special_kind in ["symlink", "fifo", "writable"] {
        let directory = TempDir::new().expect("temporary directory");
        let address = available_address();
        let database = directory.path().join("must-not-exist");
        let mut identity = copy_identity(&directory, "");
        let special = directory.path().join(format!("{special_kind}-roots.pem"));
        match special_kind {
            "symlink" => {
                symlink(tls_fixture("ca.pem"), &special).expect("create trust-root symlink");
            }
            "fifo" => {
                let status = Command::new("mkfifo")
                    .arg(&special)
                    .status()
                    .expect("create trust-root fifo");
                assert!(status.success(), "mkfifo failed: {status}");
            }
            "writable" => {
                replace_file(&special, &tls_fixture("ca.pem"), 0o666);
            }
            _ => unreachable!("fixed special-file fixture"),
        }
        identity.client_trust_roots = special;
        let path = write_document(
            &directory,
            &format!("invalid-{special_kind}.json"),
            &tls_document(address, &database, &identity),
        );

        let started = Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
            .arg(path)
            .output()
            .expect("run invalid secure server");

        assert_eq!(output.status.code(), Some(2));
        assert!(started.elapsed() < PROCESS_TIMEOUT);
        assert!(!database.exists());
        assert!(TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_err());
    }
}

#[test]
fn secure_process_holds_the_exclusive_database_lease() {
    let directory = TempDir::new().expect("temporary directory");
    let database = directory.path().join("secure-database");
    let identity = copy_identity(&directory, "");
    let first_path = write_document(
        &directory,
        "secure-first.json",
        &tls_document(available_address(), &database, &identity),
    );
    let second_path = write_document(
        &directory,
        "secure-second.json",
        &tls_document(available_address(), &database, &identity),
    );
    let mut first = spawn(&first_path);
    let _ = first.wait_for_ready();

    let output = Command::new(env!("CARGO_BIN_EXE_moirai-server"))
        .arg(second_path)
        .output()
        .expect("run competing secure server");
    assert_eq!(output.status.code(), Some(3));

    first.terminate();
    assert!(first.wait().success());
}
