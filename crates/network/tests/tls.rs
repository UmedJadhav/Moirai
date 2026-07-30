//! Mutual TLS transport, credential validation, and reload integration tests.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use moirai_network::{
    CertificateFingerprintAuthenticator, Client, ClientTlsConfig, NetworkError, PeerAuthenticator,
    ProtocolVersion, ReloadableServerTlsConfig, Request, RequestEnvelope, ResponseEnvelope,
    ResponseFrame, ServerConfig, ServerTlsConfig, StatusCode, start_server, start_tls_server,
};
use moirai_query_router::QueryRouter;
use moirai_tensor_store::MemoryStore;
use rustls::{ClientConfig as RustlsClientConfig, ClientConnection, RootCertStore, StreamOwned};

const CA: &[u8] = include_bytes!("fixtures/tls/ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("fixtures/tls/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("fixtures/tls/server.key.der");
const CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/client.cert.der");
const CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/client.key.der");
const CLIENT2_CERT: &[u8] = include_bytes!("fixtures/tls/client2.cert.der");
const ALT_CA: &[u8] = include_bytes!("fixtures/tls/alternate-ca.cert.der");
const ALT_SERVER_CERT: &[u8] = include_bytes!("fixtures/tls/alternate-server.cert.der");
const ALT_SERVER_KEY: &[u8] = include_bytes!("fixtures/tls/alternate-server.key.der");
const ALT_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/alternate-client.cert.der");
const ALT_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/alternate-client.key.der");
const UNTRUSTED_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/untrusted-client.cert.der");
const UNTRUSTED_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/untrusted-client.key.der");
const EXPIRED_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/expired-client.cert.der");
const EXPIRED_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/expired-client.key.der");
const FUTURE_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/future-client.cert.der");
const FUTURE_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/future-client.key.der");

fn server_config() -> ServerConfig {
    ServerConfig {
        authentication_token: "legacy-only-secret".to_owned(),
        read_timeout: Duration::from_millis(300),
        write_timeout: Duration::from_millis(300),
        ..ServerConfig::default()
    }
}

fn tls_server_config() -> ServerConfig {
    let mut config = server_config();
    config.authentication_token.clear();
    config
}

fn server_tls() -> ServerTlsConfig {
    ServerTlsConfig::new(
        vec![CA.to_vec()],
        vec![SERVER_CERT.to_vec()],
        SERVER_KEY.to_vec(),
    )
    .expect("valid server TLS configuration")
}

fn alternate_server_tls() -> ServerTlsConfig {
    ServerTlsConfig::new(
        vec![ALT_CA.to_vec()],
        vec![ALT_SERVER_CERT.to_vec()],
        ALT_SERVER_KEY.to_vec(),
    )
    .expect("valid alternate server TLS configuration")
}

fn client_tls(certificate: &[u8], key: &[u8], root: &[u8]) -> ClientTlsConfig {
    ClientTlsConfig::new(
        vec![root.to_vec()],
        vec![certificate.to_vec()],
        key.to_vec(),
        "localhost",
    )
    .expect("valid client TLS configuration")
}

fn tls_client(address: SocketAddr) -> Client {
    Client::new_tls(
        address,
        client_tls(CLIENT_CERT, CLIENT_KEY, CA),
        Duration::from_secs(2),
        1024 * 1024,
        1_000,
    )
}

fn alternate_tls_client(address: SocketAddr) -> Client {
    Client::new_tls(
        address,
        client_tls(ALT_CLIENT_CERT, ALT_CLIENT_KEY, ALT_CA),
        Duration::from_secs(2),
        1024 * 1024,
        1_000,
    )
}

fn start_tls() -> (moirai_network::ServerHandle, ReloadableServerTlsConfig) {
    let reloadable = ReloadableServerTlsConfig::new(server_tls());
    let server = start_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        tls_server_config(),
        reloadable.clone(),
    )
    .expect("start TLS server");
    (server, reloadable)
}

fn assert_handshake_rejected(client: &Client) {
    assert!(matches!(
        client.health("rejected"),
        Err(NetworkError::TlsHandshakeFailed | NetworkError::Io(_))
    ));
}

#[test]
fn trusted_mutual_tls_executes_with_an_empty_legacy_credential() {
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE measurements (value INTEGER NOT NULL)")
        .expect("create table");
    let reloadable = ReloadableServerTlsConfig::new(server_tls());
    let server = start_tls_server(router, "127.0.0.1:0", tls_server_config(), reloadable)
        .expect("start TLS server");
    let client = tls_client(server.local_addr());

    assert!(client.health("trusted-health").expect("TLS health"));
    client
        .execute("insert", "INSERT INTO measurements (value) VALUES (7)")
        .expect("TLS execute");
    assert_eq!(
        client
            .execute("select", "SELECT * FROM measurements")
            .expect("TLS select")
            .len(),
        1
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn untrusted_absent_expired_and_future_client_certificates_are_rejected() {
    let (server, _) = start_tls();
    let address = server.local_addr();

    for (index, (certificate, key)) in [
        (UNTRUSTED_CLIENT_CERT, UNTRUSTED_CLIENT_KEY),
        (EXPIRED_CLIENT_CERT, EXPIRED_CLIENT_KEY),
        (FUTURE_CLIENT_CERT, FUTURE_CLIENT_KEY),
    ]
    .into_iter()
    .enumerate()
    {
        let rejected = Client::new_tls(
            address,
            client_tls(certificate, key, CA),
            Duration::from_secs(1),
            1024 * 1024,
            100,
        );
        assert_handshake_rejected(&rejected);
        assert!(
            tls_client(address)
                .health(format!("healthy-after-rejection-{index}"))
                .expect("trusted client remains healthy")
        );
    }

    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .expect("root");
    let config = RustlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut socket = TcpStream::connect(address).expect("connect anonymous client");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("read timeout");
    socket
        .set_write_timeout(Some(Duration::from_secs(1)))
        .expect("write timeout");
    let mut connection = ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client connection");
    if connection.complete_io(&mut socket).is_ok() {
        let mut anonymous = StreamOwned::new(connection, socket);
        assert!(
            anonymous.write_all(b"anonymous").is_err() || {
                let mut byte = [0_u8; 1];
                anonymous.read(&mut byte).is_err()
            }
        );
    }
    assert!(
        tls_client(address)
            .health("healthy-after-anonymous")
            .expect("trusted client remains healthy")
    );

    server.shutdown().expect("shutdown");
}

#[test]
fn plaintext_and_nonempty_payload_credentials_are_rejected() {
    let (server, _) = start_tls();
    let address = server.local_addr();

    let plaintext = Client::new(
        address,
        "legacy-only-secret".to_owned(),
        Duration::from_millis(500),
        1024 * 1024,
        100,
    );
    assert!(plaintext.health("plaintext").is_err());

    let mut secured = raw_tls_stream(address);
    write_envelope(
        &mut secured,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: "must-not-fallback".to_owned(),
            request: Request::Health {
                request_id: "payload-credential".to_owned(),
            },
        },
    );
    let response = read_envelope(&mut secured);
    assert!(matches!(
        response.response,
        ResponseFrame::Error {
            code: StatusCode::Unauthenticated,
            ..
        }
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn certificate_principal_is_stable_and_configuration_debug_is_redacted() {
    let authenticator = CertificateFingerprintAuthenticator;
    let first = authenticator
        .authenticate(CLIENT_CERT)
        .expect("first principal");
    let second = authenticator
        .authenticate(CLIENT_CERT)
        .expect("second principal");
    let different = authenticator
        .authenticate(CLIENT2_CERT)
        .expect("different principal");

    assert_eq!(first, second);
    assert_ne!(first, different);
    assert_eq!(first.fingerprint().len(), 32);
    let debug = format!("{:?}", server_tls());
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains(&hex_prefix(SERVER_KEY)));
    assert!(ServerTlsConfig::new(vec![b"malformed".to_vec()], vec![], vec![]).is_err());
}

#[test]
fn reload_rotates_future_handshakes_without_dropping_established_connection() {
    let (server, reloadable) = start_tls();
    let address = server.local_addr();
    let mut established = raw_tls_stream(address);

    assert_eq!(
        reloadable.reload(alternate_server_tls()).expect("reload"),
        1
    );
    write_envelope(
        &mut established,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: String::new(),
            request: Request::Health {
                request_id: "established".to_owned(),
            },
        },
    );
    assert!(matches!(
        read_envelope(&mut established).response,
        ResponseFrame::Health { healthy: true, .. }
    ));

    assert_handshake_rejected(&tls_client(address));
    assert!(
        alternate_tls_client(address)
            .health("rotated")
            .expect("new generation health")
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn handshake_deadline_releases_connection_capacity() {
    let mut config = tls_server_config();
    config.read_timeout = Duration::from_millis(60);
    config.max_connections = 1;
    let reloadable = ReloadableServerTlsConfig::new(server_tls());
    let server = start_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config,
        reloadable,
    )
    .expect("start TLS server");
    let stalled = TcpStream::connect(server.local_addr()).expect("stalled connection");
    let deadline = Instant::now() + Duration::from_secs(2);
    while server.activity().active_connections == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.activity().active_connections, 1);
    while server.activity().active_connections != 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.activity().active_connections, 0);
    drop(stalled);
    assert!(
        tls_client(server.local_addr())
            .health("after-timeout")
            .expect("health")
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn trickled_client_hello_cannot_renew_the_handshake_deadline() {
    let mut config = tls_server_config();
    config.read_timeout = Duration::from_millis(120);
    config.write_timeout = Duration::from_millis(120);
    config.max_connections = 1;
    let reloadable = ReloadableServerTlsConfig::new(server_tls());
    let server = start_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config,
        reloadable,
    )
    .expect("start TLS server");
    let address = server.local_addr();
    let client_hello = encoded_client_hello();
    let trickler = thread::spawn(move || {
        let mut socket = TcpStream::connect(address).expect("connect trickle client");
        for byte in client_hello {
            if socket.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while server.activity().active_connections == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.activity().active_connections, 1);
    let admitted_at = Instant::now();
    while server.activity().active_connections != 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.activity().active_connections, 0);
    assert!(admitted_at.elapsed() < Duration::from_millis(800));
    assert!(
        tls_client(server.local_addr())
            .health("after-trickle")
            .expect("capacity released for trusted client")
    );
    trickler.join().expect("trickle client");
    server.shutdown().expect("shutdown");
}

#[test]
fn encrypted_transport_does_not_expose_query_or_result_plaintext() {
    const QUERY_MARKER: &str = "needle_query_6f0b8054";
    const RESULT_MARKER: &str = "needle_result_7cb264e1";

    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE secrets (value STRING NOT NULL)")
        .expect("create table");
    router
        .execute_text(&format!(
            "INSERT INTO secrets (value) VALUES ('{RESULT_MARKER}')"
        ))
        .expect("insert marker");
    let tls = ReloadableServerTlsConfig::new(server_tls());
    let server = start_tls_server(router, "127.0.0.1:0", tls_server_config(), tls)
        .expect("start TLS server");
    let (proxy_address, captured, proxy) = capture_proxy(server.local_addr());

    let items = tls_client(proxy_address)
        .execute(QUERY_MARKER, "SELECT * FROM secrets")
        .expect("execute through proxy");
    assert_eq!(items.len(), 1);
    proxy.join().expect("proxy thread");
    let captured = captured.lock().expect("capture lock");
    assert!(!contains_bytes(&captured, QUERY_MARKER.as_bytes()));
    assert!(!contains_bytes(&captured, RESULT_MARKER.as_bytes()));
    server.shutdown().expect("shutdown");
}

#[test]
fn legacy_plaintext_api_remains_compatible_for_local_use() {
    let server = start_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
    )
    .expect("start plaintext server");
    let client = Client::new(
        server.local_addr(),
        "legacy-only-secret".to_owned(),
        Duration::from_secs(1),
        1024 * 1024,
        100,
    );
    assert!(client.health("legacy").expect("legacy health"));
    server.shutdown().expect("shutdown");
}

fn raw_tls_stream(address: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    // The public client intentionally hides its Rustls connection. Build an
    // equivalent test connection from the fixed fixtures for multi-step flows.
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .expect("root");
    let key = rustls::pki_types::PrivateKeyDer::try_from(CLIENT_KEY.to_vec()).expect("private key");
    let rustls = RustlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(
                CLIENT_CERT.to_vec(),
            )],
            key,
        )
        .expect("client configuration");
    let connection = ClientConnection::new(
        Arc::new(rustls),
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client connection");
    let socket = TcpStream::connect(address).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    let mut stream = StreamOwned::new(connection, socket);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .expect("handshake");
    stream
}

fn encoded_client_hello() -> Vec<u8> {
    let config = rustls_client_config();
    let mut connection = ClientConnection::new(
        Arc::new(config),
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client connection");
    let mut encoded = Vec::new();
    while connection.wants_write() {
        connection
            .write_tls(&mut encoded)
            .expect("encode ClientHello");
    }
    assert!(!encoded.is_empty());
    encoded
}

fn rustls_client_config() -> RustlsClientConfig {
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .expect("root");
    let key = rustls::pki_types::PrivateKeyDer::try_from(CLIENT_KEY.to_vec()).expect("private key");
    RustlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(
                CLIENT_CERT.to_vec(),
            )],
            key,
        )
        .expect("client configuration")
}

fn write_envelope(stream: &mut impl Write, envelope: &RequestEnvelope) {
    let payload = serde_json::to_vec(envelope).expect("encode request");
    stream
        .write_all(
            &u32::try_from(payload.len())
                .expect("frame length")
                .to_be_bytes(),
        )
        .expect("write header");
    stream.write_all(&payload).expect("write payload");
    stream.flush().expect("flush payload");
}

fn read_envelope(stream: &mut impl Read) -> ResponseEnvelope {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).expect("read header");
    let length = usize::try_from(u32::from_be_bytes(header)).expect("frame length");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).expect("read payload");
    serde_json::from_slice(&payload).expect("decode response")
}

fn capture_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, Arc<Mutex<Vec<u8>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("proxy bind");
    let address = listener.local_addr().expect("proxy address");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let thread_capture = captured.clone();
    let proxy = thread::spawn(move || {
        let (client, _) = listener.accept().expect("proxy accept");
        let server = TcpStream::connect(upstream).expect("proxy upstream");
        let client_read = client.try_clone().expect("clone client");
        let server_write = server.try_clone().expect("clone server");
        let request_capture = thread_capture.clone();
        let request =
            thread::spawn(move || copy_and_capture(client_read, server_write, &request_capture));
        copy_and_capture(server, client, &thread_capture);
        request.join().expect("request relay");
    });
    (address, captured, proxy)
}

fn copy_and_capture(mut source: TcpStream, mut destination: TcpStream, captured: &Mutex<Vec<u8>>) {
    let mut buffer = [0_u8; 4096];
    loop {
        match source.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(length) => {
                captured
                    .lock()
                    .expect("capture lock")
                    .extend_from_slice(&buffer[..length]);
                if destination.write_all(&buffer[..length]).is_err() {
                    break;
                }
            }
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn hex_prefix(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(16);
    for byte in bytes.iter().take(8).copied() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[test]
fn liveness_cycles_create_fresh_authenticated_sockets_and_close_each_one() {
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                SERVER_CERT.to_vec(),
            )],
            rustls::pki_types::PrivateKeyDer::try_from(SERVER_KEY.to_vec()).unwrap(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let peer = thread::spawn(move || {
        let config = Arc::new(config);
        for index in 0..3 {
            let deadline = Instant::now() + Duration::from_secs(5);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "fresh connection missing");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let connection = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            let mut header = [0_u8; 4];
            stream.read_exact(&mut header).unwrap();
            let length = usize::try_from(u32::from_be_bytes(header)).unwrap();
            assert!(length <= 4096);
            let mut payload = vec![0_u8; length];
            stream.read_exact(&mut payload).unwrap();
            assert_eq!(
                stream.conn.peer_certificates().unwrap()[0].as_ref(),
                CLIENT_CERT
            );
            let request: RequestEnvelope = serde_json::from_slice(&payload).unwrap();
            let Request::Liveness { request_id } = request.request else {
                panic!("wrong request");
            };
            assert_eq!(request_id, format!("cycle-{index}"));
            let reply = ResponseEnvelope {
                protocol_version: request.protocol_version,
                response: ResponseFrame::Liveness {
                    request_id,
                    live: true,
                    lifecycle: moirai_network::ServiceLifecycle::Ready,
                },
            };
            let payload = serde_json::to_vec(&reply).unwrap();
            stream
                .write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
                .unwrap();
            stream.write_all(&payload).unwrap();
            stream.flush().unwrap();
            // Observe transport EOF from the peer, not a client-side counter.
            assert_eq!(stream.sock.read(&mut [0_u8; 1]).unwrap(), 0);
        }
    });
    let client = tls_client(address);
    for index in 0..3 {
        assert!(client.liveness(format!("cycle-{index}")).unwrap().live);
    }
    peer.join().unwrap();
}
