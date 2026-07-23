//! Client deadlines include slow framed responses on plaintext and mutual TLS.

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use moirai_network::{Client, ClientTlsConfig, NetworkError};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

const CA: &[u8] = include_bytes!("fixtures/tls/ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("fixtures/tls/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("fixtures/tls/server.key.der");
const CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/client.cert.der");
const CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/client.key.der");

trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

fn tls_server() -> Arc<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CA.to_vec().into()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    Arc::new(
        ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![SERVER_CERT.to_vec().into()],
                rustls::pki_types::PrivateKeyDer::try_from(SERVER_KEY.to_vec()).unwrap(),
            )
            .unwrap(),
    )
}

#[derive(Clone, Copy)]
enum Delay {
    Header,
    Body,
    HandshakeAndResponse,
}

fn slow_response(tls: bool, delay: Delay) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_tls = tls.then(tls_server);
    let peer = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        if matches!(delay, Delay::HandshakeAndResponse) {
            thread::sleep(Duration::from_millis(500));
        }
        let mut stream: Box<dyn Duplex> = if let Some(config) = server_tls {
            Box::new(StreamOwned::new(
                ServerConnection::new(config).unwrap(),
                stream,
            ))
        } else {
            Box::new(stream)
        };
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let length = usize::try_from(u32::from_be_bytes(header)).unwrap();
        assert!(length < 8192);
        stream.read_exact(&mut vec![0; length]).unwrap();
        let payload = br#"{"protocol_version":4,"response":{"kind":"health","request_id":"deadline","healthy":true}}"#;
        let header = u32::try_from(payload.len()).unwrap().to_be_bytes();
        if matches!(delay, Delay::HandshakeAndResponse) {
            thread::sleep(Duration::from_millis(500));
            let _ = stream
                .write_all(&header)
                .and_then(|()| stream.write_all(payload))
                .and_then(|()| stream.flush());
            return;
        }
        let slow_header = matches!(delay, Delay::Header);
        if !slow_header && stream.write_all(&header).is_err() {
            return;
        }
        let (bytes, delay): (&[u8], _) = if slow_header {
            (&header, Duration::from_millis(120))
        } else {
            (payload, Duration::from_millis(20))
        };
        for byte in bytes {
            if stream
                .write_all(&[*byte])
                .and_then(|()| stream.flush())
                .is_err()
            {
                return;
            }
            thread::sleep(delay);
        }
        if slow_header {
            let _ = stream.write_all(payload).and_then(|()| stream.flush());
        }
    });
    let timeout = if matches!(delay, Delay::HandshakeAndResponse) {
        Duration::from_millis(800)
    } else {
        Duration::from_millis(300)
    };
    let client = if tls {
        Client::new_tls(
            address,
            ClientTlsConfig::new(
                vec![CA.to_vec()],
                vec![CLIENT_CERT.to_vec()],
                CLIENT_KEY.to_vec(),
                "localhost",
            )
            .unwrap(),
            timeout,
            8192,
            10,
        )
    } else {
        Client::new(address, String::new(), timeout, 8192, 10)
    };
    let started = Instant::now();
    let result = client.health("deadline");
    let elapsed = started.elapsed();
    peer.join().unwrap();
    assert!(
        matches!(result, Err(NetworkError::Io(ref error))
        if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)),
        "expected transport deadline, got {result:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "request returned after {elapsed:?}"
    );
}

#[test]
fn plaintext_header_drip_cannot_extend_request_deadline() {
    slow_response(false, Delay::Header);
}

#[test]
fn plaintext_body_drip_cannot_extend_request_deadline() {
    slow_response(false, Delay::Body);
}

#[test]
fn mutually_authenticated_header_drip_cannot_extend_request_deadline() {
    slow_response(true, Delay::Header);
}

#[test]
fn mutually_authenticated_body_drip_cannot_extend_request_deadline() {
    slow_response(true, Delay::Body);
}

#[test]
fn tls_handshake_and_response_share_one_budget() {
    slow_response(true, Delay::HandshakeAndResponse);
}

#[test]
fn invalid_client_timeout_is_rejected_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    for timeout in [Duration::ZERO, Duration::MAX] {
        let client = Client::new(
            listener.local_addr().unwrap(),
            String::new(),
            timeout,
            8192,
            10,
        );
        assert!(client.health("invalid-timeout").is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
