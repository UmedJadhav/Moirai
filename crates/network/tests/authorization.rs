//! Authorization, quota, and audit behavior at the mutual TLS boundary.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    num::NonZeroUsize,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use moirai_core_types::TensorData;
use moirai_network::{
    Administration, AdministrationError, AdministrationRequest, AdministrationResponse,
    AdmissionRejection, BackupName, CertificateFingerprintAuthenticator, Client, ClientTlsConfig,
    NetworkError, OpenMetricsServerConfig, PeerAuthenticator, PolicyUpdateEntry, ProtocolVersion,
    ReloadableServerTlsConfig, Request, RequestEnvelope, ResponseEnvelope, ResponseFrame,
    SecureRequestControls, ServerConfig, ServerTlsConfig, ServiceLifecycle, ServiceState,
    StatusCode,
    security::{AuthorizationGate, AuthorizationPolicy, PolicyEntry, PrincipalLimits, Role},
    start_controlled_tls_server, start_controlled_tls_server_with_administration,
    start_openmetrics_server,
};
use moirai_observability::{Observer, OpenMetricsConfig, OpenMetricsSink};
use moirai_query_router::{QueryResult, QueryRouter};
use moirai_security_audit::{
    Action, Actor, ArtifactId, AuditEvent, AuditSink, AuditSinkError, CertificateFingerprint,
    EventTimestamp, InMemoryAuditSink, Outcome, ReconciliationBoundary, ReconciliationRecord,
    TargetKind,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError, StoreMutation};
use rustls::{ClientConnection, RootCertStore, StreamOwned};
use sha2::Digest;

const CA: &[u8] = include_bytes!("fixtures/tls/ca.cert.der");
const ALT_CA: &[u8] = include_bytes!("fixtures/tls/alternate-ca.cert.der");
const SERVER_CERT: &[u8] = include_bytes!("fixtures/tls/server.cert.der");
const SERVER_KEY: &[u8] = include_bytes!("fixtures/tls/server.key.der");
const CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/client.cert.der");
const CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/client.key.der");
const CLIENT2_CERT: &[u8] = include_bytes!("fixtures/tls/client2.cert.der");
const CLIENT2_KEY: &[u8] = include_bytes!("fixtures/tls/client2.key.der");
const ALT_CLIENT_CERT: &[u8] = include_bytes!("fixtures/tls/alternate-client.cert.der");
const ALT_CLIENT_KEY: &[u8] = include_bytes!("fixtures/tls/alternate-client.key.der");

fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("test limit is non-zero")
}

fn limits(results: usize, bytes: usize) -> PrincipalLimits {
    custom_limits(4, 100, results, bytes)
}

fn custom_limits(concurrent: usize, rate: usize, results: usize, bytes: usize) -> PrincipalLimits {
    PrincipalLimits::new(
        nonzero(concurrent),
        nonzero(rate),
        Duration::from_secs(10),
        nonzero(results),
        nonzero(bytes),
    )
    .expect("valid limits")
}

fn principal(certificate: &[u8]) -> moirai_network::CertificatePrincipal {
    CertificateFingerprintAuthenticator
        .authenticate(certificate)
        .expect("certificate principal")
}

fn tls_server() -> ReloadableServerTlsConfig {
    ReloadableServerTlsConfig::new(
        ServerTlsConfig::new(
            vec![CA.to_vec(), ALT_CA.to_vec()],
            vec![SERVER_CERT.to_vec()],
            SERVER_KEY.to_vec(),
        )
        .expect("server TLS"),
    )
}

fn client_tls(certificate: &[u8], key: &[u8]) -> ClientTlsConfig {
    ClientTlsConfig::new(
        vec![CA.to_vec()],
        vec![certificate.to_vec()],
        key.to_vec(),
        "localhost",
    )
    .expect("client TLS")
}

fn client(address: std::net::SocketAddr, certificate: &[u8], key: &[u8]) -> Client {
    Client::new_tls(
        address,
        client_tls(certificate, key),
        Duration::from_secs(2),
        1024 * 1024,
        1_000,
    )
}

fn server_config() -> ServerConfig {
    ServerConfig {
        authentication_token: String::new(),
        read_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_secs(2),
        ..ServerConfig::default()
    }
}

#[derive(Debug, Default)]
struct CountingAdministration {
    calls: AtomicUsize,
}

impl Administration for CountingAdministration {
    fn execute(
        &self,
        request: AdministrationRequest,
    ) -> Result<AdministrationResponse, AdministrationError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        match request {
            AdministrationRequest::Status {} => Ok(AdministrationResponse::Status {
                lifecycle: ServiceLifecycle::Ready,
                active_requests: 0,
                storage_poisoned: false,
            }),
            AdministrationRequest::Drain {}
            | AdministrationRequest::Snapshot {}
            | AdministrationRequest::Validate {}
            | AdministrationRequest::Backup { .. }
            | AdministrationRequest::AuthorizationPolicyStatus {}
            | AdministrationRequest::ReplaceAuthorizationPolicy { .. }
            | AdministrationRequest::RevokePrincipal { .. } => Err(AdministrationError::Failed),
        }
    }
}

#[derive(Debug)]
struct CorrelatedBackupAdministration {
    artifact_id: ArtifactId,
}

impl Administration for CorrelatedBackupAdministration {
    fn execute(
        &self,
        request: AdministrationRequest,
    ) -> Result<AdministrationResponse, AdministrationError> {
        match request {
            AdministrationRequest::Backup { .. } => Ok(AdministrationResponse::Backup {
                records: 7,
                payload_files: 3,
                payload_bytes: 1_024,
                operation_id: None,
                artifact_id: Some(self.artifact_id),
            }),
            _ => Err(AdministrationError::InvalidArgument),
        }
    }
}

#[test]
fn authenticated_backup_correlation_is_versioned_and_shared_with_audit() {
    let operator_principal = principal(ALT_CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        operator_principal,
        Role::Operator,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(16).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let artifact_id = ArtifactId::from_bytes([0xab; 16]);
    let administration = Arc::new(CorrelatedBackupAdministration { artifact_id });
    let server = start_controlled_tls_server_with_administration(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        ServiceState::new(ServiceLifecycle::Ready),
        tls_server(),
        controls,
        Observer::default(),
        Some(administration),
    )
    .expect("server");
    let current = client(server.local_addr(), ALT_CLIENT_CERT, ALT_CLIENT_KEY);
    let result = current
        .administer(
            "correlated-backup",
            AdministrationRequest::Backup {
                name: BackupName::new("daily").expect("backup name"),
            },
        )
        .expect("current backup response");
    let AdministrationResponse::Backup {
        operation_id: Some(operation_id),
        artifact_id: Some(response_artifact_id),
        ..
    } = result
    else {
        panic!("current backup response must contain both correlations");
    };
    assert_eq!(response_artifact_id, artifact_id);

    let backup_events = audit
        .snapshot()
        .expect("audit snapshot")
        .into_iter()
        .filter(|event| event.action() == Action::Backup)
        .collect::<Vec<_>>();
    assert_eq!(backup_events.len(), 2);
    assert!(backup_events.iter().all(|event| {
        event.operation_id() == Some(operation_id)
            && (event.outcome() != Outcome::Succeeded
                || event.artifact_id().is_none()
                || event.artifact_id() == Some(artifact_id))
    }));
    assert_eq!(backup_events[0].artifact_id(), None);
    assert_eq!(backup_events[1].artifact_id(), Some(artifact_id));

    let legacy = current
        .with_protocol_version(ProtocolVersion::V3)
        .expect("version 3 client");
    assert!(matches!(
        legacy
            .administer(
                "legacy-backup",
                AdministrationRequest::Backup {
                    name: BackupName::new("weekly").expect("backup name"),
                },
            )
            .expect("version 3 backup response"),
        AdministrationResponse::Backup {
            operation_id: None,
            artifact_id: None,
            ..
        }
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn administration_requires_protocol_v3_and_operator_role_before_invocation() {
    let reader = principal(CLIENT_CERT);
    let operator = principal(ALT_CLIENT_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(reader, Role::Reader, limits(100, 1024 * 1024)),
        PolicyEntry::new(operator, Role::Operator, limits(100, 1024 * 1024)),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(32).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let administration = Arc::new(CountingAdministration::default());
    let server = start_controlled_tls_server_with_administration(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        ServiceState::new(ServiceLifecycle::Ready),
        tls_server(),
        controls,
        Observer::default(),
        Some(administration.clone()),
    )
    .expect("server");

    let reader = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    assert!(matches!(
        reader.administer("reader-status", AdministrationRequest::Status {}),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert_eq!(administration.calls.load(Ordering::Acquire), 0);

    let operator = client(server.local_addr(), ALT_CLIENT_CERT, ALT_CLIENT_KEY);
    let legacy = operator
        .clone()
        .with_protocol_version(ProtocolVersion::V2)
        .expect("v2 client");
    assert!(matches!(
        legacy.administer("legacy-status", AdministrationRequest::Status {}),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert_eq!(administration.calls.load(Ordering::Acquire), 0);

    assert!(matches!(
        operator
            .administer("operator-status", AdministrationRequest::Status {})
            .expect("operator status"),
        AdministrationResponse::Status {
            lifecycle: ServiceLifecycle::Ready,
            active_requests: 0,
            storage_poisoned: false,
        }
    ));
    assert_eq!(administration.calls.load(Ordering::Acquire), 1);
    let private_destination = "backup-must-not-enter-audit";
    assert!(matches!(
        operator.administer(
            "operator-backup",
            AdministrationRequest::Backup {
                name: BackupName::new(private_destination).expect("backup name"),
            },
        ),
        Err(NetworkError::Remote {
            code: StatusCode::Internal,
            ..
        })
    ));
    assert_eq!(administration.calls.load(Ordering::Acquire), 2);
    for event in audit.snapshot().expect("audit snapshot") {
        let encoded =
            String::from_utf8(event.to_json_line().expect("audit JSON")).expect("UTF-8 audit JSON");
        assert!(!encoded.contains(private_destination));
    }
    server.shutdown().expect("shutdown");
}

fn policy_entry(certificate: &[u8], role: Role) -> PolicyUpdateEntry {
    PolicyUpdateEntry::new(
        principal(certificate),
        role,
        4,
        100,
        Duration::from_secs(10),
        100,
        1024 * 1024,
    )
    .expect("valid policy update entry")
}

#[test]
#[allow(clippy::too_many_lines)]
fn authenticated_policy_control_is_versioned_bounded_and_fail_closed() {
    let reader_principal = principal(CLIENT_CERT);
    let operator_principal = principal(ALT_CLIENT_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(reader_principal, Role::Reader, limits(100, 1024 * 1024)),
        PolicyEntry::new(operator_principal, Role::Operator, limits(100, 1024 * 1024)),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(64).expect("audit sink"));
    let policy_directory = tempfile::tempdir().expect("temporary policy directory");
    let gate = AuthorizationGate::open_durable(
        policy,
        policy_directory.path().join("authorization-policy.json"),
    )
    .expect("durable authorization gate");
    let controls = SecureRequestControls::new(gate, audit.clone()).expect("controls");
    let server = start_controlled_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let reader = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    let operator = client(server.local_addr(), ALT_CLIENT_CERT, ALT_CLIENT_KEY);

    assert!(matches!(
        reader.administer(
            "reader-policy",
            AdministrationRequest::AuthorizationPolicyStatus {},
        ),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert!(matches!(
        operator
            .administer(
                "policy-status",
                AdministrationRequest::AuthorizationPolicyStatus {},
            )
            .expect("policy status"),
        AdministrationResponse::AuthorizationPolicyStatus {
            generation: 0,
            principals: 2,
        }
    ));

    let replacement = vec![
        policy_entry(ALT_CLIENT_CERT, Role::Operator),
        policy_entry(CLIENT_CERT, Role::Writer),
        policy_entry(CLIENT2_CERT, Role::Reader),
    ];
    assert!(matches!(
        operator
            .administer(
                "replace-policy",
                AdministrationRequest::ReplaceAuthorizationPolicy {
                    expected_generation: 0,
                    principals: replacement.clone(),
                },
            )
            .expect("replace policy"),
        AdministrationResponse::ReplaceAuthorizationPolicy {
            generation: 1,
            principals: 3,
        }
    ));
    reader
        .execute(
            "new-writer",
            "CREATE TABLE runtime_policy (value INTEGER NOT NULL)",
        )
        .expect("replacement role is effective");
    assert!(
        client(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY)
            .health("new-reader")
            .expect("new principal is effective")
    );

    assert!(matches!(
        operator.administer(
            "stale-policy",
            AdministrationRequest::ReplaceAuthorizationPolicy {
                expected_generation: 0,
                principals: replacement,
            },
        ),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert!(
        reader
            .health("unchanged-after-stale")
            .expect("policy unchanged")
    );

    assert!(matches!(
        operator.administer(
            "lockout-policy",
            AdministrationRequest::ReplaceAuthorizationPolicy {
                expected_generation: 1,
                principals: vec![policy_entry(CLIENT_CERT, Role::Writer)],
            },
        ),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert!(
        operator
            .health("operator-retained")
            .expect("operator retained")
    );

    let events = audit.snapshot().expect("audit snapshot");
    assert!(events.iter().any(|event| {
        event.action() == Action::AuthorizationPolicy
            && event.target().kind() == TargetKind::AuthorizationPolicy
            && event.outcome() == Outcome::Succeeded
    }));
    for event in events {
        let encoded =
            String::from_utf8(event.to_json_line().expect("audit JSON")).expect("UTF-8 audit JSON");
        assert!(!encoded.contains("max_concurrent_requests"));
        assert!(!encoded.contains("request_window_millis"));
        assert!(encoded.len() < 512);
    }
    server.shutdown().expect("shutdown");
}

#[test]
fn principal_revocation_applies_to_an_established_tls_session() {
    let revoked = principal(CLIENT_CERT);
    let operator_principal = principal(ALT_CLIENT_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(revoked, Role::Reader, limits(100, 1024 * 1024)),
        PolicyEntry::new(operator_principal, Role::Operator, limits(100, 1024 * 1024)),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(32).expect("audit sink"));
    let policy_directory = tempfile::tempdir().expect("temporary policy directory");
    let gate = AuthorizationGate::open_durable(
        policy,
        policy_directory.path().join("authorization-policy.json"),
    )
    .expect("durable authorization gate");
    let controls = SecureRequestControls::new(gate, audit.clone()).expect("controls");
    let server = start_controlled_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");

    let mut established = raw_tls_stream(server.local_addr());
    let operator = client(server.local_addr(), ALT_CLIENT_CERT, ALT_CLIENT_KEY);
    assert!(matches!(
        operator
            .administer(
                "revoke-reader",
                AdministrationRequest::RevokePrincipal {
                    expected_generation: 0,
                    principal: revoked,
                },
            )
            .expect("revoke reader"),
        AdministrationResponse::RevokePrincipal {
            generation: 1,
            principals: 1,
        }
    ));

    write_envelope(
        &mut established,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V3,
            authentication_token: String::new(),
            request: Request::Health {
                request_id: "established-revoked".to_owned(),
            },
        },
    );
    assert!(matches!(
        read_envelope(&mut established).response,
        ResponseFrame::Error {
            code: StatusCode::PermissionDenied,
            ..
        }
    ));
    assert!(matches!(
        client(server.local_addr(), CLIENT_CERT, CLIENT_KEY).health("new-session-revoked"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert!(matches!(
        operator.administer(
            "repeat-revoke",
            AdministrationRequest::RevokePrincipal {
                expected_generation: 1,
                principal: revoked,
            },
        ),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert!(
        audit
            .snapshot()
            .expect("audit snapshot")
            .iter()
            .any(|event| {
                event.action() == Action::PrincipalRevocation
                    && event.target().kind() == TargetKind::AuthorizationPolicy
                    && event.outcome() == Outcome::Succeeded
            })
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn policy_control_wire_entries_reject_noncanonical_and_out_of_envelope_values() {
    let fingerprint = principal(CLIENT_CERT).to_string();
    let valid = serde_json::json!({
        "principal": fingerprint,
        "role": "reader",
        "max_concurrent_requests": 1,
        "max_requests_per_window": 1,
        "request_window_millis": 1,
        "max_results_per_request": 1,
        "max_response_bytes_per_request": 512,
    });
    assert!(serde_json::from_value::<PolicyUpdateEntry>(valid.clone()).is_ok());

    let mut uppercase = valid.clone();
    uppercase["principal"] = serde_json::Value::String(
        uppercase["principal"]
            .as_str()
            .expect("principal string")
            .to_ascii_uppercase(),
    );
    assert!(serde_json::from_value::<PolicyUpdateEntry>(uppercase).is_err());

    for (field, value) in [
        ("max_concurrent_requests", serde_json::json!(0)),
        ("max_requests_per_window", serde_json::json!(0)),
        ("request_window_millis", serde_json::json!(0)),
        ("max_results_per_request", serde_json::json!(0)),
        ("max_response_bytes_per_request", serde_json::json!(511)),
        ("max_concurrent_requests", serde_json::json!(65)),
        ("max_results_per_request", serde_json::json!(1001)),
        (
            "max_response_bytes_per_request",
            serde_json::json!(16 * 1024 * 1024 + 1),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<PolicyUpdateEntry>(invalid).is_err(),
            "field {field} must be rejected"
        );
    }
    let mut unknown = valid;
    unknown["credential"] = serde_json::json!("must-not-be-accepted");
    assert!(serde_json::from_value::<PolicyUpdateEntry>(unknown).is_err());
}

#[test]
fn role_policy_is_enforced_through_mutual_tls_before_execution() {
    let reader = principal(CLIENT_CERT);
    let writer = principal(CLIENT2_CERT);
    let operator = principal(ALT_CLIENT_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(reader, Role::Reader, limits(100, 1024 * 1024)),
        PolicyEntry::new(writer, Role::Writer, limits(100, 1024 * 1024)),
        PolicyEntry::new(operator, Role::Operator, limits(100, 1024 * 1024)),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(64).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    router
        .execute_text("NODE CREATE 'user:alice' LABEL person SET role = 'engineer'")
        .expect("alice");
    router
        .execute_text("NODE CREATE 'user:bob' LABEL person SET role = 'manager'")
        .expect("bob");
    router
        .execute_text("EMBED STORE 'user:alice' [1, 0]")
        .expect("alice embedding");
    router
        .execute_text("EMBED STORE 'user:bob' [0, 1]")
        .expect("bob embedding");
    router
        .execute_text("EDGE CREATE 'user:bob' TO 'user:alice' LABEL knows DIRECTED")
        .expect("edge");
    let server = start_controlled_tls_server(
        router.clone(),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let reader = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    let writer = client(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY);
    let operator = client(server.local_addr(), ALT_CLIENT_CERT, ALT_CLIENT_KEY);

    assert!(reader.health("reader-probe").expect("reader probe"));
    reader
        .execute("reader-read", "SELECT * FROM records")
        .expect("reader read");
    reader
        .execute(
            "reader-explain",
            "EXPLAIN FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:alice' CONNECTED TO 'user:bob' LIMIT 5",
        )
        .expect("explain is read-only");
    assert!(matches!(
        reader.execute("reader-write", "INSERT INTO records (value) VALUES (1)"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert!(matches!(
        router
            .execute_text("SELECT * FROM records")
            .expect("inspect table"),
        QueryResult::Rows(rows) if rows.is_empty()
    ));
    writer
        .execute("writer-write", "INSERT INTO records (value) VALUES (2)")
        .expect("writer write");
    operator
        .execute("operator-write", "INSERT INTO records (value) VALUES (3)")
        .expect("operator write");

    let events = audit.snapshot().expect("audit snapshot");
    assert!(events.len() >= 7);
    for event in events {
        let encoded =
            String::from_utf8(event.to_json_line().expect("event JSON")).expect("UTF-8 JSON");
        assert!(!encoded.contains("INSERT INTO"));
        assert!(!encoded.contains("SELECT *"));
        assert!(encoded.len() < 512);
    }
    server.shutdown().expect("shutdown");
}

#[test]
fn unknown_principal_and_result_quota_fail_without_mutation_or_chunks() {
    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        limits(1, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(32).expect("audit sink"));
    let controls =
        SecureRequestControls::new(AuthorizationGate::new(policy), audit).expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    router
        .execute_text("INSERT INTO records (value) VALUES (1)")
        .expect("row one");
    router
        .execute_text("INSERT INTO records (value) VALUES (2)")
        .expect("row two");
    let server = start_controlled_tls_server(
        router.clone(),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let unknown = client(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY);
    assert!(matches!(
        unknown.execute("unknown", "INSERT INTO records (value) VALUES (3)"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    let reader = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    let rejected = reader
        .execute("too-many", "SELECT * FROM records")
        .unwrap_err();
    assert_eq!(rejected.admission_rejection(), None);
    assert!(matches!(
        rejected,
        NetworkError::Remote {
            code: StatusCode::ResourceExhausted,
            ..
        }
    ));
    assert!(matches!(
        router
            .execute_text("SELECT * FROM records")
            .expect("inspect rows"),
        QueryResult::Rows(rows) if rows.len() == 2
    ));
    server.shutdown().expect("shutdown");
}

#[derive(Debug)]
struct FailingAuditSink;

impl AuditSink for FailingAuditSink {
    fn record(&self, _event: AuditEvent) -> Result<(), AuditSinkError> {
        Err(AuditSinkError::Unavailable)
    }
}

#[test]
fn audit_failure_fails_closed_before_router_execution() {
    let writer = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        writer,
        Role::Writer,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let controls =
        SecureRequestControls::new(AuthorizationGate::new(policy), Arc::new(FailingAuditSink))
            .expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    let server = start_controlled_tls_server(
        router.clone(),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let client = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    assert!(matches!(
        client.execute("blocked", "INSERT INTO records (value) VALUES (9)"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    assert!(matches!(
        router
            .execute_text("SELECT * FROM records")
            .expect("inspect table"),
        QueryResult::Rows(rows) if rows.is_empty()
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn boundary_rejection_is_not_acknowledged_when_audit_is_unavailable() {
    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let controls =
        SecureRequestControls::new(AuthorizationGate::new(policy), Arc::new(FailingAuditSink))
            .expect("controls");
    let server = start_controlled_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let mut stream = raw_tls_stream(server.local_addr());
    write_envelope(
        &mut stream,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: "rejected-credential".to_owned(),
            request: Request::Health {
                request_id: "audit-unavailable".to_owned(),
            },
        },
    );
    let mut header = [0_u8; 4];
    assert!(stream.read_exact(&mut header).is_err());

    server.shutdown().expect("shutdown");
}

#[derive(Debug, Default)]
struct FailOnSecondAudit {
    calls: AtomicUsize,
    events: Mutex<Vec<AuditEvent>>,
    reconciliation: Mutex<Vec<ReconciliationRecord>>,
}

impl AuditSink for FailOnSecondAudit {
    fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError> {
        if self.calls.fetch_add(1, Ordering::AcqRel) == 0 {
            self.events
                .lock()
                .map_err(|_| AuditSinkError::Synchronization)?
                .push(event);
            Ok(())
        } else {
            Err(AuditSinkError::Unavailable)
        }
    }

    fn record_reconciliation(&self, record: ReconciliationRecord) -> Result<(), AuditSinkError> {
        self.reconciliation
            .lock()
            .map_err(|_| AuditSinkError::Synchronization)?
            .push(record);
        Ok(())
    }
}

#[test]
fn terminal_audit_failure_reports_uncertain_committed_mutation() {
    let writer = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        writer,
        Role::Writer,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(FailOnSecondAudit::default());
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    let server = start_controlled_tls_server(
        router.clone(),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    assert!(matches!(
        client(server.local_addr(), CLIENT_CERT, CLIENT_KEY)
            .execute("terminal-audit", "INSERT INTO records (value) VALUES (7)"),
        Err(NetworkError::Remote {
            code: StatusCode::Internal,
            message,
        }) if message.contains("execution may have completed")
    ));
    assert!(matches!(
        router
            .execute_text("SELECT * FROM records")
            .expect("inspect committed mutation"),
        QueryResult::Rows(rows) if rows.len() == 1
    ));
    let reconciliation = audit.reconciliation.lock().expect("reconciliation");
    assert_eq!(reconciliation.len(), 1);
    assert_eq!(
        reconciliation[0].boundary(),
        ReconciliationBoundary::TerminalAuditDeliveryFailed
    );
    assert_eq!(reconciliation[0].action(), Action::Write);
    assert_eq!(reconciliation[0].outcome(), Outcome::Succeeded);
    assert_eq!(
        reconciliation[0].request_id().to_string(),
        format!("{:x}", sha2::Sha256::digest(b"terminal-audit"))
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn duplicate_active_identifier_has_terminal_failure_audit() {
    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        custom_limits(2, 100, 100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(32).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let (router, armed, entered, release) = blocking_router();
    armed.store(true, Ordering::Release);
    let server = start_controlled_tls_server(
        router,
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let address = server.local_addr();
    let active = thread::spawn(move || {
        client(address, CLIENT_CERT, CLIENT_KEY).execute("duplicate", "SELECT * FROM records")
    });
    entered.wait();
    assert!(matches!(
        client(address, CLIENT_CERT, CLIENT_KEY).execute("duplicate", "SELECT * FROM records"),
        Err(NetworkError::Remote {
            code: StatusCode::InvalidArgument,
            ..
        })
    ));
    assert!(
        audit
            .snapshot()
            .expect("duplicate audit snapshot")
            .iter()
            .any(|event| { event.action() == Action::Read && event.outcome() == Outcome::Failed })
    );
    client(address, CLIENT_CERT, CLIENT_KEY)
        .cancel("duplicate")
        .expect("cancel active request");
    release.wait();
    assert!(matches!(
        active.join().expect("active thread"),
        Err(NetworkError::Cancelled)
    ));
    let events = audit.snapshot().expect("audit snapshot");
    assert!(
        events
            .iter()
            .any(|event| { event.action() == Action::Read && event.outcome() == Outcome::Failed })
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn injected_wall_clock_is_reflected_in_audit_events() {
    #[derive(Debug)]
    struct FixedClock;
    impl moirai_network::WallClock for FixedClock {
        fn now(&self) -> EventTimestamp {
            EventTimestamp::from_unix_millis(42)
        }
    }

    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(4).expect("audit sink"));
    let controls = SecureRequestControls::with_clock(
        AuthorizationGate::new(policy),
        audit.clone(),
        Arc::new(FixedClock),
    )
    .expect("controls");
    let server = start_controlled_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    assert!(
        client(server.local_addr(), CLIENT_CERT, CLIENT_KEY)
            .health("timestamp")
            .expect("health")
    );
    let events = audit.snapshot().expect("snapshot");
    assert_eq!(events[0].timestamp().as_unix_millis(), 42);
    server.shutdown().expect("shutdown");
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

fn blocking_router() -> (
    QueryRouter<BlockingStore>,
    Arc<AtomicBool>,
    Arc<Barrier>,
    Arc<Barrier>,
) {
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
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    (router, armed, entered, release)
}

#[test]
fn concurrent_query_saturation_preserves_control_traffic_over_tls() {
    let first = principal(CLIENT_CERT);
    let second = principal(CLIENT2_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(first, Role::Reader, custom_limits(1, 100, 100, 1024 * 1024)),
        PolicyEntry::new(
            second,
            Role::Reader,
            custom_limits(1, 100, 100, 1024 * 1024),
        ),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(64).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let (router, armed, entered, release) = blocking_router();
    armed.store(true, Ordering::Release);
    let server = start_controlled_tls_server(
        router,
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let address = server.local_addr();
    let active = thread::spawn(move || {
        client(address, CLIENT_CERT, CLIENT_KEY).execute("active", "SELECT * FROM records")
    });
    entered.wait();
    let rejected = client(address, CLIENT_CERT, CLIENT_KEY)
        .execute("same", "SELECT * FROM records")
        .unwrap_err();
    assert_eq!(
        rejected.admission_rejection(),
        Some(AdmissionRejection::ConcurrencyLimit)
    );
    assert!(
        client(address, CLIENT_CERT, CLIENT_KEY)
            .liveness("saturated-live")
            .expect("liveness bypasses query saturation")
            .live
    );
    assert!(
        client(address, CLIENT_CERT, CLIENT_KEY)
            .readiness("saturated-ready")
            .expect("readiness bypasses query saturation")
            .ready
    );
    client(address, CLIENT_CERT, CLIENT_KEY)
        .cancel("active")
        .expect("owner cancellation bypasses query saturation");
    client(address, CLIENT2_CERT, CLIENT2_KEY)
        .execute("independent", "SELECT * FROM records")
        .expect("second principal is independent");
    release.wait();
    assert!(matches!(
        active.join().expect("active thread"),
        Err(NetworkError::Cancelled)
    ));
    let events = audit.snapshot().expect("audit snapshot");
    assert!(events.iter().any(|event| {
        event.action() == Action::Cancel && event.outcome() == Outcome::Succeeded
    }));
    assert!(
        events
            .iter()
            .any(|event| { event.action() == Action::Read && event.outcome() == Outcome::Failed })
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn exhausted_query_rate_preserves_control_traffic_and_principal_isolation_over_tls() {
    let first = principal(CLIENT_CERT);
    let second = principal(CLIENT2_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(first, Role::Reader, custom_limits(2, 1, 100, 1024 * 1024)),
        PolicyEntry::new(second, Role::Reader, custom_limits(2, 1, 100, 1024 * 1024)),
    ])
    .expect("rate policy");
    let controls = SecureRequestControls::new(
        AuthorizationGate::new(policy),
        Arc::new(InMemoryAuditSink::new(16).expect("audit sink")),
    )
    .expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
        .expect("schema");
    let server = start_controlled_tls_server(
        router,
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let first_client = client(server.local_addr(), CLIENT_CERT, CLIENT_KEY);
    first_client
        .execute("first-rate", "SELECT * FROM records")
        .expect("first query");
    let rejected = first_client
        .execute("second-rate", "SELECT * FROM records")
        .unwrap_err();
    assert_eq!(
        rejected.admission_rejection(),
        Some(AdmissionRejection::RateLimit)
    );
    assert!(
        first_client
            .health("rate-exhausted-health")
            .expect("probe bypasses exhausted query rate")
    );
    first_client
        .cancel("not-active")
        .expect("cancel bypasses exhausted query rate");
    client(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY)
        .execute("other-rate", "SELECT * FROM records")
        .expect("other principal query budget remains independent");
    server.shutdown().expect("shutdown");
}

#[test]
fn cross_principal_cancellation_is_denied_and_owner_can_cancel() {
    let owner = principal(CLIENT_CERT);
    let other = principal(CLIENT2_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(owner, Role::Reader, custom_limits(2, 100, 100, 1024 * 1024)),
        PolicyEntry::new(other, Role::Reader, custom_limits(2, 100, 100, 1024 * 1024)),
    ])
    .expect("policy");
    let controls = SecureRequestControls::new(
        AuthorizationGate::new(policy),
        Arc::new(InMemoryAuditSink::new(32).expect("audit sink")),
    )
    .expect("controls");
    let (router, armed, entered, release) = blocking_router();
    armed.store(true, Ordering::Release);
    let server = start_controlled_tls_server(
        router,
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let address = server.local_addr();
    let active = thread::spawn(move || {
        client(address, CLIENT_CERT, CLIENT_KEY).execute("owned", "SELECT * FROM records")
    });
    entered.wait();
    assert!(matches!(
        client(address, CLIENT2_CERT, CLIENT2_KEY).cancel("owned"),
        Err(NetworkError::Remote {
            code: StatusCode::PermissionDenied,
            ..
        })
    ));
    client(address, CLIENT_CERT, CLIENT_KEY)
        .cancel("owned")
        .expect("owner cancellation");
    release.wait();
    assert!(matches!(
        active.join().expect("active thread"),
        Err(NetworkError::Cancelled)
    ));
    server.shutdown().expect("shutdown");
}

#[test]
fn response_byte_limit_rejects_before_any_result_chunk() {
    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        custom_limits(2, 100, 100, 512),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(16).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let router = QueryRouter::new(MemoryStore::new());
    router
        .execute_text("CREATE TABLE records (value STRING NOT NULL)")
        .expect("schema");
    let value = "x".repeat(700);
    router
        .execute_text(&format!("INSERT INTO records (value) VALUES ('{value}')"))
        .expect("large row");
    let server = start_controlled_tls_server(
        router,
        "127.0.0.1:0",
        server_config(),
        tls_server(),
        controls,
    )
    .expect("server");
    let mut stream = raw_tls_stream(server.local_addr());
    write_envelope(
        &mut stream,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: String::new(),
            request: Request::Execute {
                request_id: "byte-limit".to_owned(),
                query: "SELECT * FROM records".to_owned(),
            },
        },
    );
    let ResponseFrame::Error { code, message, .. } = read_envelope(&mut stream).response else {
        panic!("expected response-byte quota rejection");
    };
    assert_eq!(code, StatusCode::ResourceExhausted);
    assert_eq!(
        NetworkError::Remote { code, message }.admission_rejection(),
        None
    );
    assert!(
        audit
            .snapshot()
            .expect("audit snapshot")
            .iter()
            .any(|event| event.outcome() == Outcome::ResourceExhausted)
    );
    server.shutdown().expect("shutdown");
}

#[test]
fn known_principal_boundary_rejections_are_bounded_and_redacted() {
    let reader = principal(CLIENT_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        reader,
        Role::Reader,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(16).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let config = server_config();
    let maximum = config.max_message_bytes;
    let server = start_controlled_tls_server(
        QueryRouter::new(MemoryStore::new()),
        "127.0.0.1:0",
        config,
        tls_server(),
        controls,
    )
    .expect("server");
    let address = server.local_addr();
    let credential = "credential-must-not-enter-audit";
    let authentication_request_id = "authentication-request-must-be-digested";
    let protocol_request_id = "protocol-request-must-be-digested";

    assert_envelope_rejected(
        address,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: credential.to_owned(),
            request: Request::Health {
                request_id: authentication_request_id.to_owned(),
            },
        },
        StatusCode::Unauthenticated,
    );
    assert_envelope_rejected(
        address,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V1,
            authentication_token: String::new(),
            request: Request::Liveness {
                request_id: protocol_request_id.to_owned(),
            },
        },
        StatusCode::InvalidArgument,
    );
    assert_payload_rejected(
        address,
        br#"{"protocol_version":65535,"future_payload":{"shape":"unknown"}}"#,
        StatusCode::UnsupportedProtocolVersion,
    );
    assert_payload_rejected(
        address,
        br#"{"protocol_version":2,"authentication_token":"","request":{"kind":"health"}}"#,
        StatusCode::InvalidArgument,
    );
    assert_envelope_rejected(
        address,
        &RequestEnvelope {
            protocol_version: ProtocolVersion::V2,
            authentication_token: String::new(),
            request: Request::Health {
                request_id: String::new(),
            },
        },
        StatusCode::InvalidArgument,
    );
    assert_oversized_rejected(address, maximum);

    let events = audit.snapshot().expect("audit snapshot");
    let expected_actor =
        Actor::Certificate(CertificateFingerprint::from_sha256(*reader.fingerprint()));
    assert_boundary_events(
        &events,
        expected_actor,
        &[credential, authentication_request_id, protocol_request_id],
    );

    server.shutdown().expect("shutdown");
}

fn raw_tls_stream(address: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    raw_tls_stream_with(address, CLIENT_CERT, CLIENT_KEY)
}

fn raw_tls_stream_with(
    address: SocketAddr,
    certificate: &[u8],
    private_key: &[u8],
) -> StreamOwned<ClientConnection, TcpStream> {
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .expect("root");
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(private_key.to_vec()).expect("private key");
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(
                certificate.to_vec(),
            )],
            key,
        )
        .expect("client configuration");
    let connection = ClientConnection::new(
        Arc::new(config),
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

#[track_caller]
fn scrape(address: SocketAddr, certificate: &[u8], key: &[u8], request: &[u8]) -> Vec<u8> {
    let mut stream = raw_tls_stream_with(address, certificate, key);
    stream.write_all(request).expect("write scrape request");
    stream.flush().expect("flush scrape request");
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        assert!(
            response.len() < 2_048,
            "HTTP response headers exceeded test bound"
        );
        let mut byte = [0_u8; 1];
        stream
            .read_exact(&mut byte)
            .expect("read complete scrape response headers");
        response.push(byte[0]);
    }
    let header_bytes = response.len();
    let headers = std::str::from_utf8(&response).expect("ASCII HTTP response headers");
    let content_length = headers
        .split("\r\n")
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("bounded response declares Content-Length")
        .parse::<usize>()
        .expect("numeric Content-Length");
    assert!(
        content_length <= 32 * 1_024,
        "HTTP response body exceeded test bound"
    );
    response.resize(header_bytes + content_length, 0);
    stream
        .read_exact(&mut response[header_bytes..])
        .expect("read complete scrape response body");
    let mut trailing = [0_u8; 1];
    match stream.read(&mut trailing) {
        Ok(0) => {}
        Ok(_) => panic!("bounded response contained bytes beyond Content-Length"),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Err(error) => panic!("wait for scrape connection close: {error}"),
    }
    response
}

#[test]
fn authenticated_metrics_endpoint_is_strict_privileged_and_lifecycle_aware() {
    let reader = principal(CLIENT_CERT);
    let operator = principal(CLIENT2_CERT);
    let policy = AuthorizationPolicy::new([
        PolicyEntry::new(reader, Role::Reader, limits(100, 1024 * 1024)),
        PolicyEntry::new(operator, Role::Operator, limits(100, 1024 * 1024)),
    ])
    .expect("policy");
    let audit = Arc::new(InMemoryAuditSink::new(64).expect("audit sink"));
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let state = ServiceState::new(ServiceLifecycle::Ready);
    let sink = Arc::new(OpenMetricsSink::new(OpenMetricsConfig::new(
        nonzero(256),
        nonzero(32 * 1024),
    )));
    let mut server = start_openmetrics_server(
        "127.0.0.1:0",
        OpenMetricsServerConfig {
            max_request_bytes: 2_048,
            max_response_bytes: 32 * 1024,
            max_connections: 2,
            read_timeout: Duration::from_millis(500),
            write_timeout: Duration::from_millis(500),
        },
        state.clone(),
        tls_server(),
        controls,
        sink,
    )
    .expect("metrics listener");
    let request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAccept: application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.9,text/plain;version=0.0.4;q=0.3\r\nAccept-Encoding: gzip\r\nX-Prometheus-Scrape-Timeout-Seconds: 10.000\r\nUser-Agent: Prometheus/3.5.0\r\nConnection: close\r\n\r\n";

    let authorized = scrape(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY, request);
    let authorized = String::from_utf8(authorized).expect("HTTP response");
    assert!(authorized.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(authorized.contains("moirai_openmetrics_healthy 1\n"));
    assert!(authorized.ends_with("# EOF\n"));

    let reader_response = scrape(server.local_addr(), CLIENT_CERT, CLIENT_KEY, request);
    assert!(reader_response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    let wrong_path = scrape(
        server.local_addr(),
        CLIENT2_CERT,
        CLIENT2_KEY,
        b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(wrong_path.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    let malformed = scrape(
        server.local_addr(),
        CLIENT2_CERT,
        CLIENT2_KEY,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: forbidden\r\n\r\n",
    );
    assert!(malformed.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    let oversized = scrape(
        server.local_addr(),
        CLIENT2_CERT,
        CLIENT2_KEY,
        &vec![b'X'; 2_048],
    );
    assert!(oversized.starts_with(b"HTTP/1.1 413 Payload Too Large\r\n"));

    let mut plaintext = TcpStream::connect(server.local_addr()).expect("plaintext connection");
    plaintext
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("plaintext timeout");
    plaintext.write_all(request).expect("plaintext request");
    let mut plaintext_response = Vec::new();
    let _ = plaintext.read_to_end(&mut plaintext_response);
    assert!(!plaintext_response.starts_with(b"HTTP/1.1 200"));

    state.begin_drain().expect("begin drain");
    let draining = scrape(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY, request);
    assert!(draining.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));
    let events = audit.snapshot().expect("audit snapshot");
    let outcomes = events
        .iter()
        .map(|event| (event.action(), event.outcome()))
        .collect::<Vec<_>>();
    assert!(outcomes.contains(&(Action::Monitor, Outcome::Succeeded)));
    assert!(outcomes.contains(&(Action::Monitor, Outcome::Denied)));
    assert!(outcomes.contains(&(Action::ProtocolValidation, Outcome::Denied)));
    assert!(
        events
            .iter()
            .filter(|event| event.action() == Action::Monitor)
            .all(|event| event.request_id().is_some())
    );
    let allowed = events
        .iter()
        .find(|event| event.action() == Action::Monitor && event.outcome() == Outcome::Allowed)
        .and_then(AuditEvent::request_id)
        .expect("allowed scrape correlation");
    let succeeded = events
        .iter()
        .find(|event| event.action() == Action::Monitor && event.outcome() == Outcome::Succeeded)
        .and_then(AuditEvent::request_id)
        .expect("successful scrape correlation");
    assert_eq!(allowed, succeeded);

    let deadline = Instant::now() + Duration::from_secs(2);
    let report = server.shutdown_until(deadline).expect("metrics shutdown");
    assert_eq!(report.active_connections, 0);
    assert!(TcpStream::connect_timeout(&server.local_addr(), Duration::from_millis(50)).is_err());
}

#[test]
fn metrics_terminal_audit_failure_records_opaque_reconciliation() {
    let operator = principal(CLIENT2_CERT);
    let policy = AuthorizationPolicy::new([PolicyEntry::new(
        operator,
        Role::Operator,
        limits(100, 1024 * 1024),
    )])
    .expect("policy");
    let audit = Arc::new(FailOnSecondAudit::default());
    let controls = SecureRequestControls::new(AuthorizationGate::new(policy), audit.clone())
        .expect("controls");
    let sink = Arc::new(OpenMetricsSink::new(OpenMetricsConfig::new(
        nonzero(256),
        nonzero(32 * 1024),
    )));
    let mut server = start_openmetrics_server(
        "127.0.0.1:0",
        OpenMetricsServerConfig {
            max_request_bytes: 2_048,
            max_response_bytes: 32 * 1024,
            max_connections: 1,
            read_timeout: Duration::from_millis(500),
            write_timeout: Duration::from_millis(500),
        },
        ServiceState::new(ServiceLifecycle::Ready),
        tls_server(),
        controls,
        sink,
    )
    .expect("metrics listener");
    let request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAccept: application/openmetrics-text\r\nConnection: close\r\n\r\n";

    let response = scrape(server.local_addr(), CLIENT2_CERT, CLIENT2_KEY, request);
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"# EOF\n"));

    let reconciliation = audit.reconciliation.lock().expect("reconciliation");
    assert_eq!(reconciliation.len(), 1);
    let record = &reconciliation[0];
    assert_eq!(
        record.boundary(),
        ReconciliationBoundary::TerminalAuditDeliveryFailed
    );
    assert_eq!(record.action(), Action::Monitor);
    assert_eq!(record.outcome(), Outcome::Succeeded);
    assert_ne!(
        record.request_id().to_string(),
        format!("{:x}", sha2::Sha256::digest(request))
    );
    let events = audit.events.lock().expect("recorded events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action(), Action::Monitor);
    assert_eq!(events[0].outcome(), Outcome::Allowed);
    assert_eq!(
        events[0].request_id().expect("allowed correlation"),
        record.request_id()
    );
    drop(events);
    drop(reconciliation);

    server
        .shutdown_until(Instant::now() + Duration::from_secs(2))
        .expect("metrics shutdown");
}

fn write_envelope(stream: &mut impl Write, envelope: &RequestEnvelope) {
    let payload = serde_json::to_vec(envelope).expect("encode request");
    write_payload(stream, &payload);
}

fn write_payload(stream: &mut impl Write, payload: &[u8]) {
    stream
        .write_all(
            &u32::try_from(payload.len())
                .expect("frame length")
                .to_be_bytes(),
        )
        .expect("write header");
    stream.write_all(payload).expect("write payload");
    stream.flush().expect("flush payload");
}

fn assert_envelope_rejected(address: SocketAddr, envelope: &RequestEnvelope, expected: StatusCode) {
    let mut stream = raw_tls_stream(address);
    write_envelope(&mut stream, envelope);
    assert_rejection_code(&mut stream, expected);
}

fn assert_payload_rejected(address: SocketAddr, payload: &[u8], expected: StatusCode) {
    let mut stream = raw_tls_stream(address);
    write_payload(&mut stream, payload);
    assert_rejection_code(&mut stream, expected);
}

fn assert_oversized_rejected(address: SocketAddr, maximum: usize) {
    let mut stream = raw_tls_stream(address);
    stream
        .write_all(
            &u32::try_from(maximum + 1)
                .expect("test frame length")
                .to_be_bytes(),
        )
        .expect("write oversized frame header");
    stream.flush().expect("flush oversized frame header");
    assert_rejection_code(&mut stream, StatusCode::ResourceExhausted);
}

fn assert_rejection_code(stream: &mut impl Read, expected: StatusCode) {
    assert!(matches!(
        read_envelope(stream).response,
        ResponseFrame::Error { code, .. } if code == expected
    ));
}

fn assert_boundary_events(events: &[AuditEvent], expected_actor: Actor, forbidden: &[&str]) {
    assert_eq!(events.len(), 6);
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action() == Action::Authentication)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action() == Action::ProtocolValidation)
            .count(),
        5
    );
    for event in events {
        assert_eq!(event.actor(), expected_actor);
        assert_eq!(event.target().kind(), TargetKind::Service);
        assert_eq!(event.target().id().as_str(), "query-service");
        assert_eq!(event.outcome(), Outcome::Denied);
        let encoded =
            String::from_utf8(event.to_json_line().expect("audit JSON")).expect("UTF-8 audit JSON");
        assert!(forbidden.iter().all(|value| !encoded.contains(value)));
    }
    assert!(events[0].request_id().is_some());
    assert!(events[1].request_id().is_some());
    assert!(events[2..].iter().all(|event| event.request_id().is_none()));
}

fn read_envelope(stream: &mut impl Read) -> ResponseEnvelope {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).expect("read header");
    let length = usize::try_from(u32::from_be_bytes(header)).expect("frame length");
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).expect("read payload");
    serde_json::from_slice(&payload).expect("decode response")
}
