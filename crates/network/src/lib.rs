//! Bounded authenticated networking for the query router.
//!
//! Every request and response carries a numeric [`ProtocolVersion`]. Servers
//! accept only [`SUPPORTED_PROTOCOL_VERSIONS`] and reject any other valid JSON
//! envelope before authentication or query routing. Responses to supported
//! requests use the request version. Errors produced before a version can be
//! accepted use [`CURRENT_PROTOCOL_VERSION`].

mod openmetrics;
pub mod security;

pub use openmetrics::{
    OpenMetricsServerConfig, OpenMetricsServerHandle, OpenMetricsShutdownReport,
    start_openmetrics_server,
};

use std::{
    collections::{BTreeMap, btree_map::Entry},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, MutexGuard, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use moirai_core_types::ScalarValue;
use moirai_observability::{
    Correlation, CorrelationScope, EventName, Labels, Layer, Measurement, MetricName, Observation,
    Observer, Operation as ObservationOperation, Outcome as ObservationOutcome, SpanGuard,
    SpanName, SpanOutcome, SpanSpec, Subject, current_correlation, duration_micros,
};
use moirai_query_language::{Statement, StatementKind, parse};
use moirai_query_router::{QueryResult, QueryRouter, RouterError};
use moirai_security_audit::{
    Action as AuditAction, Actor as AuditActor, ArtifactId, AuditEvent, AuditSink,
    CertificateFingerprint, EventTimestamp, OperationId, Outcome as AuditOutcome,
    ReconciliationBoundary, ReconciliationRecord, RequestId as AuditRequestId, Target, TargetId,
    TargetKind,
};
use moirai_tensor_store::KeyValueStore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use thiserror::Error;

const FRAME_HEADER_BYTES: usize = 4;
const MIN_MESSAGE_BYTES: usize = 512;
const BACKUP_OPERATION_ID_DOMAIN: &[u8] = b"moirai-backup-operation-v1\0";
/// Maximum encoded bytes in a complete query response, including frame headers.
pub const MAX_RESPONSE_STREAM_BYTES: usize = 16 * 1024 * 1024;
type CancellationRegistry = Mutex<BTreeMap<String, CancellationEntry>>;
const LISTENER_RUNNING: u8 = 0;
const LISTENER_STOPPED: u8 = 1;
const LISTENER_FAILED: u8 = 2;

/// Observable lifecycle of the service boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycle {
    /// Configuration or dependencies are still being prepared.
    Starting,
    /// Durable state is being recovered and validated.
    Recovering,
    /// New execution requests may be admitted.
    Ready,
    /// New execution is rejected while admitted work finishes.
    Draining,
    /// A fatal storage or execution condition prevents safe service.
    Poisoned,
    /// The listener and workers are being stopped.
    Stopping,
}

/// Observable state of the TCP accept loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerStatus {
    /// The listener is accepting or polling for connections.
    Running,
    /// A requested shutdown stopped the listener cleanly.
    Stopped,
    /// The listener exited after an unexpected accept failure.
    Failed,
}

impl ListenerStatus {
    fn from_raw(value: u8) -> Self {
        match value {
            LISTENER_RUNNING => Self::Running,
            LISTENER_STOPPED => Self::Stopped,
            _ => Self::Failed,
        }
    }
}

/// Shared lifecycle state used by the runtime and network boundary.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<ServiceStateInner>,
}

#[derive(Debug)]
struct ServiceStateInner {
    lifecycle: Mutex<ServiceLifecycle>,
    active_requests: AtomicUsize,
}

impl ServiceState {
    /// Creates shared state with an explicit initial lifecycle.
    #[must_use]
    pub fn new(initial: ServiceLifecycle) -> Self {
        Self {
            inner: Arc::new(ServiceStateInner {
                lifecycle: Mutex::new(initial),
                active_requests: AtomicUsize::new(0),
            }),
        }
    }

    /// Returns the current lifecycle.
    ///
    /// # Errors
    ///
    /// Returns an error when lifecycle synchronization was poisoned.
    pub fn lifecycle(&self) -> Result<ServiceLifecycle, NetworkError> {
        self.inner
            .lifecycle
            .lock()
            .map(|state| *state)
            .map_err(|_| NetworkError::LockPoisoned)
    }

    /// Reports whether the process can answer authenticated probes.
    ///
    /// # Errors
    ///
    /// Returns an error when lifecycle synchronization was poisoned.
    pub fn is_live(&self) -> Result<bool, NetworkError> {
        Ok(self.lifecycle()? != ServiceLifecycle::Stopping)
    }

    /// Reports whether new execution requests can be admitted.
    ///
    /// # Errors
    ///
    /// Returns an error when lifecycle synchronization was poisoned.
    pub fn is_ready(&self) -> Result<bool, NetworkError> {
        Ok(self.lifecycle()? == ServiceLifecycle::Ready)
    }

    /// Returns the number of admitted execution requests still in progress.
    #[must_use]
    pub fn active_requests(&self) -> usize {
        self.inner.active_requests.load(Ordering::Acquire)
    }

    /// Moves a starting service into recovery.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or poisoned transition.
    pub fn begin_recovery(&self) -> Result<(), NetworkError> {
        self.transition(ServiceLifecycle::Recovering)
    }

    /// Marks recovery and validation complete and enables execution.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or poisoned transition.
    pub fn mark_ready(&self) -> Result<(), NetworkError> {
        self.transition(ServiceLifecycle::Ready)
    }

    /// Rejects future execution admissions while existing requests finish.
    ///
    /// The transition and request admission share one lock. Once this method
    /// returns, an execution request that was not already counted cannot start.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or poisoned transition.
    pub fn begin_drain(&self) -> Result<(), NetworkError> {
        self.transition(ServiceLifecycle::Draining)
    }

    /// Marks the service unable to execute safely.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or poisoned transition.
    pub fn mark_poisoned(&self) -> Result<(), NetworkError> {
        self.transition(ServiceLifecycle::Poisoned)
    }

    /// Marks the service as stopping.
    ///
    /// # Errors
    ///
    /// Returns an error when lifecycle synchronization was poisoned.
    pub fn begin_stopping(&self) -> Result<(), NetworkError> {
        self.transition(ServiceLifecycle::Stopping)
    }

    fn transition(&self, next: ServiceLifecycle) -> Result<(), NetworkError> {
        let mut current = self
            .inner
            .lifecycle
            .lock()
            .map_err(|_| NetworkError::LockPoisoned)?;
        if *current == next {
            return Ok(());
        }
        let valid = matches!(
            (*current, next),
            (
                ServiceLifecycle::Starting,
                ServiceLifecycle::Recovering
                    | ServiceLifecycle::Ready
                    | ServiceLifecycle::Poisoned
                    | ServiceLifecycle::Stopping
            ) | (
                ServiceLifecycle::Recovering,
                ServiceLifecycle::Ready | ServiceLifecycle::Poisoned | ServiceLifecycle::Stopping
            ) | (
                ServiceLifecycle::Ready,
                ServiceLifecycle::Draining
                    | ServiceLifecycle::Poisoned
                    | ServiceLifecycle::Stopping
            ) | (
                ServiceLifecycle::Draining,
                ServiceLifecycle::Poisoned | ServiceLifecycle::Stopping
            ) | (ServiceLifecycle::Poisoned, ServiceLifecycle::Stopping)
        );
        if !valid {
            return Err(NetworkError::InvalidServiceTransition {
                from: *current,
                to: next,
            });
        }
        *current = next;
        Ok(())
    }

    fn admit_request(&self, observer: &Observer) -> Result<RequestGuard, NetworkError> {
        let lifecycle = self.lock_for_admission()?;
        Ok(self.complete_admission(lifecycle, observer, || {}))
    }

    #[cfg(test)]
    fn admit_request_with_count_hook(
        &self,
        observer: &Observer,
        before_count_increment: impl FnOnce(),
    ) -> Result<RequestGuard, NetworkError> {
        let lifecycle = self.lock_for_admission()?;
        Ok(self.complete_admission(lifecycle, observer, before_count_increment))
    }

    fn lock_for_admission(&self) -> Result<MutexGuard<'_, ServiceLifecycle>, NetworkError> {
        let lifecycle = self
            .inner
            .lifecycle
            .lock()
            .map_err(|_| NetworkError::LockPoisoned)?;
        if *lifecycle != ServiceLifecycle::Ready {
            return Err(NetworkError::ServiceUnavailable);
        }
        Ok(lifecycle)
    }

    fn complete_admission(
        &self,
        lifecycle: MutexGuard<'_, ServiceLifecycle>,
        observer: &Observer,
        before_count_increment: impl FnOnce(),
    ) -> RequestGuard {
        let active = self.increment_active_requests(&lifecycle, before_count_increment);
        drop(lifecycle);
        record_activity(
            observer,
            Subject::NetworkRequest,
            MetricName::ActiveWork,
            active,
        );
        RequestGuard {
            state: self.clone(),
            observer: observer.clone(),
        }
    }

    fn increment_active_requests(
        &self,
        _lifecycle: &MutexGuard<'_, ServiceLifecycle>,
        before_increment: impl FnOnce(),
    ) -> usize {
        before_increment();
        self.inner
            .active_requests
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }
}

impl Default for ServiceState {
    fn default() -> Self {
        Self::new(ServiceLifecycle::Starting)
    }
}

struct RequestGuard {
    state: ServiceState,
    observer: Observer,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let active = self
            .state
            .inner
            .active_requests
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1);
        record_activity(
            &self.observer,
            Subject::NetworkRequest,
            MetricName::ActiveWork,
            active,
        );
    }
}

/// A wire-format compatibility identifier.
///
/// Versions are serialized as unsigned integers. A peer must only process a
/// message when [`ProtocolVersion::is_supported`] returns `true`; unknown
/// values are never interpreted as a compatible format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProtocolVersion(u16);

impl ProtocolVersion {
    /// The first published protocol contract.
    pub const V1: Self = Self(1);
    /// Adds explicit lifecycle-aware liveness and readiness probes.
    pub const V2: Self = Self(2);
    /// Adds the mutually authenticated administrative request contract.
    pub const V3: Self = Self(3);
    /// Adds explicit backup operation and artifact correlations.
    pub const V4: Self = Self(4);

    /// Creates a version identifier from its wire value.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Returns the unsigned value carried on the wire.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Reports whether this crate can decode and encode the version.
    #[must_use]
    pub fn is_supported(self) -> bool {
        SUPPORTED_PROTOCOL_VERSIONS.contains(&self)
    }
}

/// Version emitted by new clients and by errors that cannot safely echo a
/// request version.
pub const CURRENT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V4;

/// Complete, ordered compatibility allow-list for this build.
///
/// Removing an entry is a compatibility break. Adding an entry requires
/// deterministic fixtures and explicit encoding and decoding behavior.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V1,
    ProtocolVersion::V2,
    ProtocolVersion::V3,
    ProtocolVersion::V4,
];

/// Server resource, authentication, and timeout limits.
#[derive(Clone)]
pub struct ServerConfig {
    /// Shared transport token required on every request.
    pub authentication_token: String,
    /// Maximum serialized request or response frame.
    pub max_message_bytes: usize,
    /// Maximum items emitted by one query.
    pub max_results: usize,
    /// Items carried by one streaming frame.
    pub stream_chunk_size: usize,
    /// Maximum concurrent accepted connections.
    pub max_connections: usize,
    /// Socket read timeout.
    pub read_timeout: Duration,
    /// Socket write timeout, which bounds slow-client backpressure.
    pub write_timeout: Duration,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerConfig")
            .field("authentication_token", &"[redacted]")
            .field("max_message_bytes", &self.max_message_bytes)
            .field("max_results", &self.max_results)
            .field("stream_chunk_size", &self.stream_chunk_size)
            .field("max_connections", &self.max_connections)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            authentication_token: "local-development".to_owned(),
            max_message_bytes: 1024 * 1024,
            max_results: 1_000,
            stream_chunk_size: 64,
            max_connections: 64,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
        }
    }
}

/// Stable identity derived from a validated client certificate.
///
/// The value is the SHA-256 digest of the peer's leaf certificate in DER form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertificatePrincipal([u8; 32]);

impl CertificatePrincipal {
    /// Constructs a principal from an already-computed certificate fingerprint.
    #[must_use]
    pub const fn from_fingerprint(fingerprint: [u8; 32]) -> Self {
        Self(fingerprint)
    }

    /// Returns the raw certificate fingerprint.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses one canonical lowercase SHA-256 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an error unless `value` contains exactly 64 lowercase
    /// hexadecimal characters.
    pub fn from_lower_hex(value: &str) -> Result<Self, PrincipalParseError> {
        if value.len() != 64
            || value
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            return Err(PrincipalParseError);
        }
        let mut digest = [0_u8; 32];
        for (target, pair) in digest.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
            let high = decode_lower_hex(pair[0]).ok_or(PrincipalParseError)?;
            let low = decode_lower_hex(pair[1]).ok_or(PrincipalParseError)?;
            *target = (high << 4) | low;
        }
        Ok(Self(digest))
    }
}

const fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// A certificate principal was not encoded as a canonical SHA-256 fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("certificate principal must be a canonical SHA-256 fingerprint")]
pub struct PrincipalParseError;

impl Serialize for CertificatePrincipal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CertificatePrincipal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_lower_hex(&value).map_err(serde::de::Error::custom)
    }
}

/// Supplies wall-clock timestamps for security audit events.
pub trait WallClock: Send + Sync + 'static {
    /// Returns the current Unix timestamp.
    fn now(&self) -> EventTimestamp;
}

#[derive(Debug, Clone, Copy, Default)]
struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn now(&self) -> EventTimestamp {
        let milliseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        EventTimestamp::from_unix_millis(milliseconds)
    }
}

/// Authorization, quota, and audit controls for a mutually authenticated listener.
#[derive(Clone)]
pub struct SecureRequestControls {
    authorization: security::AuthorizationGate,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn WallClock>,
    service_target: Target,
    policy_target: Target,
}

impl SecureRequestControls {
    /// Creates controls using the process wall clock.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixed audit target cannot be constructed.
    pub fn new(
        authorization: security::AuthorizationGate,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, NetworkError> {
        Self::with_clock(authorization, audit, Arc::new(SystemWallClock))
    }

    /// Creates controls with an injectable wall clock.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixed audit target cannot be constructed.
    pub fn with_clock(
        authorization: security::AuthorizationGate,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn WallClock>,
    ) -> Result<Self, NetworkError> {
        let service_id =
            TargetId::new("query-service").map_err(|_| NetworkError::InvalidConfiguration)?;
        let policy_id = TargetId::new("runtime-authorization-policy")
            .map_err(|_| NetworkError::InvalidConfiguration)?;
        Ok(Self {
            authorization,
            audit,
            clock,
            service_target: Target::new(TargetKind::Service, service_id),
            policy_target: Target::new(TargetKind::AuthorizationPolicy, policy_id),
        })
    }

    fn audit_target(&self, action: AuditAction) -> Target {
        match action {
            AuditAction::AuthorizationPolicy | AuditAction::PrincipalRevocation => {
                self.policy_target.clone()
            }
            AuditAction::Authentication
            | AuditAction::ProtocolValidation
            | AuditAction::Probe
            | AuditAction::Monitor
            | AuditAction::Read
            | AuditAction::Write
            | AuditAction::Cancel
            | AuditAction::Drain
            | AuditAction::Shutdown
            | AuditAction::Backup
            | AuditAction::Restore
            | AuditAction::IdentityReload => self.service_target.clone(),
        }
    }
}

impl std::fmt::Debug for SecureRequestControls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecureRequestControls")
            .field("authorization", &self.authorization)
            .field("service_target", &self.service_target)
            .field("policy_target", &self.policy_target)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CertificatePrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificatePrincipal([redacted])")
    }
}

impl std::fmt::Display for CertificatePrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Derives an application principal from an already validated peer certificate.
///
/// Implementations may apply additional authorization policy. Rustls validates
/// the certificate chain and validity period before this method is called.
pub trait PeerAuthenticator: Send + Sync + 'static {
    /// Authenticates one DER-encoded leaf certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when the certificate does not map to an allowed
    /// principal.
    fn authenticate(
        &self,
        leaf_certificate_der: &[u8],
    ) -> Result<CertificatePrincipal, NetworkError>;
}

/// Derives principals from SHA-256 leaf-certificate fingerprints.
#[derive(Debug, Clone, Copy, Default)]
pub struct CertificateFingerprintAuthenticator;

impl PeerAuthenticator for CertificateFingerprintAuthenticator {
    fn authenticate(
        &self,
        leaf_certificate_der: &[u8],
    ) -> Result<CertificatePrincipal, NetworkError> {
        if leaf_certificate_der.is_empty() {
            return Err(NetworkError::PeerAuthenticationFailed);
        }
        Ok(CertificatePrincipal(
            Sha256::digest(leaf_certificate_der).into(),
        ))
    }
}

/// Validated TLS 1.3 server configuration requiring client certificates.
#[derive(Clone)]
pub struct ServerTlsConfig {
    config: Arc<rustls::ServerConfig>,
    authenticator: Arc<dyn PeerAuthenticator>,
}

impl std::fmt::Debug for ServerTlsConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerTlsConfig")
            .field("credentials", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ServerTlsConfig {
    /// Builds a TLS 1.3 server configuration from DER credentials.
    ///
    /// Every client must present a currently valid certificate chaining to one
    /// of `trusted_client_roots`.
    ///
    /// # Errors
    ///
    /// Returns an error when any credential is absent, malformed, incompatible,
    /// or cannot be used for TLS 1.3.
    pub fn new(
        trusted_client_roots: Vec<Vec<u8>>,
        certificate_chain: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
    ) -> Result<Self, NetworkError> {
        if trusted_client_roots.is_empty() || certificate_chain.is_empty() {
            return Err(NetworkError::InvalidTlsConfiguration);
        }
        let roots = root_store(trusted_client_roots)?;
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        let key = rustls::pki_types::PrivateKeyDer::try_from(private_key_der)
            .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        let chain = certificate_chain
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        let config =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)
                .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        Ok(Self {
            config: Arc::new(config),
            authenticator: Arc::new(CertificateFingerprintAuthenticator),
        })
    }

    /// Replaces principal derivation and authorization policy.
    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn PeerAuthenticator>) -> Self {
        self.authenticator = authenticator;
        self
    }
}

/// Linearizable TLS configuration used by the listener for new handshakes.
///
/// Each accepted connection retains the configuration snapshot acquired before
/// its handshake. Reloading therefore does not interrupt established requests.
#[derive(Clone)]
pub struct ReloadableServerTlsConfig {
    current: Arc<RwLock<ServerTlsConfig>>,
    generation: Arc<AtomicU64>,
}

impl std::fmt::Debug for ReloadableServerTlsConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReloadableServerTlsConfig")
            .field("generation", &self.generation())
            .field("credentials", &"[redacted]")
            .finish()
    }
}

impl ReloadableServerTlsConfig {
    /// Creates a reloadable holder at generation zero.
    #[must_use]
    pub fn new(config: ServerTlsConfig) -> Self {
        Self {
            current: Arc::new(RwLock::new(config)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Atomically replaces the configuration used by future accepted
    /// connections and returns its generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration lock was poisoned.
    pub fn reload(&self, config: ServerTlsConfig) -> Result<u64, NetworkError> {
        *self
            .current
            .write()
            .map_err(|_| NetworkError::LockPoisoned)? = config;
        let previous = self
            .generation
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                Some(generation.saturating_add(1))
            })
            .map_err(|_| NetworkError::LockPoisoned)?;
        Ok(previous.saturating_add(1))
    }

    /// Returns the most recently published generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn snapshot(&self) -> Result<ServerTlsConfig, NetworkError> {
        self.current
            .read()
            .map(|config| config.clone())
            .map_err(|_| NetworkError::LockPoisoned)
    }
}

/// Validated TLS 1.3 client configuration with a client certificate.
#[derive(Clone)]
pub struct ClientTlsConfig {
    config: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
}

impl std::fmt::Debug for ClientTlsConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientTlsConfig")
            .field("config", &"[redacted]")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl ClientTlsConfig {
    /// Builds a TLS 1.3 client configuration from DER credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when a credential or DNS server name is absent,
    /// malformed, incompatible, or cannot be used for TLS 1.3.
    pub fn new(
        trusted_server_roots: Vec<Vec<u8>>,
        certificate_chain: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
        server_name: impl Into<String>,
    ) -> Result<Self, NetworkError> {
        if trusted_server_roots.is_empty() || certificate_chain.is_empty() {
            return Err(NetworkError::InvalidTlsConfiguration);
        }
        let roots = root_store(trusted_server_roots)?;
        let key = rustls::pki_types::PrivateKeyDer::try_from(private_key_der)
            .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        let chain = certificate_chain
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        let config =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
                .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        let server_name = rustls::pki_types::ServerName::try_from(server_name.into())
            .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
        Ok(Self {
            config: Arc::new(config),
            server_name,
        })
    }
}

fn root_store(certificates: Vec<Vec<u8>>) -> Result<rustls::RootCertStore, NetworkError> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(rustls::pki_types::CertificateDer::from(certificate))
            .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
    }
    Ok(roots)
}

/// One authenticated, versioned protocol request.
///
/// The version field is decoded and accepted before the remaining fields are
/// interpreted.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Wire-format compatibility identifier.
    pub protocol_version: ProtocolVersion,
    /// Shared authentication token.
    pub authentication_token: String,
    /// Request payload.
    pub request: Request,
}

impl std::fmt::Debug for RequestEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestEnvelope")
            .field("protocol_version", &self.protocol_version)
            .field("authentication_token", &"[redacted]")
            .field("request", &self.request)
            .finish()
    }
}

/// Supported protocol requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    /// Checks service liveness using the original probe shape.
    Health {
        /// Caller-generated request identifier.
        request_id: String,
    },
    /// Checks whether the service process is alive.
    Liveness {
        /// Caller-generated request identifier.
        request_id: String,
    },
    /// Checks whether new execution can be admitted.
    Readiness {
        /// Caller-generated request identifier.
        request_id: String,
    },
    /// Executes one textual query.
    Execute {
        /// Caller-generated request identifier.
        request_id: String,
        /// Query source text.
        query: String,
    },
    /// Cancels an identifier before or during result streaming.
    Cancel {
        /// Identifier to cancel.
        request_id: String,
    },
    /// Runs one bounded operator-only administrative operation.
    Administration {
        /// Caller-generated request identifier.
        request_id: String,
        /// Typed administrative operation.
        operation: AdministrationRequest,
    },
}

/// Operator-only operations introduced by protocol version 3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdministrationRequest {
    /// Returns bounded service and storage status.
    Status {},
    /// Stops future query admission.
    Drain {},
    /// Publishes a synchronized durable snapshot.
    Snapshot {},
    /// Runs the complete whole-store validator on quiescent state.
    Validate {},
    /// Creates an immutable backup at an absent destination.
    Backup {
        /// Opaque artifact name resolved beneath the server-owned backup root.
        name: BackupName,
    },
    /// Returns the current runtime authorization-policy generation and size.
    AuthorizationPolicyStatus {},
    /// Atomically replaces the runtime authorization policy.
    ReplaceAuthorizationPolicy {
        /// Generation on which the replacement was based.
        expected_generation: u64,
        /// Complete bounded replacement policy.
        principals: Vec<PolicyUpdateEntry>,
    },
    /// Revokes one certificate principal from runtime authorization.
    RevokePrincipal {
        /// Generation on which the revocation was based.
        expected_generation: u64,
        /// Exact certificate fingerprint to revoke.
        principal: CertificatePrincipal,
    },
}

/// Maximum number of entries accepted in one runtime policy replacement.
pub const MAX_POLICY_UPDATE_PRINCIPALS: usize = security::MAX_POLICY_PRINCIPALS;
/// Maximum concurrent-query allowance accepted in a runtime policy entry.
pub const MAX_POLICY_CONCURRENT_REQUESTS: usize = 64;
/// Maximum query-rate allowance accepted in a runtime policy entry.
pub const MAX_POLICY_REQUESTS_PER_WINDOW: usize = 1_000_000;
/// Maximum query-rate window accepted in a runtime policy entry.
pub const MAX_POLICY_REQUEST_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Maximum result allowance accepted in a runtime policy entry.
pub const MAX_POLICY_RESULTS_PER_REQUEST: usize = 1_000;

/// One strictly validated entry in a runtime authorization-policy replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyUpdateEntry {
    entry: security::PolicyEntry,
}

impl PolicyUpdateEntry {
    /// Creates one bounded policy entry.
    ///
    /// # Errors
    ///
    /// Returns [`AdministrationError::InvalidArgument`] when any quota is zero
    /// or exceeds the supported envelope, the window cannot be represented in
    /// milliseconds, or the response budget is below the terminal-frame floor.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: CertificatePrincipal,
        role: security::Role,
        max_concurrent_requests: usize,
        max_requests_per_window: usize,
        request_window: Duration,
        max_results_per_request: usize,
        max_response_bytes_per_request: usize,
    ) -> Result<Self, AdministrationError> {
        if max_concurrent_requests > MAX_POLICY_CONCURRENT_REQUESTS
            || max_requests_per_window > MAX_POLICY_REQUESTS_PER_WINDOW
            || request_window > MAX_POLICY_REQUEST_WINDOW
            || max_results_per_request > MAX_POLICY_RESULTS_PER_REQUEST
            || max_response_bytes_per_request > MAX_RESPONSE_STREAM_BYTES
            || request_window.as_millis() > u128::from(u64::MAX)
        {
            return Err(AdministrationError::InvalidArgument);
        }
        let limits = security::PrincipalLimits::new(
            NonZeroUsize::new(max_concurrent_requests)
                .ok_or(AdministrationError::InvalidArgument)?,
            NonZeroUsize::new(max_requests_per_window)
                .ok_or(AdministrationError::InvalidArgument)?,
            request_window,
            NonZeroUsize::new(max_results_per_request)
                .ok_or(AdministrationError::InvalidArgument)?,
            NonZeroUsize::new(max_response_bytes_per_request)
                .ok_or(AdministrationError::InvalidArgument)?,
        )
        .map_err(|_| AdministrationError::InvalidArgument)?;
        Ok(Self {
            entry: security::PolicyEntry::new(principal, role, limits),
        })
    }

    fn into_entry(self) -> security::PolicyEntry {
        self.entry
    }
}

#[derive(Serialize)]
struct PolicyUpdateEntryRef {
    principal: CertificatePrincipal,
    role: security::Role,
    max_concurrent_requests: usize,
    max_requests_per_window: usize,
    request_window_millis: u64,
    max_results_per_request: usize,
    max_response_bytes_per_request: usize,
}

impl Serialize for PolicyUpdateEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let limits = self.entry.limits();
        PolicyUpdateEntryRef {
            principal: self.entry.principal(),
            role: self.entry.role(),
            max_concurrent_requests: limits.max_concurrent_requests().get(),
            max_requests_per_window: limits.max_requests_per_window().get(),
            request_window_millis: u64::try_from(limits.request_window().as_millis())
                .map_err(serde::ser::Error::custom)?,
            max_results_per_request: limits.max_results_per_request().get(),
            max_response_bytes_per_request: limits.max_response_bytes_per_request().get(),
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyUpdateEntry {
    principal: CertificatePrincipal,
    role: security::Role,
    max_concurrent_requests: usize,
    max_requests_per_window: usize,
    request_window_millis: u64,
    max_results_per_request: usize,
    max_response_bytes_per_request: usize,
}

impl<'de> Deserialize<'de> for PolicyUpdateEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawPolicyUpdateEntry::deserialize(deserializer)?;
        Self::new(
            raw.principal,
            raw.role,
            raw.max_concurrent_requests,
            raw.max_requests_per_window,
            Duration::from_millis(raw.request_window_millis),
            raw.max_results_per_request,
            raw.max_response_bytes_per_request,
        )
        .map_err(serde::de::Error::custom)
    }
}

/// Maximum encoded byte length accepted for a backup artifact name.
pub const MAX_BACKUP_NAME_BYTES: usize = 64;

/// A bounded backup artifact basename that cannot select a filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BackupName(String);

impl BackupName {
    /// Validates one opaque artifact name.
    ///
    /// Names contain only lowercase ASCII letters, digits, `.`, `_`, and `-`;
    /// path separators and the traversal names `.` and `..` are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`AdministrationError::InvalidArgument`] for an invalid name.
    pub fn new(value: impl Into<String>) -> Result<Self, AdministrationError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_BACKUP_NAME_BYTES
            || matches!(value.as_str(), "." | "..")
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
        {
            return Err(AdministrationError::InvalidArgument);
        }
        Ok(Self(value))
    }

    /// Returns the validated artifact name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for BackupName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Bounded result data returned by an administrative operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdministrationResponse {
    /// Current lifecycle and bounded work counters.
    Status {
        /// Current service lifecycle.
        lifecycle: ServiceLifecycle,
        /// Admitted query requests still running.
        active_requests: usize,
        /// Whether durable storage has entered its poisoned state.
        storage_poisoned: bool,
    },
    /// Drain transition result.
    Drain {
        /// Lifecycle after the operation.
        lifecycle: ServiceLifecycle,
    },
    /// Snapshot publication result.
    Snapshot {
        /// WAL position represented by the installed snapshot.
        wal_position: u64,
    },
    /// Whole-store validation result.
    Validate {
        /// Number of retained validation issues.
        issues: usize,
        /// Whether further issues were omitted by the configured cap.
        issues_truncated: bool,
    },
    /// Backup publication result.
    Backup {
        /// Logical record count recorded in the backup manifest.
        records: u64,
        /// Number of authoritative payload files.
        payload_files: usize,
        /// Aggregate authoritative payload bytes.
        payload_bytes: u64,
        /// Stable operation correlation, present in protocol version 4.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<OperationId>,
        /// Stable artifact correlation, present in protocol version 4.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_id: Option<ArtifactId>,
    },
    /// Current runtime authorization-policy state.
    AuthorizationPolicyStatus {
        /// Current compare-and-swap generation.
        generation: u64,
        /// Current number of authorized principals.
        principals: usize,
    },
    /// Result of an atomic runtime policy replacement.
    ReplaceAuthorizationPolicy {
        /// Newly installed policy generation.
        generation: u64,
        /// Number of principals in the installed policy.
        principals: usize,
    },
    /// Result of an atomic principal revocation.
    RevokePrincipal {
        /// Newly installed policy generation.
        generation: u64,
        /// Number of principals remaining in the policy.
        principals: usize,
    },
}

impl AdministrationResponse {
    fn is_supported_by(&self, version: ProtocolVersion) -> bool {
        if version < ProtocolVersion::V3 {
            return false;
        }
        match self {
            Self::Backup {
                operation_id,
                artifact_id,
                ..
            } if version >= ProtocolVersion::V4 => operation_id.is_some() && artifact_id.is_some(),
            Self::Backup {
                operation_id,
                artifact_id,
                ..
            } => operation_id.is_none() && artifact_id.is_none(),
            _ => true,
        }
    }
}

/// Stable failures returned by the injected administration boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AdministrationError {
    /// Another conflicting maintenance operation is active.
    #[error("administrative operation is already active")]
    Busy,
    /// The requested operation requires a drained, quiescent service.
    #[error("service must be drained and quiescent")]
    NotQuiescent,
    /// The operation input is invalid.
    #[error("administrative request is invalid")]
    InvalidArgument,
    /// Storage or filesystem work failed without a safe remote detail.
    #[error("administrative operation failed")]
    Failed,
}

/// Narrow server-owned interface invoked only after transport authorization.
pub trait Administration: Send + Sync {
    /// Executes one already-authenticated, already-authorized operation.
    ///
    /// # Errors
    ///
    /// Returns a stable failure category without paths, credentials, or
    /// storage details.
    fn execute(
        &self,
        request: AdministrationRequest,
    ) -> Result<AdministrationResponse, AdministrationError>;
}

/// One versioned response message.
///
/// The version identifies the encoding contract used by [`ResponseFrame`]. A
/// response to a supported request uses the same version as that request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Wire-format compatibility identifier.
    pub protocol_version: ProtocolVersion,
    /// Response payload.
    pub response: ResponseFrame,
}

#[derive(Serialize)]
struct ResponseEnvelopeRef<'a> {
    protocol_version: ProtocolVersion,
    response: &'a ResponseFrame,
}

#[derive(Deserialize)]
struct ProtocolHeader {
    protocol_version: ProtocolVersion,
}

impl Request {
    fn request_id(&self) -> &str {
        match self {
            Self::Health { request_id }
            | Self::Liveness { request_id }
            | Self::Readiness { request_id }
            | Self::Execute { request_id, .. }
            | Self::Cancel { request_id }
            | Self::Administration { request_id, .. } => request_id,
        }
    }

    fn is_supported_by(&self, version: ProtocolVersion) -> bool {
        match self {
            Self::Liveness { .. } | Self::Readiness { .. } => version >= ProtocolVersion::V2,
            Self::Administration { .. } => version >= ProtocolVersion::V3,
            Self::Health { .. } | Self::Execute { .. } | Self::Cancel { .. } => true,
        }
    }
}

impl ResponseFrame {
    fn is_supported_by(&self, version: ProtocolVersion) -> bool {
        match self {
            Self::Liveness { .. } | Self::Readiness { .. } => version >= ProtocolVersion::V2,
            Self::Administration { result, .. } => result.is_supported_by(version),
            Self::Health { .. }
            | Self::Chunk { .. }
            | Self::Error { .. }
            | Self::Cancelled { .. } => true,
        }
    }
}

/// Stable transport error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusCode {
    /// The peer requested a wire-format version this build does not support.
    UnsupportedProtocolVersion,
    /// Credentials are absent or invalid.
    Unauthenticated,
    /// The authenticated principal is not permitted to perform the operation.
    PermissionDenied,
    /// Syntax, identifiers, or frame contents are invalid.
    InvalidArgument,
    /// A configured message, result, or connection limit was exceeded.
    ResourceExhausted,
    /// A configured deadline elapsed.
    DeadlineExceeded,
    /// The request was cancelled.
    Cancelled,
    /// An internal engine operation failed.
    Internal,
    /// The service cannot currently accept work.
    Unavailable,
}

const ADMISSION_CONCURRENCY_MESSAGE: &str = "request admission rejected: concurrency limit";
const ADMISSION_RATE_MESSAGE: &str = "request admission rejected: rate limit";

/// A request rejected before execution by the authenticated principal's gate.
///
/// The existing error envelope and status code are unchanged. These exact fixed
/// messages distinguish admission from ambiguous result or response-byte quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRejection {
    /// The principal already has its maximum number of admitted requests.
    ConcurrencyLimit,
    /// The principal exhausted its request allowance in the current window.
    RateLimit,
}

/// One serializable result item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireItem {
    /// Item category.
    pub kind: String,
    /// Stable identifier when one exists.
    pub key: Option<String>,
    /// Structured scalar fields.
    pub fields: BTreeMap<String, ScalarValue>,
    /// Optional vector score.
    pub score: Option<f64>,
    /// Optional display text.
    pub text: Option<String>,
}

/// One response frame. Query results may span multiple ordered chunks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseFrame {
    /// Service liveness response using the original probe shape.
    Health {
        /// Echoed request identifier.
        request_id: String,
        /// Always true for a live handler.
        healthy: bool,
    },
    /// Authenticated service liveness response.
    Liveness {
        /// Echoed request identifier.
        request_id: String,
        /// Whether the service process is still serving probes.
        live: bool,
        /// Lifecycle observed while answering the probe.
        lifecycle: ServiceLifecycle,
    },
    /// Authenticated execution readiness response.
    Readiness {
        /// Echoed request identifier.
        request_id: String,
        /// Whether a new execution request can be admitted.
        ready: bool,
        /// Lifecycle observed while answering the probe.
        lifecycle: ServiceLifecycle,
    },
    /// An ordered result chunk.
    Chunk {
        /// Echoed request identifier.
        request_id: String,
        /// Zero-based chunk sequence.
        sequence: usize,
        /// Serialized result items.
        items: Vec<WireItem>,
        /// Whether this is the final chunk.
        done: bool,
    },
    /// A structured failure.
    Error {
        /// Request identifier when decoding reached it.
        request_id: Option<String>,
        /// Stable status category.
        code: StatusCode,
        /// Human-readable detail without sensitive data.
        message: String,
    },
    /// Cancellation acknowledgement.
    Cancelled {
        /// Cancelled request identifier.
        request_id: String,
    },
    /// Result of one operator-only administrative operation.
    Administration {
        /// Echoed request identifier.
        request_id: String,
        /// Typed bounded result.
        result: AdministrationResponse,
    },
}

/// A running TCP service.
#[derive(Debug)]
pub struct ServerHandle {
    address: SocketAddr,
    stopping: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    connections: Arc<AtomicUsize>,
    state: ServiceState,
    listener_status: Arc<AtomicU8>,
}

/// Current bounded-work counters for a running server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerActivity {
    /// Accepted connections whose handlers have not returned.
    pub active_connections: usize,
    /// Execution requests admitted before draining began.
    pub active_requests: usize,
}

/// Evidence returned after the listener and every tracked worker have stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Work counters observed after all joins completed.
    pub final_activity: ServerActivity,
}

/// Result of an authenticated liveness probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessStatus {
    /// Whether the service process is serving probes.
    pub live: bool,
    /// Lifecycle observed while answering the probe.
    pub lifecycle: ServiceLifecycle,
}

/// Result of an authenticated readiness probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadinessStatus {
    /// Whether the service admits new execution.
    pub ready: bool,
    /// Lifecycle observed while answering the probe.
    pub lifecycle: ServiceLifecycle,
}

impl ServerHandle {
    /// Returns the bound local address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Returns a clone of the shared lifecycle controller.
    #[must_use]
    pub fn service_state(&self) -> ServiceState {
        self.state.clone()
    }

    /// Returns the current accept-loop status.
    #[must_use]
    pub fn listener_status(&self) -> ListenerStatus {
        ListenerStatus::from_raw(self.listener_status.load(Ordering::Acquire))
    }

    /// Returns current connection and execution counts.
    #[must_use]
    pub fn activity(&self) -> ServerActivity {
        ServerActivity {
            active_connections: self.connections.load(Ordering::Acquire),
            active_requests: self.state.active_requests(),
        }
    }

    /// Stops admitting execution while keeping probes and accepted work alive.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid or poisoned lifecycle transition.
    pub fn begin_drain(&self) -> Result<(), NetworkError> {
        self.state.begin_drain()
    }

    /// Stops accepting connections and waits only until `deadline`.
    ///
    /// A deadline error leaves this handle usable for observation or a later
    /// retry. Dropping it after a timeout never waits for an uncooperative
    /// worker; unfinished thread handles are detached after stop is signalled.
    ///
    /// # Errors
    ///
    /// Returns a typed deadline error with the remaining work counts, or an
    /// error if lifecycle synchronization or a completed server thread failed.
    pub fn shutdown_until(&mut self, deadline: Instant) -> Result<ShutdownReport, NetworkError> {
        let wake_timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(5));
        self.initiate_shutdown(wake_timeout)?;
        loop {
            self.reap_listener_if_finished()?;
            reap_workers(&self.workers)?;
            if self.join.is_none() && workers_are_empty(&self.workers)? {
                return Ok(ShutdownReport {
                    final_activity: self.activity(),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                let activity = self.activity();
                return Err(NetworkError::ShutdownDeadlineExceeded {
                    active_connections: activity.active_connections,
                    active_requests: activity.active_requests,
                });
            }
            thread::sleep(
                deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(2)),
            );
        }
    }

    fn initiate_shutdown(&self, wake_timeout: Duration) -> Result<(), NetworkError> {
        self.state.begin_stopping()?;
        self.stopping.store(true, Ordering::Release);
        if !wake_timeout.is_zero() {
            let _ = TcpStream::connect_timeout(&self.address, wake_timeout);
        }
        Ok(())
    }

    fn reap_listener_if_finished(&mut self) -> Result<(), NetworkError> {
        if self.join.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(join) = self.join.take() {
                join.join()
                    .map_err(|_| NetworkError::ServerThreadPanicked)?;
            }
        }
        Ok(())
    }

    /// Requests graceful shutdown and waits for the accept loop.
    ///
    /// # Errors
    ///
    /// Returns an error if the wake-up connection or server thread fails.
    pub fn shutdown(mut self) -> Result<(), NetworkError> {
        self.initiate_shutdown(Duration::from_millis(100))?;
        if let Some(join) = self.join.take() {
            join.join()
                .map_err(|_| NetworkError::ServerThreadPanicked)?;
        }
        join_workers(&self.workers)?;
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.state.begin_stopping();
        self.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(1));
        if self.join.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        } else {
            let _ = self.join.take();
        }
        if let Ok(mut workers) = self.workers.lock() {
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let worker = workers.swap_remove(index);
                    let _ = worker.join();
                } else {
                    index += 1;
                }
            }
            workers.clear();
        }
    }
}

/// Starts a thread-per-connection service on `address`.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_server<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
) -> Result<ServerHandle, NetworkError> {
    start_server_with_state(
        router,
        address,
        config,
        ServiceState::new(ServiceLifecycle::Ready),
    )
}

/// Starts a thread-per-connection service with injected lifecycle state.
///
/// The caller controls when the service becomes ready. Starting the listener
/// does not change `state` or imply that recovery and validation succeeded.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_server_with_state<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
) -> Result<ServerHandle, NetworkError> {
    start_server_with_state_and_observer(router, address, config, state, Observer::default())
}

/// Starts a plaintext service with injected lifecycle state and observer.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_server_with_state_and_observer<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    observer: Observer,
) -> Result<ServerHandle, NetworkError> {
    start_listener(
        router,
        address,
        config,
        state,
        ListenerTransport::Plaintext,
        observer,
        None,
    )
}

/// Starts a TLS 1.3 service requiring a trusted client certificate.
///
/// The legacy token field remains present in the frozen request envelope but
/// must be empty. Identity is derived exclusively from the validated client
/// certificate.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_tls_server<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    tls: ReloadableServerTlsConfig,
) -> Result<ServerHandle, NetworkError> {
    start_tls_server_with_state(
        router,
        address,
        config,
        ServiceState::new(ServiceLifecycle::Ready),
        tls,
    )
}

/// Starts a TLS 1.3 service with injected lifecycle state.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_tls_server_with_state<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
) -> Result<ServerHandle, NetworkError> {
    start_tls_server_with_state_and_observer(
        router,
        address,
        config,
        state,
        tls,
        Observer::default(),
    )
}

/// Starts a TLS service with injected lifecycle state and observer.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_tls_server_with_state_and_observer<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
    observer: Observer,
) -> Result<ServerHandle, NetworkError> {
    start_listener(
        router,
        address,
        config,
        state,
        ListenerTransport::Tls(tls),
        observer,
        None,
    )
}

/// Starts a TLS 1.3 service with deny-by-default request controls.
///
/// Authorization, per-principal admission, response quotas, and security audit
/// emission are applied before a request reaches the query router.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_controlled_tls_server<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    tls: ReloadableServerTlsConfig,
    controls: SecureRequestControls,
) -> Result<ServerHandle, NetworkError> {
    start_controlled_tls_server_with_state(
        router,
        address,
        config,
        ServiceState::new(ServiceLifecycle::Ready),
        tls,
        controls,
    )
}

/// Starts a controlled TLS 1.3 service with injected lifecycle state.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_controlled_tls_server_with_state<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
    controls: SecureRequestControls,
) -> Result<ServerHandle, NetworkError> {
    start_controlled_tls_server_with_state_and_observer(
        router,
        address,
        config,
        state,
        tls,
        controls,
        Observer::default(),
    )
}

/// Starts a controlled TLS service with injected lifecycle state and observer.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
pub fn start_controlled_tls_server_with_state_and_observer<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
    controls: SecureRequestControls,
    observer: Observer,
) -> Result<ServerHandle, NetworkError> {
    start_controlled_tls_server_with_administration(
        router, address, config, state, tls, controls, observer, None,
    )
}

/// Starts a controlled TLS service with an injected administrative boundary.
///
/// Passing `None` keeps the protocol-v3 administrative request shapes
/// unavailable. Administrative requests are never wired into plaintext or
/// mutually authenticated listeners that lack deny-by-default controls.
///
/// # Errors
///
/// Returns an error for invalid limits, address resolution, or listener setup.
#[allow(
    clippy::too_many_arguments,
    reason = "the secure listener receives explicit transport, policy, lifecycle, observation, and administration dependencies"
)]
pub fn start_controlled_tls_server_with_administration<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
    controls: SecureRequestControls,
    observer: Observer,
    administration: Option<Arc<dyn Administration>>,
) -> Result<ServerHandle, NetworkError> {
    start_listener(
        router,
        address,
        config,
        state,
        ListenerTransport::ControlledTls(tls, controls),
        observer,
        administration,
    )
}

#[derive(Clone)]
enum ListenerTransport {
    Plaintext,
    Tls(ReloadableServerTlsConfig),
    ControlledTls(ReloadableServerTlsConfig, SecureRequestControls),
}

enum ConnectionTransport {
    Plaintext,
    Tls(ReloadableServerTlsConfig, Option<SecureRequestControls>),
}

impl ListenerTransport {
    fn connection_transport(&self) -> ConnectionTransport {
        match self {
            Self::Plaintext => ConnectionTransport::Plaintext,
            Self::Tls(config) => ConnectionTransport::Tls(config.clone(), None),
            Self::ControlledTls(config, controls) => {
                ConnectionTransport::Tls(config.clone(), Some(controls.clone()))
            }
        }
    }

    const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_) | Self::ControlledTls(_, _))
    }
}

#[allow(clippy::too_many_lines)]
fn start_listener<S: KeyValueStore>(
    router: QueryRouter<S>,
    address: impl ToSocketAddrs,
    config: ServerConfig,
    state: ServiceState,
    transport: ListenerTransport,
    observer: Observer,
    administration: Option<Arc<dyn Administration>>,
) -> Result<ServerHandle, NetworkError> {
    validate_config(&config, transport.is_tls())?;
    let listener = TcpListener::bind(address)?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stopping = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(AtomicUsize::new(0));
    let cancelled = Arc::new(Mutex::new(BTreeMap::new()));
    let workers = Arc::new(Mutex::new(Vec::new()));
    let listener_workers = workers.clone();
    let thread_stopping = stopping.clone();
    let listener_state = state.clone();
    let listener_connections = connections.clone();
    let listener_status = Arc::new(AtomicU8::new(LISTENER_RUNNING));
    let thread_listener_status = listener_status.clone();
    let join = thread::Builder::new()
        .name("moirai-network-listener".to_owned())
        .spawn(move || {
            loop {
                if thread_stopping.load(Ordering::Acquire) {
                    thread_listener_status.store(LISTENER_STOPPED, Ordering::Release);
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = reap_workers(&listener_workers);
                        let tracked_workers_at_capacity = listener_workers
                            .lock()
                            .map_or(true, |workers| workers.len() >= config.max_connections);
                        if tracked_workers_at_capacity
                            || listener_connections.fetch_add(1, Ordering::AcqRel)
                                >= config.max_connections
                        {
                            if !tracked_workers_at_capacity {
                                listener_connections.fetch_sub(1, Ordering::AcqRel);
                            }
                            if transport.is_tls() {
                                drop(stream);
                            } else {
                                let _ = reject_connection(stream, &config);
                            }
                            continue;
                        }
                        let connection_transport = transport.connection_transport();
                        let router = router.clone();
                        let config = config.clone();
                        let cancelled = cancelled.clone();
                        let worker_state = listener_state.clone();
                        let worker_observer = observer.clone();
                        let worker_administration = administration.clone();
                        let connection_guard = ConnectionGuard::new(
                            listener_connections.clone(),
                            worker_observer.clone(),
                        );
                        let spawned = thread::Builder::new()
                            .name("moirai-network-connection".to_owned())
                            .spawn(move || {
                                let _guard = connection_guard;
                                let _ = handle_connection(
                                    stream,
                                    &router,
                                    &config,
                                    &cancelled,
                                    &worker_state,
                                    connection_transport,
                                    &worker_observer,
                                    worker_administration.as_deref(),
                                );
                            });
                        if let Ok(worker) = spawned {
                            if let Ok(mut handles) = listener_workers.lock() {
                                handles.push(worker);
                            }
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) if thread_stopping.load(Ordering::Acquire) => {
                        thread_listener_status.store(LISTENER_STOPPED, Ordering::Release);
                        break;
                    }
                    Err(_) => {
                        record_listener_failure(&listener_state, &thread_listener_status);
                        break;
                    }
                }
            }
        })?;
    Ok(ServerHandle {
        address,
        stopping,
        join: Some(join),
        workers,
        connections,
        state,
        listener_status,
    })
}

fn record_listener_failure(state: &ServiceState, listener_status: &AtomicU8) {
    let _ = state.mark_poisoned();
    listener_status.store(LISTENER_FAILED, Ordering::Release);
}

fn reap_workers(workers: &Mutex<Vec<JoinHandle<()>>>) -> Result<(), NetworkError> {
    let mut workers = workers.lock().map_err(|_| NetworkError::LockPoisoned)?;
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            worker
                .join()
                .map_err(|_| NetworkError::ServerThreadPanicked)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn join_workers(workers: &Mutex<Vec<JoinHandle<()>>>) -> Result<(), NetworkError> {
    let workers = {
        let mut handles = workers.lock().map_err(|_| NetworkError::LockPoisoned)?;
        std::mem::take(&mut *handles)
    };
    for worker in workers {
        worker
            .join()
            .map_err(|_| NetworkError::ServerThreadPanicked)?;
    }
    Ok(())
}

fn workers_are_empty(workers: &Mutex<Vec<JoinHandle<()>>>) -> Result<bool, NetworkError> {
    workers
        .lock()
        .map(|workers| workers.is_empty())
        .map_err(|_| NetworkError::LockPoisoned)
}

struct ConnectionGuard {
    active: Arc<AtomicUsize>,
    observer: Observer,
}

impl ConnectionGuard {
    fn new(active: Arc<AtomicUsize>, observer: Observer) -> Self {
        record_activity(
            &observer,
            Subject::NetworkWorker,
            MetricName::ActiveWorkers,
            active.load(Ordering::Acquire),
        );
        Self { active, observer }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let active = self.active.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
        record_activity(
            &self.observer,
            Subject::NetworkWorker,
            MetricName::ActiveWorkers,
            active,
        );
    }
}

fn record_activity(observer: &Observer, subject: Subject, metric: MetricName, active: usize) {
    let observation = Observation::with_measurements(
        EventName::WorkActivity,
        Labels::new(
            Layer::Network,
            ObservationOperation::ObserveActivity,
            ObservationOutcome::Success,
        )
        .with_subject(subject),
        current_correlation(),
        [Measurement::new(
            metric,
            u64::try_from(active).unwrap_or(u64::MAX),
        )],
    );
    if let Ok(observation) = observation {
        let _delivery = observer.record(observation);
    }
}

struct RequestContext<'a, S> {
    router: &'a QueryRouter<S>,
    config: &'a ServerConfig,
    cancelled: &'a CancellationRegistry,
    state: &'a ServiceState,
    principal: Option<CertificatePrincipal>,
    controls: Option<&'a SecureRequestControls>,
    administration: Option<&'a dyn Administration>,
    observer: &'a Observer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestTerminalOutcome {
    Success,
    Error,
    Rejected,
    Cancelled,
}

impl RequestTerminalOutcome {
    const fn observation(self) -> ObservationOutcome {
        match self {
            Self::Success => ObservationOutcome::Success,
            Self::Error => ObservationOutcome::Error,
            Self::Rejected => ObservationOutcome::Rejected,
            Self::Cancelled => ObservationOutcome::Cancelled,
        }
    }
}

struct RequestObservation {
    observer: Observer,
    span: SpanGuard,
    operation: ObservationOperation,
    correlation: Correlation,
    started: Instant,
    response_bytes: Arc<AtomicU64>,
    outcome: ObservationOutcome,
}

impl RequestObservation {
    fn new(
        observer: Observer,
        operation: ObservationOperation,
        correlation: Correlation,
        response_bytes: Arc<AtomicU64>,
    ) -> Self {
        let span = observer.start_span(
            SpanSpec::new(SpanName::NetworkRequest, Layer::Network, operation)
                .with_subject(Subject::NetworkRequest),
            correlation,
        );
        Self {
            observer,
            span,
            operation,
            correlation,
            started: Instant::now(),
            response_bytes,
            outcome: ObservationOutcome::Error,
        }
    }

    fn complete(&mut self, outcome: RequestTerminalOutcome) {
        self.outcome = outcome.observation();
        self.span.finish(match outcome {
            RequestTerminalOutcome::Success => SpanOutcome::Success,
            RequestTerminalOutcome::Error => SpanOutcome::Error,
            RequestTerminalOutcome::Rejected => SpanOutcome::Rejected,
            RequestTerminalOutcome::Cancelled => SpanOutcome::Cancelled,
        });
    }
}

impl Drop for RequestObservation {
    fn drop(&mut self) {
        let observation = Observation::with_measurements(
            EventName::NetworkRequest,
            Labels::new(Layer::Network, self.operation, self.outcome),
            self.correlation,
            [
                Measurement::new(MetricName::NetworkRequests, 1),
                Measurement::new(
                    MetricName::NetworkRequestDuration,
                    duration_micros(self.started.elapsed()),
                ),
                Measurement::new(
                    MetricName::NetworkResponseBytes,
                    self.response_bytes.load(Ordering::Relaxed),
                ),
                Measurement::new(
                    MetricName::NetworkCancellations,
                    u64::from(self.outcome == ObservationOutcome::Cancelled),
                ),
            ],
        )
        .expect("network observations have a fixed bounded schema");
        let _delivery = self.observer.record(observation);
    }
}

struct CountingTransport<'a> {
    inner: &'a mut dyn TransportIo,
    written: Arc<AtomicU64>,
}

impl Read for CountingTransport<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for CountingTransport<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        let increment = u64::try_from(written).unwrap_or(u64::MAX);
        let _ = self
            .written
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(increment))
            });
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone)]
struct CancellationEntry {
    token: Arc<AtomicBool>,
    principal: Option<CertificatePrincipal>,
}

trait TransportIo: Read + Write {}

impl<T: Read + Write> TransportIo for T {}

struct DeadlineIo<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl DeadlineIo<'_> {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "transport deadline exceeded",
            ))
        } else {
            Ok(remaining)
        }
    }
}

impl Read for DeadlineIo<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineIo<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.flush()
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the connection boundary receives explicit transport, policy, lifecycle, identity, observation, and administration dependencies"
)]
fn handle_connection<S: KeyValueStore>(
    mut stream: TcpStream,
    router: &QueryRouter<S>,
    config: &ServerConfig,
    cancelled: &CancellationRegistry,
    state: &ServiceState,
    transport: ConnectionTransport,
    observer: &Observer,
    administration: Option<&dyn Administration>,
) -> Result<(), NetworkError> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    match transport {
        ConnectionTransport::Plaintext => handle_protocol_connection(
            &mut stream,
            router,
            config,
            cancelled,
            state,
            None,
            None,
            observer,
            administration,
        ),
        ConnectionTransport::Tls(reloadable, controls) => {
            let tls = reloadable.snapshot()?;
            let mut connection = rustls::ServerConnection::new(tls.config)
                .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
            let handshake_budget = config.read_timeout.min(config.write_timeout);
            let deadline = Instant::now()
                .checked_add(handshake_budget)
                .ok_or(NetworkError::InvalidConfiguration)?;
            {
                let mut handshake_io = DeadlineIo {
                    stream: &mut stream,
                    deadline,
                };
                while connection.is_handshaking() {
                    connection
                        .complete_io(&mut handshake_io)
                        .map_err(|_| NetworkError::TlsHandshakeFailed)?;
                }
            }
            stream.set_read_timeout(Some(config.read_timeout))?;
            stream.set_write_timeout(Some(config.write_timeout))?;
            let leaf = connection
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .ok_or(NetworkError::PeerAuthenticationFailed)?;
            let principal = tls.authenticator.authenticate(leaf.as_ref())?;
            let mut secured = rustls::StreamOwned::new(connection, stream);
            let result = handle_protocol_connection(
                &mut secured,
                router,
                config,
                cancelled,
                state,
                Some(principal),
                controls.as_ref(),
                observer,
                administration,
            );
            secured.conn.send_close_notify();
            let _ = secured.conn.complete_io(&mut secured.sock);
            result
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the protocol boundary receives explicit transport, policy, lifecycle, identity, and observation dependencies"
)]
fn handle_protocol_connection<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    router: &QueryRouter<S>,
    config: &ServerConfig,
    cancelled: &CancellationRegistry,
    state: &ServiceState,
    principal: Option<CertificatePrincipal>,
    controls: Option<&SecureRequestControls>,
    observer: &Observer,
    administration: Option<&dyn Administration>,
) -> Result<(), NetworkError> {
    let Some(request) = read_request(stream, config, principal.as_ref(), controls)? else {
        return Ok(());
    };
    let protocol_version = request.protocol_version;
    let request_id = request.request.request_id().to_owned();
    let operation = match &request.request {
        Request::Health { .. } | Request::Liveness { .. } | Request::Readiness { .. } => {
            ObservationOperation::Probe
        }
        Request::Cancel { .. } => ObservationOperation::Cancel,
        Request::Execute { .. } | Request::Administration { .. } => ObservationOperation::Execute,
    };
    let correlation = Correlation::request(observer.next_request_correlation());
    let response_bytes = Arc::new(AtomicU64::new(0));
    let mut observation = RequestObservation::new(
        observer.clone(),
        operation,
        correlation,
        response_bytes.clone(),
    );
    let _correlation_scope = CorrelationScope::enter(correlation);
    let mut counted = CountingTransport {
        inner: stream,
        written: response_bytes,
    };
    let stream: &mut dyn TransportIo = &mut counted;
    if request_id.is_empty() || request_id.len() > 128 {
        record_boundary_rejection(
            principal.as_ref(),
            controls,
            AuditAction::ProtocolValidation,
            None,
        )?;
        observation.complete(RequestTerminalOutcome::Rejected);
        return write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Error {
                request_id: Some(request_id),
                code: StatusCode::InvalidArgument,
                message: "request identifier must contain 1 to 128 bytes".to_owned(),
            },
            config.max_message_bytes,
        );
    }
    let authenticated = if principal.is_some() {
        request.authentication_token.is_empty()
    } else {
        constant_time_equal(
            request.authentication_token.as_bytes(),
            config.authentication_token.as_bytes(),
        )
    };
    if !authenticated {
        record_boundary_rejection(
            principal.as_ref(),
            controls,
            AuditAction::Authentication,
            Some(&request_id),
        )?;
        observation.complete(RequestTerminalOutcome::Rejected);
        return write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Error {
                request_id: Some(request_id),
                code: StatusCode::Unauthenticated,
                message: "authentication failed".to_owned(),
            },
            config.max_message_bytes,
        );
    }
    if !request.request.is_supported_by(protocol_version) {
        record_boundary_rejection(
            principal.as_ref(),
            controls,
            AuditAction::ProtocolValidation,
            Some(&request_id),
        )?;
        observation.complete(RequestTerminalOutcome::Rejected);
        return write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Error {
                request_id: Some(request_id),
                code: StatusCode::InvalidArgument,
                message: "request is not supported by the selected protocol version".to_owned(),
            },
            config.max_message_bytes,
        );
    }
    let dispatched = dispatch_request(
        stream,
        protocol_version,
        request.request,
        &RequestContext {
            router,
            config,
            cancelled,
            state,
            principal,
            controls,
            administration,
            observer,
        },
    );
    let result = match dispatched {
        Err(NetworkError::Authorization(error)) => {
            let (code, message) = match error {
                security::AuthorizationError::ConcurrentRequestLimitExceeded => {
                    (StatusCode::ResourceExhausted, ADMISSION_CONCURRENCY_MESSAGE)
                }
                security::AuthorizationError::RequestRateLimitExceeded => {
                    (StatusCode::ResourceExhausted, ADMISSION_RATE_MESSAGE)
                }
                security::AuthorizationError::ResultLimitExceeded
                | security::AuthorizationError::ResponseByteLimitExceeded => (
                    StatusCode::ResourceExhausted,
                    "principal resource limit exceeded",
                ),
                security::AuthorizationError::DuplicatePrincipal
                | security::AuthorizationError::EmptyPolicy
                | security::AuthorizationError::TooManyPrincipals
                | security::AuthorizationError::PolicyRequiresOperator
                | security::AuthorizationError::PolicyLimitOutOfRange
                | security::AuthorizationError::PolicyGenerationMismatch
                | security::AuthorizationError::PolicyGenerationExhausted
                | security::AuthorizationError::InvalidPersistedPolicy
                | security::AuthorizationError::PolicyPersistenceUnavailable
                | security::AuthorizationError::InvalidRequestWindow
                | security::AuthorizationError::ResponseByteLimitTooSmall
                | security::AuthorizationError::UnknownPrincipal
                | security::AuthorizationError::OperationDenied
                | security::AuthorizationError::ClockMovedBackwards
                | security::AuthorizationError::SynchronizationUnavailable => {
                    (StatusCode::PermissionDenied, "request is not authorized")
                }
            };
            let result = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id),
                    code,
                    message: message.to_owned(),
                },
                config.max_message_bytes,
            );
            (RequestTerminalOutcome::Rejected, result)
        }
        Err(NetworkError::AuditUnavailable) => (
            RequestTerminalOutcome::Error,
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id),
                    code: StatusCode::PermissionDenied,
                    message: "request could not be securely admitted".to_owned(),
                },
                config.max_message_bytes,
            ),
        ),
        Err(NetworkError::AuditCompletionUnavailable) => (
            RequestTerminalOutcome::Error,
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id),
                    code: StatusCode::Internal,
                    message: "request outcome could not be recorded; execution may have completed"
                        .to_owned(),
                },
                config.max_message_bytes,
            ),
        ),
        Ok(outcome) => (outcome, Ok(())),
        Err(error) => (RequestTerminalOutcome::Error, Err(error)),
    };
    if result.1.is_ok() {
        observation.complete(result.0);
    }
    result.1
}

#[allow(clippy::too_many_lines)]
fn dispatch_request<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    protocol_version: ProtocolVersion,
    request: Request,
    context: &RequestContext<'_, S>,
) -> Result<RequestTerminalOutcome, NetworkError> {
    match request {
        Request::Health { request_id } => {
            let _permit = authorize_controlled(
                context,
                security::Operation::Probe,
                AuditAction::Probe,
                &request_id,
                None,
            )?;
            let healthy = context.state.is_live()?;
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Health {
                    request_id,
                    healthy,
                },
                context.config.max_message_bytes,
            )?;
            Ok(RequestTerminalOutcome::Success)
        }
        Request::Liveness { request_id } => {
            let _permit = authorize_controlled(
                context,
                security::Operation::Probe,
                AuditAction::Probe,
                &request_id,
                None,
            )?;
            let lifecycle = context.state.lifecycle()?;
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Liveness {
                    request_id,
                    live: lifecycle != ServiceLifecycle::Stopping,
                    lifecycle,
                },
                context.config.max_message_bytes,
            )?;
            Ok(RequestTerminalOutcome::Success)
        }
        Request::Readiness { request_id } => {
            let _permit = authorize_controlled(
                context,
                security::Operation::Probe,
                AuditAction::Probe,
                &request_id,
                None,
            )?;
            let lifecycle = context.state.lifecycle()?;
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Readiness {
                    request_id,
                    ready: lifecycle == ServiceLifecycle::Ready,
                    lifecycle,
                },
                context.config.max_message_bytes,
            )?;
            Ok(RequestTerminalOutcome::Success)
        }
        Request::Cancel { request_id } => {
            let _permit = authorize_controlled(
                context,
                security::Operation::Cancel,
                AuditAction::Cancel,
                &request_id,
                None,
            )?;
            if let Some(entry) = context
                .cancelled
                .lock()
                .map_err(|_| NetworkError::LockPoisoned)?
                .get(&request_id)
            {
                if context.controls.is_none() || entry.principal == context.principal {
                    entry.token.store(true, Ordering::Release);
                } else {
                    let controls = context.controls.ok_or(NetworkError::InvalidConfiguration)?;
                    let principal = context
                        .principal
                        .as_ref()
                        .ok_or(NetworkError::PeerAuthenticationFailed)?;
                    record_terminal_audit(
                        controls,
                        principal,
                        AuditAction::Cancel,
                        AuditOutcome::Denied,
                        &request_id,
                    )?;
                    let delivery = write_permission_denied(
                        stream,
                        protocol_version,
                        &request_id,
                        context.config.max_message_bytes,
                    );
                    reconcile_response_delivery(
                        delivery,
                        controls,
                        AuditAction::Cancel,
                        AuditOutcome::Denied,
                        &request_id,
                        None,
                        None,
                    )?;
                    return Ok(RequestTerminalOutcome::Rejected);
                }
            }
            if let (Some(controls), Some(principal)) =
                (context.controls, context.principal.as_ref())
            {
                record_terminal_audit(
                    controls,
                    principal,
                    AuditAction::Cancel,
                    AuditOutcome::Succeeded,
                    &request_id,
                )?;
            }
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Cancelled {
                    request_id: request_id.clone(),
                },
                context.config.max_message_bytes,
            );
            if let Some(controls) = context.controls {
                reconcile_response_delivery(
                    delivery,
                    controls,
                    AuditAction::Cancel,
                    AuditOutcome::Succeeded,
                    &request_id,
                    None,
                    None,
                )?;
            } else {
                delivery?;
            }
            Ok(RequestTerminalOutcome::Success)
        }
        Request::Execute { request_id, query } => {
            if context.controls.is_some() {
                handle_controlled_execute(stream, context, protocol_version, request_id, &query)
            } else {
                handle_execute(stream, context, protocol_version, request_id, &query)
            }
        }
        Request::Administration {
            request_id,
            operation,
        } => handle_administration(stream, context, protocol_version, &request_id, operation),
    }
}

#[allow(clippy::too_many_lines)]
fn handle_administration<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    context: &RequestContext<'_, S>,
    protocol_version: ProtocolVersion,
    request_id: &str,
    operation: AdministrationRequest,
) -> Result<RequestTerminalOutcome, NetworkError> {
    let (authorization_operation, action) = match &operation {
        AdministrationRequest::Status {} => (security::Operation::Admin, AuditAction::Probe),
        AdministrationRequest::Drain {} => (security::Operation::Admin, AuditAction::Drain),
        AdministrationRequest::Snapshot {} => (security::Operation::Admin, AuditAction::Write),
        AdministrationRequest::Validate {} => (security::Operation::Admin, AuditAction::Read),
        AdministrationRequest::Backup { .. } => (security::Operation::Admin, AuditAction::Backup),
        AdministrationRequest::AuthorizationPolicyStatus {}
        | AdministrationRequest::ReplaceAuthorizationPolicy { .. } => {
            (security::Operation::Admin, AuditAction::AuthorizationPolicy)
        }
        AdministrationRequest::RevokePrincipal { .. } => {
            (security::Operation::Admin, AuditAction::PrincipalRevocation)
        }
    };
    if context.controls.is_none() || context.principal.is_none() {
        write_permission_denied(
            stream,
            protocol_version,
            request_id,
            context.config.max_message_bytes,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    }
    let operation_id = backup_operation_id(protocol_version, &operation, request_id);
    let _permit = authorize_controlled(
        context,
        authorization_operation,
        action,
        request_id,
        operation_id,
    )?
    .ok_or(NetworkError::InvalidConfiguration)?;
    let controls = context.controls.ok_or(NetworkError::InvalidConfiguration)?;
    let principal = context
        .principal
        .as_ref()
        .ok_or(NetworkError::PeerAuthenticationFailed)?;
    if matches!(
        &operation,
        AdministrationRequest::AuthorizationPolicyStatus {}
            | AdministrationRequest::ReplaceAuthorizationPolicy { .. }
            | AdministrationRequest::RevokePrincipal { .. }
    ) {
        return handle_policy_administration(
            stream,
            context,
            protocol_version,
            request_id,
            operation,
            action,
            controls,
            principal,
        );
    }
    let Some(administration) = context.administration else {
        record_terminal_audit_with_correlations(
            controls,
            principal,
            action,
            AuditOutcome::Failed,
            request_id,
            operation_id,
            None,
        )?;
        let delivery = write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Error {
                request_id: Some(request_id.to_owned()),
                code: StatusCode::Unavailable,
                message: "administrative operation is unavailable".to_owned(),
            },
            context.config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::Failed,
            request_id,
            operation_id,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    };
    match administration.execute(operation) {
        Ok(mut result) => {
            let artifact_id = match &result {
                AdministrationResponse::Backup { artifact_id, .. } => *artifact_id,
                _ => None,
            };
            if operation_id.is_some() && artifact_id.is_none() {
                record_terminal_audit_with_correlations(
                    controls,
                    principal,
                    action,
                    AuditOutcome::Failed,
                    request_id,
                    operation_id,
                    None,
                )?;
                let delivery = write_response_frame(
                    stream,
                    protocol_version,
                    &ResponseFrame::Error {
                        request_id: Some(request_id.to_owned()),
                        code: StatusCode::Internal,
                        message: "administrative operation failed".to_owned(),
                    },
                    context.config.max_message_bytes,
                );
                reconcile_response_delivery(
                    delivery,
                    controls,
                    action,
                    AuditOutcome::Failed,
                    request_id,
                    operation_id,
                    None,
                )?;
                return Ok(RequestTerminalOutcome::Rejected);
            }
            record_terminal_audit_with_correlations(
                controls,
                principal,
                action,
                AuditOutcome::Succeeded,
                request_id,
                operation_id,
                artifact_id,
            )?;
            if let AdministrationResponse::Backup {
                operation_id: response_operation_id,
                artifact_id: response_artifact_id,
                ..
            } = &mut result
            {
                if protocol_version >= ProtocolVersion::V4 {
                    *response_operation_id = operation_id;
                } else {
                    *response_operation_id = None;
                    *response_artifact_id = None;
                }
            }
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Administration {
                    request_id: request_id.to_owned(),
                    result,
                },
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::Succeeded,
                request_id,
                operation_id,
                artifact_id,
            )?;
            Ok(RequestTerminalOutcome::Success)
        }
        Err(error) => {
            let (code, message, audit_outcome) = match error {
                AdministrationError::Busy => (
                    StatusCode::ResourceExhausted,
                    "administrative operation is already active",
                    AuditOutcome::ResourceExhausted,
                ),
                AdministrationError::NotQuiescent => (
                    StatusCode::Unavailable,
                    "service must be drained and quiescent",
                    AuditOutcome::Failed,
                ),
                AdministrationError::InvalidArgument => (
                    StatusCode::InvalidArgument,
                    "administrative request is invalid",
                    AuditOutcome::Failed,
                ),
                AdministrationError::Failed => (
                    StatusCode::Internal,
                    "administrative operation failed",
                    AuditOutcome::Failed,
                ),
            };
            record_terminal_audit_with_correlations(
                controls,
                principal,
                action,
                audit_outcome,
                request_id,
                operation_id,
                None,
            )?;
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id.to_owned()),
                    code,
                    message: message.to_owned(),
                },
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                audit_outcome,
                request_id,
                operation_id,
                None,
            )?;
            Ok(RequestTerminalOutcome::Rejected)
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_policy_administration<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    context: &RequestContext<'_, S>,
    protocol_version: ProtocolVersion,
    request_id: &str,
    operation: AdministrationRequest,
    action: AuditAction,
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
) -> Result<RequestTerminalOutcome, NetworkError> {
    let result = match operation {
        AdministrationRequest::AuthorizationPolicyStatus {} => {
            controls.authorization.generation().map(|generation| {
                AdministrationResponse::AuthorizationPolicyStatus {
                    generation,
                    principals: controls.authorization.state_entries(),
                }
            })
        }
        AdministrationRequest::ReplaceAuthorizationPolicy {
            expected_generation,
            principals,
        } => {
            if principals.len() > MAX_POLICY_UPDATE_PRINCIPALS {
                Err(security::AuthorizationError::TooManyPrincipals)
            } else {
                security::AuthorizationPolicy::new(
                    principals.into_iter().map(PolicyUpdateEntry::into_entry),
                )
                .and_then(|policy| {
                    controls
                        .authorization
                        .replace_policy(expected_generation, policy)
                })
                .map(|mutation| {
                    AdministrationResponse::ReplaceAuthorizationPolicy {
                        generation: mutation.generation(),
                        principals: mutation.configured_principals(),
                    }
                })
            }
        }
        AdministrationRequest::RevokePrincipal {
            expected_generation,
            principal,
        } => controls
            .authorization
            .revoke_principal(expected_generation, &principal)
            .map(|mutation| AdministrationResponse::RevokePrincipal {
                generation: mutation.generation(),
                principals: mutation.configured_principals(),
            }),
        AdministrationRequest::Status {}
        | AdministrationRequest::Drain {}
        | AdministrationRequest::Snapshot {}
        | AdministrationRequest::Validate {}
        | AdministrationRequest::Backup { .. } => {
            return Err(NetworkError::InvalidConfiguration);
        }
    };
    match result {
        Ok(response) => {
            record_terminal_audit(
                controls,
                principal,
                action,
                AuditOutcome::Succeeded,
                request_id,
            )?;
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Administration {
                    request_id: request_id.to_owned(),
                    result: response,
                },
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::Succeeded,
                request_id,
                None,
                None,
            )?;
            Ok(RequestTerminalOutcome::Success)
        }
        Err(error) => {
            let code = match error {
                security::AuthorizationError::SynchronizationUnavailable
                | security::AuthorizationError::PolicyGenerationExhausted
                | security::AuthorizationError::PolicyPersistenceUnavailable => {
                    StatusCode::Internal
                }
                security::AuthorizationError::DuplicatePrincipal
                | security::AuthorizationError::EmptyPolicy
                | security::AuthorizationError::TooManyPrincipals
                | security::AuthorizationError::PolicyRequiresOperator
                | security::AuthorizationError::PolicyLimitOutOfRange
                | security::AuthorizationError::PolicyGenerationMismatch
                | security::AuthorizationError::InvalidPersistedPolicy
                | security::AuthorizationError::InvalidRequestWindow
                | security::AuthorizationError::ResponseByteLimitTooSmall
                | security::AuthorizationError::UnknownPrincipal
                | security::AuthorizationError::OperationDenied
                | security::AuthorizationError::ConcurrentRequestLimitExceeded
                | security::AuthorizationError::RequestRateLimitExceeded
                | security::AuthorizationError::ResultLimitExceeded
                | security::AuthorizationError::ResponseByteLimitExceeded
                | security::AuthorizationError::ClockMovedBackwards => StatusCode::InvalidArgument,
            };
            record_terminal_audit(
                controls,
                principal,
                action,
                AuditOutcome::Failed,
                request_id,
            )?;
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id.to_owned()),
                    code,
                    message: if code == StatusCode::Internal {
                        "authorization policy update failed".to_owned()
                    } else {
                        "authorization policy request is invalid".to_owned()
                    },
                },
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::Failed,
                request_id,
                None,
                None,
            )?;
            Ok(RequestTerminalOutcome::Rejected)
        }
    }
}

fn authorize_controlled<S: KeyValueStore>(
    context: &RequestContext<'_, S>,
    operation: security::Operation,
    action: AuditAction,
    request_id: &str,
    operation_id: Option<OperationId>,
) -> Result<Option<security::AdmissionPermit>, NetworkError> {
    let Some(controls) = context.controls else {
        return Ok(None);
    };
    let principal = context
        .principal
        .as_ref()
        .ok_or(NetworkError::PeerAuthenticationFailed)?;
    let correlation = AuditRequestId::from_sha256(Sha256::digest(request_id.as_bytes()).into());
    match controls.authorization.admit(principal, operation) {
        Ok(permit) => {
            record_audit_with_ids(
                controls,
                principal,
                action,
                AuditOutcome::Allowed,
                Some(correlation),
                operation_id,
                None,
            )?;
            Ok(Some(permit))
        }
        Err(error) => {
            let outcome = match error {
                security::AuthorizationError::ConcurrentRequestLimitExceeded
                | security::AuthorizationError::RequestRateLimitExceeded
                | security::AuthorizationError::ResultLimitExceeded
                | security::AuthorizationError::ResponseByteLimitExceeded => {
                    AuditOutcome::ResourceExhausted
                }
                security::AuthorizationError::DuplicatePrincipal
                | security::AuthorizationError::EmptyPolicy
                | security::AuthorizationError::TooManyPrincipals
                | security::AuthorizationError::PolicyRequiresOperator
                | security::AuthorizationError::PolicyLimitOutOfRange
                | security::AuthorizationError::PolicyGenerationMismatch
                | security::AuthorizationError::PolicyGenerationExhausted
                | security::AuthorizationError::InvalidPersistedPolicy
                | security::AuthorizationError::PolicyPersistenceUnavailable
                | security::AuthorizationError::InvalidRequestWindow
                | security::AuthorizationError::ResponseByteLimitTooSmall
                | security::AuthorizationError::UnknownPrincipal
                | security::AuthorizationError::OperationDenied
                | security::AuthorizationError::ClockMovedBackwards
                | security::AuthorizationError::SynchronizationUnavailable => AuditOutcome::Denied,
            };
            record_audit_with_ids(
                controls,
                principal,
                action,
                outcome,
                Some(correlation),
                operation_id,
                None,
            )?;
            Err(NetworkError::Authorization(error))
        }
    }
}

fn record_audit_with_correlation(
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: Option<AuditRequestId>,
) -> Result<(), NetworkError> {
    record_audit_with_ids(controls, principal, action, outcome, request_id, None, None)
}

fn record_audit_with_ids(
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: Option<AuditRequestId>,
    operation_id: Option<OperationId>,
    artifact_id: Option<ArtifactId>,
) -> Result<(), NetworkError> {
    let mut event = AuditEvent::new(
        controls.clock.now(),
        AuditActor::Certificate(CertificateFingerprint::from_sha256(
            *principal.fingerprint(),
        )),
        action,
        controls.audit_target(action),
        outcome,
        request_id,
    );
    if let Some(operation_id) = operation_id {
        event = event.with_correlations(operation_id, artifact_id);
    }
    controls
        .audit
        .record(event)
        .map_err(|_| NetworkError::AuditUnavailable)
}

fn record_boundary_rejection(
    principal: Option<&CertificatePrincipal>,
    controls: Option<&SecureRequestControls>,
    action: AuditAction,
    request_id: Option<&str>,
) -> Result<(), NetworkError> {
    let (Some(principal), Some(controls)) = (principal, controls) else {
        return Ok(());
    };
    let correlation = request_id.map(|request_id| {
        AuditRequestId::from_sha256(Sha256::digest(request_id.as_bytes()).into())
    });
    record_audit_with_correlation(
        controls,
        principal,
        action,
        AuditOutcome::Denied,
        correlation,
    )
}

fn write_permission_denied(
    stream: &mut dyn TransportIo,
    protocol_version: ProtocolVersion,
    request_id: &str,
    maximum: usize,
) -> Result<(), NetworkError> {
    write_response_frame(
        stream,
        protocol_version,
        &ResponseFrame::Error {
            request_id: Some(request_id.to_owned()),
            code: StatusCode::PermissionDenied,
            message: "request is not authorized".to_owned(),
        },
        maximum,
    )
}

fn read_request(
    stream: &mut dyn TransportIo,
    config: &ServerConfig,
    principal: Option<&CertificatePrincipal>,
    controls: Option<&SecureRequestControls>,
) -> Result<Option<RequestEnvelope>, NetworkError> {
    let payload = match read_frame_payload(stream, config.max_message_bytes) {
        Ok(payload) => payload,
        Err(NetworkError::FrameTooLarge { .. }) => {
            record_boundary_rejection(principal, controls, AuditAction::ProtocolValidation, None)?;
            write_response_frame(
                stream,
                CURRENT_PROTOCOL_VERSION,
                &ResponseFrame::Error {
                    request_id: None,
                    code: StatusCode::ResourceExhausted,
                    message: "request frame exceeds the configured limit".to_owned(),
                },
                config.max_message_bytes,
            )?;
            return Ok(None);
        }
        Err(error) => {
            let _ = write_response_frame(
                stream,
                CURRENT_PROTOCOL_VERSION,
                &ResponseFrame::Error {
                    request_id: None,
                    code: StatusCode::InvalidArgument,
                    message: "invalid request frame".to_owned(),
                },
                config.max_message_bytes,
            );
            return Err(error);
        }
    };
    let protocol_header = match decode_frame::<ProtocolHeader>(&payload) {
        Ok(header) => header,
        Err(error) => {
            record_boundary_rejection(principal, controls, AuditAction::ProtocolValidation, None)?;
            let _ = write_response_frame(
                stream,
                CURRENT_PROTOCOL_VERSION,
                &ResponseFrame::Error {
                    request_id: None,
                    code: StatusCode::InvalidArgument,
                    message: "invalid request frame".to_owned(),
                },
                config.max_message_bytes,
            );
            return Err(error);
        }
    };
    if !protocol_header.protocol_version.is_supported() {
        record_boundary_rejection(principal, controls, AuditAction::ProtocolValidation, None)?;
        write_response_frame(
            stream,
            CURRENT_PROTOCOL_VERSION,
            &ResponseFrame::Error {
                request_id: None,
                code: StatusCode::UnsupportedProtocolVersion,
                message: "unsupported protocol version".to_owned(),
            },
            config.max_message_bytes,
        )?;
        return Ok(None);
    }
    let protocol_version = protocol_header.protocol_version;
    let request = match decode_frame::<RequestEnvelope>(&payload) {
        Ok(request) => request,
        Err(error) => {
            record_boundary_rejection(principal, controls, AuditAction::ProtocolValidation, None)?;
            let _ = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: None,
                    code: StatusCode::InvalidArgument,
                    message: "invalid request frame".to_owned(),
                },
                config.max_message_bytes,
            );
            return Err(error);
        }
    };
    Ok(Some(request))
}

fn handle_execute<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    context: &RequestContext<'_, S>,
    protocol_version: ProtocolVersion,
    request_id: String,
    query: &str,
) -> Result<RequestTerminalOutcome, NetworkError> {
    let _request_guard = match context.state.admit_request(context.observer) {
        Ok(guard) => guard,
        Err(NetworkError::ServiceUnavailable) => {
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id),
                    code: StatusCode::Unavailable,
                    message: "service is not ready".to_owned(),
                },
                context.config.max_message_bytes,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
        Err(error) => return Err(error),
    };
    let token = Arc::new(AtomicBool::new(false));
    {
        let mut registry = context
            .cancelled
            .lock()
            .map_err(|_| NetworkError::LockPoisoned)?;
        match registry.entry(request_id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(CancellationEntry {
                    token: token.clone(),
                    principal: None,
                });
            }
            Entry::Occupied(_) => {
                write_response_frame(
                    stream,
                    protocol_version,
                    &ResponseFrame::Error {
                        request_id: Some(request_id),
                        code: StatusCode::InvalidArgument,
                        message: "request identifier is already active".to_owned(),
                    },
                    context.config.max_message_bytes,
                )?;
                return Ok(RequestTerminalOutcome::Rejected);
            }
        }
    }
    let result = handle_registered_execute(
        stream,
        context.router,
        context.config,
        &token,
        protocol_version,
        &request_id,
        query,
    );
    context
        .cancelled
        .lock()
        .map_err(|_| NetworkError::LockPoisoned)?
        .remove(&request_id);
    result
}

#[allow(clippy::too_many_lines)]
fn handle_controlled_execute<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    context: &RequestContext<'_, S>,
    protocol_version: ProtocolVersion,
    request_id: String,
    query: &str,
) -> Result<RequestTerminalOutcome, NetworkError> {
    let statement = match parse(query) {
        Ok(statement) => statement,
        Err(error) => {
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id),
                    code: StatusCode::InvalidArgument,
                    message: error.to_string(),
                },
                context.config.max_message_bytes,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
    };
    let (operation, action) = classify_statement(&statement);
    let Some(permit) = authorize_controlled(context, operation, action, &request_id, None)? else {
        return Err(NetworkError::InvalidConfiguration);
    };
    let controls = context.controls.ok_or(NetworkError::InvalidConfiguration)?;
    let principal = context
        .principal
        .ok_or(NetworkError::PeerAuthenticationFailed)?;
    if operation == security::Operation::WriteQuery {
        let minimum = result_frames(&request_id, Vec::new(), context.config.stream_chunk_size);
        let minimum_frame = minimum.first().ok_or(NetworkError::InvalidConfiguration)?;
        let payload = encode_response_frame(
            protocol_version,
            minimum_frame,
            context.config.max_message_bytes,
        )?;
        if permit
            .check_response_bytes(security::ResponseByteCount::new(
                FRAME_HEADER_BYTES.saturating_add(payload.len()),
            ))
            .is_err()
        {
            record_terminal_audit(
                controls,
                &principal,
                action,
                AuditOutcome::ResourceExhausted,
                &request_id,
            )?;
            let delivery = write_resource_exhausted(
                stream,
                protocol_version,
                &request_id,
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::ResourceExhausted,
                &request_id,
                None,
                None,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
    }
    let _service_guard = match context.state.admit_request(context.observer) {
        Ok(guard) => guard,
        Err(NetworkError::ServiceUnavailable) => {
            record_terminal_audit(
                controls,
                &principal,
                action,
                AuditOutcome::Failed,
                &request_id,
            )?;
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id.clone()),
                    code: StatusCode::Unavailable,
                    message: "service is not ready".to_owned(),
                },
                context.config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::Failed,
                &request_id,
                None,
                None,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
        Err(error) => return Err(error),
    };
    let token = Arc::new(AtomicBool::new(false));
    {
        let mut registry = context
            .cancelled
            .lock()
            .map_err(|_| NetworkError::LockPoisoned)?;
        match registry.entry(request_id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(CancellationEntry {
                    token: token.clone(),
                    principal: Some(principal),
                });
            }
            Entry::Occupied(_) => {
                record_terminal_audit(
                    controls,
                    &principal,
                    action,
                    AuditOutcome::Failed,
                    &request_id,
                )?;
                let delivery = write_response_frame(
                    stream,
                    protocol_version,
                    &ResponseFrame::Error {
                        request_id: Some(request_id.clone()),
                        code: StatusCode::InvalidArgument,
                        message: "request identifier is already active".to_owned(),
                    },
                    context.config.max_message_bytes,
                );
                reconcile_response_delivery(
                    delivery,
                    controls,
                    action,
                    AuditOutcome::Failed,
                    &request_id,
                    None,
                    None,
                )?;
                return Ok(RequestTerminalOutcome::Rejected);
            }
        }
    }
    let result = handle_registered_controlled_execute(
        stream,
        context.router,
        context.config,
        &token,
        protocol_version,
        &request_id,
        &statement,
        &permit,
        controls,
        &principal,
        operation,
        action,
    );
    context
        .cancelled
        .lock()
        .map_err(|_| NetworkError::LockPoisoned)?
        .remove(&request_id);
    result
}

fn classify_statement(statement: &Statement) -> (security::Operation, AuditAction) {
    match &statement.kind {
        StatementKind::Select { .. }
        | StatementKind::Neighbors { .. }
        | StatementKind::Similar { .. }
        | StatementKind::SpatialIntersects { .. }
        | StatementKind::FindNode { .. }
        | StatementKind::Explain(_) => (security::Operation::ReadQuery, AuditAction::Read),
        StatementKind::CreateTable { .. }
        | StatementKind::Insert { .. }
        | StatementKind::NodeCreate { .. }
        | StatementKind::EdgeCreate { .. }
        | StatementKind::EmbedStore { .. } => (security::Operation::WriteQuery, AuditAction::Write),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_registered_controlled_execute<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    router: &QueryRouter<S>,
    config: &ServerConfig,
    cancelled: &AtomicBool,
    protocol_version: ProtocolVersion,
    request_id: &str,
    statement: &Statement,
    permit: &security::AdmissionPermit,
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    operation: security::Operation,
    action: AuditAction,
) -> Result<RequestTerminalOutcome, NetworkError> {
    if cancelled.load(Ordering::Acquire) {
        record_terminal_audit(
            controls,
            principal,
            action,
            AuditOutcome::Failed,
            request_id,
        )?;
        let delivery = write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Cancelled {
                request_id: request_id.to_owned(),
            },
            config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::Failed,
            request_id,
            None,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Cancelled);
    }
    let result = match router.execute(statement) {
        Ok(result) => result,
        Err(error) => {
            let (code, message) = map_router_error(&error);
            record_terminal_audit(
                controls,
                principal,
                action,
                AuditOutcome::Failed,
                request_id,
            )?;
            let delivery = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id.to_owned()),
                    code,
                    message,
                },
                config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::Failed,
                request_id,
                None,
                None,
            )?;
            return Ok(router_error_outcome(code));
        }
    };
    if operation == security::Operation::ReadQuery && cancelled.load(Ordering::Acquire) {
        record_terminal_audit(
            controls,
            principal,
            action,
            AuditOutcome::Failed,
            request_id,
        )?;
        let delivery = write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Cancelled {
                request_id: request_id.to_owned(),
            },
            config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::Failed,
            request_id,
            None,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Cancelled);
    }
    let items = wire_items(result);
    if items.len() > config.max_results {
        record_terminal_audit(
            controls,
            principal,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
        )?;
        let delivery = write_resource_exhausted(
            stream,
            protocol_version,
            request_id,
            config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
            None,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    }
    if permit
        .check_result_count(security::ResultCount::new(items.len()))
        .is_err()
    {
        record_terminal_audit(
            controls,
            principal,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
        )?;
        let delivery = write_resource_exhausted(
            stream,
            protocol_version,
            request_id,
            config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
            None,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    }

    let (encoded, total_bytes) = match encode_result_stream(
        protocol_version,
        request_id,
        items,
        config,
        MAX_RESPONSE_STREAM_BYTES,
    ) {
        Ok(encoded) => encoded,
        Err(NetworkError::FrameTooLarge { .. } | NetworkError::ResponseStreamTooLarge { .. }) => {
            record_terminal_audit(
                controls,
                principal,
                action,
                AuditOutcome::ResourceExhausted,
                request_id,
            )?;
            let delivery = write_resource_exhausted(
                stream,
                protocol_version,
                request_id,
                config.max_message_bytes,
            );
            reconcile_response_delivery(
                delivery,
                controls,
                action,
                AuditOutcome::ResourceExhausted,
                request_id,
                None,
                None,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
        Err(error) => return Err(error),
    };
    if permit
        .check_response_bytes(security::ResponseByteCount::new(total_bytes))
        .is_err()
    {
        record_terminal_audit(
            controls,
            principal,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
        )?;
        let delivery = write_resource_exhausted(
            stream,
            protocol_version,
            request_id,
            config.max_message_bytes,
        );
        reconcile_response_delivery(
            delivery,
            controls,
            action,
            AuditOutcome::ResourceExhausted,
            request_id,
            None,
            None,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    }

    record_terminal_audit(
        controls,
        principal,
        action,
        AuditOutcome::Succeeded,
        request_id,
    )?;

    for payload in encoded {
        if cancelled.load(Ordering::Acquire) {
            let result = write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Cancelled {
                    request_id: request_id.to_owned(),
                },
                config.max_message_bytes,
            );
            reconcile_response_delivery(
                result,
                controls,
                action,
                AuditOutcome::Succeeded,
                request_id,
                None,
                None,
            )?;
            return Ok(RequestTerminalOutcome::Cancelled);
        }
        let result = write_encoded_frame(stream, &payload);
        reconcile_response_delivery(
            result,
            controls,
            action,
            AuditOutcome::Succeeded,
            request_id,
            None,
            None,
        )?;
    }
    Ok(RequestTerminalOutcome::Success)
}

fn record_terminal_audit(
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: &str,
) -> Result<(), NetworkError> {
    record_terminal_audit_with_correlations(
        controls, principal, action, outcome, request_id, None, None,
    )
}

fn record_terminal_audit_with_correlations(
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: &str,
    operation_id: Option<OperationId>,
    artifact_id: Option<ArtifactId>,
) -> Result<(), NetworkError> {
    let correlation = AuditRequestId::from_sha256(Sha256::digest(request_id.as_bytes()).into());
    record_terminal_audit_with_id(
        controls,
        principal,
        action,
        outcome,
        correlation,
        operation_id,
        artifact_id,
    )
}

fn record_terminal_audit_with_id(
    controls: &SecureRequestControls,
    principal: &CertificatePrincipal,
    action: AuditAction,
    outcome: AuditOutcome,
    correlation: AuditRequestId,
    operation_id: Option<OperationId>,
    artifact_id: Option<ArtifactId>,
) -> Result<(), NetworkError> {
    let result = record_audit_with_ids(
        controls,
        principal,
        action,
        outcome,
        Some(correlation),
        operation_id,
        artifact_id,
    );
    if result.is_err() {
        let record = ReconciliationRecord::new(
            controls.clock.now(),
            ReconciliationBoundary::TerminalAuditDeliveryFailed,
            action,
            outcome,
            correlation,
            operation_id,
            artifact_id,
        );
        let _ = controls.audit.record_reconciliation(record);
        return Err(NetworkError::AuditCompletionUnavailable);
    }
    Ok(())
}

fn opaque_audit_correlation() -> Result<AuditRequestId, NetworkError> {
    let mut correlation = [0_u8; 32];
    getrandom::fill(&mut correlation).map_err(|_| NetworkError::EntropyUnavailable)?;
    Ok(AuditRequestId::from_sha256(correlation))
}

fn record_response_delivery_failure(
    controls: &SecureRequestControls,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: &str,
    operation_id: Option<OperationId>,
    artifact_id: Option<ArtifactId>,
) -> Result<(), NetworkError> {
    let request_id = AuditRequestId::from_sha256(Sha256::digest(request_id.as_bytes()).into());
    controls
        .audit
        .record_reconciliation(ReconciliationRecord::new(
            controls.clock.now(),
            ReconciliationBoundary::ResponseDeliveryFailed,
            action,
            outcome,
            request_id,
            operation_id,
            artifact_id,
        ))
        .map_err(|_| NetworkError::AuditCompletionUnavailable)
}

fn reconcile_response_delivery<T>(
    result: Result<T, NetworkError>,
    controls: &SecureRequestControls,
    action: AuditAction,
    outcome: AuditOutcome,
    request_id: &str,
    operation_id: Option<OperationId>,
    artifact_id: Option<ArtifactId>,
) -> Result<T, NetworkError> {
    if result.is_err() {
        record_response_delivery_failure(
            controls,
            action,
            outcome,
            request_id,
            operation_id,
            artifact_id,
        )?;
    }
    result
}

fn backup_operation_id(
    protocol_version: ProtocolVersion,
    operation: &AdministrationRequest,
    request_id: &str,
) -> Option<OperationId> {
    if protocol_version < ProtocolVersion::V4
        || !matches!(operation, AdministrationRequest::Backup { .. })
    {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(BACKUP_OPERATION_ID_DOMAIN);
    hasher.update(
        u64::try_from(request_id.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(request_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Some(OperationId::from_bytes(bytes))
}

fn result_frames(request_id: &str, items: Vec<WireItem>, chunk_size: usize) -> Vec<ResponseFrame> {
    if items.is_empty() {
        return vec![ResponseFrame::Chunk {
            request_id: request_id.to_owned(),
            sequence: 0,
            items,
            done: true,
        }];
    }
    let chunk_count = items.len().div_ceil(chunk_size);
    items
        .chunks(chunk_size)
        .enumerate()
        .map(|(sequence, chunk)| ResponseFrame::Chunk {
            request_id: request_id.to_owned(),
            sequence,
            items: chunk.to_vec(),
            done: sequence + 1 == chunk_count,
        })
        .collect()
}

fn write_resource_exhausted(
    stream: &mut dyn TransportIo,
    protocol_version: ProtocolVersion,
    request_id: &str,
    maximum: usize,
) -> Result<(), NetworkError> {
    write_response_frame(
        stream,
        protocol_version,
        &ResponseFrame::Error {
            request_id: Some(request_id.to_owned()),
            code: StatusCode::ResourceExhausted,
            message: "query result exceeds the configured limit".to_owned(),
        },
        maximum,
    )
}

fn handle_registered_execute<S: KeyValueStore>(
    stream: &mut dyn TransportIo,
    router: &QueryRouter<S>,
    config: &ServerConfig,
    cancelled: &AtomicBool,
    protocol_version: ProtocolVersion,
    request_id: &str,
    query: &str,
) -> Result<RequestTerminalOutcome, NetworkError> {
    if cancelled.load(Ordering::Acquire) {
        write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Cancelled {
                request_id: request_id.to_owned(),
            },
            config.max_message_bytes,
        )?;
        return Ok(RequestTerminalOutcome::Cancelled);
    }
    let result = match router.execute_text(query) {
        Ok(result) => result,
        Err(error) => {
            let (code, message) = map_router_error(&error);
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Error {
                    request_id: Some(request_id.to_owned()),
                    code,
                    message,
                },
                config.max_message_bytes,
            )?;
            return Ok(router_error_outcome(code));
        }
    };
    if cancelled.load(Ordering::Acquire) {
        write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Cancelled {
                request_id: request_id.to_owned(),
            },
            config.max_message_bytes,
        )?;
        return Ok(RequestTerminalOutcome::Cancelled);
    }
    let items = wire_items(result);
    if items.len() > config.max_results {
        write_response_frame(
            stream,
            protocol_version,
            &ResponseFrame::Error {
                request_id: Some(request_id.to_owned()),
                code: StatusCode::ResourceExhausted,
                message: "query result exceeds the configured limit".to_owned(),
            },
            config.max_message_bytes,
        )?;
        return Ok(RequestTerminalOutcome::Rejected);
    }
    let (encoded, _) = match encode_result_stream(
        protocol_version,
        request_id,
        items,
        config,
        MAX_RESPONSE_STREAM_BYTES,
    ) {
        Ok(encoded) => encoded,
        Err(NetworkError::FrameTooLarge { .. } | NetworkError::ResponseStreamTooLarge { .. }) => {
            write_resource_exhausted(
                stream,
                protocol_version,
                request_id,
                config.max_message_bytes,
            )?;
            return Ok(RequestTerminalOutcome::Rejected);
        }
        Err(error) => return Err(error),
    };
    for payload in encoded {
        if cancelled.load(Ordering::Acquire) {
            write_response_frame(
                stream,
                protocol_version,
                &ResponseFrame::Cancelled {
                    request_id: request_id.to_owned(),
                },
                config.max_message_bytes,
            )?;
            return Ok(RequestTerminalOutcome::Cancelled);
        }
        write_encoded_frame(stream, &payload)?;
    }
    Ok(RequestTerminalOutcome::Success)
}

fn encode_result_stream(
    protocol_version: ProtocolVersion,
    request_id: &str,
    items: Vec<WireItem>,
    config: &ServerConfig,
    maximum_stream_bytes: usize,
) -> Result<(Vec<Vec<u8>>, usize), NetworkError> {
    let chunk_count = items.len().max(1).div_ceil(config.stream_chunk_size);
    let mut encoded = Vec::with_capacity(chunk_count);
    let mut total_bytes = 0_usize;
    let mut items = items.into_iter();
    for sequence in 0..chunk_count {
        let frame = ResponseFrame::Chunk {
            request_id: request_id.to_owned(),
            sequence,
            items: items.by_ref().take(config.stream_chunk_size).collect(),
            done: sequence + 1 == chunk_count,
        };
        let payload = encode_response_frame(protocol_version, &frame, config.max_message_bytes)?;
        let measured_total = total_bytes
            .checked_add(FRAME_HEADER_BYTES)
            .and_then(|total| total.checked_add(payload.len()))
            .ok_or(NetworkError::ResponseStreamTooLarge {
                length: usize::MAX,
                maximum: maximum_stream_bytes,
            })?;
        if measured_total > maximum_stream_bytes {
            return Err(NetworkError::ResponseStreamTooLarge {
                length: measured_total,
                maximum: maximum_stream_bytes,
            });
        }
        total_bytes = measured_total;
        encoded.push(payload);
    }
    Ok((encoded, total_bytes))
}

const fn router_error_outcome(code: StatusCode) -> RequestTerminalOutcome {
    match code {
        StatusCode::InvalidArgument
        | StatusCode::Unauthenticated
        | StatusCode::PermissionDenied
        | StatusCode::ResourceExhausted
        | StatusCode::Unavailable
        | StatusCode::UnsupportedProtocolVersion => RequestTerminalOutcome::Rejected,
        StatusCode::Cancelled => RequestTerminalOutcome::Cancelled,
        StatusCode::DeadlineExceeded | StatusCode::Internal => RequestTerminalOutcome::Error,
    }
}

fn reject_connection(mut stream: TcpStream, config: &ServerConfig) -> Result<(), NetworkError> {
    stream.set_write_timeout(Some(config.write_timeout))?;
    write_response_frame(
        &mut stream,
        CURRENT_PROTOCOL_VERSION,
        &ResponseFrame::Error {
            request_id: None,
            code: StatusCode::Unavailable,
            message: "connection limit reached".to_owned(),
        },
        config.max_message_bytes,
    )
}

fn wire_items(result: QueryResult) -> Vec<WireItem> {
    match result {
        QueryResult::Rows(rows) => rows
            .into_iter()
            .map(|row| WireItem {
                kind: "row".to_owned(),
                key: Some(row.id().get().to_string()),
                fields: row
                    .row()
                    .iter()
                    .map(|(name, value)| (name.to_owned(), value.clone()))
                    .collect(),
                score: None,
                text: None,
            })
            .collect(),
        QueryResult::Nodes(nodes) => nodes
            .into_iter()
            .map(|node| WireItem {
                kind: "node".to_owned(),
                key: Some(node.key().as_str().to_owned()),
                fields: node.properties().clone(),
                score: None,
                text: Some(node.label().to_owned()),
            })
            .collect(),
        QueryResult::Paths(paths) => paths
            .into_iter()
            .map(|path| WireItem {
                kind: "path".to_owned(),
                key: None,
                fields: BTreeMap::new(),
                score: None,
                text: Some(
                    path.into_iter()
                        .map(|key| key.as_str().to_owned())
                        .collect::<Vec<_>>()
                        .join(" -> "),
                ),
            })
            .collect(),
        QueryResult::SimilarItems(results) | QueryResult::Unified(results) => results
            .into_iter()
            .map(|result| WireItem {
                kind: "entity".to_owned(),
                key: Some(result.entity().key().as_str().to_owned()),
                fields: result.entity().properties().clone(),
                score: result.score().map(moirai_vector_engine::RankedScore::value),
                text: Some(format!("{:?}", result.provenance())),
            })
            .collect(),
        QueryResult::Count(count) => vec![WireItem {
            kind: "count".to_owned(),
            key: None,
            fields: BTreeMap::new(),
            score: None,
            text: Some(count.to_string()),
        }],
        QueryResult::EmptyWrite => Vec::new(),
        QueryResult::Plan(plan) => vec![WireItem {
            kind: "plan".to_owned(),
            key: None,
            fields: BTreeMap::new(),
            score: None,
            text: Some(plan.to_string()),
        }],
    }
}

fn map_router_error(error: &RouterError) -> (StatusCode, String) {
    let code = match error {
        RouterError::SpatialQueriesDisabled => StatusCode::PermissionDenied,
        RouterError::Parse(_)
        | RouterError::ArityMismatch { .. }
        | RouterError::UnknownColumn(_)
        | RouterError::InvalidExpression(_)
        | RouterError::InvalidSpatialQuery(_)
        | RouterError::NotPlannable => StatusCode::InvalidArgument,
        RouterError::ResultLimitExceeded { .. } => StatusCode::ResourceExhausted,
        RouterError::TimeLimitExceeded { .. } => StatusCode::DeadlineExceeded,
        RouterError::Relational(_)
        | RouterError::Unified(_)
        | RouterError::Spatial(_)
        | RouterError::SpatialSourceChanged(_)
        | RouterError::Tensor(_)
        | RouterError::Vector(_) => StatusCode::Internal,
    };
    let message = if code == StatusCode::Internal {
        "query execution failed".to_owned()
    } else {
        error.to_string()
    };
    (code, message)
}

fn validate_config(config: &ServerConfig, tls: bool) -> Result<(), NetworkError> {
    if config.authentication_token.is_empty() != tls
        || config.max_message_bytes < MIN_MESSAGE_BYTES
        || config.max_message_bytes > usize::try_from(u32::MAX).unwrap_or(usize::MAX)
        || config.max_results == 0
        || config.stream_chunk_size == 0
        || config.max_connections == 0
        || config.read_timeout.is_zero()
        || config.write_timeout.is_zero()
    {
        Err(NetworkError::InvalidConfiguration)
    } else {
        Ok(())
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let maximum = left.len().max(right.len());
    for index in 0..maximum {
        let left = left.get(index).copied().unwrap_or(0);
        let right = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

fn read_frame_with_size<T: DeserializeOwned>(
    stream: &mut dyn TransportIo,
    maximum: usize,
) -> Result<(T, usize), NetworkError> {
    let payload = read_frame_payload(stream, maximum)?;
    let frame_bytes = FRAME_HEADER_BYTES.checked_add(payload.len()).ok_or(
        NetworkError::ResponseStreamTooLarge {
            length: usize::MAX,
            maximum: MAX_RESPONSE_STREAM_BYTES,
        },
    )?;
    Ok((decode_frame(&payload)?, frame_bytes))
}

fn read_frame_payload(
    stream: &mut dyn TransportIo,
    maximum: usize,
) -> Result<Vec<u8>, NetworkError> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    stream.read_exact(&mut header)?;
    let length = decode_frame_length(header, maximum)?;
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

/// Decodes and validates a network frame length before payload allocation.
///
/// This is the complete allocation-admission boundary for the four-byte,
/// big-endian transport header. Callers must not allocate or read the payload
/// until this function succeeds.
///
/// # Errors
///
/// Returns [`NetworkError::FrameTooLarge`] when the declared length exceeds
/// `maximum` or cannot be represented by the current platform.
pub fn decode_frame_length(
    header: [u8; FRAME_HEADER_BYTES],
    maximum: usize,
) -> Result<usize, NetworkError> {
    let declared = u32::from_be_bytes(header);
    let length = usize::try_from(declared).map_err(|_| NetworkError::FrameTooLarge {
        length: usize::MAX,
        maximum,
    })?;
    if length > maximum {
        return Err(NetworkError::FrameTooLarge { length, maximum });
    }
    Ok(length)
}

fn decode_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, NetworkError> {
    Ok(serde_json::from_slice(payload)?)
}

fn write_frame<T: Serialize>(
    stream: &mut dyn TransportIo,
    value: &T,
    maximum: usize,
) -> Result<(), NetworkError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > maximum {
        return Err(NetworkError::FrameTooLarge {
            length: payload.len(),
            maximum,
        });
    }
    let length = u32::try_from(payload.len()).map_err(|_| NetworkError::FrameTooLarge {
        length: payload.len(),
        maximum,
    })?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

fn write_response_frame(
    stream: &mut dyn TransportIo,
    protocol_version: ProtocolVersion,
    response: &ResponseFrame,
    maximum: usize,
) -> Result<(), NetworkError> {
    debug_assert!(protocol_version.is_supported());
    write_frame(
        stream,
        &ResponseEnvelopeRef {
            protocol_version,
            response,
        },
        maximum,
    )
}

fn encode_response_frame(
    protocol_version: ProtocolVersion,
    response: &ResponseFrame,
    maximum: usize,
) -> Result<Vec<u8>, NetworkError> {
    debug_assert!(protocol_version.is_supported());
    let payload = serde_json::to_vec(&ResponseEnvelopeRef {
        protocol_version,
        response,
    })?;
    if payload.len() > maximum {
        return Err(NetworkError::Authorization(
            security::AuthorizationError::ResponseByteLimitExceeded,
        ));
    }
    Ok(payload)
}

fn write_encoded_frame(stream: &mut dyn TransportIo, payload: &[u8]) -> Result<(), NetworkError> {
    let length = u32::try_from(payload.len()).map_err(|_| NetworkError::FrameTooLarge {
        length: payload.len(),
        maximum: usize::try_from(u32::MAX).unwrap_or(usize::MAX),
    })?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

/// Blocking client for the bounded request protocol.
#[derive(Clone)]
pub struct Client {
    address: SocketAddr,
    authentication_token: String,
    timeout: Duration,
    max_message_bytes: usize,
    max_results: usize,
    protocol_version: ProtocolVersion,
    transport: ClientTransport,
}

#[derive(Clone)]
enum ClientTransport {
    Plaintext,
    Tls(ClientTlsConfig),
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("address", &self.address)
            .field("authentication_token", &"[redacted]")
            .field("timeout", &self.timeout)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("max_results", &self.max_results)
            .field("protocol_version", &self.protocol_version)
            .field(
                "transport",
                &if matches!(self.transport, ClientTransport::Tls(_)) {
                    "tls"
                } else {
                    "plaintext"
                },
            )
            .finish()
    }
}

impl Client {
    /// Creates a client with explicit transport bounds.
    /// The timeout covers one complete request, including connection and all frames.
    #[must_use]
    pub const fn new(
        address: SocketAddr,
        authentication_token: String,
        timeout: Duration,
        max_message_bytes: usize,
        max_results: usize,
    ) -> Self {
        Self {
            address,
            authentication_token,
            timeout,
            max_message_bytes,
            max_results,
            protocol_version: CURRENT_PROTOCOL_VERSION,
            transport: ClientTransport::Plaintext,
        }
    }

    /// Creates a mutually authenticated TLS 1.3 client with explicit bounds.
    ///
    /// The legacy token field is sent empty; the server derives identity from
    /// the client certificate.
    /// The timeout covers connection, TLS handshake, and the complete response.
    #[must_use]
    pub const fn new_tls(
        address: SocketAddr,
        tls: ClientTlsConfig,
        timeout: Duration,
        max_message_bytes: usize,
        max_results: usize,
    ) -> Self {
        Self {
            address,
            authentication_token: String::new(),
            timeout,
            max_message_bytes,
            max_results,
            protocol_version: CURRENT_PROTOCOL_VERSION,
            transport: ClientTransport::Tls(tls),
        }
    }

    /// Returns the wire-format version used for requests and expected in
    /// responses.
    #[must_use]
    pub const fn protocol_version(&self) -> ProtocolVersion {
        self.protocol_version
    }

    /// Selects a supported wire-format version for subsequent requests.
    ///
    /// # Errors
    ///
    /// Returns an error when `protocol_version` is not present in
    /// [`SUPPORTED_PROTOCOL_VERSIONS`].
    pub fn with_protocol_version(
        mut self,
        protocol_version: ProtocolVersion,
    ) -> Result<Self, NetworkError> {
        if !protocol_version.is_supported() {
            return Err(NetworkError::UnsupportedProtocolVersion {
                version: protocol_version.value(),
            });
        }
        self.protocol_version = protocol_version;
        Ok(self)
    }

    /// Checks service liveness.
    ///
    /// # Errors
    ///
    /// Returns an error for transport, protocol, authentication, or status
    /// failures.
    pub fn health(&self, request_id: impl Into<String>) -> Result<bool, NetworkError> {
        let frames = self.request(Request::Health {
            request_id: request_id.into(),
        })?;
        match frames.as_slice() {
            [ResponseFrame::Health { healthy, .. }] => Ok(*healthy),
            [ResponseFrame::Error { code, message, .. }] => Err(NetworkError::Remote {
                code: *code,
                message: message.clone(),
            }),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    }

    /// Checks authenticated service liveness and returns its lifecycle.
    ///
    /// # Errors
    ///
    /// Returns an error for transport, protocol, authentication, or status
    /// failures.
    pub fn liveness(&self, request_id: impl Into<String>) -> Result<LivenessStatus, NetworkError> {
        let frames = self.request(Request::Liveness {
            request_id: request_id.into(),
        })?;
        match frames.as_slice() {
            [
                ResponseFrame::Liveness {
                    live, lifecycle, ..
                },
            ] => Ok(LivenessStatus {
                live: *live,
                lifecycle: *lifecycle,
            }),
            [ResponseFrame::Error { code, message, .. }] => Err(NetworkError::Remote {
                code: *code,
                message: message.clone(),
            }),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    }

    /// Checks authenticated execution readiness and returns its lifecycle.
    ///
    /// # Errors
    ///
    /// Returns an error for transport, protocol, authentication, or status
    /// failures.
    pub fn readiness(
        &self,
        request_id: impl Into<String>,
    ) -> Result<ReadinessStatus, NetworkError> {
        let frames = self.request(Request::Readiness {
            request_id: request_id.into(),
        })?;
        match frames.as_slice() {
            [
                ResponseFrame::Readiness {
                    ready, lifecycle, ..
                },
            ] => Ok(ReadinessStatus {
                ready: *ready,
                lifecycle: *lifecycle,
            }),
            [ResponseFrame::Error { code, message, .. }] => Err(NetworkError::Remote {
                code: *code,
                message: message.clone(),
            }),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    }

    /// Executes a query and collects bounded streaming chunks.
    ///
    /// # Errors
    ///
    /// Returns an error for transport, protocol, server status, or client result
    /// limits.
    pub fn execute(
        &self,
        request_id: impl Into<String>,
        query: impl Into<String>,
    ) -> Result<Vec<WireItem>, NetworkError> {
        let frames = self.request(Request::Execute {
            request_id: request_id.into(),
            query: query.into(),
        })?;
        let mut items = Vec::new();
        for frame in frames {
            match frame {
                ResponseFrame::Chunk { items: chunk, .. } => {
                    if items.len().saturating_add(chunk.len()) > self.max_results {
                        return Err(NetworkError::ResultLimitExceeded);
                    }
                    items.extend(chunk);
                }
                ResponseFrame::Error { code, message, .. } => {
                    return Err(NetworkError::Remote { code, message });
                }
                ResponseFrame::Cancelled { .. } => return Err(NetworkError::Cancelled),
                ResponseFrame::Health { .. }
                | ResponseFrame::Liveness { .. }
                | ResponseFrame::Readiness { .. }
                | ResponseFrame::Administration { .. } => {
                    return Err(NetworkError::UnexpectedResponse);
                }
            }
        }
        Ok(items)
    }

    /// Sends cancellation for a request identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for transport, protocol, or server status failures.
    pub fn cancel(&self, request_id: impl Into<String>) -> Result<(), NetworkError> {
        let request_id = request_id.into();
        let frames = self.request(Request::Cancel {
            request_id: request_id.clone(),
        })?;
        match frames.as_slice() {
            [ResponseFrame::Cancelled { request_id: actual }] if actual == &request_id => Ok(()),
            [ResponseFrame::Error { code, message, .. }] => Err(NetworkError::Remote {
                code: *code,
                message: message.clone(),
            }),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    }

    /// Executes an operator-only protocol-v3 administrative request.
    ///
    /// # Errors
    ///
    /// Returns an error for an older selected protocol, transport failure,
    /// authorization rejection, or administrative failure.
    pub fn administer(
        &self,
        request_id: impl Into<String>,
        operation: AdministrationRequest,
    ) -> Result<AdministrationResponse, NetworkError> {
        let request_id = request_id.into();
        let frames = self.request(Request::Administration {
            request_id: request_id.clone(),
            operation,
        })?;
        match frames.as_slice() {
            [
                ResponseFrame::Administration {
                    request_id: actual,
                    result,
                },
            ] if actual == &request_id => Ok(result.clone()),
            [ResponseFrame::Error { code, message, .. }] => Err(NetworkError::Remote {
                code: *code,
                message: message.clone(),
            }),
            _ => Err(NetworkError::UnexpectedResponse),
        }
    }

    fn request(&self, request: Request) -> Result<Vec<ResponseFrame>, NetworkError> {
        if self.timeout.is_zero() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "zero client timeout").into());
        }
        let deadline = Instant::now().checked_add(self.timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "unrepresentable client timeout",
            )
        })?;
        let mut stream = TcpStream::connect_timeout(&self.address, self.timeout)?;
        let mut bounded = DeadlineIo {
            stream: &mut stream,
            deadline,
        };
        bounded.remaining()?;
        match &self.transport {
            ClientTransport::Plaintext => self.request_over(&mut bounded, request, deadline),
            ClientTransport::Tls(tls) => {
                let mut connection =
                    rustls::ClientConnection::new(tls.config.clone(), tls.server_name.clone())
                        .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
                while connection.is_handshaking() {
                    connection
                        .complete_io(&mut bounded)
                        .map_err(|_| NetworkError::TlsHandshakeFailed)?;
                }
                let mut secured = rustls::Stream::new(&mut connection, &mut bounded);
                self.request_over(&mut secured, request, deadline)
            }
        }
    }

    fn request_over(
        &self,
        stream: &mut dyn TransportIo,
        request: Request,
        deadline: Instant,
    ) -> Result<Vec<ResponseFrame>, NetworkError> {
        check_client_deadline(deadline)?;
        let expected_request_id = request.request_id().to_owned();
        write_frame(
            stream,
            &RequestEnvelope {
                protocol_version: self.protocol_version,
                authentication_token: if matches!(self.transport, ClientTransport::Tls(_)) {
                    String::new()
                } else {
                    self.authentication_token.clone()
                },
                request,
            },
            self.max_message_bytes,
        )?;
        let mut frames = Vec::new();
        let mut expected_sequence = 0;
        let mut received_items = 0_usize;
        let mut received_response_bytes = 0_usize;
        loop {
            check_client_deadline(deadline)?;
            let (envelope, frame_bytes) =
                read_frame_with_size::<ResponseEnvelope>(stream, self.max_message_bytes)?;
            check_client_deadline(deadline)?;
            received_response_bytes = received_response_bytes.checked_add(frame_bytes).ok_or(
                NetworkError::ResponseStreamTooLarge {
                    length: usize::MAX,
                    maximum: MAX_RESPONSE_STREAM_BYTES,
                },
            )?;
            if received_response_bytes > MAX_RESPONSE_STREAM_BYTES {
                return Err(NetworkError::ResponseStreamTooLarge {
                    length: received_response_bytes,
                    maximum: MAX_RESPONSE_STREAM_BYTES,
                });
            }
            if envelope.protocol_version != self.protocol_version
                || !envelope.protocol_version.is_supported()
            {
                return Err(NetworkError::UnexpectedResponse);
            }
            let frame = envelope.response;
            if !frame.is_supported_by(self.protocol_version) {
                return Err(NetworkError::UnexpectedResponse);
            }
            if response_request_id(&frame)
                .is_some_and(|actual| actual != expected_request_id.as_str())
            {
                return Err(NetworkError::UnexpectedResponse);
            }
            if let ResponseFrame::Chunk {
                sequence,
                items,
                done,
                ..
            } = &frame
            {
                if *sequence != expected_sequence {
                    return Err(NetworkError::UnexpectedResponse);
                }
                if items.is_empty() && !done {
                    return Err(NetworkError::UnexpectedResponse);
                }
                received_items = received_items.saturating_add(items.len());
                if received_items > self.max_results {
                    return Err(NetworkError::ResultLimitExceeded);
                }
                expected_sequence += 1;
            }
            let done = matches!(
                frame,
                ResponseFrame::Health { .. }
                    | ResponseFrame::Liveness { .. }
                    | ResponseFrame::Readiness { .. }
                    | ResponseFrame::Error { .. }
                    | ResponseFrame::Cancelled { .. }
                    | ResponseFrame::Administration { .. }
                    | ResponseFrame::Chunk { done: true, .. }
            );
            frames.push(frame);
            if done {
                check_client_deadline(deadline)?;
                return Ok(frames);
            }
        }
    }
}

fn check_client_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "client request deadline exceeded",
        ))
    } else {
        Ok(())
    }
}

fn response_request_id(frame: &ResponseFrame) -> Option<&str> {
    match frame {
        ResponseFrame::Health { request_id, .. }
        | ResponseFrame::Liveness { request_id, .. }
        | ResponseFrame::Readiness { request_id, .. }
        | ResponseFrame::Chunk { request_id, .. }
        | ResponseFrame::Cancelled { request_id }
        | ResponseFrame::Administration { request_id, .. } => Some(request_id),
        ResponseFrame::Error { request_id, .. } => request_id.as_deref(),
    }
}

/// Errors raised by framing, service execution, or the blocking client.
#[derive(Debug, Error)]
pub enum NetworkError {
    /// Server configuration contains a zero, empty, or unencodable bound.
    #[error("invalid server configuration")]
    InvalidConfiguration,
    /// The operating system could not provide an opaque audit correlation.
    #[error("operating-system entropy is unavailable")]
    EntropyUnavailable,
    /// Certificate, key, trust root, or TLS policy validation failed.
    #[error("invalid TLS configuration")]
    InvalidTlsConfiguration,
    /// The TLS handshake failed before any request was decoded.
    #[error("TLS handshake failed")]
    TlsHandshakeFailed,
    /// A validated peer certificate did not map to an allowed principal.
    #[error("peer authentication failed")]
    PeerAuthenticationFailed,
    /// Authorization policy rejected the authenticated request.
    #[error(transparent)]
    Authorization(#[from] security::AuthorizationError),
    /// The security audit destination could not accept a required event.
    #[error("security audit destination is unavailable")]
    AuditUnavailable,
    /// Execution reached an outcome that the audit destination could not record.
    #[error("security audit outcome is unavailable; execution may have completed")]
    AuditCompletionUnavailable,
    /// A client was configured with a version this build cannot encode.
    #[error("unsupported local protocol version {version}")]
    UnsupportedProtocolVersion {
        /// Unsupported numeric wire value.
        version: u16,
    },
    /// A frame exceeded a local bound.
    #[error("frame size {length} exceeds limit {maximum}")]
    FrameTooLarge {
        /// Encoded or declared frame length.
        length: usize,
        /// Configured maximum.
        maximum: usize,
    },
    /// A complete encoded query response exceeded the global byte bound.
    #[error("response stream size {length} exceeds limit {maximum}")]
    ResponseStreamTooLarge {
        /// Encoded bytes measured through the frame that crossed the bound.
        length: usize,
        /// Global complete-response byte limit.
        maximum: usize,
    },
    /// The client would exceed its result bound.
    #[error("client result limit exceeded")]
    ResultLimitExceeded,
    /// The server cancelled the request.
    #[error("request was cancelled")]
    Cancelled,
    /// A response did not match the request protocol.
    #[error("unexpected response frame")]
    UnexpectedResponse,
    /// A synchronization primitive was poisoned.
    #[error("network state lock is poisoned")]
    LockPoisoned,
    /// A lifecycle transition would violate the service state machine.
    #[error("invalid service lifecycle transition from {from:?} to {to:?}")]
    InvalidServiceTransition {
        /// State observed before the rejected transition.
        from: ServiceLifecycle,
        /// Requested state.
        to: ServiceLifecycle,
    },
    /// Execution admission was attempted while the service was not ready.
    #[error("service is not ready")]
    ServiceUnavailable,
    /// Graceful shutdown did not finish before the caller's deadline.
    #[error(
        "shutdown deadline exceeded with {active_connections} active connections and {active_requests} active requests"
    )]
    ShutdownDeadlineExceeded {
        /// Connection handlers still running at the deadline.
        active_connections: usize,
        /// Admitted execution requests still running at the deadline.
        active_requests: usize,
    },
    /// The listener thread panicked during shutdown.
    #[error("server listener thread panicked")]
    ServerThreadPanicked,
    /// The server returned a structured status.
    #[error("remote {code:?}: {message}")]
    Remote {
        /// Stable status code.
        code: StatusCode,
        /// Server detail.
        message: String,
    },
    /// Socket I/O failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// JSON framing failed.
    #[error(transparent)]
    Codec(#[from] serde_json::Error),
}

impl NetworkError {
    /// Classifies only an exact remote admission rejection, never a quota or
    /// transport failure. Callers requiring authenticated evidence must use TLS.
    /// Older peers' generic resource-limit messages deliberately return `None`.
    #[must_use]
    pub fn admission_rejection(&self) -> Option<AdmissionRejection> {
        match self {
            Self::Remote {
                code: StatusCode::ResourceExhausted,
                message,
            } if message == ADMISSION_CONCURRENCY_MESSAGE => {
                Some(AdmissionRejection::ConcurrencyLimit)
            }
            Self::Remote {
                code: StatusCode::ResourceExhausted,
                message,
            } if message == ADMISSION_RATE_MESSAGE => Some(AdmissionRejection::RateLimit),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::AtomicUsize, mpsc};

    use moirai_security_audit::{AuditSinkError, ReconciliationBoundary};
    use moirai_tensor_store::MemoryStore;

    use super::*;

    #[test]
    fn admission_classification_excludes_ambiguous_quotas_and_other_failures() {
        for (message, expected) in [
            (
                ADMISSION_CONCURRENCY_MESSAGE,
                Some(AdmissionRejection::ConcurrencyLimit),
            ),
            (ADMISSION_RATE_MESSAGE, Some(AdmissionRejection::RateLimit)),
            ("principal resource limit exceeded", None),
            ("query result exceeds the configured limit", None),
            ("request frame exceeds the configured limit", None),
            ("administrative operation is already active", None),
            ("request admission rejected: rate limit extra", None),
        ] {
            let error = NetworkError::Remote {
                code: StatusCode::ResourceExhausted,
                message: message.into(),
            };
            assert_eq!(error.admission_rejection(), expected);
        }
        for error in [
            NetworkError::Remote {
                code: StatusCode::PermissionDenied,
                message: ADMISSION_RATE_MESSAGE.into(),
            },
            NetworkError::ResultLimitExceeded,
            NetworkError::TlsHandshakeFailed,
            NetworkError::Cancelled,
            NetworkError::Io(io::ErrorKind::TimedOut.into()),
        ] {
            assert_eq!(error.admission_rejection(), None);
        }
    }

    #[derive(Debug, Default)]
    struct TrackingAuditSink {
        events: Mutex<Vec<AuditEvent>>,
        reconciliation: Mutex<Vec<ReconciliationRecord>>,
    }

    impl AuditSink for TrackingAuditSink {
        fn record(&self, event: AuditEvent) -> Result<(), AuditSinkError> {
            self.events
                .lock()
                .map_err(|_| AuditSinkError::Synchronization)?
                .push(event);
            Ok(())
        }

        fn record_reconciliation(
            &self,
            record: ReconciliationRecord,
        ) -> Result<(), AuditSinkError> {
            self.reconciliation
                .lock()
                .map_err(|_| AuditSinkError::Synchronization)?
                .push(record);
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct FailingWrite;

    impl Read for FailingWrite {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FailingWrite {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected response failure",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct SuccessfulAdministration {
        calls: AtomicUsize,
    }

    impl Administration for SuccessfulAdministration {
        fn execute(
            &self,
            request: AdministrationRequest,
        ) -> Result<AdministrationResponse, AdministrationError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            match request {
                AdministrationRequest::Snapshot {} => {
                    Ok(AdministrationResponse::Snapshot { wal_position: 17 })
                }
                _ => Err(AdministrationError::InvalidArgument),
            }
        }
    }

    fn test_limits() -> security::PrincipalLimits {
        security::PrincipalLimits::new(
            NonZeroUsize::new(4).expect("nonzero"),
            NonZeroUsize::new(100).expect("nonzero"),
            Duration::from_secs(10),
            NonZeroUsize::new(100).expect("nonzero"),
            NonZeroUsize::new(1024 * 1024).expect("nonzero"),
        )
        .expect("test limits")
    }

    fn test_controls(
        role: security::Role,
    ) -> (
        CertificatePrincipal,
        Arc<TrackingAuditSink>,
        SecureRequestControls,
    ) {
        let principal = CertificatePrincipal::from_fingerprint([0x42; 32]);
        let policy = security::AuthorizationPolicy::new([security::PolicyEntry::new(
            principal,
            role,
            test_limits(),
        )])
        .expect("test policy");
        let audit = Arc::new(TrackingAuditSink::default());
        let controls =
            SecureRequestControls::new(security::AuthorizationGate::new(policy), audit.clone())
                .expect("test controls");
        (principal, audit, controls)
    }

    #[test]
    fn frame_length_decoder_accepts_only_lengths_within_the_allocation_bound() {
        assert_eq!(
            decode_frame_length(0_u32.to_be_bytes(), 0).expect("zero"),
            0
        );
        assert_eq!(
            decode_frame_length(1_024_u32.to_be_bytes(), 1_024).expect("exact bound"),
            1_024
        );

        let error = decode_frame_length(1_025_u32.to_be_bytes(), 1_024)
            .expect_err("declared length exceeds bound");
        assert!(matches!(
            error,
            NetworkError::FrameTooLarge {
                length: 1_025,
                maximum: 1_024
            }
        ));
    }

    #[test]
    fn frame_length_decoder_handles_the_complete_wire_integer_domain() {
        let maximum = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
        assert_eq!(
            decode_frame_length(u32::MAX.to_be_bytes(), maximum).expect("platform bound"),
            maximum
        );
    }

    #[test]
    fn fatal_listener_exit_withdraws_readiness_before_publishing_failure() {
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let listener_status = AtomicU8::new(LISTENER_RUNNING);

        record_listener_failure(&state, &listener_status);

        assert_eq!(
            ListenerStatus::from_raw(listener_status.load(Ordering::Acquire)),
            ListenerStatus::Failed
        );
        assert_eq!(
            state.lifecycle().expect("lifecycle"),
            ServiceLifecycle::Poisoned
        );
        assert!(!state.is_ready().expect("readiness"));
    }

    #[test]
    fn admission_count_is_published_while_the_lifecycle_lock_is_held() {
        const COORDINATION_TIMEOUT: Duration = Duration::from_secs(5);

        let state = ServiceState::new(ServiceLifecycle::Ready);
        let contender_state = state.clone();
        let request = state
            .admit_request_with_count_hook(&Observer::default(), move || {
                let (sender, receiver) = mpsc::sync_channel(1);
                let contender = thread::spawn(move || {
                    let blocked = matches!(
                        contender_state.inner.lifecycle.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    );
                    sender.send(blocked).expect("report lock contention");
                });
                assert!(
                    receiver
                        .recv_timeout(COORDINATION_TIMEOUT)
                        .expect("receive lock contention result"),
                    "lifecycle lock must remain held when admission is counted"
                );
                contender.join().expect("join lock contender");
            })
            .expect("admit request");

        assert_eq!(state.active_requests(), 1);
        drop(request);
        assert_eq!(state.active_requests(), 0);
    }

    #[test]
    fn admitted_request_remains_counted_across_sequential_drain_and_stop() {
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let request = state
            .admit_request(&Observer::default())
            .expect("admit request");

        state.begin_drain().expect("begin drain");
        assert_eq!(
            state.lifecycle().expect("draining lifecycle"),
            ServiceLifecycle::Draining
        );
        assert_eq!(state.active_requests(), 1);
        assert!(matches!(
            state.admit_request(&Observer::default()),
            Err(NetworkError::ServiceUnavailable)
        ));

        state
            .begin_stopping()
            .expect("begin stop with admitted work");
        assert_eq!(state.active_requests(), 1);
        drop(request);
        assert_eq!(state.active_requests(), 0);
        assert_eq!(
            state.lifecycle().expect("stopping lifecycle"),
            ServiceLifecycle::Stopping
        );
    }

    #[test]
    fn response_stream_limit_rejects_before_returning_encoded_frames() {
        let config = ServerConfig {
            max_message_bytes: 4_096,
            stream_chunk_size: 1,
            ..ServerConfig::default()
        };
        let items = vec![
            WireItem {
                kind: "row".to_owned(),
                key: None,
                fields: BTreeMap::new(),
                score: None,
                text: Some("first".repeat(32)),
            },
            WireItem {
                kind: "row".to_owned(),
                key: None,
                fields: BTreeMap::new(),
                score: None,
                text: Some("second".repeat(32)),
            },
        ];

        let error = encode_result_stream(CURRENT_PROTOCOL_VERSION, "bounded", items, &config, 128)
            .expect_err("complete response must exceed the test bound");

        assert!(matches!(
            error,
            NetworkError::ResponseStreamTooLarge {
                maximum: 128,
                length
            } if length > 128
        ));
    }

    #[test]
    fn response_stream_measurement_includes_every_frame_header() {
        let config = ServerConfig {
            max_message_bytes: 4_096,
            stream_chunk_size: 1,
            ..ServerConfig::default()
        };
        let items = vec![
            WireItem {
                kind: "count".to_owned(),
                key: None,
                fields: BTreeMap::new(),
                score: None,
                text: Some("1".to_owned()),
            },
            WireItem {
                kind: "count".to_owned(),
                key: None,
                fields: BTreeMap::new(),
                score: None,
                text: Some("2".to_owned()),
            },
        ];

        let (frames, measured) = encode_result_stream(
            CURRENT_PROTOCOL_VERSION,
            "measured",
            items,
            &config,
            MAX_RESPONSE_STREAM_BYTES,
        )
        .expect("response fits");
        let expected = frames.iter().try_fold(0_usize, |total, frame| {
            total
                .checked_add(FRAME_HEADER_BYTES)?
                .checked_add(frame.len())
        });

        assert_eq!(Some(measured), expected);
        assert_eq!(frames.len(), 2);
    }

    #[test]
    fn committed_mutation_with_failed_response_is_durably_classified() {
        let (principal, audit, controls) = test_controls(security::Role::Writer);
        let router = QueryRouter::new(MemoryStore::new());
        router
            .execute_text("CREATE TABLE records (value INTEGER NOT NULL)")
            .expect("schema");
        let statement = parse("INSERT INTO records (value) VALUES (7)").expect("statement");
        let permit = controls
            .authorization
            .admit(&principal, security::Operation::WriteQuery)
            .expect("permit");
        let mut stream = FailingWrite;

        assert!(matches!(
            handle_registered_controlled_execute(
                &mut stream,
                &router,
                &ServerConfig::default(),
                &AtomicBool::new(false),
                ProtocolVersion::V4,
                "lost-mutation-response",
                &statement,
                &permit,
                &controls,
                &principal,
                security::Operation::WriteQuery,
                AuditAction::Write,
            ),
            Err(NetworkError::Io(_))
        ));
        assert!(matches!(
            router
                .execute_text("SELECT * FROM records")
                .expect("inspect mutation"),
            QueryResult::Rows(rows) if rows.len() == 1
        ));
        let records = audit.reconciliation.lock().expect("reconciliation");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].boundary(),
            ReconciliationBoundary::ResponseDeliveryFailed
        );
        assert_eq!(records[0].action(), AuditAction::Write);
        assert_eq!(records[0].outcome(), AuditOutcome::Succeeded);
    }

    #[test]
    fn completed_administration_with_failed_response_is_durably_classified() {
        let (principal, audit, controls) = test_controls(security::Role::Operator);
        let router = QueryRouter::new(MemoryStore::new());
        let config = ServerConfig::default();
        let cancelled = Mutex::new(BTreeMap::new());
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let observer = Observer::default();
        let administration = SuccessfulAdministration::default();
        let context = RequestContext {
            router: &router,
            config: &config,
            cancelled: &cancelled,
            state: &state,
            principal: Some(principal),
            controls: Some(&controls),
            administration: Some(&administration),
            observer: &observer,
        };
        let mut stream = FailingWrite;

        assert!(matches!(
            handle_administration(
                &mut stream,
                &context,
                ProtocolVersion::V4,
                "lost-admin-response",
                AdministrationRequest::Snapshot {},
            ),
            Err(NetworkError::Io(_))
        ));
        assert_eq!(administration.calls.load(Ordering::Acquire), 1);
        let records = audit.reconciliation.lock().expect("reconciliation");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].boundary(),
            ReconciliationBoundary::ResponseDeliveryFailed
        );
        assert_eq!(records[0].action(), AuditAction::Write);
        assert_eq!(records[0].outcome(), AuditOutcome::Succeeded);
    }

    fn stage_context<'a>(
        router: &'a QueryRouter<MemoryStore>,
        config: &'a ServerConfig,
        cancelled: &'a CancellationRegistry,
        state: &'a ServiceState,
        principal: CertificatePrincipal,
        controls: &'a SecureRequestControls,
        observer: &'a Observer,
    ) -> RequestContext<'a, MemoryStore> {
        RequestContext {
            router,
            config,
            cancelled,
            state,
            principal: Some(principal),
            controls: Some(controls),
            administration: None,
            observer,
        }
    }

    #[test]
    fn stage_controlled_admission_audits_allowed_and_denied_operations() {
        let (principal, audit, controls) = test_controls(security::Role::Reader);
        let router = QueryRouter::new(MemoryStore::new());
        let config = ServerConfig::default();
        let cancelled = CancellationRegistry::default();
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let observer = Observer::default();
        let context = stage_context(
            &router, &config, &cancelled, &state, principal, &controls, &observer,
        );

        let permit = authorize_controlled(
            &context,
            security::Operation::Probe,
            AuditAction::Probe,
            "probe",
            None,
        )
        .expect("probe admission");
        assert!(permit.is_some());
        assert!(matches!(
            authorize_controlled(
                &context,
                security::Operation::WriteQuery,
                AuditAction::Write,
                "write",
                None,
            ),
            Err(NetworkError::Authorization(
                security::AuthorizationError::OperationDenied
            ))
        ));

        let events = audit.events.lock().expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action(), AuditAction::Probe);
        assert_eq!(events[0].outcome(), AuditOutcome::Allowed);
        assert_eq!(events[1].action(), AuditAction::Write);
        assert_eq!(events[1].outcome(), AuditOutcome::Denied);
    }

    #[test]
    fn stage_boundary_rejection_requires_identity_and_controls() {
        let (principal, audit, controls) = test_controls(security::Role::Reader);
        record_boundary_rejection(None, Some(&controls), AuditAction::Authentication, None)
            .expect("anonymous rejection is not audited");
        record_boundary_rejection(Some(&principal), None, AuditAction::Authentication, None)
            .expect("uncontrolled rejection is not audited");
        record_boundary_rejection(
            Some(&principal),
            Some(&controls),
            AuditAction::ProtocolValidation,
            Some("rejected-request"),
        )
        .expect("controlled rejection is audited");

        let events = audit.events.lock().expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action(), AuditAction::ProtocolValidation);
        assert_eq!(events[0].outcome(), AuditOutcome::Denied);
        assert!(!format!("{:?}", events[0]).contains("rejected-request"));
    }

    #[test]
    fn stage_audit_events_use_the_injected_clock_and_fixed_targets() {
        #[derive(Debug)]
        struct FixedClock;
        impl WallClock for FixedClock {
            fn now(&self) -> EventTimestamp {
                EventTimestamp::from_unix_millis(42)
            }
        }

        let (principal, audit, controls) = test_controls(security::Role::Operator);
        let controls = SecureRequestControls::with_clock(
            controls.authorization.clone(),
            audit.clone(),
            Arc::new(FixedClock),
        )
        .expect("clocked controls");
        record_audit_with_ids(
            &controls,
            &principal,
            AuditAction::AuthorizationPolicy,
            AuditOutcome::Succeeded,
            None,
            None,
            None,
        )
        .expect("policy audit");
        record_audit_with_ids(
            &controls,
            &principal,
            AuditAction::Read,
            AuditOutcome::Allowed,
            None,
            None,
            None,
        )
        .expect("read audit");

        let events = audit.events.lock().expect("events");
        assert_eq!(events[0].timestamp().as_unix_millis(), 42);
        assert_eq!(events[0].target().kind(), TargetKind::AuthorizationPolicy);
        assert_eq!(events[1].target().kind(), TargetKind::Service);
        assert!(!format!("{controls:?}").contains("audit:"));
    }

    #[test]
    fn stage_cross_principal_cancel_is_denied_and_audited() {
        let (principal, audit, controls) = test_controls(security::Role::Reader);
        let router = QueryRouter::new(MemoryStore::new());
        let config = ServerConfig::default();
        let cancelled = CancellationRegistry::default();
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let observer = Observer::default();
        let token = Arc::new(AtomicBool::new(false));
        cancelled.lock().expect("registry").insert(
            "owned".to_owned(),
            CancellationEntry {
                token: token.clone(),
                principal: Some(CertificatePrincipal::from_fingerprint([0x07; 32])),
            },
        );
        let context = stage_context(
            &router, &config, &cancelled, &state, principal, &controls, &observer,
        );
        let mut stream = io::Cursor::new(Vec::new());

        let outcome = dispatch_request(
            &mut stream,
            ProtocolVersion::V4,
            Request::Cancel {
                request_id: "owned".to_owned(),
            },
            &context,
        )
        .expect("dispatch");

        assert_eq!(outcome, RequestTerminalOutcome::Rejected);
        assert!(!token.load(Ordering::Acquire));
        let events = audit.events.lock().expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].outcome(), AuditOutcome::Allowed);
        assert_eq!(events[1].action(), AuditAction::Cancel);
        assert_eq!(events[1].outcome(), AuditOutcome::Denied);
    }

    #[test]
    fn stage_failed_delivery_is_reconciled_without_hiding_the_error() {
        let (_, audit, controls) = test_controls(security::Role::Reader);
        let delivered = reconcile_response_delivery(
            Ok(()),
            &controls,
            AuditAction::Read,
            AuditOutcome::Succeeded,
            "delivered",
            None,
            None,
        );
        assert!(delivered.is_ok());
        let mut stream = FailingWrite;
        let failed = reconcile_response_delivery::<()>(
            write_permission_denied(&mut stream, ProtocolVersion::V4, "lost", 4096),
            &controls,
            AuditAction::Read,
            AuditOutcome::Succeeded,
            "lost",
            None,
            None,
        );
        assert!(matches!(failed, Err(NetworkError::Io(_))));
        let records = audit.reconciliation.lock().expect("reconciliation");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].boundary(),
            ReconciliationBoundary::ResponseDeliveryFailed
        );
    }

    #[test]
    fn stage_statements_are_classified_by_durable_effect() {
        for (query, expected) in [
            ("SELECT * FROM records", security::Operation::ReadQuery),
            (
                "EXPLAIN SELECT * FROM records",
                security::Operation::ReadQuery,
            ),
            (
                "CREATE TABLE records (value INTEGER NOT NULL)",
                security::Operation::WriteQuery,
            ),
            (
                "INSERT INTO records (value) VALUES (7)",
                security::Operation::WriteQuery,
            ),
        ] {
            let statement = parse(query).expect("statement");
            assert_eq!(classify_statement(&statement).0, expected, "{query}");
        }
    }

    #[test]
    fn stage_backup_operation_ids_are_versioned_and_domain_separated() {
        let backup = AdministrationRequest::Backup {
            name: BackupName::new("nightly").expect("backup name"),
        };
        assert_eq!(
            backup_operation_id(ProtocolVersion::V3, &backup, "backup-1"),
            None
        );
        assert_eq!(
            backup_operation_id(ProtocolVersion::V4, &AdministrationRequest::Status {}, "s"),
            None
        );
        let first = backup_operation_id(ProtocolVersion::V4, &backup, "backup-1");
        assert!(first.is_some());
        assert_eq!(
            first,
            backup_operation_id(ProtocolVersion::V4, &backup, "backup-1")
        );
        assert_ne!(
            first,
            backup_operation_id(ProtocolVersion::V4, &backup, "backup-2")
        );
    }

    #[test]
    fn stage_policy_revocation_bumps_generation_and_is_audited() {
        let (principal, audit, controls) = test_controls(security::Role::Operator);
        let router = QueryRouter::new(MemoryStore::new());
        let config = ServerConfig::default();
        let cancelled = CancellationRegistry::default();
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let observer = Observer::default();
        let context = stage_context(
            &router, &config, &cancelled, &state, principal, &controls, &observer,
        );
        let generation = controls.authorization.generation().expect("generation");
        let mut stream = io::Cursor::new(Vec::new());

        let outcome = dispatch_request(
            &mut stream,
            ProtocolVersion::V4,
            Request::Administration {
                request_id: "stale-revoke".to_owned(),
                operation: AdministrationRequest::RevokePrincipal {
                    expected_generation: generation + 1,
                    principal: CertificatePrincipal::from_fingerprint([0x07; 32]),
                },
            },
            &context,
        )
        .expect("dispatch");

        assert_eq!(outcome, RequestTerminalOutcome::Rejected);
        assert_eq!(
            controls.authorization.generation().expect("generation"),
            generation
        );
        let events = audit.events.lock().expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].action(), AuditAction::PrincipalRevocation);
        assert_ne!(events[1].outcome(), AuditOutcome::Succeeded);
    }

    #[test]
    fn stage_lifecycle_rejects_backward_transitions() {
        let state = ServiceState::default();
        assert_eq!(
            state.lifecycle().expect("lifecycle"),
            ServiceLifecycle::Starting
        );
        assert!(state.is_live().expect("live"));
        assert!(!state.is_ready().expect("ready"));
        state.begin_recovery().expect("recover");
        state.mark_ready().expect("ready");
        state.begin_drain().expect("drain");
        assert!(matches!(
            state.mark_ready(),
            Err(NetworkError::InvalidServiceTransition {
                from: ServiceLifecycle::Draining,
                to: ServiceLifecycle::Ready,
            })
        ));
        state.begin_stopping().expect("stop");
        assert!(!state.is_live().expect("live"));
    }

    #[test]
    fn stage_principal_hex_round_trips_and_debug_is_redacted() {
        let principal = CertificatePrincipal::from_fingerprint([0xab; 32]);
        let text = principal.to_string();
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(CertificatePrincipal::from_lower_hex(&text), Ok(principal));
        assert_eq!(format!("{principal:?}"), "CertificatePrincipal([redacted])");
        let json = serde_json::to_string(&principal).expect("serialize principal");
        assert_eq!(json, format!("\"{text}\""));
    }

    #[test]
    fn stage_principal_parser_rejects_noncanonical_text() {
        for value in [
            "AB".repeat(32),
            "ab".repeat(31),
            "zz".repeat(32),
            String::new(),
        ] {
            assert_eq!(
                CertificatePrincipal::from_lower_hex(&value),
                Err(PrincipalParseError)
            );
        }
    }
}
