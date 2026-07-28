//! Strict, side-effect-free service configuration loading.
//!
//! Configuration is decoded into an untrusted representation, explicit
//! environment overrides are applied, and only then is a validated
//! [`EffectiveConfig`] produced. Loading never creates a database directory or
//! opens a listener.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    fmt,
    fs::{File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    path::{Component, Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, de};
use thiserror::Error;
use zeroize::Zeroizing;

/// Current service-configuration compatibility identifier.
pub const CURRENT_CONFIG_VERSION: u16 = 5;
/// Compatibility identifier for loopback plaintext service configuration.
pub const LOOPBACK_CONFIG_VERSION: u16 = 1;
/// Compatibility identifier for mutually authenticated TLS configuration.
pub const MUTUAL_TLS_CONFIG_VERSION: u16 = 2;
/// Compatibility identifier for mutually authenticated TLS with authorization.
pub const AUTHORIZED_TLS_CONFIG_VERSION: u16 = 3;
/// Compatibility identifier for controlled TLS with a durable audit ledger.
pub const CONTROLLED_TLS_CONFIG_VERSION: u16 = 4;
/// Compatibility identifier adding an authenticated monitoring listener.
pub const MONITORED_TLS_CONFIG_VERSION: u16 = 5;
/// Maximum accepted configuration file size.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
/// Largest supported request or response frame.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Smallest frame bound accepted by the network implementation.
pub const MIN_FRAME_BYTES: usize = 512;
/// Largest supported number of results per query.
pub const MAX_RESULTS: usize = 1_000;
/// Largest supported response chunk.
pub const MAX_STREAM_CHUNK_SIZE: usize = 64;
/// Largest supported number of accepted connections.
pub const MAX_CONNECTIONS: usize = 64;
/// Largest supported socket read timeout.
pub const MAX_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest supported socket write timeout.
pub const MAX_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest supported query execution timeout.
pub const MAX_EXECUTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest supported graceful-shutdown timeout.
pub const MAX_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(300);
/// Default interval between automatic storage lifecycle checks.
pub const DEFAULT_LIFECYCLE_INTERVAL: Duration = Duration::from_secs(60);
/// Smallest accepted interval between automatic storage lifecycle checks.
pub const MIN_LIFECYCLE_INTERVAL: Duration = Duration::from_millis(10);
/// Largest accepted interval between automatic storage lifecycle checks.
pub const MAX_LIFECYCLE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Default WAL size that triggers a snapshot and prefix reclamation.
pub const DEFAULT_LIFECYCLE_WAL_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
/// Largest accepted automatic lifecycle WAL threshold.
pub const MAX_LIFECYCLE_WAL_THRESHOLD_BYTES: u64 =
    moirai_durable_store::MAX_WAL_BYTES_AFTER_RECOVERY_FLOOR;
/// Largest supported number of configured client principals.
pub const MAX_AUTHORIZATION_PRINCIPALS: usize = 1_024;
/// Largest supported per-principal concurrent-query allowance.
///
/// The configuration field remains `max_concurrent_requests`; authenticated
/// probes and cancellation bypass this query counter and remain bounded by the
/// global connection limit and socket deadlines.
pub const MAX_PRINCIPAL_CONCURRENT_REQUESTS: usize = 64;
/// Largest supported per-principal query allowance in one quota window.
///
/// The configuration field remains `max_requests_per_window`; authenticated
/// probes and cancellation do not consume this query-rate allowance.
pub const MAX_PRINCIPAL_REQUESTS_PER_WINDOW: usize = 1_000_000;
/// Largest supported per-principal query quota window.
pub const MAX_PRINCIPAL_REQUEST_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Largest supported per-principal response-byte allowance for one query.
pub const MAX_PRINCIPAL_RESPONSE_BYTES_PER_REQUEST: usize = 16 * 1024 * 1024;
/// Largest accepted `OpenMetrics` series capacity.
pub const MAX_MONITORING_SERIES: usize = 4_096;
/// Largest accepted monitoring request header block.
pub const MAX_MONITORING_REQUEST_BYTES: usize = 64 * 1024;
/// Smallest monitoring request header bound.
pub const MIN_MONITORING_REQUEST_BYTES: usize = 2 * 1024;
/// Largest complete monitoring response.
pub const MAX_MONITORING_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Smallest complete monitoring response bound.
pub const MIN_MONITORING_RESPONSE_BYTES: usize = 2 * 1024;
/// Largest number of concurrent monitoring connections.
pub const MAX_MONITORING_CONNECTIONS: usize = 64;
/// Largest monitoring request read deadline.
pub const MAX_MONITORING_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest monitoring response write deadline.
pub const MAX_MONITORING_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Environment variable that overrides the configured bind address.
pub const BIND_ADDRESS_OVERRIDE: &str = "MOIRAI_BIND_ADDRESS";
/// Environment variable that overrides the configured database directory.
pub const DATABASE_DIRECTORY_OVERRIDE: &str = "MOIRAI_DATABASE_DIRECTORY";
/// Environment variable that overrides the configured durability name.
pub const DURABILITY_OVERRIDE: &str = "MOIRAI_DURABILITY";
/// Environment variable that overrides the name of the secret-bearing variable.
pub const AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE: &str =
    "MOIRAI_AUTHENTICATION_SECRET_ENVIRONMENT";
/// Environment variable that overrides the frame-byte limit.
pub const MAX_FRAME_BYTES_OVERRIDE: &str = "MOIRAI_MAX_FRAME_BYTES";
/// Environment variable that overrides the result-item limit.
pub const MAX_RESULTS_OVERRIDE: &str = "MOIRAI_MAX_RESULTS";
/// Environment variable that overrides the response-chunk item limit.
pub const STREAM_CHUNK_SIZE_OVERRIDE: &str = "MOIRAI_STREAM_CHUNK_SIZE";
/// Environment variable that overrides the connection limit.
pub const MAX_CONNECTIONS_OVERRIDE: &str = "MOIRAI_MAX_CONNECTIONS";
/// Environment variable that overrides the read timeout in milliseconds.
pub const READ_TIMEOUT_MILLIS_OVERRIDE: &str = "MOIRAI_READ_TIMEOUT_MILLIS";
/// Environment variable that overrides the write timeout in milliseconds.
pub const WRITE_TIMEOUT_MILLIS_OVERRIDE: &str = "MOIRAI_WRITE_TIMEOUT_MILLIS";
/// Environment variable that overrides the execution timeout in milliseconds.
pub const EXECUTION_TIMEOUT_MILLIS_OVERRIDE: &str = "MOIRAI_EXECUTION_TIMEOUT_MILLIS";
/// Environment variable that overrides the shutdown timeout in milliseconds.
pub const SHUTDOWN_TIMEOUT_MILLIS_OVERRIDE: &str = "MOIRAI_SHUTDOWN_TIMEOUT_MILLIS";
/// Environment variable that overrides the automatic lifecycle interval.
pub const LIFECYCLE_INTERVAL_MILLIS_OVERRIDE: &str = "MOIRAI_LIFECYCLE_INTERVAL_MILLIS";
/// Environment variable that overrides the automatic lifecycle WAL threshold.
pub const LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE: &str = "MOIRAI_LIFECYCLE_WAL_THRESHOLD_BYTES";
/// Environment variable that overrides the log destination.
pub const LOG_DESTINATION_OVERRIDE: &str = "MOIRAI_LOG_DESTINATION";
/// Environment variable that overrides the server certificate-chain path.
pub const TLS_CERTIFICATE_CHAIN_OVERRIDE: &str = "MOIRAI_TLS_CERTIFICATE_CHAIN";
/// Environment variable that overrides the client trust-root path.
pub const TLS_CLIENT_TRUST_ROOT_OVERRIDE: &str = "MOIRAI_TLS_CLIENT_TRUST_ROOT";
/// Environment variable that overrides the private-key secret reference.
pub const TLS_PRIVATE_KEY_REFERENCE_OVERRIDE: &str = "MOIRAI_TLS_PRIVATE_KEY_REFERENCE";

const MAX_ENVIRONMENT_VALUE_BYTES: usize = 4 * 1024;
const MAX_SECRET_BYTES: usize = 4 * 1024;
const MAX_PRIVATE_KEY_BYTES: usize = 64 * 1024;
const MAX_ENVIRONMENT_NAME_BYTES: usize = 128;
const MAX_SECRET_REFERENCE_BYTES: usize = 4 * 1024;
const DEVELOPMENT_AUTHENTICATION_SECRET: &str = "local-development";

/// Read-only environment lookup used while loading configuration.
pub trait Environment: Sync {
    /// Returns a variable value without requiring it to be Unicode.
    fn value(&self, name: &str) -> Option<OsString>;
}

/// Environment lookup backed by the current process.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnvironment;

impl Environment for ProcessEnvironment {
    fn value(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }
}

/// Opaque identifier understood by a [`SecretProvider`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretReference(String);

impl SecretReference {
    /// Returns the opaque identifier for provider lookup.
    ///
    /// Callers must not include the value in diagnostics.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretReference([REDACTED])")
    }
}

impl fmt::Display for SecretReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Secret bytes whose ordinary formatting is redacted and whose allocation is
/// securely zeroized before release.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Creates a bounded secret value from provider-owned bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretProviderError::TooLarge`] when the value exceeds the
    /// service's private-key resource bound.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SecretProviderError> {
        if bytes.len() > MAX_PRIVATE_KEY_BYTES {
            Err(SecretProviderError::TooLarge)
        } else {
            Ok(Self(Zeroizing::new(bytes)))
        }
    }

    /// Exposes secret material only to the TLS construction boundary.
    ///
    /// Callers must not format, persist, or log the returned bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes([REDACTED])")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Redacted provider failure that never carries secret material or a lookup
/// reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SecretProviderError {
    /// The requested secret does not exist.
    #[error("secret is not available")]
    Missing,
    /// The provider could not represent the secret as bytes.
    #[error("secret has an unsupported encoding")]
    UnsupportedEncoding,
    /// The reference is not a supported, safe process-provider reference.
    #[error("secret reference is invalid")]
    InvalidReference,
    /// The file reference did not resolve to a protected regular file.
    #[error("secret file is not a protected regular file")]
    UnsafeFile,
    /// The resolved secret exceeded its resource bound.
    #[error("secret exceeds the provider size limit")]
    TooLarge,
    /// The provider is temporarily unavailable.
    #[error("secret provider is unavailable")]
    Unavailable,
}

/// Resolves opaque secret references without exposing provider details to
/// configuration parsing or diagnostics.
pub trait SecretProvider: Send + Sync {
    /// Resolves one reference into redacted, owned bytes.
    ///
    /// # Errors
    ///
    /// Returns a redacted provider failure. Implementations must not embed the
    /// reference or secret material in an error.
    fn resolve(&self, reference: &SecretReference) -> Result<SecretBytes, SecretProviderError>;
}

/// Secret provider backed by process environment variables or protected files.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessSecretProvider;

impl SecretProvider for ProcessSecretProvider {
    fn resolve(&self, reference: &SecretReference) -> Result<SecretBytes, SecretProviderError> {
        let raw = reference.as_str();
        if let Some(path) = raw.strip_prefix("file:") {
            return read_secret_file(Path::new(path));
        }
        let name = raw.strip_prefix("env:").unwrap_or(raw);
        if !is_valid_environment_name(name) {
            return Err(SecretProviderError::InvalidReference);
        }
        let value = std::env::var_os(name).ok_or(SecretProviderError::Missing)?;
        let value = value
            .into_string()
            .map_err(|_| SecretProviderError::UnsupportedEncoding)?;
        let bytes = value.into_bytes();
        SecretBytes::new(bytes)
    }
}

pub(crate) fn read_secret_file(path: &Path) -> Result<SecretBytes, SecretProviderError> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().len() > MAX_SECRET_REFERENCE_BYTES
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(SecretProviderError::InvalidReference);
    }
    let link_metadata = std::fs::symlink_metadata(path).map_err(redact_secret_io)?;
    if link_metadata.file_type().is_symlink() || !link_metadata.is_file() {
        return Err(SecretProviderError::UnsafeFile);
    }

    let mut options = OpenOptions::new();
    options.read(true);
    configure_secret_file_open(&mut options);
    let file = options.open(path).map_err(redact_secret_io)?;
    let metadata = file.metadata().map_err(redact_secret_io)?;
    if !metadata.is_file() || !has_private_permissions(&metadata) {
        return Err(SecretProviderError::UnsafeFile);
    }
    let mut bytes = Vec::new();
    let maximum =
        u64::try_from(MAX_PRIVATE_KEY_BYTES).map_err(|_| SecretProviderError::TooLarge)?;
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(redact_secret_io)?;
    if bytes.len() > MAX_PRIVATE_KEY_BYTES {
        bytes.fill(0);
        return Err(SecretProviderError::TooLarge);
    }
    SecretBytes::new(bytes)
}

#[cfg(target_os = "linux")]
fn configure_secret_file_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;

    const O_NOFOLLOW: i32 = 0x0002_0000;
    const O_CLOEXEC: i32 = 0x0008_0000;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(target_os = "macos")]
fn configure_secret_file_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;

    const O_NOFOLLOW: i32 = 0x0000_0100;
    const O_CLOEXEC: i32 = 0x0100_0000;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn configure_secret_file_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn has_private_permissions(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.permissions().mode().trailing_zeros() >= 6
}

#[cfg(not(unix))]
fn has_private_permissions(_metadata: &std::fs::Metadata) -> bool {
    true
}

fn redact_secret_io(_source: io::Error) -> SecretProviderError {
    SecretProviderError::Unavailable
}

fn is_valid_environment_name(name: &str) -> bool {
    let valid_length = !name.is_empty() && name.len() <= MAX_ENVIRONMENT_NAME_BYTES;
    let mut characters = name.bytes();
    let valid_first = characters
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_uppercase());
    let valid_rest =
        characters.all(|byte| byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_digit());
    valid_length && valid_first && valid_rest
}

/// A secret whose normal formatting is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticationSecret(String);

impl AuthenticationSecret {
    /// Exposes the secret for the authentication boundary.
    ///
    /// Callers must not format, persist, or log the returned value.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuthenticationSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthenticationSecret([REDACTED])")
    }
}

impl fmt::Display for AuthenticationSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Production persistence setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredDurability {
    /// Synchronize a complete WAL frame before acknowledging its commit.
    Sync,
}

/// Transport mode supported before secure transport is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Plain TCP restricted to an IP loopback address.
    LoopbackPlaintext,
    /// TLS 1.3 with mandatory client certificates.
    MutualTls,
}

/// Closed TLS protocol selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProtocol {
    /// TLS 1.3 only.
    Tls13,
}

/// Validated TLS identity inputs resolved before runtime construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    protocol: TlsProtocol,
    certificate_chain_path: PathBuf,
    client_trust_root_path: PathBuf,
    private_key_reference: SecretReference,
    private_key: SecretBytes,
}

impl TlsConfig {
    /// Required wire-security protocol.
    #[must_use]
    pub const fn protocol(&self) -> TlsProtocol {
        self.protocol
    }

    /// Absolute, normalized server certificate-chain path.
    #[must_use]
    pub fn certificate_chain_path(&self) -> &Path {
        &self.certificate_chain_path
    }

    /// Absolute, normalized client trust-root path.
    #[must_use]
    pub fn client_trust_root_path(&self) -> &Path {
        &self.client_trust_root_path
    }

    /// Opaque private-key lookup reference retained for reload.
    #[must_use]
    pub const fn private_key_reference(&self) -> &SecretReference {
        &self.private_key_reference
    }

    /// Initially resolved private-key material.
    #[must_use]
    pub const fn private_key(&self) -> &SecretBytes {
        &self.private_key
    }
}

/// Canonical SHA-256 fingerprint of a client certificate.
///
/// Formatting is deliberately redacted because fingerprints are stable
/// security identifiers. Use [`Self::as_bytes`] only at the authorization
/// boundary.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertificateFingerprint([u8; 32]);

impl CertificateFingerprint {
    /// Creates a fingerprint from an already computed SHA-256 digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the digest bytes for matching an authenticated principal.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for CertificateFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CertificateFingerprint([REDACTED])")
    }
}

impl fmt::Display for CertificateFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Closed hierarchical authorization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationRole {
    /// May execute read-only requests.
    Reader,
    /// May execute read and mutation requests.
    Writer,
    /// May execute read, mutation, and operational requests.
    Operator,
}

impl AuthorizationRole {
    /// Returns whether this role includes the required role's authority.
    #[must_use]
    pub const fn permits(self, required: Self) -> bool {
        match self {
            Self::Operator => true,
            Self::Writer => !matches!(required, Self::Operator),
            Self::Reader => matches!(required, Self::Reader),
        }
    }
}

/// Validated query resource allowances for one authenticated principal.
///
/// The concurrency and fixed-window counters apply only to read and write
/// queries. Authenticated, authorized probes and cancellation bypass those two
/// counters while remaining subject to global connection and socket bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalQuotas {
    concurrent_requests: NonZeroUsize,
    requests_per_window: NonZeroUsize,
    request_window: Duration,
    results_per_request: NonZeroUsize,
    response_bytes_per_request: NonZeroUsize,
}

impl PrincipalQuotas {
    /// Maximum read and write queries from this principal that may execute concurrently.
    #[must_use]
    pub const fn concurrent_requests(self) -> usize {
        self.concurrent_requests.get()
    }

    /// Maximum read and write queries accepted during one quota window.
    #[must_use]
    pub const fn requests_per_window(self) -> usize {
        self.requests_per_window.get()
    }

    /// Duration of one query-count quota window.
    #[must_use]
    pub const fn request_window(self) -> Duration {
        self.request_window
    }

    /// Maximum result items returned by one query.
    #[must_use]
    pub const fn results_per_request(self) -> usize {
        self.results_per_request.get()
    }

    /// Maximum encoded response bytes returned by one query.
    #[must_use]
    pub const fn response_bytes_per_request(self) -> usize {
        self.response_bytes_per_request.get()
    }
}

/// Authorization policy and query quotas for one authenticated principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalPolicy {
    role: AuthorizationRole,
    quotas: PrincipalQuotas,
}

impl PrincipalPolicy {
    /// Principal's hierarchical role.
    #[must_use]
    pub const fn role(self) -> AuthorizationRole {
        self.role
    }

    /// Returns whether the principal's role includes the requested authority.
    #[must_use]
    pub const fn permits(self, required: AuthorizationRole) -> bool {
        self.role.permits(required)
    }

    /// Principal's validated query resource allowances.
    #[must_use]
    pub const fn quotas(self) -> PrincipalQuotas {
        self.quotas
    }
}

/// Closed authorization policy keyed by authenticated certificate identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationConfig {
    principals: BTreeMap<CertificateFingerprint, PrincipalPolicy>,
}

impl AuthorizationConfig {
    /// Returns the policy for an authenticated certificate fingerprint.
    #[must_use]
    pub fn policy(&self, fingerprint: &CertificateFingerprint) -> Option<&PrincipalPolicy> {
        self.principals.get(fingerprint)
    }

    /// Iterates over configured fingerprints and their policies.
    #[must_use]
    pub fn principals(
        &self,
    ) -> impl ExactSizeIterator<Item = (&CertificateFingerprint, &PrincipalPolicy)> {
        self.principals.iter()
    }

    /// Number of configured principals.
    #[must_use]
    pub fn len(&self) -> usize {
        self.principals.len()
    }

    /// Returns whether the policy contains no principals.
    ///
    /// Validated service configurations always return `false`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.principals.is_empty()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: used when authorization validation lands")
    )]
    fn has_operator(&self) -> bool {
        self.principals
            .values()
            .any(|policy| policy.role == AuthorizationRole::Operator)
    }
}

/// Validated security configuration with incompatible modes excluded by type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityConfig {
    /// Shared-token authentication restricted to a loopback listener.
    LoopbackSharedToken {
        /// Name of the environment variable holding the token.
        secret_environment: String,
        /// Resolved authentication token.
        secret: AuthenticationSecret,
    },
    /// TLS 1.3 with mandatory client certificate authentication.
    MutualTls(TlsConfig),
}

/// Validated network and result limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkLimits {
    max_frame_bytes: NonZeroUsize,
    max_results: NonZeroUsize,
    stream_chunk_size: NonZeroUsize,
    max_connections: NonZeroUsize,
}

impl NetworkLimits {
    /// Maximum serialized request or response bytes.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes.get()
    }

    /// Maximum items returned by one query.
    #[must_use]
    pub const fn max_results(self) -> usize {
        self.max_results.get()
    }

    /// Maximum items carried in one response chunk.
    #[must_use]
    pub const fn stream_chunk_size(self) -> usize {
        self.stream_chunk_size.get()
    }

    /// Maximum concurrently accepted connections.
    #[must_use]
    pub const fn max_connections(self) -> usize {
        self.max_connections.get()
    }
}

/// Validated service time bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTimeouts {
    read: Duration,
    write: Duration,
    execution: Duration,
    shutdown: Duration,
}

/// Validated automatic snapshot and WAL maintenance controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleSchedule {
    interval: Duration,
    wal_threshold_bytes: NonZeroU64,
}

impl LifecycleSchedule {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: used when versioned validators land")
    )]
    pub(crate) const fn from_validated(
        interval: Duration,
        wal_threshold_bytes: NonZeroU64,
    ) -> Self {
        Self {
            interval,
            wal_threshold_bytes,
        }
    }

    /// Interval between deterministic maintenance checks.
    #[must_use]
    pub const fn interval(self) -> Duration {
        self.interval
    }

    /// Total WAL size that triggers snapshot publication and reclamation.
    #[must_use]
    pub const fn wal_threshold_bytes(self) -> NonZeroU64 {
        self.wal_threshold_bytes
    }
}

impl ServiceTimeouts {
    /// Socket read inactivity timeout.
    #[must_use]
    pub const fn read(self) -> Duration {
        self.read
    }

    /// Socket write inactivity timeout.
    #[must_use]
    pub const fn write(self) -> Duration {
        self.write
    }

    /// Query execution deadline.
    #[must_use]
    pub const fn execution(self) -> Duration {
        self.execution
    }

    /// Graceful drain and shutdown deadline.
    #[must_use]
    pub const fn shutdown(self) -> Duration {
        self.shutdown
    }
}

/// Validated logging sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogDestination {
    /// Write diagnostic records to standard error.
    Stderr,
    /// Write diagnostic records to standard output.
    Stdout,
}

/// Validated durable security-audit configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLedgerConfig {
    path: PathBuf,
    maximum_bytes: u64,
}

/// Validated authenticated `OpenMetrics` listener configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitoringConfig {
    bind_address: SocketAddr,
    max_series: NonZeroUsize,
    max_request_bytes: NonZeroUsize,
    max_response_bytes: NonZeroUsize,
    max_connections: NonZeroUsize,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl MonitoringConfig {
    /// Concrete address for the dedicated mutual-TLS listener.
    #[must_use]
    pub const fn bind_address(self) -> SocketAddr {
        self.bind_address
    }

    /// Maximum label-distinct metric series retained in memory.
    #[must_use]
    pub const fn max_series(self) -> NonZeroUsize {
        self.max_series
    }

    /// Maximum complete HTTP request header bytes.
    #[must_use]
    pub const fn max_request_bytes(self) -> NonZeroUsize {
        self.max_request_bytes
    }

    /// Maximum complete HTTP response bytes.
    #[must_use]
    pub const fn max_response_bytes(self) -> NonZeroUsize {
        self.max_response_bytes
    }

    /// Maximum concurrent monitoring connections.
    #[must_use]
    pub const fn max_connections(self) -> NonZeroUsize {
        self.max_connections
    }

    /// TLS handshake and request read deadline.
    #[must_use]
    pub const fn read_timeout(self) -> Duration {
        self.read_timeout
    }

    /// Complete response write deadline.
    #[must_use]
    pub const fn write_timeout(self) -> Duration {
        self.write_timeout
    }
}

impl AuditLedgerConfig {
    /// Absolute, lexically normalized ledger path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Hard ledger retention ceiling.
    #[must_use]
    pub const fn maximum_bytes(&self) -> u64 {
        self.maximum_bytes
    }
}

/// Explicit service capability profile. This does not certify deployment readiness.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProfile {
    /// Independently usable OSS service, including experimental spatial queries.
    #[default]
    Oss,
    /// Bounded hosted offering; spatial queries are rejected for every principal.
    SaasV1,
}

impl ServiceProfile {
    /// Stable configuration and diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oss => "oss",
            Self::SaasV1 => "saas_v1",
        }
    }
}

/// Configuration safe for use by service construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveConfig {
    version: u16,
    source: PathBuf,
    bind_address: SocketAddr,
    database_directory: PathBuf,
    durability: ConfiguredDurability,
    security: SecurityConfig,
    authorization: Option<AuthorizationConfig>,
    network_limits: NetworkLimits,
    timeouts: ServiceTimeouts,
    lifecycle: LifecycleSchedule,
    log_destination: LogDestination,
    audit_ledger: Option<AuditLedgerConfig>,
    monitoring: Option<MonitoringConfig>,
    service_profile: ServiceProfile,
}

impl EffectiveConfig {
    /// Validated deployment capability profile.
    #[must_use]
    pub const fn service_profile(&self) -> ServiceProfile {
        self.service_profile
    }

    /// Configuration compatibility identifier.
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Canonical path of the configuration file that produced this value.
    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Validated loopback listener address.
    #[must_use]
    pub const fn bind_address(&self) -> SocketAddr {
        self.bind_address
    }

    /// Absolute, lexically normalized database directory.
    #[must_use]
    pub fn database_directory(&self) -> &Path {
        &self.database_directory
    }

    /// Required production durability mode.
    #[must_use]
    pub const fn durability(&self) -> ConfiguredDurability {
        self.durability
    }

    /// Restricted transport mode.
    #[must_use]
    pub const fn transport(&self) -> TransportMode {
        match self.security {
            SecurityConfig::LoopbackSharedToken { .. } => TransportMode::LoopbackPlaintext,
            SecurityConfig::MutualTls(_) => TransportMode::MutualTls,
        }
    }

    /// Validated security mode and its mode-specific material.
    #[must_use]
    pub const fn security(&self) -> &SecurityConfig {
        &self.security
    }

    /// Name of the shared-token environment variable for configuration `1`.
    #[must_use]
    pub fn authentication_secret_environment(&self) -> Option<&str> {
        match &self.security {
            SecurityConfig::LoopbackSharedToken {
                secret_environment, ..
            } => Some(secret_environment),
            SecurityConfig::MutualTls(_) => None,
        }
    }

    /// Resolved shared token for configuration `1`.
    #[must_use]
    pub const fn authentication_secret(&self) -> Option<&AuthenticationSecret> {
        match &self.security {
            SecurityConfig::LoopbackSharedToken { secret, .. } => Some(secret),
            SecurityConfig::MutualTls(_) => None,
        }
    }

    /// Validated mutual-TLS inputs for configuration `2`.
    #[must_use]
    pub const fn tls(&self) -> Option<&TlsConfig> {
        match &self.security {
            SecurityConfig::LoopbackSharedToken { .. } => None,
            SecurityConfig::MutualTls(tls) => Some(tls),
        }
    }

    /// Validated authorization policy for configurations that require one.
    #[must_use]
    pub const fn authorization(&self) -> Option<&AuthorizationConfig> {
        self.authorization.as_ref()
    }

    /// Validated network and result limits.
    #[must_use]
    pub const fn network_limits(&self) -> NetworkLimits {
        self.network_limits
    }

    /// Validated time bounds.
    #[must_use]
    pub const fn timeouts(&self) -> ServiceTimeouts {
        self.timeouts
    }

    /// Bounded automatic snapshot and WAL maintenance schedule.
    #[must_use]
    pub const fn lifecycle_schedule(&self) -> LifecycleSchedule {
        self.lifecycle
    }

    /// Explicit logging destination.
    #[must_use]
    pub const fn log_destination(&self) -> &LogDestination {
        &self.log_destination
    }

    /// Durable security-audit destination for controlled deployments.
    #[must_use]
    pub const fn audit_ledger(&self) -> Option<&AuditLedgerConfig> {
        self.audit_ledger.as_ref()
    }

    /// Dedicated authenticated monitoring listener, when configured.
    #[must_use]
    pub const fn monitoring(&self) -> Option<MonitoringConfig> {
        self.monitoring
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when load_config lands")
)]
fn read_bounded(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let mut file = File::open(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let maximum = u64::try_from(MAX_CONFIG_BYTES).map_err(|_| ConfigError::ConfigTooLarge {
        maximum: MAX_CONFIG_BYTES,
    })?;
    let mut contents = Vec::new();
    file.by_ref()
        .take(maximum.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if contents.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::ConfigTooLarge {
            maximum: MAX_CONFIG_BYTES,
        });
    }
    Ok(contents)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when load_config lands")
)]
fn decode_config(contents: &[u8]) -> Result<RawConfig, ConfigError> {
    let probe: VersionProbe = serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
    match probe.version {
        LOOPBACK_CONFIG_VERSION => {
            let config: RawConfigV1 =
                serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
            debug_assert_eq!(config.version, LOOPBACK_CONFIG_VERSION);
            Ok(RawConfig::Loopback(config))
        }
        MUTUAL_TLS_CONFIG_VERSION => {
            let config: RawConfigV2 =
                serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
            debug_assert_eq!(config.version, MUTUAL_TLS_CONFIG_VERSION);
            Ok(RawConfig::MutualTls(config))
        }
        AUTHORIZED_TLS_CONFIG_VERSION => {
            let config: RawConfigV3 =
                serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
            debug_assert_eq!(config.version, AUTHORIZED_TLS_CONFIG_VERSION);
            Ok(RawConfig::AuthorizedTls(config))
        }
        CONTROLLED_TLS_CONFIG_VERSION => {
            let config: RawConfigV4 =
                serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
            debug_assert_eq!(config.version, CONTROLLED_TLS_CONFIG_VERSION);
            Ok(RawConfig::ControlledTls(config))
        }
        MONITORED_TLS_CONFIG_VERSION => {
            let config: RawConfigV5 =
                serde_json::from_slice(contents).map_err(ConfigError::Decode)?;
            debug_assert_eq!(config.version, MONITORED_TLS_CONFIG_VERSION);
            Ok(RawConfig::MonitoredTls(config))
        }
        version => Err(ConfigError::UnsupportedVersion { version }),
    }
}

struct VersionProbe {
    version: u16,
}

impl<'de> Deserialize<'de> for VersionProbe {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ProbeVisitor;

        impl<'de> de::Visitor<'de> for ProbeVisitor {
            type Value = VersionProbe;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a service configuration object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: de::MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut version = None;
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format_args!("duplicate field `{key}`")));
                    }
                    if key == "version" {
                        version = Some(map.next_value::<u16>()?);
                    } else {
                        let _ = map.next_value::<de::IgnoredAny>()?;
                    }
                }
                let version = version.ok_or_else(|| de::Error::missing_field("version"))?;
                Ok(VersionProbe { version })
            }
        }

        deserializer.deserialize_map(ProbeVisitor)
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when load_config lands")
)]
fn apply_environment_overrides(
    raw: &mut RawConfig,
    environment: &impl Environment,
) -> Result<(), ConfigError> {
    match raw {
        RawConfig::Loopback(config) => {
            reject_override(environment, TLS_CERTIFICATE_CHAIN_OVERRIDE)?;
            reject_override(environment, TLS_CLIENT_TRUST_ROOT_OVERRIDE)?;
            reject_override(environment, TLS_PRIVATE_KEY_REFERENCE_OVERRIDE)?;
            apply_common_environment_overrides(
                environment,
                &mut config.bind_address,
                &mut config.database_directory,
                &mut config.durability,
                &mut config.limits,
                &mut config.timeouts,
                &mut config.lifecycle,
                &mut config.log,
            )?;
            override_string(
                environment,
                AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE,
                &mut config.authentication.secret_environment_variable,
            )
        }
        RawConfig::MutualTls(config) => apply_tls_environment_overrides(
            environment,
            &mut config.bind_address,
            &mut config.database_directory,
            &mut config.durability,
            &mut config.security,
            &mut config.limits,
            &mut config.timeouts,
            &mut config.lifecycle,
            &mut config.log,
        ),
        RawConfig::AuthorizedTls(config) => apply_tls_environment_overrides(
            environment,
            &mut config.bind_address,
            &mut config.database_directory,
            &mut config.durability,
            &mut config.security,
            &mut config.limits,
            &mut config.timeouts,
            &mut config.lifecycle,
            &mut config.log,
        ),
        RawConfig::ControlledTls(config) => apply_tls_environment_overrides(
            environment,
            &mut config.bind_address,
            &mut config.database_directory,
            &mut config.durability,
            &mut config.security,
            &mut config.limits,
            &mut config.timeouts,
            &mut config.lifecycle,
            &mut config.log,
        ),
        RawConfig::MonitoredTls(config) => apply_tls_environment_overrides(
            environment,
            &mut config.bind_address,
            &mut config.database_directory,
            &mut config.durability,
            &mut config.security,
            &mut config.limits,
            &mut config.timeouts,
            &mut config.lifecycle,
            &mut config.log,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_tls_environment_overrides(
    environment: &impl Environment,
    bind_address: &mut String,
    database_directory: &mut String,
    durability: &mut String,
    security: &mut RawMutualTlsSecurity,
    limits: &mut RawLimits,
    timeouts: &mut RawTimeouts,
    lifecycle: &mut RawLifecycleSchedule,
    log: &mut RawLogDestination,
) -> Result<(), ConfigError> {
    reject_override(environment, AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE)?;
    apply_common_environment_overrides(
        environment,
        bind_address,
        database_directory,
        durability,
        limits,
        timeouts,
        lifecycle,
        log,
    )?;
    override_string(
        environment,
        TLS_CERTIFICATE_CHAIN_OVERRIDE,
        &mut security.certificate_chain_path,
    )?;
    override_string(
        environment,
        TLS_CLIENT_TRUST_ROOT_OVERRIDE,
        &mut security.client_trust_root_path,
    )?;
    override_string(
        environment,
        TLS_PRIVATE_KEY_REFERENCE_OVERRIDE,
        &mut security.private_key_reference,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_common_environment_overrides(
    environment: &impl Environment,
    bind_address: &mut String,
    database_directory: &mut String,
    durability: &mut String,
    limits: &mut RawLimits,
    timeouts: &mut RawTimeouts,
    lifecycle: &mut RawLifecycleSchedule,
    log: &mut RawLogDestination,
) -> Result<(), ConfigError> {
    override_string(environment, BIND_ADDRESS_OVERRIDE, bind_address)?;
    override_string(environment, DATABASE_DIRECTORY_OVERRIDE, database_directory)?;
    override_string(environment, DURABILITY_OVERRIDE, durability)?;
    override_usize(
        environment,
        MAX_FRAME_BYTES_OVERRIDE,
        &mut limits.max_frame_bytes,
    )?;
    override_usize(environment, MAX_RESULTS_OVERRIDE, &mut limits.max_results)?;
    override_usize(
        environment,
        STREAM_CHUNK_SIZE_OVERRIDE,
        &mut limits.stream_chunk_size,
    )?;
    override_usize(
        environment,
        MAX_CONNECTIONS_OVERRIDE,
        &mut limits.max_connections,
    )?;
    override_u64(
        environment,
        READ_TIMEOUT_MILLIS_OVERRIDE,
        &mut timeouts.read,
    )?;
    override_u64(
        environment,
        WRITE_TIMEOUT_MILLIS_OVERRIDE,
        &mut timeouts.write,
    )?;
    override_u64(
        environment,
        EXECUTION_TIMEOUT_MILLIS_OVERRIDE,
        &mut timeouts.execution,
    )?;
    override_u64(
        environment,
        SHUTDOWN_TIMEOUT_MILLIS_OVERRIDE,
        &mut timeouts.shutdown,
    )?;
    override_u64(
        environment,
        LIFECYCLE_INTERVAL_MILLIS_OVERRIDE,
        &mut lifecycle.interval_millis,
    )?;
    override_u64(
        environment,
        LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE,
        &mut lifecycle.wal_threshold_bytes,
    )?;
    if let Some(value) = environment_unicode(environment, LOG_DESTINATION_OVERRIDE)? {
        *log = parse_log_override(&value)?;
    }
    Ok(())
}

fn reject_override(
    environment: &impl Environment,
    variable: &'static str,
) -> Result<(), ConfigError> {
    if environment.value(variable).is_some() {
        Err(ConfigError::OverrideNotAllowedForVersion { variable })
    } else {
        Ok(())
    }
}

fn override_string(
    environment: &impl Environment,
    variable: &'static str,
    target: &mut String,
) -> Result<(), ConfigError> {
    if let Some(value) = environment_unicode(environment, variable)? {
        *target = value;
    }
    Ok(())
}

fn override_usize(
    environment: &impl Environment,
    variable: &'static str,
    target: &mut usize,
) -> Result<(), ConfigError> {
    if let Some(value) = environment_unicode(environment, variable)? {
        *target = value
            .parse()
            .map_err(|_| ConfigError::InvalidEnvironmentOverride { variable })?;
    }
    Ok(())
}

fn override_u64(
    environment: &impl Environment,
    variable: &'static str,
    target: &mut u64,
) -> Result<(), ConfigError> {
    if let Some(value) = environment_unicode(environment, variable)? {
        *target = value
            .parse()
            .map_err(|_| ConfigError::InvalidEnvironmentOverride { variable })?;
    }
    Ok(())
}

fn environment_unicode(
    environment: &impl Environment,
    variable: &'static str,
) -> Result<Option<String>, ConfigError> {
    let Some(value) = environment.value(variable) else {
        return Ok(None);
    };
    if value.as_encoded_bytes().len() > MAX_ENVIRONMENT_VALUE_BYTES {
        return Err(ConfigError::EnvironmentValueTooLarge { variable });
    }
    value
        .into_string()
        .map(Some)
        .map_err(|_| ConfigError::NonUnicodeEnvironmentValue { variable })
}

fn parse_log_override(value: &str) -> Result<RawLogDestination, ConfigError> {
    match value {
        "stderr" => Ok(RawLogDestination::Stderr),
        "stdout" => Ok(RawLogDestination::Stdout),
        _ => Err(ConfigError::InvalidEnvironmentOverride {
            variable: LOG_DESTINATION_OVERRIDE,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
#[expect(dead_code, reason = "course: used when versioned validators land")]
fn finish_validation(
    version: u16,
    source: PathBuf,
    bind_address: SocketAddr,
    database_directory: &str,
    durability: &str,
    limits: &RawLimits,
    timeouts: &RawTimeouts,
    lifecycle: &RawLifecycleSchedule,
    log: &RawLogDestination,
    security: SecurityConfig,
    authorization: Option<AuthorizationConfig>,
) -> Result<EffectiveConfig, ConfigError> {
    if durability != "sync" {
        return Err(ConfigError::UnsupportedDurability);
    }
    let network_limits = validate_network_limits(limits)?;
    let timeouts = validate_timeouts(timeouts)?;
    let lifecycle = validate_lifecycle_schedule(lifecycle)?;
    let base = source.parent().ok_or(ConfigError::ConfigHasNoParent)?;
    let database_directory = resolve_path(base, database_directory, "database_directory")?;
    let log_destination = match log {
        RawLogDestination::Stderr => LogDestination::Stderr,
        RawLogDestination::Stdout => LogDestination::Stdout,
    };
    Ok(EffectiveConfig {
        version,
        source,
        bind_address,
        database_directory,
        durability: ConfiguredDurability::Sync,
        security,
        authorization,
        network_limits,
        timeouts,
        lifecycle,
        log_destination,
        audit_ledger: None,
        monitoring: None,
        service_profile: ServiceProfile::Oss,
    })
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn bounded_nonzero_with_minimum(
    field: &'static str,
    value: usize,
    minimum: usize,
    maximum: usize,
) -> Result<NonZeroUsize, ConfigError> {
    if value < minimum {
        return Err(ConfigError::ValueBelowMinimum { field, minimum });
    }
    bounded_nonzero(field, value, maximum)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when versioned validators land")
)]
fn validate_bind_address(value: &str) -> Result<SocketAddr, ConfigError> {
    value
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError::InvalidBindAddress)
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn validate_secret_reference(value: String) -> Result<SecretReference, ConfigError> {
    let valid = !value.trim().is_empty()
        && value.len() <= MAX_SECRET_REFERENCE_BYTES
        && !value.contains('\0')
        && !value.chars().any(char::is_control);
    if valid {
        Ok(SecretReference(value))
    } else {
        Err(ConfigError::InvalidPrivateKeyReference)
    }
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn validate_authentication(
    authentication: RawAuthentication,
    environment: &impl Environment,
) -> Result<(String, AuthenticationSecret), ConfigError> {
    validate_environment_name(&authentication.secret_environment_variable)?;
    let secret_value = environment
        .value(&authentication.secret_environment_variable)
        .ok_or(ConfigError::MissingAuthenticationSecret)?;
    if secret_value.as_encoded_bytes().len() > MAX_SECRET_BYTES {
        return Err(ConfigError::AuthenticationSecretTooLarge);
    }
    let secret_value = secret_value
        .into_string()
        .map_err(|_| ConfigError::NonUnicodeAuthenticationSecret)?;
    if secret_value.trim().is_empty() {
        return Err(ConfigError::EmptyAuthenticationSecret);
    }
    if secret_value == DEVELOPMENT_AUTHENTICATION_SECRET {
        return Err(ConfigError::DevelopmentAuthenticationSecret);
    }
    Ok((
        authentication.secret_environment_variable,
        AuthenticationSecret(secret_value),
    ))
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when versioned validators land")
)]
fn validate_network_limits(limits: &RawLimits) -> Result<NetworkLimits, ConfigError> {
    let max_frame_bytes = bounded_nonzero(
        "limits.max_frame_bytes",
        limits.max_frame_bytes,
        MAX_FRAME_BYTES,
    )?;
    if max_frame_bytes.get() < MIN_FRAME_BYTES {
        return Err(ConfigError::ValueBelowMinimum {
            field: "limits.max_frame_bytes",
            minimum: MIN_FRAME_BYTES,
        });
    }
    let max_results = bounded_nonzero("limits.max_results", limits.max_results, MAX_RESULTS)?;
    let stream_chunk_size = bounded_nonzero(
        "limits.stream_chunk_size",
        limits.stream_chunk_size,
        MAX_STREAM_CHUNK_SIZE,
    )?;
    if stream_chunk_size > max_results {
        return Err(ConfigError::ChunkExceedsResultLimit);
    }
    Ok(NetworkLimits {
        max_frame_bytes,
        max_results,
        stream_chunk_size,
        max_connections: bounded_nonzero(
            "limits.max_connections",
            limits.max_connections,
            MAX_CONNECTIONS,
        )?,
    })
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn validate_timeouts(timeouts: &RawTimeouts) -> Result<ServiceTimeouts, ConfigError> {
    Ok(ServiceTimeouts {
        read: bounded_timeout("timeouts.read_millis", timeouts.read, MAX_READ_TIMEOUT)?,
        write: bounded_timeout("timeouts.write_millis", timeouts.write, MAX_WRITE_TIMEOUT)?,
        execution: bounded_timeout(
            "timeouts.execution_millis",
            timeouts.execution,
            MAX_EXECUTION_TIMEOUT,
        )?,
        shutdown: bounded_timeout(
            "timeouts.shutdown_millis",
            timeouts.shutdown,
            MAX_SHUTDOWN_TIMEOUT,
        )?,
    })
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn validate_lifecycle_schedule(
    lifecycle: &RawLifecycleSchedule,
) -> Result<LifecycleSchedule, ConfigError> {
    let interval = Duration::from_millis(lifecycle.interval_millis);
    if interval < MIN_LIFECYCLE_INTERVAL {
        return Err(ConfigError::LifecycleIntervalBelowMinimum {
            minimum_millis: u64::try_from(MIN_LIFECYCLE_INTERVAL.as_millis())
                .expect("the fixed minimum interval fits in u64 milliseconds"),
        });
    }
    if interval > MAX_LIFECYCLE_INTERVAL {
        return Err(ConfigError::LifecycleIntervalExceedsMaximum {
            maximum_millis: u64::try_from(MAX_LIFECYCLE_INTERVAL.as_millis())
                .expect("the fixed maximum interval fits in u64 milliseconds"),
        });
    }
    let wal_threshold_bytes =
        NonZeroU64::new(lifecycle.wal_threshold_bytes).ok_or(ConfigError::ZeroValue {
            field: "lifecycle.wal_threshold_bytes",
        })?;
    if wal_threshold_bytes.get() > MAX_LIFECYCLE_WAL_THRESHOLD_BYTES {
        return Err(ConfigError::LifecycleWalThresholdExceedsMaximum {
            maximum: MAX_LIFECYCLE_WAL_THRESHOLD_BYTES,
        });
    }
    Ok(LifecycleSchedule::from_validated(
        interval,
        wal_threshold_bytes,
    ))
}

fn validate_environment_name(name: &str) -> Result<(), ConfigError> {
    let valid_length = !name.is_empty() && name.len() <= MAX_ENVIRONMENT_NAME_BYTES;
    let mut characters = name.bytes();
    let valid_first = characters
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_uppercase());
    let valid_rest =
        characters.all(|byte| byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_digit());
    if valid_length && valid_first && valid_rest {
        Ok(())
    } else {
        Err(ConfigError::InvalidAuthenticationSecretEnvironment)
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when versioned validators land")
)]
fn bounded_nonzero(
    field: &'static str,
    value: usize,
    maximum: usize,
) -> Result<NonZeroUsize, ConfigError> {
    let value = NonZeroUsize::new(value).ok_or(ConfigError::ZeroValue { field })?;
    if value.get() > maximum {
        Err(ConfigError::ValueExceedsMaximum { field, maximum })
    } else {
        Ok(value)
    }
}

#[expect(dead_code, reason = "course: used when versioned validators land")]
fn bounded_timeout(
    field: &'static str,
    millis: u64,
    maximum: Duration,
) -> Result<Duration, ConfigError> {
    if millis == 0 {
        return Err(ConfigError::ZeroValue { field });
    }
    let value = Duration::from_millis(millis);
    if value > maximum {
        let maximum = usize::try_from(maximum.as_millis()).unwrap_or(usize::MAX);
        Err(ConfigError::ValueExceedsMaximum { field, maximum })
    } else {
        Ok(value)
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: used when versioned validators land")
)]
fn resolve_path(base: &Path, value: &str, field: &'static str) -> Result<PathBuf, ConfigError> {
    if value.trim().is_empty()
        || value.len() > MAX_ENVIRONMENT_VALUE_BYTES
        || value.contains('\0')
        || value.chars().any(char::is_control)
    {
        return Err(ConfigError::InvalidPath { field });
    }
    let value = Path::new(value);
    let joined = if value.is_absolute() {
        value.to_path_buf()
    } else {
        base.join(value)
    };
    Ok(lexically_normalize(&joined))
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = normalized.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    normalized
}

#[derive(Debug)]
enum RawConfig {
    Loopback(RawConfigV1),
    MutualTls(RawConfigV2),
    AuthorizedTls(RawConfigV3),
    ControlledTls(RawConfigV4),
    MonitoredTls(RawConfigV5),
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigV1 {
    version: u16,
    bind_address: String,
    database_directory: String,
    durability: String,
    transport: String,
    authentication: RawAuthentication,
    limits: RawLimits,
    timeouts: RawTimeouts,
    #[serde(skip)]
    lifecycle: RawLifecycleSchedule,
    log: RawLogDestination,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigV2 {
    version: u16,
    bind_address: String,
    database_directory: String,
    durability: String,
    security: RawMutualTlsSecurity,
    limits: RawLimits,
    timeouts: RawTimeouts,
    #[serde(skip)]
    lifecycle: RawLifecycleSchedule,
    log: RawLogDestination,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigV3 {
    version: u16,
    bind_address: String,
    database_directory: String,
    durability: String,
    security: RawMutualTlsSecurity,
    authorization: RawAuthorization,
    limits: RawLimits,
    timeouts: RawTimeouts,
    #[serde(skip)]
    lifecycle: RawLifecycleSchedule,
    log: RawLogDestination,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigV4 {
    version: u16,
    bind_address: String,
    database_directory: String,
    durability: String,
    security: RawMutualTlsSecurity,
    authorization: RawAuthorization,
    audit: RawAuditLedger,
    limits: RawLimits,
    timeouts: RawTimeouts,
    #[serde(skip)]
    lifecycle: RawLifecycleSchedule,
    log: RawLogDestination,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigV5 {
    version: u16,
    #[serde(default)]
    service_profile: ServiceProfile,
    bind_address: String,
    database_directory: String,
    durability: String,
    security: RawMutualTlsSecurity,
    authorization: RawAuthorization,
    audit: RawAuditLedger,
    monitoring: RawMonitoring,
    limits: RawLimits,
    timeouts: RawTimeouts,
    #[serde(skip)]
    lifecycle: RawLifecycleSchedule,
    log: RawLogDestination,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMonitoring {
    bind_address: String,
    max_series: usize,
    max_request_bytes: usize,
    max_response_bytes: usize,
    max_connections: usize,
    read_millis: u64,
    write_millis: u64,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuditLedger {
    path: String,
    maximum_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthentication {
    secret_environment_variable: String,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMutualTlsSecurity {
    mode: String,
    protocol: String,
    certificate_chain_path: String,
    client_trust_root_path: String,
    private_key_reference: String,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthorization {
    principals: RawPrincipalPolicies,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug)]
struct RawPrincipalPolicies(Vec<(String, RawPrincipalPolicy)>);

impl<'de> Deserialize<'de> for RawPrincipalPolicies {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PoliciesVisitor;

        impl<'de> de::Visitor<'de> for PoliciesVisitor {
            type Value = RawPrincipalPolicies;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of certificate fingerprints to principal policies")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: de::MapAccess<'de>,
            {
                let mut normalized = HashSet::new();
                let mut policies = Vec::new();
                while let Some(fingerprint) = map.next_key::<String>()? {
                    if !normalized.insert(fingerprint.to_ascii_lowercase()) {
                        return Err(de::Error::custom("duplicate principal fingerprint"));
                    }
                    policies.push((fingerprint, map.next_value::<RawPrincipalPolicy>()?));
                }
                Ok(RawPrincipalPolicies(policies))
            }
        }

        deserializer.deserialize_map(PoliciesVisitor)
    }
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrincipalPolicy {
    role: RawAuthorizationRole,
    quotas: RawPrincipalQuotas,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawAuthorizationRole {
    Reader,
    Writer,
    Operator,
}

#[expect(dead_code, reason = "course: raw fields read when validation lands")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrincipalQuotas {
    max_concurrent_requests: usize,
    max_requests_per_window: usize,
    request_window_millis: u64,
    max_results_per_request: usize,
    max_response_bytes_per_request: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_frame_bytes: usize,
    max_results: usize,
    stream_chunk_size: usize,
    max_connections: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimeouts {
    #[serde(rename = "read_millis")]
    read: u64,
    #[serde(rename = "write_millis")]
    write: u64,
    #[serde(rename = "execution_millis")]
    execution: u64,
    #[serde(rename = "shutdown_millis")]
    shutdown: u64,
}

#[derive(Debug)]
struct RawLifecycleSchedule {
    interval_millis: u64,
    wal_threshold_bytes: u64,
}

impl Default for RawLifecycleSchedule {
    fn default() -> Self {
        Self {
            interval_millis: u64::try_from(DEFAULT_LIFECYCLE_INTERVAL.as_millis())
                .expect("the fixed lifecycle interval fits in u64 milliseconds"),
            wal_threshold_bytes: DEFAULT_LIFECYCLE_WAL_THRESHOLD_BYTES,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawLogDestination {
    Stderr,
    Stdout,
}

/// Typed configuration loading and validation failure.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The configuration file could not be opened or read.
    #[error("cannot read configuration file {path}: {source}")]
    Read {
        /// Configuration path.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
    /// The configuration file exceeded its hard parsing bound.
    #[error("configuration exceeds the {maximum}-byte limit")]
    ConfigTooLarge {
        /// Maximum accepted bytes.
        maximum: usize,
    },
    /// Strict JSON decoding failed.
    #[error("invalid configuration document: {0}")]
    Decode(#[source] serde_json::Error),
    /// The format identifier is not supported.
    #[error("unsupported configuration version {version}")]
    UnsupportedVersion {
        /// Rejected identifier.
        version: u16,
    },
    /// The durable audit retention ceiling is zero or unsupported.
    #[error("audit.maximum_bytes must be between 1 and {maximum}")]
    InvalidAuditLedgerLimit {
        /// Largest supported durable ledger.
        maximum: u64,
    },
    /// The monitoring listener address duplicates the request listener.
    #[error("monitoring.bind_address must differ from bind_address")]
    DuplicateMonitoringBindAddress,
    /// A monitoring endpoint has no principal permitted to scrape it.
    #[error("authorization.principals must include an operator when monitoring is configured")]
    MonitoringRequiresOperator,
    /// Audit data must not be captured by database snapshots or backups.
    #[error("audit.path must be outside database_directory")]
    AuditLedgerInsideDatabase,
    /// The bind address is not a concrete socket address.
    #[error("bind_address must be a numeric socket address")]
    InvalidBindAddress,
    /// The service would be exposed beyond the only currently safe interface.
    #[error("bind_address must use an IP loopback address")]
    NonLoopbackBindAddress,
    /// The durability name is not the required production setting.
    #[error("durability must be sync")]
    UnsupportedDurability,
    /// The transport name is not currently supported.
    #[error("transport must be loopback_plaintext")]
    UnsupportedTransport,
    /// The secure transport mode is not mutually authenticated TLS.
    #[error("security.mode must be mutual_tls")]
    UnsupportedSecurityMode,
    /// The TLS protocol selection is not the closed supported value.
    #[error("security.protocol must be tls_1_3")]
    UnsupportedTlsProtocol,
    /// The authentication environment-variable name is malformed.
    #[error("authentication secret environment variable name is invalid")]
    InvalidAuthenticationSecretEnvironment,
    /// The configured secret-bearing variable is absent.
    #[error("authentication secret environment variable is not set")]
    MissingAuthenticationSecret,
    /// The configured secret-bearing variable is empty.
    #[error("authentication secret environment variable is empty")]
    EmptyAuthenticationSecret,
    /// The built-in development credential was supplied.
    #[error("development authentication credential is not permitted")]
    DevelopmentAuthenticationSecret,
    /// A secret cannot be represented as the protocol's UTF-8 string.
    #[error("authentication secret environment variable is not valid Unicode")]
    NonUnicodeAuthenticationSecret,
    /// A secret exceeded its startup resource bound.
    #[error("authentication secret exceeds its size limit")]
    AuthenticationSecretTooLarge,
    /// The private-key provider reference is absent or malformed.
    #[error("private-key secret reference is invalid")]
    InvalidPrivateKeyReference,
    /// The private-key provider could not resolve the configured reference.
    #[error("private-key secret resolution failed: {0}")]
    PrivateKeyProvider(#[source] SecretProviderError),
    /// The private-key provider returned an empty value.
    #[error("private-key secret is empty")]
    EmptyPrivateKeySecret,
    /// The authorization policy does not name any authenticated principal.
    #[error("authorization.principals must not be empty")]
    EmptyAuthorizationPrincipals,
    /// The authorization policy exceeded its hard principal-count bound.
    #[error("authorization.principals exceeds the supported maximum {maximum}")]
    TooManyAuthorizationPrincipals {
        /// Largest accepted number of configured principals.
        maximum: usize,
    },
    /// A certificate fingerprint was not canonical lowercase SHA-256 hex.
    #[error("authorization principal fingerprint must be 64 lowercase hexadecimal characters")]
    InvalidPrincipalFingerprint,
    /// Two raw principal identifiers resolve to the same fingerprint.
    #[error("authorization contains a duplicate principal fingerprint")]
    DuplicatePrincipalFingerprint,
    /// A per-principal result allowance exceeded the configured service limit.
    #[error("principal result quota exceeds limits.max_results")]
    ResultsQuotaExceedsGlobalLimit,
    /// A fixed override variable is not Unicode.
    #[error("environment override {variable} is not valid Unicode")]
    NonUnicodeEnvironmentValue {
        /// Fixed override variable name.
        variable: &'static str,
    },
    /// A fixed override variable exceeded its parsing bound.
    #[error("environment override {variable} exceeds its size limit")]
    EnvironmentValueTooLarge {
        /// Fixed override variable name.
        variable: &'static str,
    },
    /// A fixed override has invalid syntax.
    #[error("environment override {variable} is invalid")]
    InvalidEnvironmentOverride {
        /// Fixed override variable name.
        variable: &'static str,
    },
    /// The automatic lifecycle interval is too short for bounded scheduling.
    #[error("lifecycle interval must be at least {minimum_millis} milliseconds")]
    LifecycleIntervalBelowMinimum {
        /// Smallest supported interval in milliseconds.
        minimum_millis: u64,
    },
    /// The automatic lifecycle interval exceeds the supported bound.
    #[error("lifecycle interval exceeds the supported maximum {maximum_millis} milliseconds")]
    LifecycleIntervalExceedsMaximum {
        /// Largest supported interval in milliseconds.
        maximum_millis: u64,
    },
    /// The automatic lifecycle WAL threshold exceeds the recovery envelope.
    #[error("lifecycle WAL threshold exceeds the supported maximum {maximum} bytes")]
    LifecycleWalThresholdExceedsMaximum {
        /// Largest supported threshold in bytes.
        maximum: u64,
    },
    /// An otherwise recognized override is invalid for this document version.
    #[error("environment override {variable} is not allowed for this configuration version")]
    OverrideNotAllowedForVersion {
        /// Fixed override variable name.
        variable: &'static str,
    },
    /// A required resource value is zero.
    #[error("{field} must be nonzero")]
    ZeroValue {
        /// Configuration field name.
        field: &'static str,
    },
    /// A resource value is too small for the implementation.
    #[error("{field} must be at least {minimum}")]
    ValueBelowMinimum {
        /// Configuration field name.
        field: &'static str,
        /// Smallest accepted value.
        minimum: usize,
    },
    /// A resource value exceeds the supported envelope.
    #[error("{field} exceeds the supported maximum {maximum}")]
    ValueExceedsMaximum {
        /// Configuration field name.
        field: &'static str,
        /// Largest accepted value.
        maximum: usize,
    },
    /// A response chunk cannot be larger than a complete result set.
    #[error("limits.stream_chunk_size cannot exceed limits.max_results")]
    ChunkExceedsResultLimit,
    /// A configured path is empty or too large.
    #[error("{field} is not a valid path")]
    InvalidPath {
        /// Configuration field name.
        field: &'static str,
    },
    /// A canonical configuration file unexpectedly had no parent directory.
    #[error("configuration path has no parent directory")]
    ConfigHasNoParent,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn stage_secret_wrappers_redact_debug_and_display() {
        let reference = SecretReference("MOIRAI_SECRET".to_owned());
        assert_eq!(reference.as_str(), "MOIRAI_SECRET");
        assert_eq!(format!("{reference}"), "[REDACTED]");
        assert_eq!(format!("{reference:?}"), "SecretReference([REDACTED])");

        let bytes = SecretBytes::new(b"top-secret".to_vec()).expect("bounded secret");
        assert_eq!(bytes.expose_secret(), b"top-secret");
        assert_eq!(format!("{bytes}"), "[REDACTED]");
        assert_eq!(format!("{bytes:?}"), "SecretBytes([REDACTED])");
        assert_eq!(
            SecretBytes::new(vec![0_u8; MAX_PRIVATE_KEY_BYTES + 1]).unwrap_err(),
            SecretProviderError::TooLarge
        );

        let auth = AuthenticationSecret("token-123".to_owned());
        assert_eq!(auth.expose_secret(), "token-123");
        assert_eq!(format!("{auth}"), "[REDACTED]");
        assert_eq!(format!("{auth:?}"), "AuthenticationSecret([REDACTED])");
    }

    #[test]
    fn stage_secret_file_requires_private_permissions() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("key.pem");
        fs::write(&path, b"private-key-bytes").expect("write key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert_eq!(
                read_secret_file(&path).unwrap_err(),
                SecretProviderError::UnsafeFile
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let loaded = read_secret_file(&path).expect("private file reads");
        assert_eq!(loaded.expose_secret(), b"private-key-bytes");
    }

    #[test]
    fn stage_authorization_policy_and_fingerprint_accessors() {
        let fp = CertificateFingerprint([0xab; 32]);
        assert_eq!(fp.as_bytes(), &[0xab; 32]);
        assert_eq!(fp.to_string(), "[REDACTED]");

        assert!(AuthorizationRole::Operator.permits(AuthorizationRole::Operator));
        assert!(AuthorizationRole::Writer.permits(AuthorizationRole::Reader));
        assert!(!AuthorizationRole::Writer.permits(AuthorizationRole::Operator));
        assert!(!AuthorizationRole::Reader.permits(AuthorizationRole::Writer));

        let quotas = PrincipalQuotas {
            concurrent_requests: NonZeroUsize::new(2).unwrap(),
            requests_per_window: NonZeroUsize::new(100).unwrap(),
            request_window: Duration::from_secs(60),
            results_per_request: NonZeroUsize::new(50).unwrap(),
            response_bytes_per_request: NonZeroUsize::new(4096).unwrap(),
        };
        let mut principals = BTreeMap::new();
        principals.insert(
            fp,
            PrincipalPolicy {
                role: AuthorizationRole::Operator,
                quotas,
            },
        );
        let authz = AuthorizationConfig { principals };
        assert_eq!(authz.len(), 1);
        assert!(!authz.is_empty());
        assert!(authz.has_operator());
        let policy = authz.policy(&fp).expect("configured principal");
        assert_eq!(policy.role(), AuthorizationRole::Operator);
        assert_eq!(policy.quotas(), quotas);
    }

    #[test]
    fn stage_lifecycle_schedule_and_service_profile_invariants() {
        let schedule = LifecycleSchedule::from_validated(
            Duration::from_secs(30),
            NonZeroU64::new(1024).unwrap(),
        );
        assert_eq!(schedule.interval(), Duration::from_secs(30));
        assert_eq!(schedule.wal_threshold_bytes().get(), 1024);
        assert_eq!(ServiceProfile::default(), ServiceProfile::Oss);
        assert_eq!(ServiceProfile::Oss.as_str(), "oss");
        assert_eq!(ServiceProfile::SaasV1.as_str(), "saas_v1");
    }

    #[test]
    fn stage_decode_config_rejects_unsupported_version_and_unknown_fields() {
        let v0 = decode_config(br#"{"version": 0}"#);
        assert!(matches!(
            v0,
            Err(ConfigError::UnsupportedVersion { version: 0 })
        ));

        let unknown = decode_config(br#"{"version": 1, "extra_field": true}"#);
        assert!(matches!(unknown, Err(ConfigError::Decode(_))));

        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("small.json");
        fs::write(&path, br#"{"version": 5}"#).expect("write");
        assert_eq!(read_bounded(&path).expect("read"), br#"{"version": 5}"#);
    }

    #[test]
    fn stage_environment_overrides_apply_and_reject_incompatible_vars() {
        struct MapEnv(BTreeMap<&'static str, OsString>);
        impl Environment for MapEnv {
            fn value(&self, name: &str) -> Option<OsString> {
                self.0.get(name).cloned()
            }
        }

        let mut raw = decode_config(
            br#"{
                "version": 1,
                "bind_address": "127.0.0.1:7000",
                "database_directory": "./db",
                "durability": "sync",
                "transport": "loopback_plaintext",
                "authentication": { "secret_environment_variable": "MOIRAI_SECRET" },
                "limits": {
                    "max_frame_bytes": 4096,
                    "max_results": 100,
                    "stream_chunk_size": 16,
                    "max_connections": 8
                },
                "timeouts": {
                    "read_millis": 1000,
                    "write_millis": 1000,
                    "execution_millis": 2000,
                    "shutdown_millis": 3000
                },
                "log": { "kind": "stderr" }
            }"#,
        )
        .expect("decode v1");

        let mut env_map = BTreeMap::new();
        env_map.insert(BIND_ADDRESS_OVERRIDE, OsString::from("127.0.0.1:9999"));
        env_map.insert(MAX_RESULTS_OVERRIDE, OsString::from("250"));
        apply_environment_overrides(&mut raw, &MapEnv(env_map)).expect("apply overrides");
        let RawConfig::Loopback(v1) = &raw else {
            panic!("expected v1");
        };
        assert_eq!(v1.bind_address, "127.0.0.1:9999");
        assert_eq!(v1.limits.max_results, 250);

        let mut bad_env = BTreeMap::new();
        bad_env.insert(
            TLS_CERTIFICATE_CHAIN_OVERRIDE,
            OsString::from("/tmp/cert.pem"),
        );
        assert!(apply_environment_overrides(&mut raw, &MapEnv(bad_env)).is_err());
    }

    #[test]
    fn stage_common_validators_enforce_bounds_and_normalize_paths() {
        assert!(validate_bind_address("127.0.0.1:7611").is_ok());
        assert!(validate_bind_address("localhost:7611").is_err());

        let limits = RawLimits {
            max_frame_bytes: MIN_FRAME_BYTES - 1,
            max_results: 10,
            stream_chunk_size: 4,
            max_connections: 2,
        };
        assert!(validate_network_limits(&limits).is_err());

        let resolved = resolve_path(
            Path::new("/var/lib/moirai"),
            "sub/../data",
            "database_directory",
        )
        .expect("resolve relative");
        assert_eq!(resolved, PathBuf::from("/var/lib/moirai/data"));
        assert!(resolve_path(Path::new("/var/lib/moirai"), "", "database_directory").is_err());
    }
}
