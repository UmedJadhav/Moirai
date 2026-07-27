//! Strict, side-effect-free service configuration loading.
//!
//! Configuration is decoded into an untrusted representation, explicit
//! environment overrides are applied, and only then is a validated
//! effective config produced. Loading never creates a database directory or
//! opens a listener.

use std::{
    ffi::OsString,
    fmt,
    fs::OpenOptions,
    io::{self, Read},
    path::Path,
    time::Duration,
};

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

#[expect(dead_code, reason = "course: used when environment overrides land")]
const MAX_ENVIRONMENT_VALUE_BYTES: usize = 4 * 1024;
#[expect(
    dead_code,
    reason = "course: used when v1 authentication validation lands"
)]
const MAX_SECRET_BYTES: usize = 4 * 1024;
const MAX_PRIVATE_KEY_BYTES: usize = 64 * 1024;
const MAX_ENVIRONMENT_NAME_BYTES: usize = 128;
const MAX_SECRET_REFERENCE_BYTES: usize = 4 * 1024;
#[expect(
    dead_code,
    reason = "course: used when v1 authentication validation lands"
)]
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
}
