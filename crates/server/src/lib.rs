//! Validated lifecycle orchestration for the deployable service process.

#![forbid(unsafe_code)]

pub mod config;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{fmt, fs::OpenOptions, io::Read, path::Path, sync::Arc};

use config::{ConfigError, SecretProvider, SecretProviderError, TlsConfig};
use moirai_durable_store::DurableError;
use moirai_network::{
    NetworkError, ReloadableServerTlsConfig, ServerTlsConfig,
    ShutdownReport as NetworkShutdownReport, security::AuthorizationError,
};
use rustls_pki_types::pem::{PemObject, SectionKind};
use thiserror::Error;

const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone)]
struct IdentityReloader {
    certificate_chain_path: std::path::PathBuf,
    client_trust_root_path: std::path::PathBuf,
    private_key_reference: config::SecretReference,
    provider: Arc<dyn SecretProvider>,
    transport: ReloadableServerTlsConfig,
}

/// Cloneable control handle for identity reload outside the server's main
/// health and termination loop.
#[derive(Clone)]
pub struct IdentityReloadHandle {
    inner: IdentityReloader,
}

impl fmt::Debug for IdentityReloadHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityReloadHandle")
            .field("generation", &self.inner.transport.generation())
            .finish_non_exhaustive()
    }
}

impl IdentityReloadHandle {
    /// Resolves and atomically publishes a complete identity bundle.
    ///
    /// Callers should execute this potentially blocking filesystem operation
    /// outside their health, signal, or termination control loop.
    ///
    /// # Errors
    ///
    /// Returns a typed, secret-free error without changing the active bundle.
    pub fn reload(&self) -> Result<u64, IdentityReloadError> {
        self.inner.reload()
    }

    /// Returns the active identity generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.transport.generation()
    }
}

impl fmt::Debug for IdentityReloader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityReloader")
            .field("certificate_chain_path", &self.certificate_chain_path)
            .field("client_trust_root_path", &self.client_trust_root_path)
            .field("private_key_reference", &"[redacted]")
            .field("generation", &self.transport.generation())
            .finish_non_exhaustive()
    }
}

impl IdentityReloader {
    #[expect(dead_code, reason = "course: used when RunningServer startup lands")]
    fn initial(
        config: &TlsConfig,
        provider: Arc<dyn SecretProvider>,
    ) -> Result<Self, IdentityMaterialError> {
        let material = build_tls_config(config, config.private_key().expose_secret())?;
        Ok(Self {
            certificate_chain_path: config.certificate_chain_path().to_path_buf(),
            client_trust_root_path: config.client_trust_root_path().to_path_buf(),
            private_key_reference: config.private_key_reference().clone(),
            provider,
            transport: ReloadableServerTlsConfig::new(material),
        })
    }

    fn reload(&self) -> Result<u64, IdentityReloadError> {
        let key = self
            .provider
            .resolve(&self.private_key_reference)
            .map_err(IdentityReloadError::SecretProvider)?;
        let material = build_tls_config_from_paths(
            &self.certificate_chain_path,
            &self.client_trust_root_path,
            key.expose_secret(),
        )?;
        self.transport
            .reload(material)
            .map_err(IdentityReloadError::Network)
    }
}

fn build_tls_config(
    config: &TlsConfig,
    private_key_pem: &[u8],
) -> Result<ServerTlsConfig, IdentityMaterialError> {
    build_tls_config_from_paths(
        config.certificate_chain_path(),
        config.client_trust_root_path(),
        private_key_pem,
    )
}

fn build_tls_config_from_paths(
    certificate_chain_path: &Path,
    client_trust_root_path: &Path,
    private_key_pem: &[u8],
) -> Result<ServerTlsConfig, IdentityMaterialError> {
    let certificate_chain = read_certificates(certificate_chain_path, IdentityFile::Certificate)?;
    let client_trust_roots =
        read_certificates(client_trust_root_path, IdentityFile::ClientTrustRoot)?;
    let private_key = read_private_key(private_key_pem)?;
    ServerTlsConfig::new(client_trust_roots, certificate_chain, private_key)
        .map_err(IdentityMaterialError::Network)
}

fn read_identity_file(path: &Path, kind: IdentityFile) -> Result<Vec<u8>, IdentityMaterialError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if !metadata.file_type().is_file() {
        return Err(IdentityMaterialError::NotRegularFile { kind });
    }
    let mut options = OpenOptions::new();
    options.read(true);
    configure_identity_open(&mut options);
    let file = options
        .open(path)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    let opened_metadata = file
        .metadata()
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if !opened_metadata.file_type().is_file() {
        return Err(IdentityMaterialError::NotRegularFile { kind });
    }
    validate_identity_permissions(&opened_metadata, kind)?;
    let mut bytes = Vec::new();
    file.take(MAX_IDENTITY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| IdentityMaterialError::Read { kind, source })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityMaterialError::TooLarge { kind });
    }
    Ok(bytes)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_identity_open(options: &mut OpenOptions) {
    const O_CLOEXEC: i32 = 0x0008_0000;
    const O_NOFOLLOW: i32 = 0x0002_0000;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn configure_identity_open(options: &mut OpenOptions) {
    const O_CLOEXEC: i32 = 0x0100_0000;
    const O_NOFOLLOW: i32 = 0x0000_0100;
    options.custom_flags(O_NOFOLLOW | O_CLOEXEC);
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn configure_identity_open(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn validate_identity_permissions(
    metadata: &std::fs::Metadata,
    kind: IdentityFile,
) -> Result<(), IdentityMaterialError> {
    if metadata.permissions().mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(IdentityMaterialError::InsecurePermissions { kind })
    }
}

#[cfg(not(unix))]
fn validate_identity_permissions(
    _metadata: &std::fs::Metadata,
    _kind: IdentityFile,
) -> Result<(), IdentityMaterialError> {
    Ok(())
}

fn read_certificates(
    path: &Path,
    kind: IdentityFile,
) -> Result<Vec<Vec<u8>>, IdentityMaterialError> {
    let bytes = read_identity_file(path, kind)?;
    let items = <(SectionKind, Vec<u8>) as PemObject>::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IdentityMaterialError::InvalidPem { kind })?;
    let mut certificates = Vec::new();
    for (section, der) in items {
        match section {
            SectionKind::Certificate => certificates.push(der),
            _ => return Err(IdentityMaterialError::UnexpectedPemItem { kind }),
        }
    }
    if certificates.is_empty() {
        Err(IdentityMaterialError::MissingCertificate { kind })
    } else {
        Ok(certificates)
    }
}

fn read_private_key(bytes: &[u8]) -> Result<Vec<u8>, IdentityMaterialError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IDENTITY_FILE_BYTES {
        return Err(IdentityMaterialError::TooLarge {
            kind: IdentityFile::PrivateKey,
        });
    }
    let items = <(SectionKind, Vec<u8>) as PemObject>::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IdentityMaterialError::InvalidPem {
            kind: IdentityFile::PrivateKey,
        })?;
    let mut private_key = None;
    for (section, der) in items {
        match section {
            SectionKind::RsaPrivateKey | SectionKind::PrivateKey | SectionKind::EcPrivateKey => {
                if private_key.replace(der).is_some() {
                    return Err(IdentityMaterialError::UnexpectedPemItem {
                        kind: IdentityFile::PrivateKey,
                    });
                }
            }
            _ => {
                return Err(IdentityMaterialError::UnexpectedPemItem {
                    kind: IdentityFile::PrivateKey,
                });
            }
        }
    }
    private_key.ok_or(IdentityMaterialError::MissingPrivateKey)
}

/// Evidence returned only after a clean network drain and final snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Network drain evidence.
    pub network: NetworkShutdownReport,
    /// Authenticated monitoring-listener shutdown evidence when configured.
    pub monitoring: Option<moirai_network::OpenMetricsShutdownReport>,
    /// WAL position represented by the final synchronized snapshot.
    pub snapshot_wal_position: u64,
}

/// Deadline stage that did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShutdownStage {
    /// Listener and admitted network work.
    NetworkDrain,
    /// Automatic snapshot and WAL maintenance worker termination.
    LifecycleMaintenance,
    /// Final synchronized durable snapshot.
    FinalSnapshot,
}

/// Failure while constructing the process service.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StartupError {
    /// Configuration loading or validation failed before startup side effects.
    #[error("configuration rejected: {0}")]
    Config(#[from] ConfigError),
    /// TLS identity material was unavailable or invalid before storage or
    /// listener side effects.
    #[error("identity startup failed: {0}")]
    Identity(#[from] IdentityMaterialError),
    /// An authorized configuration was started without a required audit sink.
    #[error("security audit destination is required by the active configuration")]
    AuditRequired,
    /// A monitored configuration was started without its accumulator.
    #[error("OpenMetrics accumulator is required by the active configuration")]
    MonitoringRequired,
    /// A metrics accumulator was supplied without an explicit endpoint configuration.
    #[error("OpenMetrics accumulator is not accepted by the active configuration")]
    UnexpectedMonitoringSink,
    /// A validated authorization policy could not be represented at runtime.
    #[error("authorization policy cannot be represented at runtime")]
    InvalidAuthorizationPolicy,
    /// Authorization controls could not be constructed.
    #[error("authorization startup failed: {0}")]
    Authorization(#[from] AuthorizationError),
    /// Durable recovery or whole-store validation failed before readiness.
    #[error("storage startup failed: {0}")]
    Storage(#[from] DurableError),
    /// Listener creation or lifecycle publication failed.
    #[error("service startup failed: {0}")]
    Network(#[from] NetworkError),
    /// The automatic storage lifecycle worker could not be created.
    #[error("storage lifecycle worker could not start: {0}")]
    MaintenanceWorker(#[source] std::io::Error),
}

/// Identity input category safe to include in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityFile {
    /// Server certificate chain.
    Certificate,
    /// Client-certificate trust roots.
    ClientTrustRoot,
    /// Server private key.
    PrivateKey,
}

/// Secret-free failure while constructing one complete TLS identity bundle.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityMaterialError {
    /// An identity input could not be read.
    #[error("could not read {kind:?} identity input")]
    Read {
        /// Input category.
        kind: IdentityFile,
        /// Underlying I/O failure. Paths are intentionally excluded from the
        /// display message.
        #[source]
        source: std::io::Error,
    },
    /// An identity input exceeded its bounded size.
    #[error("{kind:?} identity input exceeds the supported size")]
    TooLarge {
        /// Input category.
        kind: IdentityFile,
    },
    /// An identity path was a symbolic link, directory, device, pipe, or
    /// another unsupported file type.
    #[error("{kind:?} identity input is not a regular file")]
    NotRegularFile {
        /// Input category.
        kind: IdentityFile,
    },
    /// An identity file can be modified by the Unix group or other users.
    #[error("{kind:?} identity input has insecure write permissions")]
    InsecurePermissions {
        /// Input category.
        kind: IdentityFile,
    },
    /// A PEM document was malformed.
    #[error("{kind:?} identity input is not valid PEM")]
    InvalidPem {
        /// Input category.
        kind: IdentityFile,
    },
    /// A PEM input contained material not allowed for its role.
    #[error("{kind:?} identity input contains an unexpected PEM item")]
    UnexpectedPemItem {
        /// Input category.
        kind: IdentityFile,
    },
    /// A certificate PEM document contained no certificate.
    #[error("{kind:?} identity input contains no certificate")]
    MissingCertificate {
        /// Input category.
        kind: IdentityFile,
    },
    /// The secret provider returned no supported private key block.
    #[error("private-key identity input contains no supported key")]
    MissingPrivateKey,
    /// Rustls rejected the complete identity bundle.
    #[error("TLS identity bundle is invalid")]
    Network(#[source] NetworkError),
}

/// Secret-free failure while reloading secure transport identity.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityReloadError {
    /// The active configuration has no reloadable TLS identity.
    #[error("identity reload is unavailable for the active security mode")]
    NotConfigured,
    /// The private-key provider could not resolve replacement material.
    #[error("private-key reload failed: {0}")]
    SecretProvider(SecretProviderError),
    /// Replacement identity inputs were unavailable or invalid.
    #[error("replacement identity rejected: {0}")]
    Material(#[from] IdentityMaterialError),
    /// The validated replacement could not be published.
    #[error("replacement identity could not be published")]
    Network(#[source] NetworkError),
}

/// Runtime health failure that withdraws readiness.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RuntimeHealthError {
    /// The listener stopped after an unrecoverable accept failure.
    #[error("network listener stopped unexpectedly")]
    ListenerFailed,
    /// The configured metrics listener stopped unexpectedly.
    #[error("monitoring listener stopped unexpectedly")]
    MonitoringListenerFailed,
    /// Automatic storage lifecycle maintenance failed and admission closed.
    #[error("automatic storage lifecycle maintenance failed")]
    LifecycleMaintenanceFailed,
    /// Durable storage became unusable.
    #[error("storage is not usable: {0}")]
    Storage(DurableError),
    /// Lifecycle state could not be published.
    #[error("service lifecycle failed: {0}")]
    Network(#[from] NetworkError),
}

/// Failure during bounded graceful shutdown.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ShutdownError {
    /// Network drain or lifecycle shutdown failed.
    #[error("network shutdown failed: {0}")]
    Network(#[from] NetworkError),
    /// The authenticated monitoring listener did not stop cleanly.
    #[error("monitoring shutdown failed: {0}")]
    Monitoring(NetworkError),
    /// The final snapshot returned a storage error.
    #[error("final durable snapshot failed: {0}")]
    FinalSnapshot(DurableError),
    /// The shutdown deadline elapsed during the named stage.
    #[error(
        "shutdown deadline exceeded during {stage:?} with {active_connections} active connections and {active_requests} active requests"
    )]
    DeadlineExceeded {
        /// Stage that exhausted the deadline.
        stage: ShutdownStage,
        /// Connection handlers still running at the deadline.
        active_connections: usize,
        /// Admitted execution requests still running at the deadline.
        active_requests: usize,
    },
    /// The maintenance worker could not be created.
    #[error("final durable snapshot worker could not start: {0}")]
    MaintenanceWorker(#[source] std::io::Error),
    /// The maintenance worker exited without reporting an outcome.
    #[error("final durable snapshot worker stopped without a result")]
    MaintenanceWorkerStopped,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn stage_identity_pem_parsers_reject_missing_or_malformed_material() {
        assert!(matches!(
            read_private_key(b"not a key"),
            Err(IdentityMaterialError::MissingPrivateKey)
        ));
        assert!(matches!(
            read_private_key(&vec![
                0_u8;
                usize::try_from(MAX_IDENTITY_FILE_BYTES).unwrap() + 1
            ]),
            Err(IdentityMaterialError::TooLarge {
                kind: IdentityFile::PrivateKey
            })
        ));

        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            read_identity_file(&missing, IdentityFile::ClientTrustRoot),
            Err(IdentityMaterialError::Read {
                kind: IdentityFile::ClientTrustRoot,
                ..
            })
        ));
        let empty = dir.path().join("empty.pem");
        fs::write(&empty, b"not a pem").expect("write");
        assert!(matches!(
            read_certificates(&empty, IdentityFile::Certificate),
            Err(IdentityMaterialError::MissingCertificate {
                kind: IdentityFile::Certificate
            })
        ));
    }
}
