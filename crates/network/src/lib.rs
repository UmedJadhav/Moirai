//! Bounded authenticated networking for the query router.
//!
//! Every request and response carries a numeric [`ProtocolVersion`]. Servers
//! accept only [`SUPPORTED_PROTOCOL_VERSIONS`] and reject any other valid JSON
//! envelope before authentication or query routing. Responses to supported
//! requests use the request version. Errors produced before a version can be
//! accepted use [`CURRENT_PROTOCOL_VERSION`].

pub mod security;

use std::{
    collections::BTreeMap,
    io,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    time::Duration,
};

use moirai_core_types::ScalarValue;
use moirai_observability::{
    EventName, Labels, Layer, Measurement, MetricName, Observation, Observer,
    Operation as ObservationOperation, Outcome as ObservationOutcome, Subject, current_correlation,
};
use moirai_security_audit::{ArtifactId, OperationId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const FRAME_HEADER_BYTES: usize = 4;
/// Maximum encoded bytes in a complete query response, including frame headers.
pub const MAX_RESPONSE_STREAM_BYTES: usize = 16 * 1024 * 1024;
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
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: the server lesson calls this")
    )]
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

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: the server lesson calls this")
    )]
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

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: the server lesson calls this")
    )]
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

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: the server lesson calls this")
    )]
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

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "course: the server lesson calls this")
    )]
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

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: the server lesson calls this")
)]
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

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: the server lesson calls this")
)]
fn record_listener_failure(state: &ServiceState, listener_status: &AtomicU8) {
    let _ = state.mark_poisoned();
    listener_status.store(LISTENER_FAILED, Ordering::Release);
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "course: the server lesson calls this")
)]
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
    use std::{sync::mpsc, thread};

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
