//! Per-principal authorization and resource admission.
//!
//! Runtime counters are allocated only for configured principals, so
//! authentication attempts cannot grow the gate's state. A gate may be backed
//! by an atomic policy file so successful mutations survive process restarts.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::CertificatePrincipal;

const MIN_RESPONSE_BYTES_PER_REQUEST: usize = 512;
/// Maximum number of principals accepted by a runtime policy replacement.
pub const MAX_POLICY_PRINCIPALS: usize = 1_024;

/// A protected operation at the network boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Check service liveness or readiness.
    Probe,
    /// Execute a query that cannot change durable state.
    ReadQuery,
    /// Execute a query that may change durable state.
    WriteQuery,
    /// Cancel work admitted for the same principal.
    Cancel,
    /// Perform a privileged administrative action.
    Admin,
    /// Read the bounded operational metrics snapshot.
    Monitor,
}

/// A principal's authorization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// May probe, read, and cancel its own work.
    Reader,
    /// May probe, read, write, and cancel its own work.
    Writer,
    /// May perform every protected operation.
    Operator,
}

impl Role {
    /// Reports whether this role permits an operation.
    #[must_use]
    pub const fn allows(self, operation: Operation) -> bool {
        match (self, operation) {
            (Self::Reader, Operation::Probe | Operation::ReadQuery | Operation::Cancel)
            | (
                Self::Writer,
                Operation::Probe | Operation::ReadQuery | Operation::WriteQuery | Operation::Cancel,
            )
            | (Self::Operator, _) => true,
            (Self::Reader, Operation::WriteQuery | Operation::Admin | Operation::Monitor)
            | (Self::Writer, Operation::Admin | Operation::Monitor) => false,
        }
    }
}

/// A measured number of query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResultCount(usize);

impl ResultCount {
    /// Creates a result count.
    #[must_use]
    pub const fn new(value: usize) -> Self {
        Self(value)
    }

    /// Returns the measured count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// A measured encoded response size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResponseByteCount(usize);

impl ResponseByteCount {
    /// Creates an encoded response byte count.
    #[must_use]
    pub const fn new(value: usize) -> Self {
        Self(value)
    }

    /// Returns the measured byte count.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Monotonic time supplied to the admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicTime(Duration);

impl MonotonicTime {
    /// Creates a monotonic time value relative to an arbitrary fixed origin.
    #[must_use]
    pub const fn new(since_origin: Duration) -> Self {
        Self(since_origin)
    }

    fn elapsed_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0)
    }
}

/// Provides monotonic time for rate-limit windows.
///
/// Implementations must use one stable origin and must not move backwards.
pub trait MonotonicClock: Send + Sync + 'static {
    /// Returns the current monotonic time.
    fn now(&self) -> MonotonicTime;
}

#[derive(Debug)]
struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> MonotonicTime {
        MonotonicTime(self.origin.elapsed())
    }
}

/// Resource limits applied independently to one principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalLimits {
    max_concurrent_requests: NonZeroUsize,
    max_requests_per_window: NonZeroUsize,
    request_window: Duration,
    max_results_per_request: NonZeroUsize,
    max_response_bytes_per_request: NonZeroUsize,
}

impl PrincipalLimits {
    /// Creates validated resource limits.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::InvalidRequestWindow`] when
    /// `request_window` is zero. Returns
    /// [`AuthorizationError::ResponseByteLimitTooSmall`] when the response
    /// budget cannot carry the minimum supported terminal frame.
    pub fn new(
        max_concurrent_requests: NonZeroUsize,
        max_requests_per_window: NonZeroUsize,
        request_window: Duration,
        max_results_per_request: NonZeroUsize,
        max_response_bytes_per_request: NonZeroUsize,
    ) -> Result<Self, AuthorizationError> {
        if request_window.is_zero() {
            return Err(AuthorizationError::InvalidRequestWindow);
        }
        if max_response_bytes_per_request.get() < MIN_RESPONSE_BYTES_PER_REQUEST {
            return Err(AuthorizationError::ResponseByteLimitTooSmall);
        }
        Ok(Self {
            max_concurrent_requests,
            max_requests_per_window,
            request_window,
            max_results_per_request,
            max_response_bytes_per_request,
        })
    }

    /// Returns the concurrent-query limit.
    #[must_use]
    pub const fn max_concurrent_requests(self) -> NonZeroUsize {
        self.max_concurrent_requests
    }

    /// Returns the query count allowed in one window.
    #[must_use]
    pub const fn max_requests_per_window(self) -> NonZeroUsize {
        self.max_requests_per_window
    }

    /// Returns the rate-limit window duration.
    #[must_use]
    pub const fn request_window(self) -> Duration {
        self.request_window
    }

    /// Returns the result-count limit for one request.
    #[must_use]
    pub const fn max_results_per_request(self) -> NonZeroUsize {
        self.max_results_per_request
    }

    /// Returns the encoded response-size limit for one request.
    #[must_use]
    pub const fn max_response_bytes_per_request(self) -> NonZeroUsize {
        self.max_response_bytes_per_request
    }
}

/// One immutable authorization-policy entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyEntry {
    principal: CertificatePrincipal,
    role: Role,
    limits: PrincipalLimits,
}

impl PolicyEntry {
    /// Creates a policy entry for an authenticated certificate principal.
    #[must_use]
    pub const fn new(principal: CertificatePrincipal, role: Role, limits: PrincipalLimits) -> Self {
        Self {
            principal,
            role,
            limits,
        }
    }

    /// Returns the principal named by this entry.
    #[must_use]
    pub const fn principal(self) -> CertificatePrincipal {
        self.principal
    }

    /// Returns the role granted by this entry.
    #[must_use]
    pub const fn role(self) -> Role {
        self.role
    }

    /// Returns the resource limits granted by this entry.
    #[must_use]
    pub const fn limits(self) -> PrincipalLimits {
        self.limits
    }
}

impl fmt::Debug for PolicyEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyEntry")
            .field("role", &self.role)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
struct PrincipalPolicy {
    role: Role,
    limits: PrincipalLimits,
}

/// Immutable, deny-by-default authorization policy.
#[derive(Clone)]
pub struct AuthorizationPolicy {
    principals: BTreeMap<CertificatePrincipal, PrincipalPolicy>,
}

impl AuthorizationPolicy {
    /// Builds a policy, rejecting duplicate principal entries.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::DuplicatePrincipal`] if a principal occurs
    /// more than once.
    pub fn new(entries: impl IntoIterator<Item = PolicyEntry>) -> Result<Self, AuthorizationError> {
        let mut principals = BTreeMap::new();
        for entry in entries {
            match principals.entry(entry.principal) {
                Entry::Vacant(slot) => {
                    slot.insert(PrincipalPolicy {
                        role: entry.role,
                        limits: entry.limits,
                    });
                }
                Entry::Occupied(_) => return Err(AuthorizationError::DuplicatePrincipal),
            }
        }
        Ok(Self { principals })
    }

    /// Returns the number of configured principals.
    #[must_use]
    pub fn configured_principals(&self) -> usize {
        self.principals.len()
    }
}

impl fmt::Debug for AuthorizationPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationPolicy")
            .field("configured_principals", &self.principals.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct PrincipalState {
    active_requests: usize,
    window_started: Option<MonotonicTime>,
    requests_in_window: usize,
}

impl PrincipalState {
    const fn new() -> Self {
        Self {
            active_requests: 0,
            window_started: None,
            requests_in_window: 0,
        }
    }
}

struct GateInner {
    policy: RwLock<VersionedPolicy>,
    states: Mutex<BTreeMap<CertificatePrincipal, PrincipalState>>,
    clock: Arc<dyn MonotonicClock>,
}

#[derive(Clone)]
struct VersionedPolicy {
    generation: u64,
    policy: AuthorizationPolicy,
}

/// Thread-safe per-principal authorization and resource gate.
#[derive(Clone)]
pub struct AuthorizationGate {
    inner: Arc<GateInner>,
}

impl AuthorizationGate {
    /// Creates a gate backed by the process monotonic clock.
    ///
    #[must_use]
    pub fn new(policy: AuthorizationPolicy) -> Self {
        Self::with_clock(policy, Arc::new(SystemMonotonicClock::new()))
    }

    /// Creates a gate with an injected monotonic clock.
    ///
    /// This constructor supports deterministic tests without global clock
    /// mutation.
    #[must_use]
    pub fn with_clock(policy: AuthorizationPolicy, clock: Arc<dyn MonotonicClock>) -> Self {
        Self::from_parts(policy, 0, clock)
    }

    fn from_parts(
        policy: AuthorizationPolicy,
        generation: u64,
        clock: Arc<dyn MonotonicClock>,
    ) -> Self {
        let states = policy
            .principals
            .keys()
            .copied()
            .map(|principal| (principal, PrincipalState::new()))
            .collect();
        Self {
            inner: Arc::new(GateInner {
                policy: RwLock::new(VersionedPolicy { generation, policy }),
                states: Mutex::new(states),
                clock,
            }),
        }
    }

    /// Authorizes one operation and accounts for query work.
    ///
    /// A query permit releases its principal's query-concurrency slot when
    /// dropped. Query rate-limit accounting is retained for the current
    /// window. Probe and cancellation permits do not consume query allowances.
    ///
    /// # Errors
    ///
    /// Returns an error when the principal or operation is not authorized, a
    /// configured limit is exhausted, time moves backwards, or synchronization
    /// state is unavailable.
    pub fn admit(
        &self,
        principal: &CertificatePrincipal,
        operation: Operation,
    ) -> Result<AdmissionPermit, AuthorizationError> {
        let policy = self
            .inner
            .policy
            .read()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        let principal_policy = policy
            .policy
            .principals
            .get(principal)
            .copied()
            .ok_or(AuthorizationError::UnknownPrincipal)?;
        if !principal_policy.role.allows(operation) {
            return Err(AuthorizationError::OperationDenied);
        }

        // Control traffic remains authenticated, authorized, audited, and
        // bounded by the listener's global connection cap. Keeping it outside
        // query accounting preserves probes and owner cancellation when a
        // principal has saturated its query concurrency or rate allowance.
        if matches!(operation, Operation::Probe | Operation::Cancel) {
            return Ok(AdmissionPermit {
                inner: Arc::clone(&self.inner),
                principal: *principal,
                limits: principal_policy.limits,
                query_slot: false,
            });
        }

        let now = self.inner.clock.now();
        let mut states = self
            .inner
            .states
            .lock()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        let state = states
            .get_mut(principal)
            .ok_or(AuthorizationError::SynchronizationUnavailable)?;

        match state.window_started {
            None => state.window_started = Some(now),
            Some(started) => {
                let elapsed = now
                    .elapsed_since(started)
                    .ok_or(AuthorizationError::ClockMovedBackwards)?;
                if elapsed >= principal_policy.limits.request_window {
                    state.window_started = Some(now);
                    state.requests_in_window = 0;
                }
            }
        }

        if state.active_requests >= principal_policy.limits.max_concurrent_requests.get() {
            return Err(AuthorizationError::ConcurrentRequestLimitExceeded);
        }
        if state.requests_in_window >= principal_policy.limits.max_requests_per_window.get() {
            return Err(AuthorizationError::RequestRateLimitExceeded);
        }

        state.active_requests += 1;
        state.requests_in_window += 1;
        Ok(AdmissionPermit {
            inner: Arc::clone(&self.inner),
            principal: *principal,
            limits: principal_policy.limits,
            query_slot: true,
        })
    }

    /// Returns the fixed number of runtime state entries.
    #[must_use]
    pub fn state_entries(&self) -> usize {
        self.inner.states.lock().map_or_else(
            |_| {
                self.inner
                    .policy
                    .read()
                    .map_or(0, |policy| policy.policy.principals.len())
            },
            |states| states.len(),
        )
    }

    /// Returns the currently installed runtime policy generation.
    ///
    /// # Errors
    ///
    /// Returns an error if synchronization state is unavailable.
    pub fn generation(&self) -> Result<u64, AuthorizationError> {
        let policy = self
            .inner
            .policy
            .read()
            .map_err(|_| AuthorizationError::SynchronizationUnavailable)?;
        Ok(policy.generation)
    }
}

impl fmt::Debug for AuthorizationGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let configured_principals = self
            .inner
            .policy
            .read()
            .map_or(0, |policy| policy.policy.principals.len());
        formatter
            .debug_struct("AuthorizationGate")
            .field("configured_principals", &configured_principals)
            .finish_non_exhaustive()
    }
}

/// An admitted operation's optional query slot and output limits.
#[must_use = "dropping the permit immediately releases the admission"]
pub struct AdmissionPermit {
    inner: Arc<GateInner>,
    principal: CertificatePrincipal,
    limits: PrincipalLimits,
    query_slot: bool,
}

impl AdmissionPermit {
    /// Checks a measured result count against this request's policy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::ResultLimitExceeded`] when the count is
    /// above the configured per-request limit.
    pub fn check_result_count(&self, count: ResultCount) -> Result<(), AuthorizationError> {
        if count.get() > self.limits.max_results_per_request.get() {
            return Err(AuthorizationError::ResultLimitExceeded);
        }
        Ok(())
    }

    /// Checks an encoded response size against this request's policy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError::ResponseByteLimitExceeded`] when the size
    /// is above the configured per-request limit.
    pub fn check_response_bytes(&self, bytes: ResponseByteCount) -> Result<(), AuthorizationError> {
        if bytes.get() > self.limits.max_response_bytes_per_request.get() {
            return Err(AuthorizationError::ResponseByteLimitExceeded);
        }
        Ok(())
    }
}

impl fmt::Debug for AdmissionPermit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionPermit")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if !self.query_slot {
            return;
        }
        let Ok(mut states) = self.inner.states.lock() else {
            return;
        };
        let Some(state) = states.get_mut(&self.principal) else {
            return;
        };
        state.active_requests = state.active_requests.saturating_sub(1);
    }
}

/// A policy construction or admission failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthorizationError {
    /// A policy listed one identity more than once.
    #[error("authorization policy contains a duplicate principal")]
    DuplicatePrincipal,
    /// A runtime replacement did not name any identities.
    #[error("authorization policy must contain a principal")]
    EmptyPolicy,
    /// A runtime replacement exceeded the fixed principal bound.
    #[error("authorization policy contains too many principals")]
    TooManyPrincipals,
    /// A runtime mutation would leave no operator able to recover policy control.
    #[error("authorization policy must retain an operator")]
    PolicyRequiresOperator,
    /// One policy quota exceeds the supported runtime envelope.
    #[error("authorization policy limit is outside the supported envelope")]
    PolicyLimitOutOfRange,
    /// The caller based a mutation on an out-of-date policy generation.
    #[error("authorization policy generation does not match")]
    PolicyGenerationMismatch,
    /// The policy generation cannot be advanced without wrapping.
    #[error("authorization policy generation is exhausted")]
    PolicyGenerationExhausted,
    /// Durable policy state was missing after initialization, malformed,
    /// noncanonical, or unsafe.
    #[error("persisted authorization policy is invalid")]
    InvalidPersistedPolicy,
    /// Durable policy state could not be read or atomically published.
    #[error("authorization policy persistence is unavailable")]
    PolicyPersistenceUnavailable,
    /// A configured request-rate window was zero.
    #[error("request-rate window must be non-zero")]
    InvalidRequestWindow,
    /// A response budget could not carry the minimum supported terminal frame.
    #[error("response byte limit is below the supported minimum")]
    ResponseByteLimitTooSmall,
    /// The authenticated identity has no policy entry.
    #[error("principal is not authorized")]
    UnknownPrincipal,
    /// The principal's role does not allow the requested operation.
    #[error("operation is not authorized")]
    OperationDenied,
    /// The principal is already using every concurrency slot.
    #[error("concurrent-request limit exceeded")]
    ConcurrentRequestLimitExceeded,
    /// The principal used every request admission in the current window.
    #[error("request-rate limit exceeded")]
    RequestRateLimitExceeded,
    /// A response contained too many results.
    #[error("result limit exceeded")]
    ResultLimitExceeded,
    /// An encoded response exceeded its byte limit.
    #[error("response byte limit exceeded")]
    ResponseByteLimitExceeded,
    /// The injected monotonic clock moved backwards.
    #[error("monotonic clock moved backwards")]
    ClockMovedBackwards,
    /// Internal synchronization state is unavailable, so admission failed closed.
    #[error("authorization synchronization unavailable")]
    SynchronizationUnavailable,
}

#[cfg(test)]
mod tests {
    use std::{
        num::NonZeroUsize,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
        time::Duration,
    };

    use super::*;

    #[derive(Debug, Default)]
    struct ManualClock {
        nanoseconds: AtomicU64,
    }

    impl ManualClock {
        fn advance(&self, duration: Duration) {
            let nanoseconds = u64::try_from(duration.as_nanos())
                .expect("test duration must fit in u64 nanoseconds");
            self.nanoseconds.fetch_add(nanoseconds, Ordering::Relaxed);
        }

        fn set(&self, duration: Duration) {
            let nanoseconds = u64::try_from(duration.as_nanos())
                .expect("test duration must fit in u64 nanoseconds");
            self.nanoseconds.store(nanoseconds, Ordering::Relaxed);
        }
    }

    impl MonotonicClock for ManualClock {
        fn now(&self) -> MonotonicTime {
            MonotonicTime::new(Duration::from_nanos(
                self.nanoseconds.load(Ordering::Relaxed),
            ))
        }
    }

    fn principal(value: u8) -> CertificatePrincipal {
        CertificatePrincipal([value; 32])
    }

    fn nonzero(value: usize) -> NonZeroUsize {
        NonZeroUsize::new(value).expect("test limits are non-zero")
    }

    fn limits(concurrent: usize, rate: usize) -> PrincipalLimits {
        PrincipalLimits::new(
            nonzero(concurrent),
            nonzero(rate),
            Duration::from_secs(10),
            nonzero(3),
            nonzero(512),
        )
        .expect("test limits are valid")
    }

    fn gate(
        entries: impl IntoIterator<Item = PolicyEntry>,
    ) -> (AuthorizationGate, Arc<ManualClock>) {
        let policy = AuthorizationPolicy::new(entries).expect("test policy is valid");
        let clock = Arc::new(ManualClock::default());
        let gate = AuthorizationGate::with_clock(policy, clock.clone());
        (gate, clock)
    }

    #[test]
    fn role_operation_matrix_is_exhaustive() {
        let cases = [
            (Role::Reader, Operation::Probe, true),
            (Role::Reader, Operation::ReadQuery, true),
            (Role::Reader, Operation::WriteQuery, false),
            (Role::Reader, Operation::Cancel, true),
            (Role::Reader, Operation::Admin, false),
            (Role::Reader, Operation::Monitor, false),
            (Role::Writer, Operation::Probe, true),
            (Role::Writer, Operation::ReadQuery, true),
            (Role::Writer, Operation::WriteQuery, true),
            (Role::Writer, Operation::Cancel, true),
            (Role::Writer, Operation::Admin, false),
            (Role::Writer, Operation::Monitor, false),
            (Role::Operator, Operation::Probe, true),
            (Role::Operator, Operation::ReadQuery, true),
            (Role::Operator, Operation::WriteQuery, true),
            (Role::Operator, Operation::Cancel, true),
            (Role::Operator, Operation::Admin, true),
            (Role::Operator, Operation::Monitor, true),
        ];
        for (role, operation, expected) in cases {
            assert_eq!(role.allows(operation), expected, "{role:?} {operation:?}");
        }
    }

    #[test]
    fn unknown_principals_and_denied_operations_fail_closed() {
        let known = principal(1);
        let (gate, _) = gate([PolicyEntry::new(known, Role::Reader, limits(1, 2))]);

        assert!(matches!(
            gate.admit(&principal(2), Operation::Probe),
            Err(AuthorizationError::UnknownPrincipal)
        ));
        assert!(matches!(
            gate.admit(&known, Operation::WriteQuery),
            Err(AuthorizationError::OperationDenied)
        ));
    }

    #[test]
    fn concurrency_is_released_by_raii() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 3))]);
        let permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("first request is admitted");
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
        drop(permit);
        let _permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("dropping the permit releases its slot");
    }

    #[test]
    fn control_operations_do_not_consume_or_depend_on_query_allowances() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let _query = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("query uses the only slot and rate allowance");

        let probe = gate
            .admit(&identity, Operation::Probe)
            .expect("probe bypasses query saturation");
        let cancel = gate
            .admit(&identity, Operation::Cancel)
            .expect("cancel bypasses query saturation");
        drop((probe, cancel));
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
    }

    #[test]
    fn rate_limit_rolls_over_at_window_boundary() {
        let identity = principal(1);
        let (gate, clock) = gate([PolicyEntry::new(identity, Role::Reader, limits(2, 2))]);
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("request one"),
        );
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("request two"),
        );
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::RequestRateLimitExceeded)
        ));
        clock.advance(Duration::from_secs(10));
        let _permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("a new window restores admission");
    }

    #[test]
    fn output_limits_use_distinct_measurement_types() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let permit = gate
            .admit(&identity, Operation::ReadQuery)
            .expect("request is admitted");

        assert_eq!(permit.check_result_count(ResultCount::new(3)), Ok(()));
        assert_eq!(
            permit.check_result_count(ResultCount::new(4)),
            Err(AuthorizationError::ResultLimitExceeded)
        );
        assert_eq!(
            permit.check_response_bytes(ResponseByteCount::new(512)),
            Ok(())
        );
        assert_eq!(
            permit.check_response_bytes(ResponseByteCount::new(513)),
            Err(AuthorizationError::ResponseByteLimitExceeded)
        );
    }

    #[test]
    fn exhaustion_is_isolated_between_principals() {
        let first = principal(1);
        let second = principal(2);
        let (gate, _) = gate([
            PolicyEntry::new(first, Role::Reader, limits(1, 1)),
            PolicyEntry::new(second, Role::Reader, limits(1, 1)),
        ]);
        let _first_permit = gate
            .admit(&first, Operation::ReadQuery)
            .expect("first admitted");
        assert!(matches!(
            gate.admit(&first, Operation::ReadQuery),
            Err(AuthorizationError::ConcurrentRequestLimitExceeded)
        ));
        let _second_permit = gate
            .admit(&second, Operation::ReadQuery)
            .expect("second principal is independent");
    }

    #[test]
    fn untrusted_identities_cannot_grow_runtime_state() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        assert_eq!(gate.state_entries(), 1);
        for value in 2..=100 {
            assert!(matches!(
                gate.admit(&principal(value), Operation::Probe),
                Err(AuthorizationError::UnknownPrincipal)
            ));
        }
        assert_eq!(gate.state_entries(), 1);
    }

    #[test]
    fn duplicate_policy_entries_are_rejected() {
        let identity = principal(1);
        let entry = PolicyEntry::new(identity, Role::Reader, limits(1, 1));
        assert!(matches!(
            AuthorizationPolicy::new([entry, entry]),
            Err(AuthorizationError::DuplicatePrincipal)
        ));
    }

    #[test]
    fn backwards_clock_fails_closed() {
        let identity = principal(1);
        let (gate, clock) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 2))]);
        clock.set(Duration::from_secs(5));
        drop(
            gate.admit(&identity, Operation::ReadQuery)
                .expect("first request"),
        );
        clock.set(Duration::from_secs(4));
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::ClockMovedBackwards)
        ));
    }

    #[test]
    fn poisoned_state_fails_closed() {
        let identity = principal(1);
        let (gate, _) = gate([PolicyEntry::new(identity, Role::Reader, limits(1, 1))]);
        let inner = Arc::clone(&gate.inner);
        let poison = catch_unwind(AssertUnwindSafe(|| {
            let _guard = inner.states.lock().expect("state lock starts healthy");
            panic!("poison test lock");
        }));
        assert!(poison.is_err());
        assert!(matches!(
            gate.admit(&identity, Operation::ReadQuery),
            Err(AuthorizationError::SynchronizationUnavailable)
        ));
    }

    #[test]
    fn zero_rate_window_is_rejected() {
        assert_eq!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::ZERO,
                nonzero(1),
                nonzero(1),
            ),
            Err(AuthorizationError::InvalidRequestWindow)
        );
    }

    #[test]
    fn response_byte_limit_enforces_minimum_frame_boundary() {
        assert_eq!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::from_secs(1),
                nonzero(1),
                nonzero(511),
            ),
            Err(AuthorizationError::ResponseByteLimitTooSmall)
        );
        assert!(
            PrincipalLimits::new(
                nonzero(1),
                nonzero(1),
                Duration::from_secs(1),
                nonzero(1),
                nonzero(512),
            )
            .is_ok()
        );
    }
}
