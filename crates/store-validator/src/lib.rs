//! Whole-store validation across every authoritative engine view.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    path::Path,
    time::Instant,
};

use moirai_core_types::TensorData;
use moirai_durable_store::{
    CommitInfo, DurabilityLevel, DurableError, DurableStore, RecoveryReport, Transaction,
};
use moirai_graph_engine::{
    GraphEngine, GraphError, GraphInvariantCode, InvariantReport as GraphInvariantReport,
};
use moirai_observability::{
    EventName, Labels, Layer, Measurement, MetricName, Observation, Observer, Operation, Outcome,
    SpanName, SpanOutcome, SpanSpec, Subject, current_correlation, duration_micros,
};
use moirai_performance_index::{
    ColumnarSnapshot, CsrGraph, DerivedIndexInvariantCode, DerivedIndexInvariantReport, HnswIndex,
    IndexGeneration, RelationalRangeIndex,
};
use moirai_relational_engine::{
    RelationalEngine, RelationalError, RelationalInvariantCode, RelationalInvariantReport,
};
use moirai_spatial_index::{SpatialIndex, SpatialInvariantCode, SpatialInvariantReport};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreMutation};
use moirai_unified_engine::{
    UnifiedEngine, UnifiedError, UnifiedInvariantCode, UnifiedInvariantReport,
};
use moirai_vector_engine::{
    VectorEngine, VectorEngineError, VectorInvariantCode, VectorInvariantReport,
};
use thiserror::Error;

macro_rules! define_authoritative_namespaces {
    ($($(#[$attribute:meta])* $variant:ident = $discriminant:literal),+ $(,)?) => {
        /// A store-resident namespace with its own authoritative identity domain.
        ///
        /// Distinct variants do not share identity merely because their logical names
        /// or numeric identifiers happen to match. Use [`Self::relationship`] when
        /// deciding whether a cross-namespace invariant is required.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum AuthoritativeNamespace {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl AuthoritativeNamespace {
            /// Number of authoritative namespaces in the contract.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every authoritative namespace in deterministic validation order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];
        }

        const _: () = {
            let mut seen = [false; AuthoritativeNamespace::COUNT];
            let mut index = 0;
            while index < AuthoritativeNamespace::COUNT {
                let discriminant = AuthoritativeNamespace::ALL[index] as usize;
                assert!(discriminant < AuthoritativeNamespace::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
            index = 0;
            while index < AuthoritativeNamespace::COUNT {
                assert!(seen[index]);
                index += 1;
            }
        };
    };
}

define_authoritative_namespaces! {
    /// Tables, rows, allocators, and equality indexes.
    Relational = 0,
    /// Nodes, edges, allocators, and adjacency records.
    Graph = 1,
    /// Vector collections and their items.
    Vector = 2,
    /// Entities whose structured, graph, and vector views share one record.
    Unified = 3,
}

impl AuthoritativeNamespace {
    /// Returns the relationship between two authoritative identity domains.
    ///
    /// The match is deliberately exhaustive: adding a namespace requires an
    /// explicit relationship decision for every existing namespace.
    #[must_use]
    pub const fn relationship(self, other: Self) -> NamespaceRelationship {
        match (self, other) {
            (Self::Relational, Self::Relational)
            | (Self::Graph, Self::Graph)
            | (Self::Vector, Self::Vector)
            | (Self::Unified, Self::Unified) => NamespaceRelationship::SameAuthority,
            (Self::Relational | Self::Vector | Self::Unified, Self::Graph)
            | (Self::Graph | Self::Vector | Self::Unified, Self::Relational)
            | (Self::Relational | Self::Graph | Self::Unified, Self::Vector)
            | (Self::Relational | Self::Graph | Self::Vector, Self::Unified) => {
                NamespaceRelationship::Independent
            }
        }
    }

    /// Returns the validator engine responsible for this namespace.
    #[must_use]
    pub const fn validation_engine(self) -> ValidationEngine {
        match self {
            Self::Relational => ValidationEngine::Relational,
            Self::Graph => ValidationEngine::Graph,
            Self::Vector => ValidationEngine::Vector,
            Self::Unified => ValidationEngine::Unified,
        }
    }
}

/// Declared identity relationship between authoritative namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum NamespaceRelationship {
    /// Both references name the same authoritative identity domain.
    SameAuthority,
    /// The namespaces have no implicit cross-namespace consistency rule.
    Independent,
}

macro_rules! define_storage_invariant_codes {
    ($($(#[$attribute:meta])* $variant:ident = $discriminant:literal => $label:literal),+ $(,)?) => {
        /// Stable categories reported by reserved-namespace validation.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum StorageInvariantCode {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl StorageInvariantCode {
            /// Number of storage invariant categories.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every storage invariant category in deterministic validation order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            /// Returns the stable machine-readable label for this category.
            #[must_use]
            pub const fn machine_label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }

        const _: () = {
            let mut seen = [false; StorageInvariantCode::COUNT];
            let mut index = 0;
            while index < StorageInvariantCode::COUNT {
                let discriminant = StorageInvariantCode::ALL[index] as usize;
                assert!(discriminant < StorageInvariantCode::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
            index = 0;
            while index < StorageInvariantCode::COUNT {
                assert!(seen[index]);
                index += 1;
            }
        };
    };
}

define_storage_invariant_codes! {
    /// A stored key uses an unrecognized reserved namespace.
    UnknownReservedNamespace = 0 => "unknown_reserved_namespace",
}

/// Engines included in whole-store validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ValidationEngine {
    /// Reserved storage namespaces shared by all engines.
    Storage,
    /// Relational schemas, rows, allocators, and equality indexes.
    Relational,
    /// Graph endpoints and adjacency records.
    Graph,
    /// Vector collection metadata and items.
    Vector,
    /// Unified entities, edges, adjacency, and allocator state.
    Unified,
    /// Live derived relational, graph, and vector indexes.
    DerivedIndex,
    /// Live spatial indexes over unified entities.
    SpatialIndex,
}

/// Kind of live derived structure included in a validation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LiveIndexKind {
    /// Ordered relational range index.
    RelationalRange,
    /// Column-oriented relational snapshot.
    Columnar,
    /// Compact graph adjacency snapshot.
    GraphCsr,
    /// Hierarchical approximate-vector index.
    VectorHnsw,
    /// Two-dimensional point index.
    Spatial,
}

impl LiveIndexKind {
    /// Returns the authoritative namespace from which this index is rebuilt
    /// and against which it must be validated.
    #[must_use]
    pub const fn source_namespace(self) -> AuthoritativeNamespace {
        match self {
            Self::RelationalRange | Self::Columnar => AuthoritativeNamespace::Relational,
            Self::GraphCsr => AuthoritativeNamespace::Graph,
            Self::VectorHnsw => AuthoritativeNamespace::Vector,
            Self::Spatial => AuthoritativeNamespace::Unified,
        }
    }
}

/// One borrowed live index and the current generation of its authoritative
/// source.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum LiveIndexAudit<'a> {
    /// Audit an ordered relational range index.
    RelationalRange {
        /// Live index to inspect.
        index: &'a RelationalRangeIndex,
        /// Current authoritative table generation.
        source_generation: IndexGeneration,
    },
    /// Audit a column-oriented relational snapshot.
    Columnar {
        /// Live snapshot to inspect.
        index: &'a ColumnarSnapshot,
        /// Current authoritative table generation.
        source_generation: IndexGeneration,
    },
    /// Audit a compact graph adjacency snapshot.
    GraphCsr {
        /// Live snapshot to inspect.
        index: &'a CsrGraph,
        /// Current authoritative graph generation.
        source_generation: IndexGeneration,
    },
    /// Audit a hierarchical approximate-vector index.
    VectorHnsw {
        /// Live index to inspect.
        index: &'a HnswIndex,
        /// Current authoritative collection generation.
        source_generation: IndexGeneration,
    },
    /// Audit a spatial point index.
    Spatial {
        /// Live index to inspect.
        index: &'a SpatialIndex,
        /// Current authoritative entity generation.
        source_generation: u64,
    },
}

/// A rebuilt collection of derived indexes that can expose borrowed audit
/// targets after durable recovery.
pub trait RecoveredIndexSet {
    /// Returns every live index that must match the recovered authoritative
    /// state before startup may complete.
    fn validation_targets(&self) -> Vec<LiveIndexAudit<'_>>;
}

impl LiveIndexAudit<'_> {
    /// Returns the kind of live structure represented by this target.
    #[must_use]
    pub const fn kind(&self) -> LiveIndexKind {
        match self {
            Self::RelationalRange { .. } => LiveIndexKind::RelationalRange,
            Self::Columnar { .. } => LiveIndexKind::Columnar,
            Self::GraphCsr { .. } => LiveIndexKind::GraphCsr,
            Self::VectorHnsw { .. } => LiveIndexKind::VectorHnsw,
            Self::Spatial { .. } => LiveIndexKind::Spatial,
        }
    }

    fn identifier(&self) -> String {
        match self {
            Self::RelationalRange { index, .. } => {
                format!("{}.{}", index.table(), index.column())
            }
            Self::Columnar { index, .. } => index.table().to_owned(),
            Self::GraphCsr { .. } => "graph".to_owned(),
            Self::VectorHnsw { index, .. } => index.collection().to_owned(),
            Self::Spatial { .. } => "spatial".to_owned(),
        }
    }
}

/// Structured result from one live-index audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveIndexInvariantReport {
    /// Report from a relational, graph, or vector derived index.
    Derived(DerivedIndexInvariantReport),
    /// Report from a spatial index.
    Spatial(SpatialInvariantReport),
}

impl LiveIndexInvariantReport {
    /// Reports whether the live index matches its authoritative source.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Derived(report) => report.is_valid(),
            Self::Spatial(report) => report.is_valid(),
        }
    }
}

/// Result and identity for one live-index audit target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveIndexValidationReport {
    kind: LiveIndexKind,
    identifier: String,
    report: LiveIndexInvariantReport,
}

impl LiveIndexValidationReport {
    /// Returns the audited structure kind.
    #[must_use]
    pub const fn kind(&self) -> LiveIndexKind {
        self.kind
    }

    /// Returns the safe logical index identifier.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the underlying structured audit report.
    #[must_use]
    pub const fn report(&self) -> &LiveIndexInvariantReport {
        &self.report
    }
}

/// Selects which engine views a validation run inspects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPolicy {
    engines: BTreeSet<ValidationEngine>,
    issue_limit: usize,
}

impl ValidationPolicy {
    /// Creates a policy that validates every authoritative engine view.
    #[must_use]
    pub fn all() -> Self {
        Self {
            engines: BTreeSet::from([
                ValidationEngine::Storage,
                ValidationEngine::Relational,
                ValidationEngine::Graph,
                ValidationEngine::Vector,
                ValidationEngine::Unified,
                ValidationEngine::DerivedIndex,
                ValidationEngine::SpatialIndex,
            ]),
            issue_limit: 100,
        }
    }

    /// Enables or disables validation of reserved storage namespaces.
    #[must_use]
    pub fn with_storage(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::Storage, enabled)
    }

    /// Sets the maximum number of issues retained in one report.
    #[must_use]
    pub fn with_issue_limit(mut self, issue_limit: NonZeroUsize) -> Self {
        self.issue_limit = issue_limit.get();
        self
    }

    /// Returns the maximum number of retained issues.
    #[must_use]
    pub const fn issue_limit(&self) -> usize {
        self.issue_limit
    }

    /// Enables or disables relational validation.
    #[must_use]
    pub fn with_relational(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::Relational, enabled)
    }

    /// Enables or disables graph validation.
    #[must_use]
    pub fn with_graph(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::Graph, enabled)
    }

    /// Enables or disables vector validation.
    #[must_use]
    pub fn with_vector(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::Vector, enabled)
    }

    /// Enables or disables unified-entity validation.
    #[must_use]
    pub fn with_unified(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::Unified, enabled)
    }

    /// Enables or disables validation of supplied live derived indexes.
    #[must_use]
    pub fn with_derived_indexes(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::DerivedIndex, enabled)
    }

    /// Enables or disables validation of supplied live spatial indexes.
    #[must_use]
    pub fn with_spatial_indexes(self, enabled: bool) -> Self {
        self.with_engine(ValidationEngine::SpatialIndex, enabled)
    }

    fn with_engine(mut self, engine: ValidationEngine, enabled: bool) -> Self {
        if enabled {
            self.engines.insert(engine);
        } else {
            self.engines.remove(&engine);
        }
        self
    }

    fn includes(&self, engine: ValidationEngine) -> bool {
        self.engines.contains(&engine)
    }
}

impl Default for ValidationPolicy {
    fn default() -> Self {
        Self::all()
    }
}

/// One deterministic validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    engine: ValidationEngine,
    code: &'static str,
    identifier: Option<String>,
    message: String,
}

impl ValidationIssue {
    fn new(
        engine: ValidationEngine,
        code: &'static str,
        identifier: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine,
            code,
            identifier,
            message: message.into(),
        }
    }

    /// Returns the engine that detected the issue.
    #[must_use]
    pub const fn engine(&self) -> ValidationEngine {
        self.engine
    }

    /// Returns the stable machine-readable issue code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Returns the safe storage key or logical identifier, when available.
    #[must_use]
    pub fn identifier(&self) -> Option<&str> {
        self.identifier.as_deref()
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Results collected by a whole-store validation run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    relational: Option<RelationalInvariantReport>,
    graph: Option<GraphInvariantReport>,
    vector: Option<VectorInvariantReport>,
    unified: Option<UnifiedInvariantReport>,
    live_indexes: Vec<LiveIndexValidationReport>,
    issues: Vec<ValidationIssue>,
    issues_truncated: bool,
}

impl ValidationReport {
    /// Returns the successful relational audit report, when enabled and valid.
    #[must_use]
    pub const fn relational(&self) -> Option<&RelationalInvariantReport> {
        self.relational.as_ref()
    }

    /// Returns the successful graph audit report, when enabled and valid.
    #[must_use]
    pub const fn graph(&self) -> Option<&GraphInvariantReport> {
        self.graph.as_ref()
    }

    /// Returns the successful vector audit report, when enabled and valid.
    #[must_use]
    pub const fn vector(&self) -> Option<&VectorInvariantReport> {
        self.vector.as_ref()
    }

    /// Returns the unified-state audit report when that audit completed.
    #[must_use]
    pub const fn unified(&self) -> Option<&UnifiedInvariantReport> {
        self.unified.as_ref()
    }

    /// Reports whether unified state was enabled and passed validation.
    #[must_use]
    pub fn unified_checked(&self) -> bool {
        self.unified
            .as_ref()
            .is_some_and(UnifiedInvariantReport::is_valid)
    }

    /// Returns live-index reports in the same order as their audit targets.
    #[must_use]
    pub fn live_indexes(&self) -> &[LiveIndexValidationReport] {
        &self.live_indexes
    }

    /// Returns issues in deterministic engine order.
    #[must_use]
    pub fn issues(&self) -> &[ValidationIssue] {
        &self.issues
    }

    /// Reports whether additional issues were omitted by the configured cap.
    #[must_use]
    pub const fn issues_truncated(&self) -> bool {
        self.issues_truncated
    }

    /// Reports whether every enabled engine passed validation.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }

    fn record_issue(&mut self, issue: ValidationIssue, limit: usize) {
        if self.issues.len() < limit {
            self.issues.push(issue);
        } else {
            self.issues_truncated = true;
        }
    }
}

/// Error returned when at least one enabled engine fails validation.
#[derive(Debug, Error)]
#[error("whole-store validation failed")]
pub struct ValidationError {
    report: Box<ValidationReport>,
}

impl ValidationError {
    /// Returns the complete report, including successful engine audits.
    #[must_use]
    pub fn report(&self) -> &ValidationReport {
        self.report.as_ref()
    }

    /// Consumes the error and returns its complete report.
    #[must_use]
    pub fn into_report(self) -> ValidationReport {
        *self.report
    }
}

/// Validates every engine selected by `policy` against one quiescent store.
///
/// Engines run in a fixed order and validation continues after an engine-level
/// failure so the returned report retains as much safe diagnostic context as
/// possible. The caller must prevent concurrent mutation for the duration of
/// this call, or supply a store handle backed by one stable snapshot. The
/// [`KeyValueStore`] contract does not otherwise make multiple scans atomic.
///
/// # Errors
///
/// Returns [`ValidationError`] when any selected engine reports malformed or
/// inconsistent state, or when storage cannot be inspected.
pub fn validate_store<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
) -> Result<ValidationReport, ValidationError> {
    finish_report(validate_authoritative_store(store, policy, None))
}

/// Validates every selected engine and emits bounded terminal observations.
///
/// Observation delivery is best effort and never changes the validation
/// result. One engine observation is emitted for every selected authoritative
/// namespace, followed by one whole-store observation.
///
/// # Errors
///
/// Returns [`ValidationError`] under the same conditions as [`validate_store`].
pub fn validate_store_with_observer<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
    observer: &Observer,
) -> Result<ValidationReport, ValidationError> {
    let mut span = observer.start_span(
        SpanSpec::new(
            SpanName::StoreValidation,
            Layer::Validator,
            Operation::Validate,
        ),
        current_correlation(),
    );
    let started = Instant::now();
    let result = finish_report(validate_authoritative_store(store, policy, Some(observer)));
    record_store_validation(observer, policy, 0, started, &result);
    if result.is_ok() {
        span.finish(SpanOutcome::Success);
    }
    result
}

/// Validates authoritative engine state and each supplied live derived index
/// against the same quiescent store view.
///
/// Targets run in slice order after authoritative engine audits. The caller
/// must keep both the store and every target generation stable for the complete
/// call.
///
/// # Errors
///
/// Returns [`ValidationError`] when authoritative state or a live index is
/// malformed, inconsistent, stale, or cannot be inspected.
pub fn validate_store_with_indexes<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
    indexes: &[LiveIndexAudit<'_>],
) -> Result<ValidationReport, ValidationError> {
    let mut report = validate_authoritative_store(store, policy, None);
    validate_live_indexes(store, policy, indexes, &mut report);
    finish_report(report)
}

/// Validates authoritative state and live indexes with bounded observations.
///
/// Observation delivery is best effort and never changes the validation
/// result. Identifiers and record contents are not included in observations.
///
/// # Errors
///
/// Returns [`ValidationError`] under the same conditions as
/// [`validate_store_with_indexes`].
pub fn validate_store_with_indexes_and_observer<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
    indexes: &[LiveIndexAudit<'_>],
    observer: &Observer,
) -> Result<ValidationReport, ValidationError> {
    let mut span = observer.start_span(
        SpanSpec::new(
            SpanName::StoreValidation,
            Layer::Validator,
            Operation::Validate,
        ),
        current_correlation(),
    );
    let started = Instant::now();
    let mut report = validate_authoritative_store(store, policy, Some(observer));
    validate_live_indexes(store, policy, indexes, &mut report);
    let result = finish_report(report);
    record_store_validation(observer, policy, indexes.len(), started, &result);
    if result.is_ok() {
        span.finish(SpanOutcome::Success);
    }
    result
}

#[allow(clippy::too_many_lines)]
fn validate_authoritative_store<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
    observer: Option<&Observer>,
) -> ValidationReport {
    let mut report = ValidationReport::default();

    if policy.includes(ValidationEngine::Storage) {
        let started = Instant::now();
        let issues = validate_reserved_namespaces(store, &mut report, policy.issue_limit);
        record_engine_validation(observer, Subject::Storage, started, issues);
    }
    for namespace in AuthoritativeNamespace::ALL {
        let engine = namespace.validation_engine();
        if !policy.includes(engine) {
            continue;
        }
        let started = Instant::now();
        let issues = match namespace {
            AuthoritativeNamespace::Relational => {
                match RelationalEngine::new(store.clone()).audit_invariants() {
                    Ok(engine_report) => {
                        let issues = engine_report.violations().len();
                        for violation in engine_report.violations() {
                            report.record_issue(
                                ValidationIssue::new(
                                    engine,
                                    relational_code(violation.code()),
                                    Some(violation.identifier().to_owned()),
                                    violation.message(),
                                ),
                                policy.issue_limit,
                            );
                        }
                        report.relational = Some(engine_report);
                        issues
                    }
                    Err(error) => {
                        report.record_issue(relational_issue(error), policy.issue_limit);
                        1
                    }
                }
            }
            AuthoritativeNamespace::Graph => {
                match GraphEngine::new(store.clone()).audit_invariants() {
                    Ok(engine_report) => {
                        let issues = engine_report.violations().len();
                        for violation in engine_report.violations() {
                            report.record_issue(
                                ValidationIssue::new(
                                    engine,
                                    graph_code(violation.code()),
                                    Some(violation.identifier().to_owned()),
                                    violation.message(),
                                ),
                                policy.issue_limit,
                            );
                        }
                        report.graph = Some(engine_report);
                        issues
                    }
                    Err(error) => {
                        report.record_issue(graph_issue(&error), policy.issue_limit);
                        1
                    }
                }
            }
            AuthoritativeNamespace::Vector => {
                match VectorEngine::new(store.clone()).audit_invariants() {
                    Ok(engine_report) => {
                        let issues = engine_report.violations().len();
                        for violation in engine_report.violations() {
                            report.record_issue(
                                ValidationIssue::new(
                                    engine,
                                    vector_code(violation.code()),
                                    Some(violation.identifier().to_owned()),
                                    violation.message(),
                                ),
                                policy.issue_limit,
                            );
                        }
                        report.vector = Some(engine_report);
                        issues
                    }
                    Err(error) => {
                        report.record_issue(vector_issue(error), policy.issue_limit);
                        1
                    }
                }
            }
            AuthoritativeNamespace::Unified => {
                match UnifiedEngine::new(store.clone()).audit_invariants() {
                    Ok(engine_report) => {
                        let issues = engine_report.violations().len();
                        for violation in engine_report.violations() {
                            report.record_issue(
                                ValidationIssue::new(
                                    engine,
                                    unified_code(violation.code()),
                                    Some(violation.identifier().to_owned()),
                                    violation.message(),
                                ),
                                policy.issue_limit,
                            );
                        }
                        report.unified = Some(engine_report);
                        issues
                    }
                    Err(error) => {
                        report.record_issue(unified_issue(&error), policy.issue_limit);
                        1
                    }
                }
            }
        };
        record_engine_validation(observer, authoritative_subject(namespace), started, issues);
    }

    report
}

const fn authoritative_subject(namespace: AuthoritativeNamespace) -> Subject {
    match namespace {
        AuthoritativeNamespace::Relational => Subject::Relational,
        AuthoritativeNamespace::Graph => Subject::Graph,
        AuthoritativeNamespace::Vector => Subject::Vector,
        AuthoritativeNamespace::Unified => Subject::Unified,
    }
}

fn record_engine_validation(
    observer: Option<&Observer>,
    subject: Subject,
    started: Instant,
    issues: usize,
) {
    let Some(observer) = observer else {
        return;
    };
    let outcome = if issues == 0 {
        Outcome::Success
    } else {
        Outcome::Error
    };
    record_validation_observation(
        observer,
        EventName::EngineValidation,
        Labels::new(Layer::Engine, Operation::Validate, outcome).with_subject(subject),
        [
            Measurement::new(MetricName::EngineValidations, 1),
            Measurement::new(
                MetricName::EngineValidationDuration,
                duration_micros(started.elapsed()),
            ),
            Measurement::new(
                MetricName::ValidationIssues,
                u64::try_from(issues).unwrap_or(u64::MAX),
            ),
        ],
    );
}

fn record_store_validation(
    observer: &Observer,
    policy: &ValidationPolicy,
    live_indexes: usize,
    started: Instant,
    result: &Result<ValidationReport, ValidationError>,
) {
    let report = match result {
        Ok(report) => report,
        Err(error) => error.report(),
    };
    let outcome = if result.is_ok() {
        Outcome::Success
    } else {
        Outcome::Error
    };
    record_validation_observation(
        observer,
        EventName::StoreValidation,
        Labels::new(Layer::Validator, Operation::Validate, outcome),
        [
            Measurement::new(MetricName::StoreValidations, 1),
            Measurement::new(
                MetricName::StoreValidationDuration,
                duration_micros(started.elapsed()),
            ),
            Measurement::new(
                MetricName::ValidationIssues,
                u64::try_from(report.issues.len()).unwrap_or(u64::MAX),
            ),
            Measurement::new(
                MetricName::ValidationEngines,
                u64::try_from(policy.engines.len()).unwrap_or(u64::MAX),
            ),
            Measurement::new(
                MetricName::ValidationLiveIndexes,
                u64::try_from(live_indexes).unwrap_or(u64::MAX),
            ),
        ],
    );
}

fn record_validation_observation<const N: usize>(
    observer: &Observer,
    event: EventName,
    labels: Labels,
    measurements: [Measurement; N],
) {
    if let Ok(observation) =
        Observation::with_measurements(event, labels, current_correlation(), measurements)
    {
        let _delivery = observer.record(observation);
    }
}

fn finish_report(report: ValidationReport) -> Result<ValidationReport, ValidationError> {
    if report.is_valid() {
        Ok(report)
    } else {
        Err(ValidationError {
            report: Box::new(report),
        })
    }
}

fn validate_live_indexes<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
    indexes: &[LiveIndexAudit<'_>],
    validation: &mut ValidationReport,
) {
    let relational = RelationalEngine::new(store.clone());
    let graph = GraphEngine::new(store.clone());
    let vector = VectorEngine::new(store.clone());
    let unified = UnifiedEngine::new(store.clone());

    for target in indexes {
        let identifier = target.identifier();
        match target {
            LiveIndexAudit::RelationalRange {
                index,
                source_generation,
            } if policy.includes(ValidationEngine::DerivedIndex) => {
                record_derived_result(
                    target.kind(),
                    identifier,
                    index.check_invariants(&relational, *source_generation),
                    validation,
                    policy.issue_limit,
                );
            }
            LiveIndexAudit::Columnar {
                index,
                source_generation,
            } if policy.includes(ValidationEngine::DerivedIndex) => {
                record_derived_result(
                    target.kind(),
                    identifier,
                    index.check_invariants(&relational, *source_generation),
                    validation,
                    policy.issue_limit,
                );
            }
            LiveIndexAudit::GraphCsr {
                index,
                source_generation,
            } if policy.includes(ValidationEngine::DerivedIndex) => {
                record_derived_result(
                    target.kind(),
                    identifier,
                    index.check_invariants(&graph, *source_generation),
                    validation,
                    policy.issue_limit,
                );
            }
            LiveIndexAudit::VectorHnsw {
                index,
                source_generation,
            } if policy.includes(ValidationEngine::DerivedIndex) => {
                record_derived_result(
                    target.kind(),
                    identifier,
                    index.check_invariants(&vector, *source_generation),
                    validation,
                    policy.issue_limit,
                );
            }
            LiveIndexAudit::Spatial {
                index,
                source_generation,
            } if policy.includes(ValidationEngine::SpatialIndex) => {
                record_spatial_result(
                    target.kind(),
                    identifier,
                    index.check_invariants(&unified, *source_generation),
                    validation,
                    policy.issue_limit,
                );
            }
            _ => {}
        }
    }
}

fn record_derived_result<E: std::fmt::Display>(
    kind: LiveIndexKind,
    identifier: String,
    result: Result<DerivedIndexInvariantReport, E>,
    validation: &mut ValidationReport,
    issue_limit: usize,
) {
    match result {
        Ok(report) => {
            for violation in report.violations() {
                validation.record_issue(
                    ValidationIssue::new(
                        ValidationEngine::DerivedIndex,
                        derived_index_code(violation.code()),
                        Some(violation.identifier().to_owned()),
                        violation.message(),
                    ),
                    issue_limit,
                );
            }
            validation.live_indexes.push(LiveIndexValidationReport {
                kind,
                identifier,
                report: LiveIndexInvariantReport::Derived(report),
            });
        }
        Err(error) => validation.record_issue(
            ValidationIssue::new(
                ValidationEngine::DerivedIndex,
                "inspection_failed",
                Some(identifier),
                error.to_string(),
            ),
            issue_limit,
        ),
    }
}

fn record_spatial_result<E: std::fmt::Display>(
    kind: LiveIndexKind,
    identifier: String,
    result: Result<SpatialInvariantReport, E>,
    validation: &mut ValidationReport,
    issue_limit: usize,
) {
    match result {
        Ok(report) => {
            for violation in report.violations() {
                validation.record_issue(
                    ValidationIssue::new(
                        ValidationEngine::SpatialIndex,
                        spatial_index_code(violation.code()),
                        Some(violation.identifier().to_owned()),
                        violation.message(),
                    ),
                    issue_limit,
                );
            }
            validation.live_indexes.push(LiveIndexValidationReport {
                kind,
                identifier,
                report: LiveIndexInvariantReport::Spatial(report),
            });
        }
        Err(error) => validation.record_issue(
            ValidationIssue::new(
                ValidationEngine::SpatialIndex,
                "inspection_failed",
                Some(identifier),
                error.to_string(),
            ),
            issue_limit,
        ),
    }
}

fn validate_reserved_namespaces<S: KeyValueStore>(
    store: &S,
    report: &mut ValidationReport,
    issue_limit: usize,
) -> usize {
    match store.scan_prefix("_") {
        Ok(records) => {
            let mut issues = 0_usize;
            for (key, _) in records {
                if key == "_meta:graph"
                    || key.starts_with("_meta:table:")
                    || key.starts_with("_meta:vector:")
                {
                    continue;
                }
                issues = issues.saturating_add(1);
                report.record_issue(
                    ValidationIssue::new(
                        ValidationEngine::Storage,
                        StorageInvariantCode::UnknownReservedNamespace.machine_label(),
                        Some(key),
                        "record uses an unrecognized reserved namespace",
                    ),
                    issue_limit,
                );
            }
            issues
        }
        Err(error) => {
            report.record_issue(
                ValidationIssue::new(
                    ValidationEngine::Storage,
                    "inspection_failed",
                    None,
                    error.to_string(),
                ),
                issue_limit,
            );
            1
        }
    }
}

/// Opens a durable store and validates its recovered logical state before
/// returning the handle.
///
/// # Errors
///
/// Returns storage and recovery errors unchanged. Invariant failures are
/// returned as [`DurableError::RecoveryValidation`].
pub fn open_durable_store_validated(
    root: impl AsRef<Path>,
    durability: DurabilityLevel,
    policy: &ValidationPolicy,
) -> Result<(DurableStore, RecoveryReport), DurableError> {
    open_durable_store_validated_with_indexes(root, durability, policy, &[])
}

/// Opens a durable store and validates recovered authoritative state together
/// with supplied live derived indexes before returning the handle.
///
/// The indexes must describe the state expected after recovery. A stale index
/// rejects startup rather than becoming visible beside newer authoritative
/// records.
///
/// # Errors
///
/// Returns storage and recovery errors unchanged. Authoritative or live-index
/// violations are returned as [`DurableError::RecoveryValidation`].
pub fn open_durable_store_validated_with_indexes(
    root: impl AsRef<Path>,
    durability: DurabilityLevel,
    policy: &ValidationPolicy,
    indexes: &[LiveIndexAudit<'_>],
) -> Result<(DurableStore, RecoveryReport), DurableError> {
    DurableStore::open_validated(root, durability, |store| {
        validate_store_with_indexes(store, policy, indexes)
            .map(|_| ())
            .map_err(|error| validation_summary(&error))
    })
}

/// Opens and validates authoritative state, rebuilds derived indexes from the
/// recovered store, validates the rebuilt set, and returns both together.
///
/// Rebuilding occurs while the newly opened handle is still private to this
/// call. This gives all validation scans one quiescent source view.
///
/// # Errors
///
/// Returns storage or recovery errors unchanged. Authoritative validation,
/// rebuild, and live-index validation failures are returned as
/// [`DurableError::RecoveryValidation`].
pub fn open_durable_store_with_rebuilt_indexes<T, E>(
    root: impl AsRef<Path>,
    durability: DurabilityLevel,
    policy: &ValidationPolicy,
    rebuild: impl FnOnce(&DurableStore) -> Result<T, E>,
) -> Result<(DurableStore, RecoveryReport, T), DurableError>
where
    T: RecoveredIndexSet,
    E: std::fmt::Display,
{
    let (store, recovery) = DurableStore::open(root, durability)?;
    validate_store(&store, policy)
        .map_err(|error| DurableError::RecoveryValidation(validation_summary(&error)))?;
    let indexes =
        rebuild(&store).map_err(|error| DurableError::RecoveryValidation(error.to_string()))?;
    let targets = indexes.validation_targets();
    validate_store_with_indexes(&store, policy, &targets)
        .map_err(|error| DurableError::RecoveryValidation(validation_summary(&error)))?;
    Ok((store, recovery, indexes))
}

/// Validates the complete transaction-visible state and commits it only when
/// every selected invariant holds.
///
/// # Errors
///
/// Returns [`DurableError::Validation`] when the merged transaction view is
/// invalid, or a durable-store error when commit cannot complete.
pub fn commit_transaction_validated(
    transaction: Transaction,
    policy: &ValidationPolicy,
) -> Result<CommitInfo, DurableError> {
    transaction.commit_validated(|visible| {
        validate_visible_records(visible, policy)
            .map(|_| ())
            .map_err(|error| validation_summary(&error))
    })
}

fn validate_visible_records(
    records: &BTreeMap<String, TensorData>,
    policy: &ValidationPolicy,
) -> Result<ValidationReport, ValidationError> {
    let snapshot = MemoryStore::new();
    let mutations = records
        .iter()
        .map(|(key, value)| StoreMutation::Put {
            key: key.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    if let Err(error) = snapshot.apply_batch(&mutations) {
        let mut report = ValidationReport::default();
        report.record_issue(
            ValidationIssue::new(
                ValidationEngine::Unified,
                "snapshot_failed",
                None,
                error.to_string(),
            ),
            policy.issue_limit,
        );
        return Err(ValidationError {
            report: Box::new(report),
        });
    }
    validate_store(&snapshot, policy)
}

fn validation_summary(error: &ValidationError) -> String {
    let report = error.report();
    let mut summary = report
        .issues()
        .iter()
        .map(|issue| match issue.identifier() {
            Some(identifier) => format!(
                "{:?}/{} at {identifier}: {}",
                issue.engine(),
                issue.code(),
                issue.message()
            ),
            None => format!("{:?}/{}: {}", issue.engine(), issue.code(), issue.message()),
        })
        .collect::<Vec<_>>()
        .join("; ");
    if report.issues_truncated() {
        summary.push_str("; additional issues omitted");
    }
    summary
}

fn relational_issue(error: RelationalError) -> ValidationIssue {
    match error {
        RelationalError::InvariantViolation(violation) => ValidationIssue::new(
            ValidationEngine::Relational,
            relational_code(violation.code()),
            Some(violation.identifier().to_owned()),
            violation.message(),
        ),
        other => ValidationIssue::new(
            ValidationEngine::Relational,
            "inspection_failed",
            None,
            other.to_string(),
        ),
    }
}

const fn relational_code(code: RelationalInvariantCode) -> &'static str {
    code.machine_label()
}

fn graph_issue(error: &GraphError) -> ValidationIssue {
    let code = if matches!(error, GraphError::InvariantViolation(_)) {
        "graph_state"
    } else {
        "inspection_failed"
    };
    ValidationIssue::new(ValidationEngine::Graph, code, None, error.to_string())
}

const fn graph_code(code: GraphInvariantCode) -> &'static str {
    code.machine_label()
}

fn vector_issue(error: VectorEngineError) -> ValidationIssue {
    match error {
        VectorEngineError::InvariantViolation(violation) => ValidationIssue::new(
            ValidationEngine::Vector,
            vector_code(violation.code()),
            Some(violation.identifier().to_owned()),
            violation.message(),
        ),
        other => ValidationIssue::new(
            ValidationEngine::Vector,
            "inspection_failed",
            None,
            other.to_string(),
        ),
    }
}

const fn vector_code(code: VectorInvariantCode) -> &'static str {
    code.machine_label()
}

fn unified_issue(error: &UnifiedError) -> ValidationIssue {
    let code = if matches!(error, UnifiedError::InvariantViolation(_)) {
        "unified_state"
    } else {
        "inspection_failed"
    };
    ValidationIssue::new(ValidationEngine::Unified, code, None, error.to_string())
}

const fn unified_code(code: UnifiedInvariantCode) -> &'static str {
    code.machine_label()
}

const fn derived_index_code(code: DerivedIndexInvariantCode) -> &'static str {
    match code {
        DerivedIndexInvariantCode::GenerationMismatch => "generation_mismatch",
        DerivedIndexInvariantCode::ContentsMismatch => "contents_mismatch",
        _ => "unknown_invariant",
    }
}

const fn spatial_index_code(code: SpatialInvariantCode) -> &'static str {
    match code {
        SpatialInvariantCode::GenerationMismatch => "generation_mismatch",
        SpatialInvariantCode::MissingPoint => "missing_point",
        SpatialInvariantCode::UnexpectedPoint => "unexpected_point",
        SpatialInvariantCode::PointMismatch => "point_mismatch",
        SpatialInvariantCode::DuplicatePoint => "duplicate_point",
        SpatialInvariantCode::MissingBounds => "missing_bounds",
        SpatialInvariantCode::UnexpectedBounds => "unexpected_bounds",
        SpatialInvariantCode::BoundsMismatch => "bounds_mismatch",
        SpatialInvariantCode::DuplicateBounds => "duplicate_bounds",
        _ => "unknown_invariant",
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use moirai_core_types::TensorData;
    use moirai_tensor_store::{KeyValueStore, MemoryStore};

    use moirai_core_types::ScalarValue;
    use moirai_graph_engine::GraphEngine;
    use moirai_performance_index::{CsrGraph, IndexGeneration, RelationalRangeIndex};
    use moirai_relational_engine::{Column, ColumnType, RelationalEngine, Row, Schema};
    use moirai_spatial_index::SpatialIndex;
    use moirai_unified_engine::UnifiedEngine;

    use super::{
        AuthoritativeNamespace, LiveIndexAudit, LiveIndexInvariantReport, LiveIndexKind,
        NamespaceRelationship, ValidationEngine, ValidationPolicy, validate_store,
        validate_store_with_indexes,
    };

    fn inject(store: &MemoryStore, key: &str) {
        store
            .put(key.to_owned(), TensorData::new())
            .expect("inject raw record");
    }

    #[test]
    fn stage_namespaces_are_pairwise_independent() {
        for namespace in AuthoritativeNamespace::ALL {
            for other in AuthoritativeNamespace::ALL {
                let expected = if namespace == other {
                    NamespaceRelationship::SameAuthority
                } else {
                    NamespaceRelationship::Independent
                };
                assert_eq!(namespace.relationship(other), expected);
            }
        }
        assert_eq!(AuthoritativeNamespace::COUNT, 4);
    }

    #[test]
    fn stage_empty_store_passes_every_engine() {
        let report = validate_store(&MemoryStore::new(), &ValidationPolicy::all())
            .expect("empty state is valid");
        assert!(report.is_valid());
        assert_eq!(report.relational().expect("relational report").tables(), 0);
        assert_eq!(report.graph().expect("graph report").nodes(), 0);
        assert_eq!(report.vector().expect("vector report").collections(), 0);
        assert!(report.unified_checked());
    }

    #[test]
    fn stage_one_bad_engine_does_not_hide_the_others() {
        let store = MemoryStore::new();
        inject(&store, "table:missing:row:00000000000000000001");
        let error = validate_store(&store, &ValidationPolicy::all()).expect_err("must fail");
        let report = error.report();
        assert_eq!(report.issues().len(), 1);
        assert_eq!(report.issues()[0].engine(), ValidationEngine::Relational);
        assert_eq!(report.issues()[0].code(), "unexpected_record");
        assert!(report.graph().is_some());
        assert!(report.unified_checked());
    }

    #[test]
    fn stage_policy_skips_excluded_engines() {
        let store = MemoryStore::new();
        inject(&store, "table:missing:row:00000000000000000001");
        let policy = ValidationPolicy::all().with_relational(false);
        let report = validate_store(&store, &policy).expect("excluded engine is skipped");
        assert!(report.relational().is_none());
    }

    #[test]
    fn stage_unknown_reserved_key_is_a_storage_issue() {
        let store = MemoryStore::new();
        inject(&store, "_meta:unknown");
        let error = validate_store(&store, &ValidationPolicy::all()).expect_err("must fail");
        let issues = error.report().issues();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].engine(), ValidationEngine::Storage);
        assert_eq!(issues[0].identifier(), Some("_meta:unknown"));
    }

    #[test]
    fn stage_issue_limit_truncates_without_skipping_audits() {
        let store = MemoryStore::new();
        inject(&store, "table:missing:row:00000000000000000001");
        inject(&store, "vector:missing:item:00000000000000000001");
        let policy = ValidationPolicy::all().with_issue_limit(NonZeroUsize::MIN);
        let error = validate_store(&store, &policy).expect_err("must fail");
        assert_eq!(error.report().issues().len(), 1);
        assert!(error.report().issues_truncated());
        assert!(error.report().unified_checked());
    }

    #[test]
    fn stage_every_live_index_names_its_source_namespace() {
        assert_eq!(
            LiveIndexKind::Columnar.source_namespace(),
            AuthoritativeNamespace::Relational
        );
        assert_eq!(
            LiveIndexKind::GraphCsr.source_namespace(),
            AuthoritativeNamespace::Graph
        );
        assert_eq!(
            LiveIndexKind::Spatial.source_namespace(),
            AuthoritativeNamespace::Unified
        );
    }

    #[test]
    fn stage_fresh_range_index_passes_and_stale_one_fails() {
        let store = MemoryStore::new();
        let relational = RelationalEngine::new(store.clone());
        relational
            .create_table(
                "scores",
                Schema::new(vec![
                    Column::new("score", ColumnType::Integer, false).expect("valid column"),
                ])
                .expect("valid schema"),
            )
            .expect("create table");
        let generation = IndexGeneration::new(1);
        let range = RelationalRangeIndex::rebuild(&relational, "scores", "score", generation)
            .expect("range index");
        let targets = [LiveIndexAudit::RelationalRange {
            index: &range,
            source_generation: generation,
        }];
        let report = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
            .expect("fresh index is valid");
        assert_eq!(report.live_indexes()[0].identifier(), "scores.score");

        let mut row = Row::new();
        row.insert("score", ScalarValue::Int(4)).expect("row value");
        relational.insert("scores", row).expect("insert row");
        let error = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
            .expect_err("source moved past the index");
        assert_eq!(error.report().issues()[0].code(), "contents_mismatch");
        assert!(error.report().relational().is_some());
    }

    #[test]
    fn stage_generation_mismatch_is_a_derived_issue() {
        let store = MemoryStore::new();
        let graph = GraphEngine::new(store.clone());
        let csr = CsrGraph::rebuild(&graph, IndexGeneration::new(2)).expect("graph snapshot");
        let targets = [LiveIndexAudit::GraphCsr {
            index: &csr,
            source_generation: IndexGeneration::new(3),
        }];
        let error = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
            .expect_err("generation mismatch");
        let issue = &error.report().issues()[0];
        assert_eq!(issue.engine(), ValidationEngine::DerivedIndex);
        assert_eq!(issue.code(), "generation_mismatch");
        assert!(matches!(
            error.report().live_indexes()[0].report(),
            LiveIndexInvariantReport::Derived(_)
        ));
    }

    #[test]
    fn stage_spatial_policy_switch_skips_spatial_targets() {
        let store = MemoryStore::new();
        let unified = UnifiedEngine::new(store.clone());
        let mut spatial = SpatialIndex::new("x", "y").expect("spatial fields");
        spatial.rebuild(&unified, 1).expect("spatial index");
        let targets = [LiveIndexAudit::Spatial {
            index: &spatial,
            source_generation: 2,
        }];
        let skipped = ValidationPolicy::all().with_spatial_indexes(false);
        let report =
            validate_store_with_indexes(&store, &skipped, &targets).expect("target excluded");
        assert!(report.live_indexes().is_empty());
        let error = validate_store_with_indexes(&store, &ValidationPolicy::all(), &targets)
            .expect_err("stale spatial generation");
        assert_eq!(
            error.report().issues()[0].engine(),
            ValidationEngine::SpatialIndex
        );
    }
}
