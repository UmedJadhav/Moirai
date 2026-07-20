//! Whole-store validation across every authoritative engine view.

use std::{collections::BTreeSet, num::NonZeroUsize};

use moirai_graph_engine::{
    GraphEngine, GraphError, GraphInvariantCode, InvariantReport as GraphInvariantReport,
};
use moirai_relational_engine::{
    RelationalEngine, RelationalError, RelationalInvariantCode, RelationalInvariantReport,
};
use moirai_tensor_store::KeyValueStore;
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
    finish_report(validate_authoritative_store(store, policy))
}

#[allow(clippy::too_many_lines)]
fn validate_authoritative_store<S: KeyValueStore>(
    store: &S,
    policy: &ValidationPolicy,
) -> ValidationReport {
    let mut report = ValidationReport::default();

    if policy.includes(ValidationEngine::Storage) {
        validate_reserved_namespaces(store, &mut report, policy.issue_limit);
    }
    for namespace in AuthoritativeNamespace::ALL {
        let engine = namespace.validation_engine();
        if !policy.includes(engine) {
            continue;
        }
        // Lesson 1 discards the per-engine issue count; observability uses it.
        let _issues = match namespace {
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
    }

    report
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

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use moirai_core_types::TensorData;
    use moirai_tensor_store::{KeyValueStore, MemoryStore};

    use super::{
        AuthoritativeNamespace, NamespaceRelationship, ValidationEngine, ValidationPolicy,
        validate_store,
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
}
