//! Backend-neutral, bounded operational observations.
//!
//! Libraries construct observations through this facade and never install a
//! process-wide subscriber. Sink delivery is best effort: a failed or saturated
//! sink increments a bounded diagnostic counter and never changes application
//! correctness.

#![forbid(unsafe_code)]

mod exporter;
mod openmetrics;

pub use exporter::{
    ExporterConfig, ExporterControlError, ExporterHealth, ExporterHealthProvider,
    ExporterHealthSnapshotError, ExporterShutdownError, ExporterShutdownReport, ExporterStartError,
    JsonLinesDestination, JsonLinesExporter,
};
pub use openmetrics::{
    OpenMetricsConfig, OpenMetricsHealth, OpenMetricsSink, OpenMetricsSnapshot,
    OpenMetricsSnapshotError,
};

use std::{
    cell::RefCell,
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum metric samples attached to one event.
pub const MAX_MEASUREMENTS_PER_OBSERVATION: usize = 8;

/// A stable event name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventName {
    /// A bounded structured span was opened or closed.
    SpanLifecycle,
    /// A service lifecycle boundary was crossed.
    ServiceLifecycle,
    /// A network request reached a terminal outcome.
    NetworkRequest,
    /// A parsed statement reached a terminal router outcome.
    RouterExecution,
    /// Durable state was opened and recovered.
    StorageRecovery,
    /// A durable transaction reached a terminal outcome.
    StorageTransaction,
    /// A durable snapshot reached a terminal outcome.
    StorageSnapshot,
    /// Point-in-time durable snapshot status was observed.
    StorageSnapshotStatus,
    /// A storage synchronization boundary reached a terminal outcome.
    StorageSynchronization,
    /// One authoritative engine validation reached a terminal outcome.
    EngineValidation,
    /// A whole-store validation reached a terminal outcome.
    StoreValidation,
    /// A derived index rebuild reached a terminal outcome.
    DerivedIndexRebuild,
    /// A bounded approximate search reached a terminal outcome.
    ApproximateSearch,
    /// A bounded worker or active-work gauge changed.
    WorkActivity,
}

impl EventName {
    /// Complete stable event catalog.
    pub const ALL: &'static [Self] = &[
        Self::SpanLifecycle,
        Self::ServiceLifecycle,
        Self::NetworkRequest,
        Self::RouterExecution,
        Self::StorageRecovery,
        Self::StorageTransaction,
        Self::StorageSnapshot,
        Self::StorageSnapshotStatus,
        Self::StorageSynchronization,
        Self::EngineValidation,
        Self::StoreValidation,
        Self::DerivedIndexRebuild,
        Self::ApproximateSearch,
        Self::WorkActivity,
    ];

    /// Returns the stable dotted event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpanLifecycle => "moirai.span.lifecycle",
            Self::ServiceLifecycle => "moirai.service.lifecycle",
            Self::NetworkRequest => "moirai.network.request",
            Self::RouterExecution => "moirai.router.execution",
            Self::StorageRecovery => "moirai.storage.recovery",
            Self::StorageTransaction => "moirai.storage.transaction",
            Self::StorageSnapshot => "moirai.storage.snapshot",
            Self::StorageSnapshotStatus => "moirai.storage.snapshot.status",
            Self::StorageSynchronization => "moirai.storage.synchronization",
            Self::EngineValidation => "moirai.engine.validation",
            Self::StoreValidation => "moirai.store.validation",
            Self::DerivedIndexRebuild => "moirai.index.rebuild",
            Self::ApproximateSearch => "moirai.index.approximate_search",
            Self::WorkActivity => "moirai.work.activity",
        }
    }
}

/// A stable metric name with a fixed unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricName {
    /// Structured span elapsed time, emitted on closure.
    SpanDuration,
    /// Number of lifecycle transitions.
    ServiceLifecycleTransitions,
    /// Number of terminal requests.
    NetworkRequests,
    /// Network request execution time.
    NetworkRequestDuration,
    /// Encoded response size.
    NetworkResponseBytes,
    /// Number of requests that reached a cancelled terminal outcome.
    NetworkCancellations,
    /// Number of terminal router executions.
    RouterExecutions,
    /// Router execution time.
    RouterExecutionDuration,
    /// Number of durable recovery attempts.
    StorageRecoveries,
    /// Durable recovery time.
    StorageRecoveryDuration,
    /// WAL bytes retained after recovery.
    StorageWalBytes,
    /// Transactions replayed during recovery.
    StorageReplayedTransactions,
    /// Number of terminal durable transactions.
    StorageTransactions,
    /// Durable transaction time.
    StorageTransactionDuration,
    /// Number of terminal durable snapshot attempts.
    StorageSnapshots,
    /// Durable snapshot execution time.
    StorageSnapshotDuration,
    /// Authoritative records represented by a durable snapshot.
    StorageSnapshotRecords,
    /// Encoded durable snapshot size.
    StorageSnapshotBytes,
    /// Whether a valid durable snapshot is installed.
    StorageSnapshotPresent,
    /// Whole seconds elapsed since the installed snapshot was published.
    StorageSnapshotAge,
    /// Number of storage synchronization attempts.
    StorageSynchronizations,
    /// Storage synchronization time.
    StorageSynchronizationDuration,
    /// Number of terminal engine validation attempts.
    EngineValidations,
    /// Engine validation execution time.
    EngineValidationDuration,
    /// Validation issues reported by an engine or whole-store run.
    ValidationIssues,
    /// Number of terminal whole-store validation attempts.
    StoreValidations,
    /// Whole-store validation execution time.
    StoreValidationDuration,
    /// Engines inspected by a whole-store validation.
    ValidationEngines,
    /// Live indexes inspected by a whole-store validation.
    ValidationLiveIndexes,
    /// Number of terminal derived-index rebuild attempts.
    DerivedIndexRebuilds,
    /// Derived-index rebuild execution time.
    DerivedIndexRebuildDuration,
    /// Entries represented by a rebuilt derived index.
    DerivedIndexEntries,
    /// Number of terminal approximate-search attempts.
    ApproximateSearches,
    /// Approximate-search execution time.
    ApproximateSearchDuration,
    /// Candidates visited by an approximate search.
    ApproximateSearchVisited,
    /// Results returned by an approximate search.
    ApproximateSearchResults,
    /// Approximate-search recall samples recorded.
    ApproximateSearchRecallSamples,
    /// Recall of a sampled approximate search, expressed in basis points.
    ApproximateSearchRecall,
    /// Work items currently admitted at the observed boundary.
    ActiveWork,
    /// Workers currently running at the observed boundary.
    ActiveWorkers,
}

impl MetricName {
    /// Complete stable metric catalog.
    pub const ALL: &'static [Self] = &[
        Self::SpanDuration,
        Self::ServiceLifecycleTransitions,
        Self::NetworkRequests,
        Self::NetworkRequestDuration,
        Self::NetworkResponseBytes,
        Self::NetworkCancellations,
        Self::RouterExecutions,
        Self::RouterExecutionDuration,
        Self::StorageRecoveries,
        Self::StorageRecoveryDuration,
        Self::StorageWalBytes,
        Self::StorageReplayedTransactions,
        Self::StorageTransactions,
        Self::StorageTransactionDuration,
        Self::StorageSnapshots,
        Self::StorageSnapshotDuration,
        Self::StorageSnapshotRecords,
        Self::StorageSnapshotBytes,
        Self::StorageSnapshotPresent,
        Self::StorageSnapshotAge,
        Self::StorageSynchronizations,
        Self::StorageSynchronizationDuration,
        Self::EngineValidations,
        Self::EngineValidationDuration,
        Self::ValidationIssues,
        Self::StoreValidations,
        Self::StoreValidationDuration,
        Self::ValidationEngines,
        Self::ValidationLiveIndexes,
        Self::DerivedIndexRebuilds,
        Self::DerivedIndexRebuildDuration,
        Self::DerivedIndexEntries,
        Self::ApproximateSearches,
        Self::ApproximateSearchDuration,
        Self::ApproximateSearchVisited,
        Self::ApproximateSearchResults,
        Self::ApproximateSearchRecallSamples,
        Self::ApproximateSearchRecall,
        Self::ActiveWork,
        Self::ActiveWorkers,
    ];

    /// Returns the stable dotted metric name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpanDuration => "moirai.span.duration",
            Self::ServiceLifecycleTransitions => "moirai.service.lifecycle.transitions",
            Self::NetworkRequests => "moirai.network.requests",
            Self::NetworkRequestDuration => "moirai.network.request.duration",
            Self::NetworkResponseBytes => "moirai.network.response.bytes",
            Self::NetworkCancellations => "moirai.network.cancellations",
            Self::RouterExecutions => "moirai.router.executions",
            Self::RouterExecutionDuration => "moirai.router.execution.duration",
            Self::StorageRecoveries => "moirai.storage.recoveries",
            Self::StorageRecoveryDuration => "moirai.storage.recovery.duration",
            Self::StorageWalBytes => "moirai.storage.wal.bytes",
            Self::StorageReplayedTransactions => "moirai.storage.replayed.transactions",
            Self::StorageTransactions => "moirai.storage.transactions",
            Self::StorageTransactionDuration => "moirai.storage.transaction.duration",
            Self::StorageSnapshots => "moirai.storage.snapshots",
            Self::StorageSnapshotDuration => "moirai.storage.snapshot.duration",
            Self::StorageSnapshotRecords => "moirai.storage.snapshot.records",
            Self::StorageSnapshotBytes => "moirai.storage.snapshot.bytes",
            Self::StorageSnapshotPresent => "moirai.storage.snapshot.present",
            Self::StorageSnapshotAge => "moirai.storage.snapshot.age",
            Self::StorageSynchronizations => "moirai.storage.synchronizations",
            Self::StorageSynchronizationDuration => "moirai.storage.synchronization.duration",
            Self::EngineValidations => "moirai.engine.validations",
            Self::EngineValidationDuration => "moirai.engine.validation.duration",
            Self::ValidationIssues => "moirai.validation.issues",
            Self::StoreValidations => "moirai.store.validations",
            Self::StoreValidationDuration => "moirai.store.validation.duration",
            Self::ValidationEngines => "moirai.store.validation.engines",
            Self::ValidationLiveIndexes => "moirai.store.validation.live_indexes",
            Self::DerivedIndexRebuilds => "moirai.index.rebuilds",
            Self::DerivedIndexRebuildDuration => "moirai.index.rebuild.duration",
            Self::DerivedIndexEntries => "moirai.index.entries",
            Self::ApproximateSearches => "moirai.index.approximate_searches",
            Self::ApproximateSearchDuration => "moirai.index.approximate_search.duration",
            Self::ApproximateSearchVisited => "moirai.index.approximate_search.visited",
            Self::ApproximateSearchResults => "moirai.index.approximate_search.results",
            Self::ApproximateSearchRecallSamples => {
                "moirai.index.approximate_search.recall.samples"
            }
            Self::ApproximateSearchRecall => "moirai.index.approximate_search.recall",
            Self::ActiveWork => "moirai.work.active",
            Self::ActiveWorkers => "moirai.workers.active",
        }
    }

    /// Returns the metric's fixed unit.
    #[must_use]
    pub const fn unit(self) -> Unit {
        match self {
            Self::SpanDuration
            | Self::NetworkRequestDuration
            | Self::RouterExecutionDuration
            | Self::StorageRecoveryDuration
            | Self::StorageTransactionDuration
            | Self::StorageSnapshotDuration
            | Self::StorageSynchronizationDuration
            | Self::EngineValidationDuration
            | Self::StoreValidationDuration
            | Self::DerivedIndexRebuildDuration
            | Self::ApproximateSearchDuration => Unit::Microseconds,
            Self::StorageSnapshotAge => Unit::Seconds,
            Self::NetworkResponseBytes | Self::StorageWalBytes | Self::StorageSnapshotBytes => {
                Unit::Bytes
            }
            Self::StorageReplayedTransactions => Unit::Transactions,
            Self::ServiceLifecycleTransitions
            | Self::NetworkRequests
            | Self::NetworkCancellations
            | Self::RouterExecutions
            | Self::StorageRecoveries
            | Self::StorageTransactions
            | Self::StorageSnapshots
            | Self::StorageSnapshotRecords
            | Self::StorageSnapshotPresent
            | Self::StorageSynchronizations
            | Self::EngineValidations
            | Self::ValidationIssues
            | Self::StoreValidations
            | Self::ValidationEngines
            | Self::ValidationLiveIndexes
            | Self::DerivedIndexRebuilds
            | Self::DerivedIndexEntries
            | Self::ApproximateSearches
            | Self::ApproximateSearchVisited
            | Self::ApproximateSearchResults
            | Self::ApproximateSearchRecallSamples
            | Self::ActiveWork
            | Self::ActiveWorkers => Unit::Count,
            Self::ApproximateSearchRecall => Unit::BasisPoints,
        }
    }
}

/// A closed metric unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Dimensionless count.
    Count,
    /// Microseconds.
    Microseconds,
    /// Bytes.
    Bytes,
    /// Transaction count.
    Transactions,
    /// Whole seconds.
    Seconds,
    /// One ten-thousandth of a unit interval.
    BasisPoints,
}

impl Unit {
    /// Complete stable unit catalog.
    pub const ALL: &'static [Self] = &[
        Self::Count,
        Self::Microseconds,
        Self::Bytes,
        Self::Transactions,
        Self::Seconds,
        Self::BasisPoints,
    ];

    /// Returns the stable unit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "1",
            Self::Microseconds => "us",
            Self::Bytes => "By",
            Self::Transactions => "transactions",
            Self::Seconds => "s",
            Self::BasisPoints => "bp",
        }
    }
}

/// Component that emitted an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Process and lifecycle boundary.
    Server,
    /// Protocol boundary.
    Network,
    /// Statement router.
    Router,
    /// Durable storage.
    Storage,
    /// Authoritative engine boundary.
    Engine,
    /// Whole-store validation boundary.
    Validator,
    /// Rebuildable derived-index boundary.
    Index,
}

impl Layer {
    /// Returns the stable label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Network => "network",
            Self::Router => "router",
            Self::Storage => "storage",
            Self::Engine => "engine",
            Self::Validator => "validator",
            Self::Index => "index",
        }
    }
}

/// Closed operation label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Service startup.
    Startup,
    /// Durable recovery.
    Recovery,
    /// Transition to ready.
    Ready,
    /// Enter drain mode.
    Drain,
    /// Service shutdown.
    Shutdown,
    /// Liveness or readiness probe.
    Probe,
    /// Query execution.
    Execute,
    /// Request cancellation.
    Cancel,
    /// Statement routing.
    Route,
    /// Durable commit.
    Commit,
    /// Durable snapshot publication.
    Snapshot,
    /// File or directory synchronization.
    Synchronize,
    /// Invariant validation.
    Validate,
    /// Derived-index rebuild.
    Rebuild,
    /// Approximate lookup.
    Search,
    /// Worker or work-item activity change.
    ObserveActivity,
}

impl Operation {
    /// Returns the stable label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Recovery => "recovery",
            Self::Ready => "ready",
            Self::Drain => "drain",
            Self::Shutdown => "shutdown",
            Self::Probe => "probe",
            Self::Execute => "execute",
            Self::Cancel => "cancel",
            Self::Route => "route",
            Self::Commit => "commit",
            Self::Snapshot => "snapshot",
            Self::Synchronize => "synchronize",
            Self::Validate => "validate",
            Self::Rebuild => "rebuild",
            Self::Search => "search",
            Self::ObserveActivity => "observe_activity",
        }
    }
}

/// Closed subject label for bounded component-level observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// No narrower component applies.
    None,
    /// Relational authoritative state.
    Relational,
    /// Graph authoritative state.
    Graph,
    /// Vector authoritative state.
    Vector,
    /// Unified authoritative state.
    Unified,
    /// Reserved storage namespaces.
    Storage,
    /// Relational range index.
    RelationalRangeIndex,
    /// Column-oriented relational snapshot.
    ColumnarIndex,
    /// Compact graph adjacency index.
    GraphCsrIndex,
    /// Hierarchical approximate-vector index.
    VectorHnswIndex,
    /// Spatial point index.
    SpatialIndex,
    /// Network request work.
    NetworkRequest,
    /// Network connection worker.
    NetworkWorker,
}

impl Subject {
    /// Complete stable bounded-subject catalog.
    pub const ALL: &'static [Self] = &[
        Self::None,
        Self::Relational,
        Self::Graph,
        Self::Vector,
        Self::Unified,
        Self::Storage,
        Self::RelationalRangeIndex,
        Self::ColumnarIndex,
        Self::GraphCsrIndex,
        Self::VectorHnswIndex,
        Self::SpatialIndex,
        Self::NetworkRequest,
        Self::NetworkWorker,
    ];

    /// Returns the stable bounded label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Relational => "relational",
            Self::Graph => "graph",
            Self::Vector => "vector",
            Self::Unified => "unified",
            Self::Storage => "storage",
            Self::RelationalRangeIndex => "relational_range_index",
            Self::ColumnarIndex => "columnar_index",
            Self::GraphCsrIndex => "graph_csr_index",
            Self::VectorHnswIndex => "vector_hnsw_index",
            Self::SpatialIndex => "spatial_index",
            Self::NetworkRequest => "network_request",
            Self::NetworkWorker => "network_worker",
        }
    }
}

/// Closed operation-state label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Operation is still in progress at a span-open boundary.
    InProgress,
    /// Operation completed successfully.
    Success,
    /// Operation failed internally.
    Error,
    /// Operation was rejected before execution.
    Rejected,
    /// Operation was cancelled.
    Cancelled,
}

impl Outcome {
    /// Returns the stable label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Success => "success",
            Self::Error => "error",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Closed names for repository-owned structured spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanName {
    /// Service construction through readiness publication.
    ServiceStartup,
    /// Graceful service shutdown.
    ServiceShutdown,
    /// Durable store open, replay, and validation.
    StorageRecovery,
    /// One automatic storage lifecycle attempt.
    StorageMaintenance,
    /// One decoded network request through terminal response handling.
    NetworkRequest,
    /// One parsed or planned statement through router completion.
    RouterExecution,
    /// One durable transaction commit attempt.
    StorageCommit,
    /// One durable snapshot publication attempt.
    StorageSnapshot,
    /// One aggregate whole-store validation attempt.
    StoreValidation,
    /// One observed derived-index rebuild attempt.
    DerivedIndexRebuild,
}

impl SpanName {
    /// Complete stable span-name catalog.
    pub const ALL: &'static [Self] = &[
        Self::ServiceStartup,
        Self::ServiceShutdown,
        Self::StorageRecovery,
        Self::StorageMaintenance,
        Self::NetworkRequest,
        Self::RouterExecution,
        Self::StorageCommit,
        Self::StorageSnapshot,
        Self::StoreValidation,
        Self::DerivedIndexRebuild,
    ];

    /// Returns the stable dotted span name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceStartup => "moirai.service.startup",
            Self::ServiceShutdown => "moirai.service.shutdown",
            Self::StorageRecovery => "moirai.storage.recovery",
            Self::StorageMaintenance => "moirai.storage.maintenance",
            Self::NetworkRequest => "moirai.network.request",
            Self::RouterExecution => "moirai.router.execution",
            Self::StorageCommit => "moirai.storage.commit",
            Self::StorageSnapshot => "moirai.storage.snapshot",
            Self::StoreValidation => "moirai.store.validation",
            Self::DerivedIndexRebuild => "moirai.index.rebuild",
        }
    }
}

/// Lifecycle boundary represented by one span observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanBoundary {
    /// The span was opened.
    Started,
    /// The span was closed with a terminal outcome.
    Finished,
}

impl SpanBoundary {
    /// Returns the stable boundary value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Finished => "finished",
        }
    }
}

/// Closed terminal status for a structured span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanOutcome {
    /// The bounded operation completed successfully.
    Success,
    /// The bounded operation failed internally.
    Error,
    /// The bounded operation was rejected before execution.
    Rejected,
    /// The bounded operation was cancelled.
    Cancelled,
}

impl SpanOutcome {
    const fn observation(self) -> Outcome {
        match self {
            Self::Success => Outcome::Success,
            Self::Error => Outcome::Error,
            Self::Rejected => Outcome::Rejected,
            Self::Cancelled => Outcome::Cancelled,
        }
    }
}

/// Closed durability label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// Not applicable at this boundary.
    NotApplicable,
    /// Memory publication without a flush.
    Memory,
    /// Userspace flush.
    Flush,
    /// Storage synchronization.
    Sync,
}

impl Durability {
    /// Returns the stable label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "none",
            Self::Memory => "memory",
            Self::Flush => "flush",
            Self::Sync => "sync",
        }
    }
}

/// Closed labels attached to an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Labels {
    layer: Layer,
    operation: Operation,
    outcome: Outcome,
    durability: Durability,
    subject: Subject,
}

impl Labels {
    /// Creates a label set with no durability dimension.
    #[must_use]
    pub const fn new(layer: Layer, operation: Operation, outcome: Outcome) -> Self {
        Self {
            layer,
            operation,
            outcome,
            durability: Durability::NotApplicable,
            subject: Subject::None,
        }
    }

    /// Adds a bounded durability label.
    #[must_use]
    pub const fn with_durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Adds a bounded component subject.
    #[must_use]
    pub const fn with_subject(mut self, subject: Subject) -> Self {
        self.subject = subject;
        self
    }

    /// Returns the emitting layer.
    #[must_use]
    pub const fn layer(self) -> Layer {
        self.layer
    }

    /// Returns the operation.
    #[must_use]
    pub const fn operation(self) -> Operation {
        self.operation
    }

    /// Returns the terminal outcome.
    #[must_use]
    pub const fn outcome(self) -> Outcome {
        self.outcome
    }

    /// Returns the durability mode.
    #[must_use]
    pub const fn durability(self) -> Durability {
        self.durability
    }

    /// Returns the bounded component subject.
    #[must_use]
    pub const fn subject(self) -> Subject {
        self.subject
    }
}

macro_rules! correlation_id {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            const fn from_digest(digest: [u8; 32]) -> Self {
                Self(digest)
            }

            /// Returns the digest bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                for byte in self.0 {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, formatter)
            }
        }
    };
}

correlation_id!(
    RequestCorrelation,
    "An opaque observer-scoped request correlation digest."
);
correlation_id!(
    TransactionCorrelation,
    "An opaque observer-scoped transaction correlation digest."
);
correlation_id!(
    SpanId,
    "An opaque observer-scoped structured span identifier."
);

/// Opaque span identity and its optional local parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanContext {
    span_id: SpanId,
    parent_span_id: Option<SpanId>,
}

impl SpanContext {
    /// Returns this span's opaque identifier.
    #[must_use]
    pub const fn span_id(self) -> SpanId {
        self.span_id
    }

    /// Returns the parent span identifier when the span was opened inside
    /// another synchronous span scope.
    #[must_use]
    pub const fn parent_span_id(self) -> Option<SpanId> {
        self.parent_span_id
    }
}

/// Typed structured-span fields carried by a lifecycle observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanMetadata {
    name: SpanName,
    boundary: SpanBoundary,
    context: SpanContext,
}

impl SpanMetadata {
    /// Returns the stable span name.
    #[must_use]
    pub const fn name(self) -> SpanName {
        self.name
    }

    /// Returns whether this record opens or closes the span.
    #[must_use]
    pub const fn boundary(self) -> SpanBoundary {
        self.boundary
    }

    /// Returns opaque local trace identity.
    #[must_use]
    pub const fn context(self) -> SpanContext {
        self.context
    }
}

/// Validated, closed fields for opening a structured span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanSpec {
    name: SpanName,
    layer: Layer,
    operation: Operation,
    durability: Durability,
    subject: Subject,
}

impl SpanSpec {
    /// Creates a span specification with no durability or narrower subject.
    #[must_use]
    pub const fn new(name: SpanName, layer: Layer, operation: Operation) -> Self {
        Self {
            name,
            layer,
            operation,
            durability: Durability::NotApplicable,
            subject: Subject::None,
        }
    }

    /// Adds a bounded durability field.
    #[must_use]
    pub const fn with_durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Adds a bounded component subject.
    #[must_use]
    pub const fn with_subject(mut self, subject: Subject) -> Self {
        self.subject = subject;
        self
    }

    const fn labels(self, outcome: Outcome) -> Labels {
        Labels::new(self.layer, self.operation, outcome)
            .with_durability(self.durability)
            .with_subject(self.subject)
    }
}

/// Optional non-sensitive request and transaction correlation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Correlation {
    request: Option<RequestCorrelation>,
    transaction: Option<TransactionCorrelation>,
}

impl Correlation {
    /// Creates empty correlation.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            request: None,
            transaction: None,
        }
    }

    /// Creates request correlation.
    #[must_use]
    pub const fn request(request: RequestCorrelation) -> Self {
        Self {
            request: Some(request),
            transaction: None,
        }
    }

    /// Adds transaction correlation.
    #[must_use]
    pub const fn with_transaction(mut self, transaction: TransactionCorrelation) -> Self {
        self.transaction = Some(transaction);
        self
    }

    /// Returns request correlation when present.
    #[must_use]
    pub const fn request_id(self) -> Option<RequestCorrelation> {
        self.request
    }

    /// Returns transaction correlation when present.
    #[must_use]
    pub const fn transaction_id(self) -> Option<TransactionCorrelation> {
        self.transaction
    }
}

thread_local! {
    static CURRENT_CORRELATION: RefCell<Correlation> = const { RefCell::new(Correlation::none()) };
    static CURRENT_SPAN: RefCell<Option<SpanId>> = const { RefCell::new(None) };
}

/// A scope that restores the preceding correlation when dropped.
#[derive(Debug)]
pub struct CorrelationScope {
    previous: Correlation,
    _not_send: PhantomData<Rc<()>>,
}

impl CorrelationScope {
    /// Installs correlation for synchronous work on the current thread.
    #[must_use]
    pub fn enter(correlation: Correlation) -> Self {
        let previous = CURRENT_CORRELATION.replace(correlation);
        Self {
            previous,
            _not_send: PhantomData,
        }
    }
}

impl Drop for CorrelationScope {
    fn drop(&mut self) {
        CURRENT_CORRELATION.set(self.previous);
    }
}

/// Returns correlation active on the current thread.
#[must_use]
pub fn current_correlation() -> Correlation {
    CURRENT_CORRELATION.with_borrow(|correlation| *correlation)
}

/// One metric sample carried by an observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measurement {
    name: MetricName,
    value: u64,
}

impl Measurement {
    /// Creates a metric sample. Its unit is fixed by the metric name.
    #[must_use]
    pub const fn new(name: MetricName, value: u64) -> Self {
        Self { name, value }
    }

    /// Returns the metric name.
    #[must_use]
    pub const fn name(self) -> MetricName {
        self.name
    }

    /// Returns the metric unit.
    #[must_use]
    pub const fn unit(self) -> Unit {
        self.name.unit()
    }

    /// Returns the metric value.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.value
    }
}

/// One bounded structured event and its metric samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    event: EventName,
    labels: Labels,
    correlation: Correlation,
    span: Option<SpanMetadata>,
    measurements: Box<[Measurement]>,
}

impl Observation {
    /// Creates an observation with no measurements.
    #[must_use]
    pub fn new(event: EventName, labels: Labels, correlation: Correlation) -> Self {
        Self {
            event,
            labels,
            correlation,
            span: None,
            measurements: Box::new([]),
        }
    }

    /// Creates an observation with an explicitly bounded set of measurements.
    ///
    /// # Errors
    ///
    /// Returns an error when more than
    /// [`MAX_MEASUREMENTS_PER_OBSERVATION`] samples are supplied.
    pub fn with_measurements(
        event: EventName,
        labels: Labels,
        correlation: Correlation,
        measurements: impl Into<Box<[Measurement]>>,
    ) -> Result<Self, ObservationError> {
        let measurements = measurements.into();
        if measurements.len() > MAX_MEASUREMENTS_PER_OBSERVATION {
            return Err(ObservationError::TooManyMeasurements);
        }
        Ok(Self {
            event,
            labels,
            correlation,
            span: None,
            measurements,
        })
    }

    fn span_lifecycle(
        spec: SpanSpec,
        boundary: SpanBoundary,
        context: SpanContext,
        correlation: Correlation,
        outcome: Outcome,
        elapsed: Option<Duration>,
    ) -> Self {
        let measurements = elapsed.map_or_else(
            || Box::new([]) as Box<[Measurement]>,
            |duration| {
                vec![Measurement::new(
                    MetricName::SpanDuration,
                    duration_micros(duration),
                )]
                .into_boxed_slice()
            },
        );
        Self {
            event: EventName::SpanLifecycle,
            labels: spec.labels(outcome),
            correlation,
            span: Some(SpanMetadata {
                name: spec.name,
                boundary,
                context,
            }),
            measurements,
        }
    }

    /// Returns the event name.
    #[must_use]
    pub const fn event(&self) -> EventName {
        self.event
    }

    /// Returns closed labels.
    #[must_use]
    pub const fn labels(&self) -> Labels {
        self.labels
    }

    /// Returns correlation.
    #[must_use]
    pub const fn correlation(&self) -> Correlation {
        self.correlation
    }

    /// Returns typed span lifecycle fields when this is a structured-span
    /// observation.
    #[must_use]
    pub const fn span(&self) -> Option<SpanMetadata> {
        self.span
    }

    /// Returns metric samples.
    #[must_use]
    pub fn measurements(&self) -> &[Measurement] {
        &self.measurements
    }
}

/// Invalid bounded observation construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ObservationError {
    /// Too many metric samples were supplied.
    #[error("an observation contains too many measurements")]
    TooManyMeasurements,
}

/// Sink delivery failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SinkError {
    /// The bounded sink is full.
    #[error("observation sink capacity is exhausted")]
    CapacityExhausted,
    /// Sink synchronization failed.
    #[error("observation sink synchronization failed")]
    Synchronization,
    /// The external destination is unavailable.
    #[error("observation destination is unavailable")]
    Unavailable,
}

/// Object-safe destination for structured observations.
pub trait ObservationSink: Send + Sync {
    /// Records one observation.
    ///
    /// # Errors
    ///
    /// Returns a delivery failure. Callers should normally use [`Observer`],
    /// which isolates this failure from application correctness.
    fn record(&self, observation: Observation) -> Result<(), SinkError>;
}

/// Sink that deliberately discards all observations.
#[derive(Debug, Default)]
pub struct NoopSink;

impl ObservationSink for NoopSink {
    fn record(&self, _observation: Observation) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Result of one best-effort delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The sink accepted the observation.
    Recorded,
    /// The sink rejected the observation; correctness was unaffected.
    Dropped(SinkError),
}

/// Cloneable best-effort observation facade.
#[derive(Clone)]
pub struct Observer {
    sink: Arc<dyn ObservationSink>,
    dropped: Arc<AtomicU64>,
    namespace: [u8; 32],
    next_request: Arc<AtomicU64>,
    next_span: Arc<AtomicU64>,
}

impl fmt::Debug for Observer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Observer")
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

impl Default for Observer {
    fn default() -> Self {
        Self {
            sink: Arc::new(NoopSink),
            dropped: Arc::new(AtomicU64::new(0)),
            namespace: [0; 32],
            next_request: Arc::new(AtomicU64::new(0)),
            next_span: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Observer {
    /// Creates an observer over a process-selected sink and a fresh opaque
    /// correlation namespace.
    ///
    /// # Errors
    ///
    /// Returns [`ObserverError::EntropyUnavailable`] when the operating system
    /// cannot provide a namespace. No predictable fallback is used.
    pub fn new(sink: Arc<dyn ObservationSink>) -> Result<Self, ObserverError> {
        let mut namespace = [0_u8; 32];
        getrandom::fill(&mut namespace).map_err(|_| ObserverError::EntropyUnavailable)?;
        Ok(Self {
            sink,
            dropped: Arc::new(AtomicU64::new(0)),
            namespace,
            next_request: Arc::new(AtomicU64::new(0)),
            next_span: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Allocates an opaque correlation for one request attempt.
    #[must_use]
    pub fn next_request_correlation(&self) -> RequestCorrelation {
        let sequence = self
            .next_request
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            })
            .unwrap_or(u64::MAX);
        RequestCorrelation::from_digest(self.digest(b"request-v1\0", &sequence.to_le_bytes()))
    }

    /// Derives an opaque transaction correlation within this observer's
    /// namespace.
    #[must_use]
    pub fn transaction_correlation(&self, transaction_id: u64) -> TransactionCorrelation {
        TransactionCorrelation::from_digest(
            self.digest(b"transaction-v1\0", &transaction_id.to_le_bytes()),
        )
    }

    /// Opens a structured span, records its start, and installs it as the
    /// synchronous parent for nested spans on this thread.
    ///
    /// The returned guard always emits one terminal record when dropped. It
    /// defaults to [`SpanOutcome::Error`] so early returns and unwinding cannot
    /// leave an apparently successful span open. Sink failure is isolated and
    /// reflected only in [`Observer::dropped`].
    #[must_use]
    pub fn start_span(&self, spec: SpanSpec, correlation: Correlation) -> SpanGuard {
        let sequence = self
            .next_span
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_add(1))
            })
            .unwrap_or(u64::MAX);
        let context = SpanContext {
            span_id: SpanId::from_digest(self.digest(b"span-v1\0", &sequence.to_le_bytes())),
            parent_span_id: CURRENT_SPAN.with_borrow(|current| *current),
        };
        let started = Instant::now();
        let _delivery = self.record(Observation::span_lifecycle(
            spec,
            SpanBoundary::Started,
            context,
            correlation,
            Outcome::InProgress,
            None,
        ));
        let previous = CURRENT_SPAN.replace(Some(context.span_id));
        SpanGuard {
            observer: self.clone(),
            spec,
            correlation,
            context,
            previous,
            outcome: SpanOutcome::Error,
            started,
            _not_send: PhantomData,
        }
    }

    fn digest(&self, domain: &[u8], value: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(self.namespace);
        digest.update(domain);
        digest.update(value);
        digest.finalize().into()
    }

    /// Attempts to record an observation without propagating sink failure.
    #[must_use]
    pub fn record(&self, observation: Observation) -> Delivery {
        match self.sink.record(observation) {
            Ok(()) => Delivery::Recorded,
            Err(error) => {
                let _ = self
                    .dropped
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                        Some(value.saturating_add(1))
                    });
                Delivery::Dropped(error)
            }
        }
    }

    /// Returns the saturating count of failed delivery attempts.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// RAII closure for one bounded synchronous structured span.
#[derive(Debug)]
pub struct SpanGuard {
    observer: Observer,
    spec: SpanSpec,
    correlation: Correlation,
    context: SpanContext,
    previous: Option<SpanId>,
    outcome: SpanOutcome,
    started: Instant,
    _not_send: PhantomData<Rc<()>>,
}

impl SpanGuard {
    /// Sets the terminal outcome emitted when the guard is dropped.
    pub const fn finish(&mut self, outcome: SpanOutcome) {
        self.outcome = outcome;
    }

    /// Returns this span's opaque local context.
    #[must_use]
    pub const fn context(&self) -> SpanContext {
        self.context
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        CURRENT_SPAN.set(self.previous);
        let _delivery = self.observer.record(Observation::span_lifecycle(
            self.spec,
            SpanBoundary::Finished,
            self.context,
            self.correlation,
            self.outcome.observation(),
            Some(self.started.elapsed()),
        ));
    }
}

/// Observer initialization failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ObserverError {
    /// The operating system could not provide an opaque namespace.
    #[error("observer correlation entropy is unavailable")]
    EntropyUnavailable,
}

/// A deterministic, bounded sink for tests and embedded consumers.
#[derive(Debug)]
pub struct InMemorySink {
    capacity: NonZeroUsize,
    observations: Mutex<Vec<Observation>>,
}

impl InMemorySink {
    /// Creates a sink with fixed capacity.
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            observations: Mutex::new(Vec::with_capacity(capacity.get())),
        }
    }

    /// Returns an owned snapshot in delivery order.
    ///
    /// # Errors
    ///
    /// Returns [`SinkError::Synchronization`] when the sink mutex is poisoned.
    pub fn observations(&self) -> Result<Vec<Observation>, SinkError> {
        self.observations
            .lock()
            .map(|observations| observations.clone())
            .map_err(|_| SinkError::Synchronization)
    }
}

impl ObservationSink for InMemorySink {
    fn record(&self, observation: Observation) -> Result<(), SinkError> {
        let mut observations = self
            .observations
            .lock()
            .map_err(|_| SinkError::Synchronization)?;
        if observations.len() >= self.capacity.get() {
            return Err(SinkError::CapacityExhausted);
        }
        observations.push(observation);
        Ok(())
    }
}

/// Converts a duration to saturating microseconds for metric emission.
#[must_use]
pub fn duration_micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn request_observation(correlation: Correlation) -> Observation {
        Observation::with_measurements(
            EventName::NetworkRequest,
            Labels::new(Layer::Network, Operation::Execute, Outcome::Success),
            correlation,
            [
                Measurement::new(MetricName::NetworkRequests, 1),
                Measurement::new(MetricName::NetworkRequestDuration, 12),
            ],
        )
        .expect("bounded observation")
    }

    #[test]
    fn names_units_and_labels_are_closed_and_stable() {
        assert_eq!(EventName::NetworkRequest.as_str(), "moirai.network.request");
        assert_eq!(
            MetricName::NetworkRequestDuration.unit(),
            Unit::Microseconds
        );
        assert_eq!(MetricName::StorageWalBytes.unit(), Unit::Bytes);
        assert_eq!(MetricName::StorageSnapshotAge.unit(), Unit::Seconds);
        assert_eq!(
            MetricName::ApproximateSearchRecall.unit(),
            Unit::BasisPoints
        );
        assert_eq!(MetricName::NetworkCancellations.unit(), Unit::Count);
        assert_eq!(Layer::Storage.as_str(), "storage");
        assert_eq!(Operation::Commit.as_str(), "commit");
        assert_eq!(Outcome::Rejected.as_str(), "rejected");
        assert_eq!(Durability::Sync.as_str(), "sync");
    }

    #[test]
    fn public_catalogs_are_complete_and_have_unique_stable_names() {
        let event_names = EventName::ALL
            .iter()
            .map(|event| event.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(event_names.len(), EventName::ALL.len());
        assert!(event_names.contains("moirai.storage.snapshot.status"));

        let metric_names = MetricName::ALL
            .iter()
            .map(|metric| metric.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(metric_names.len(), MetricName::ALL.len());
        assert!(metric_names.contains("moirai.network.cancellations"));
        assert!(metric_names.contains("moirai.storage.snapshot.age"));
        assert!(metric_names.contains("moirai.index.approximate_search.recall"));

        let unit_names = Unit::ALL
            .iter()
            .map(|unit| unit.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(unit_names.len(), Unit::ALL.len());

        let subject_names = Subject::ALL
            .iter()
            .map(|subject| subject.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(subject_names.len(), Subject::ALL.len());

        let span_names = SpanName::ALL
            .iter()
            .map(|span| span.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(span_names.len(), SpanName::ALL.len());
        assert!(span_names.contains("moirai.network.request"));
        assert!(span_names.contains("moirai.router.execution"));
        assert!(span_names.contains("moirai.storage.commit"));
        assert!(span_names.contains("moirai.storage.snapshot"));
        assert!(span_names.contains("moirai.store.validation"));
        assert!(span_names.contains("moirai.index.rebuild"));
    }

    #[test]
    fn correlations_are_domain_separated_and_do_not_retain_raw_values() {
        let observer = Observer::new(Arc::new(NoopSink)).expect("observer namespace");
        let request = observer.next_request_correlation();
        let transaction = observer.transaction_correlation(0);
        assert_ne!(request.as_bytes(), transaction.as_bytes());
        assert!(!request.to_string().contains("private-request-id"));
        assert_eq!(request.to_string().len(), 64);
    }

    #[test]
    fn nested_scopes_restore_correlation_deterministically() {
        let observer = Observer::new(Arc::new(NoopSink)).expect("observer namespace");
        let first = Correlation::request(observer.next_request_correlation());
        let second = Correlation::request(observer.next_request_correlation());
        let first_scope = CorrelationScope::enter(first);
        assert_eq!(current_correlation(), first);
        {
            let _second_scope = CorrelationScope::enter(second);
            assert_eq!(current_correlation(), second);
        }
        assert_eq!(current_correlation(), first);
        drop(first_scope);
        assert_eq!(current_correlation(), Correlation::none());
    }

    #[test]
    fn observation_rejects_unbounded_measurement_sets() {
        let measurements = vec![
            Measurement::new(MetricName::NetworkRequests, 1);
            MAX_MEASUREMENTS_PER_OBSERVATION + 1
        ];
        assert_eq!(
            Observation::with_measurements(
                EventName::NetworkRequest,
                Labels::new(Layer::Network, Operation::Execute, Outcome::Success),
                Correlation::none(),
                measurements,
            ),
            Err(ObservationError::TooManyMeasurements)
        );
    }

    #[test]
    fn bounded_sink_preserves_order_and_rejects_overflow() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(2).expect("non-zero")));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let first = Correlation::request(observer.next_request_correlation());
        let second = Correlation::request(observer.next_request_correlation());
        assert_eq!(
            observer.record(request_observation(first)),
            Delivery::Recorded
        );
        assert_eq!(
            observer.record(request_observation(second)),
            Delivery::Recorded
        );
        assert_eq!(
            observer.record(request_observation(Correlation::none())),
            Delivery::Dropped(SinkError::CapacityExhausted)
        );
        let observations = sink.observations().expect("snapshot");
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].correlation(), first);
        assert_eq!(observations[1].correlation(), second);
        assert_eq!(observer.dropped(), 1);
    }

    #[test]
    fn failed_delivery_counter_saturates() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(1).expect("non-zero")));
        let observer = Observer::new(sink).expect("observer namespace");
        assert_eq!(
            observer.record(request_observation(Correlation::none())),
            Delivery::Recorded
        );
        observer.dropped.store(u64::MAX, Ordering::Relaxed);
        assert!(matches!(
            observer.record(request_observation(Correlation::none())),
            Delivery::Dropped(SinkError::CapacityExhausted)
        ));
        assert_eq!(observer.dropped(), u64::MAX);
    }

    #[test]
    fn duration_conversion_saturates() {
        assert_eq!(duration_micros(Duration::from_micros(7)), 7);
        assert_eq!(duration_micros(Duration::MAX), u64::MAX);
    }

    #[test]
    fn span_guards_close_with_success_error_rejection_and_cancellation() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(10).expect("non-zero")));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        for outcome in [
            SpanOutcome::Success,
            SpanOutcome::Error,
            SpanOutcome::Rejected,
            SpanOutcome::Cancelled,
        ] {
            let mut span = observer.start_span(
                SpanSpec::new(SpanName::NetworkRequest, Layer::Network, Operation::Execute)
                    .with_subject(Subject::NetworkRequest),
                Correlation::none(),
            );
            span.finish(outcome);
        }
        drop(observer.start_span(
            SpanSpec::new(
                SpanName::StorageRecovery,
                Layer::Storage,
                Operation::Recovery,
            ),
            Correlation::none(),
        ));

        let observations = sink.observations().expect("snapshot");
        assert_eq!(observations.len(), 10);
        for (pair, outcome) in observations.chunks_exact(2).zip([
            Outcome::Success,
            Outcome::Error,
            Outcome::Rejected,
            Outcome::Cancelled,
            Outcome::Error,
        ]) {
            let opened = pair[0].span().expect("span start metadata");
            let closed = pair[1].span().expect("span finish metadata");
            assert_eq!(opened.boundary(), SpanBoundary::Started);
            assert_eq!(pair[0].labels().outcome(), Outcome::InProgress);
            assert_eq!(closed.boundary(), SpanBoundary::Finished);
            assert_eq!(pair[1].labels().outcome(), outcome);
            assert_eq!(opened.context(), closed.context());
            assert!(pair[0].measurements().is_empty());
            assert_eq!(pair[1].measurements().len(), 1);
            assert_eq!(pair[1].measurements()[0].name(), MetricName::SpanDuration);
            assert_eq!(pair[1].measurements()[0].unit(), Unit::Microseconds);
        }
    }

    #[test]
    fn nested_span_context_is_bounded_and_restored() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(4).expect("non-zero")));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let parent = observer.start_span(
            SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup),
            Correlation::none(),
        );
        let parent_id = parent.context().span_id();
        {
            let child = observer.start_span(
                SpanSpec::new(
                    SpanName::StorageRecovery,
                    Layer::Storage,
                    Operation::Recovery,
                )
                .with_subject(Subject::Storage),
                Correlation::none(),
            );
            assert_eq!(child.context().parent_span_id(), Some(parent_id));
        }
        drop(parent);

        let observations = sink.observations().expect("snapshot");
        assert_eq!(observations.len(), 4);
        assert_eq!(
            observations[1]
                .span()
                .expect("child start")
                .context()
                .parent_span_id(),
            Some(parent_id)
        );
    }

    #[test]
    fn span_sink_failure_cannot_change_guarded_work() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(1).expect("non-zero")));
        let observer = Observer::new(sink).expect("observer namespace");
        let result = {
            let mut span = observer.start_span(
                SpanSpec::new(
                    SpanName::StorageMaintenance,
                    Layer::Storage,
                    Operation::Snapshot,
                ),
                Correlation::none(),
            );
            span.finish(SpanOutcome::Success);
            42_u64
        };

        assert_eq!(result, 42);
        assert_eq!(observer.dropped(), 1);
    }
}
