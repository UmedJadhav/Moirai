//! Closed, bounded operational vocabulary.

#![forbid(unsafe_code)]

use std::time::Duration;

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

/// Converts a duration to saturating microseconds for metric emission.
#[must_use]
pub fn duration_micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
