//! Closed, bounded operational vocabulary.

#![forbid(unsafe_code)]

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
