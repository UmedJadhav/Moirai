//! Rebuildable query indexes derived from authoritative engine data.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    time::Instant,
};

use moirai_core_types::{FiniteF64, ScalarValue, VectorRef, cosine_similarity};
use moirai_graph_engine::{GraphEngine, GraphError, NodeId};
use moirai_observability::{
    EventName, Labels, Layer, Measurement, MetricName, Observation, Observer, Operation, Outcome,
    SpanName, SpanOutcome, SpanSpec, Subject, current_correlation, duration_micros,
};
use moirai_relational_engine::{
    ColumnType, Condition, RelationalEngine, RelationalError, RowId, StoredRow,
};
use moirai_tensor_store::KeyValueStore;
use moirai_vector_engine::{Embedding, VectorEngine, VectorEngineError, VectorItem};
use thiserror::Error;

/// Maximum exact-result keys accepted by one recall sample.
pub const MAX_RECALL_SAMPLE_RESULTS: usize = 1_024;

/// Maximum retained index entries scanned by one exact recall baseline.
///
/// Keeping this independent of the database envelope prevents quality
/// qualification from turning one sampled lookup into unbounded work.
pub const MAX_RECALL_BASELINE_CANDIDATES: usize = 4_096;

/// Deterministic interval used by the qualification recall sampler.
///
/// Sequence numbers divisible by this value are eligible for sampling. The
/// first sequence number is zero, which lets a bounded campaign collect one
/// sample without issuing a full interval of warm-up queries.
pub const RECALL_SAMPLE_INTERVAL: u64 = 128;

const PERFECT_RECALL_BASIS_POINTS: u64 = 10_000;

/// Monotonic source generation recorded by a derived index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IndexGeneration(u64);

impl IndexGeneration {
    /// Creates a generation marker.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the integer generation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Stable categories reported when a derived index diverges from its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DerivedIndexInvariantCode {
    /// The index was built from a different source generation.
    GenerationMismatch,
    /// The indexed contents differ from a fresh authoritative scan.
    ContentsMismatch,
}

/// Structured context for one derived-index invariant violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedIndexInvariantViolation {
    code: DerivedIndexInvariantCode,
    identifier: String,
    message: String,
}

impl DerivedIndexInvariantViolation {
    fn new(
        code: DerivedIndexInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            identifier: identifier.into(),
            message: message.into(),
        }
    }

    /// Returns the stable machine-readable invariant code.
    #[must_use]
    pub const fn code(&self) -> DerivedIndexInvariantCode {
        self.code
    }

    /// Returns a safe logical identifier for the checked index.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Deterministic result of checking one derived index against its source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DerivedIndexInvariantReport {
    checked_entries: usize,
    violations: Vec<DerivedIndexInvariantViolation>,
}

impl DerivedIndexInvariantReport {
    fn for_index(
        identifier: &str,
        indexed_generation: IndexGeneration,
        current_generation: IndexGeneration,
        checked_entries: usize,
        contents_match: bool,
    ) -> Self {
        let mut violations = Vec::new();
        if indexed_generation != current_generation {
            violations.push(DerivedIndexInvariantViolation::new(
                DerivedIndexInvariantCode::GenerationMismatch,
                identifier,
                format!(
                    "index generation {} does not match source generation {}",
                    indexed_generation.get(),
                    current_generation.get()
                ),
            ));
        }
        if !contents_match {
            violations.push(DerivedIndexInvariantViolation::new(
                DerivedIndexInvariantCode::ContentsMismatch,
                identifier,
                "indexed contents do not match an authoritative source scan",
            ));
        }
        Self {
            checked_entries,
            violations,
        }
    }

    /// Reports whether all checked invariants hold.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    /// Returns the number of entries checked in the existing index.
    #[must_use]
    pub const fn checked_entries(&self) -> usize {
        self.checked_entries
    }

    /// Returns violations in stable check order.
    #[must_use]
    pub fn violations(&self) -> &[DerivedIndexInvariantViolation] {
        &self.violations
    }
}

/// Inclusive or exclusive scalar range bounds.
#[derive(Debug, Clone, PartialEq)]
pub struct RangeQuery {
    /// Optional lower value and whether it is inclusive.
    pub lower: Option<(ScalarValue, bool)>,
    /// Optional upper value and whether it is inclusive.
    pub upper: Option<(ScalarValue, bool)>,
}

impl RangeQuery {
    /// Creates an unbounded range.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            lower: None,
            upper: None,
        }
    }
}

/// A deterministic derived range index over one relational column.
#[derive(Debug, Clone)]
pub struct RelationalRangeIndex {
    table: String,
    column: String,
    column_type: ColumnType,
    generation: IndexGeneration,
    entries: Vec<(ScalarValue, RowId)>,
}

impl RelationalRangeIndex {
    /// Rebuilds the complete index and emits one bounded terminal observation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::rebuild`]. Observation delivery
    /// failures never change the rebuild result.
    pub fn rebuild_with_observer<S: KeyValueStore>(
        engine: &RelationalEngine<S>,
        table: &str,
        column: &str,
        generation: IndexGeneration,
        observer: &Observer,
    ) -> Result<Self, IndexError> {
        observe_rebuild(
            observer,
            Subject::RelationalRangeIndex,
            || Self::rebuild(engine, table, column, generation),
            |index| index.entries.len(),
        )
    }

    /// Rebuilds the complete index from authoritative rows.
    ///
    /// # Errors
    ///
    /// Returns an error for missing tables or columns, incomparable values, or
    /// relational storage failure.
    pub fn rebuild<S: KeyValueStore>(
        engine: &RelationalEngine<S>,
        table: &str,
        column: &str,
        generation: IndexGeneration,
    ) -> Result<Self, IndexError> {
        let schema = engine.schema(table)?;
        let Some(indexed_column) = schema
            .columns()
            .iter()
            .find(|candidate| candidate.name() == column)
        else {
            return Err(IndexError::UnknownColumn(column.to_owned()));
        };
        let column_type = indexed_column.column_type();
        let mut entries = Vec::new();
        for stored in engine.select(table, &Condition::True)? {
            let value = stored
                .row()
                .get(column)
                .ok_or_else(|| IndexError::UnknownColumn(column.to_owned()))?;
            if !matches_column_type(value, column_type) {
                return Err(IndexError::IncomparableValues);
            }
            entries.push((value.clone(), stored.id()));
        }
        entries.sort_by(|left, right| {
            compare_scalar(&left.0, &right.0)
                .unwrap_or(Ordering::Equal)
                .then_with(|| left.1.cmp(&right.1))
        });
        for window in entries.windows(2) {
            compare_scalar(&window[0].0, &window[1].0)?;
        }
        Ok(Self {
            table: table.to_owned(),
            column: column.to_owned(),
            column_type,
            generation,
            entries,
        })
    }

    /// Returns the source generation.
    #[must_use]
    pub const fn generation(&self) -> IndexGeneration {
        self.generation
    }

    /// Returns the indexed table.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Returns the indexed column.
    #[must_use]
    pub fn column(&self) -> &str {
        &self.column
    }

    /// Finds row identifiers in value order and then identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error when a bound has a type incompatible with the index.
    pub fn search(&self, query: &RangeQuery) -> Result<Vec<RowId>, IndexError> {
        for (bound, _) in query.lower.iter().chain(query.upper.iter()) {
            if !matches_column_type(bound, self.column_type) {
                return Err(IndexError::IncomparableValues);
            }
        }
        let start = query.lower.as_ref().map_or(0, |(bound, inclusive)| {
            self.entries.partition_point(|(value, _)| {
                let ordering = compare_scalar(value, bound).unwrap_or(Ordering::Equal);
                ordering == Ordering::Less || (!inclusive && ordering == Ordering::Equal)
            })
        });
        let end = query
            .upper
            .as_ref()
            .map_or(self.entries.len(), |(bound, inclusive)| {
                self.entries.partition_point(|(value, _)| {
                    let ordering = compare_scalar(value, bound).unwrap_or(Ordering::Equal);
                    ordering == Ordering::Less || (*inclusive && ordering == Ordering::Equal)
                })
            });
        if start >= end {
            return Ok(Vec::new());
        }
        Ok(self.entries[start..end].iter().map(|(_, id)| *id).collect())
    }

    /// Checks generation and contents against a fresh authoritative table scan.
    ///
    /// Callers must prevent concurrent source mutations for the duration of the
    /// check so the scan represents one stable source state.
    ///
    /// # Errors
    ///
    /// Returns an error when the authoritative table cannot be scanned.
    pub fn check_invariants<S: KeyValueStore>(
        &self,
        engine: &RelationalEngine<S>,
        current_generation: IndexGeneration,
    ) -> Result<DerivedIndexInvariantReport, IndexError> {
        let expected = Self::rebuild(engine, &self.table, &self.column, current_generation)?;
        let identifier = format!("{}.{}", self.table, self.column);
        Ok(DerivedIndexInvariantReport::for_index(
            &identifier,
            self.generation,
            current_generation,
            self.entries.len(),
            self.column_type == expected.column_type && self.entries == expected.entries,
        ))
    }
}

/// Type-homogeneous values used by a columnar snapshot.
#[derive(Debug, Clone, PartialEq)]
pub enum ColumnVector {
    /// Signed integers and nulls.
    Integer(Vec<Option<i64>>),
    /// Finite floats and nulls.
    Float(Vec<Option<FiniteF64>>),
    /// UTF-8 strings and nulls.
    String(Vec<Option<String>>),
    /// Booleans and nulls.
    Bool(Vec<Option<bool>>),
    /// Byte strings and nulls.
    Bytes(Vec<Option<Vec<u8>>>),
}

/// A rebuildable column-oriented view for selected relational scans.
#[derive(Debug, Clone)]
pub struct ColumnarSnapshot {
    table: String,
    generation: IndexGeneration,
    row_ids: Vec<RowId>,
    columns: BTreeMap<String, ColumnVector>,
}

impl ColumnarSnapshot {
    /// Rebuilds the snapshot and emits one bounded terminal observation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::rebuild`]. Observation delivery
    /// failures never change the rebuild result.
    pub fn rebuild_with_observer<S: KeyValueStore>(
        engine: &RelationalEngine<S>,
        table: &str,
        generation: IndexGeneration,
        observer: &Observer,
    ) -> Result<Self, IndexError> {
        observe_rebuild(
            observer,
            Subject::ColumnarIndex,
            || Self::rebuild(engine, table, generation),
            |index| index.row_ids.len(),
        )
    }

    /// Rebuilds columns from authoritative rows and schema order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed rows or relational storage failures.
    pub fn rebuild<S: KeyValueStore>(
        engine: &RelationalEngine<S>,
        table: &str,
        generation: IndexGeneration,
    ) -> Result<Self, IndexError> {
        let schema = engine.schema(table)?;
        let rows = engine.select(table, &Condition::True)?;
        let row_ids = rows.iter().map(StoredRow::id).collect();
        let mut columns = BTreeMap::new();
        for column in schema.columns() {
            let values = rows
                .iter()
                .map(|row| {
                    row.row()
                        .get(column.name())
                        .ok_or_else(|| IndexError::MissingColumnValue(column.name().to_owned()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            columns.insert(column.name().to_owned(), build_column(values)?);
        }
        Ok(Self {
            table: table.to_owned(),
            generation,
            row_ids,
            columns,
        })
    }

    /// Returns the source generation.
    #[must_use]
    pub const fn generation(&self) -> IndexGeneration {
        self.generation
    }

    /// Returns the source table represented by this snapshot.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Returns matching row identifiers without reconstructing complete rows.
    ///
    /// # Errors
    ///
    /// Returns an error for missing columns or incompatible comparisons.
    pub fn select(&self, condition: &Condition) -> Result<Vec<RowId>, IndexError> {
        let mut selected = Vec::new();
        for (position, id) in self.row_ids.iter().copied().enumerate() {
            if evaluate_columnar(condition, &self.columns, position)? {
                selected.push(id);
            }
        }
        Ok(selected)
    }

    /// Checks generation and columns against a fresh authoritative table scan.
    ///
    /// Callers must prevent concurrent source mutations for the duration of the
    /// check so the scan represents one stable source state.
    ///
    /// # Errors
    ///
    /// Returns an error when the authoritative table cannot be scanned.
    pub fn check_invariants<S: KeyValueStore>(
        &self,
        engine: &RelationalEngine<S>,
        current_generation: IndexGeneration,
    ) -> Result<DerivedIndexInvariantReport, IndexError> {
        let expected = Self::rebuild(engine, &self.table, current_generation)?;
        Ok(DerivedIndexInvariantReport::for_index(
            &self.table,
            self.generation,
            current_generation,
            self.row_ids.len(),
            self.row_ids == expected.row_ids && self.columns == expected.columns,
        ))
    }
}

/// A compact-sparse-row snapshot for deterministic outgoing graph scans.
#[derive(Debug, Clone)]
pub struct CsrGraph {
    generation: IndexGeneration,
    nodes: Vec<NodeId>,
    offsets: Vec<usize>,
    neighbors: Vec<NodeId>,
}

impl CsrGraph {
    /// Rebuilds the graph snapshot and emits one bounded terminal observation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::rebuild`]. Observation delivery
    /// failures never change the rebuild result.
    pub fn rebuild_with_observer<S: KeyValueStore>(
        engine: &GraphEngine<S>,
        generation: IndexGeneration,
        observer: &Observer,
    ) -> Result<Self, IndexError> {
        observe_rebuild(
            observer,
            Subject::GraphCsrIndex,
            || Self::rebuild(engine, generation),
            |index| index.neighbors.len(),
        )
    }

    /// Rebuilds the snapshot from authoritative nodes and edges.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed graph data or storage failure.
    pub fn rebuild<S: KeyValueStore>(
        engine: &GraphEngine<S>,
        generation: IndexGeneration,
    ) -> Result<Self, IndexError> {
        let nodes = engine
            .all_nodes()?
            .into_iter()
            .map(|node| node.id())
            .collect::<Vec<_>>();
        let mut adjacency = nodes
            .iter()
            .copied()
            .map(|id| (id, BTreeSet::new()))
            .collect::<BTreeMap<_, _>>();
        for edge in engine.all_edges()? {
            if !adjacency.contains_key(&edge.to()) {
                return Err(IndexError::MissingGraphEndpoint(edge.to()));
            }
            adjacency
                .get_mut(&edge.from())
                .ok_or(IndexError::MissingGraphEndpoint(edge.from()))?
                .insert(edge.to());
            if !edge.is_directed() {
                adjacency
                    .get_mut(&edge.to())
                    .ok_or(IndexError::MissingGraphEndpoint(edge.to()))?
                    .insert(edge.from());
            }
        }
        let mut offsets = Vec::with_capacity(nodes.len() + 1);
        let mut neighbors = Vec::new();
        offsets.push(0);
        for node in &nodes {
            neighbors.extend(adjacency.get(node).into_iter().flatten().copied());
            offsets.push(neighbors.len());
        }
        Ok(Self {
            generation,
            nodes,
            offsets,
            neighbors,
        })
    }

    /// Returns the source generation.
    #[must_use]
    pub const fn generation(&self) -> IndexGeneration {
        self.generation
    }

    /// Returns outgoing neighbors in identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is absent from the snapshot.
    pub fn neighbors(&self, node: NodeId) -> Result<&[NodeId], IndexError> {
        let position = self
            .nodes
            .binary_search(&node)
            .map_err(|_| IndexError::MissingGraphEndpoint(node))?;
        Ok(&self.neighbors[self.offsets[position]..self.offsets[position + 1]])
    }

    /// Runs breadth-first traversal through the compact snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the start node is absent.
    pub fn breadth_first(
        &self,
        start: NodeId,
        max_depth: usize,
    ) -> Result<Vec<NodeId>, IndexError> {
        self.neighbors(start)?;
        let mut visited = BTreeSet::from([start]);
        let mut queue = VecDeque::from([(start, 0_usize)]);
        let mut order = Vec::new();
        while let Some((node, depth)) = queue.pop_front() {
            order.push(node);
            if depth == max_depth {
                continue;
            }
            for neighbor in self.neighbors(node)? {
                if visited.insert(*neighbor) {
                    queue.push_back((*neighbor, depth + 1));
                }
            }
        }
        Ok(order)
    }

    /// Checks generation and adjacency against fresh authoritative graph scans.
    ///
    /// Callers must prevent concurrent source mutations for the duration of the
    /// check so the node and edge scans represent one stable source state.
    ///
    /// # Errors
    ///
    /// Returns an error when the authoritative graph cannot be scanned.
    pub fn check_invariants<S: KeyValueStore>(
        &self,
        engine: &GraphEngine<S>,
        current_generation: IndexGeneration,
    ) -> Result<DerivedIndexInvariantReport, IndexError> {
        let expected = Self::rebuild(engine, current_generation)?;
        Ok(DerivedIndexInvariantReport::for_index(
            "graph",
            self.generation,
            current_generation,
            self.neighbors.len(),
            self.nodes == expected.nodes
                && self.offsets == expected.offsets
                && self.neighbors == expected.neighbors,
        ))
    }
}

/// Configuration for a derived hierarchical small-world index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HnswConfig {
    /// Maximum retained neighbors per node and layer.
    pub max_neighbors: usize,
    /// Maximum deterministic random level.
    pub max_level: usize,
}

impl Default for HnswConfig {
    fn default() -> Self {
        Self {
            max_neighbors: 8,
            max_level: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct HnswNode {
    embedding: Embedding,
    level: usize,
    neighbors: Vec<Vec<String>>,
    deleted: bool,
}

/// One approximate cosine-search result.
#[derive(Debug, Clone, PartialEq)]
pub struct ApproximateResult {
    /// Stable vector item key.
    pub key: String,
    /// Exact cosine score used by the approximate traversal.
    pub score: f64,
}

/// Approximate results with observable layer-zero search work.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchOutcome {
    /// Ranked approximate results.
    pub results: Vec<ApproximateResult>,
    /// Distinct layer-zero nodes admitted to the bounded search.
    pub visited: usize,
}

/// Why a deterministic qualification lookup did or did not measure recall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecallSampleDisposition {
    /// The lookup was not selected by the fixed sampling interval.
    NotScheduled,
    /// The exact baseline would exceed the fixed retained-entry bound.
    CandidateLimitExceeded,
    /// The effective result count cannot fit in a bounded recall sample.
    ResultLimitExceeded,
    /// The live index was empty, so recall would not be meaningful.
    EmptyIndex,
    /// A complete exact baseline was computed and compared.
    Sampled,
}

/// Approximate-search output plus the deterministic recall-sampling decision.
#[derive(Debug, Clone, PartialEq)]
pub struct RecallSampleOutcome {
    /// The approximate result returned regardless of sampling eligibility.
    pub search: SearchOutcome,
    /// Whether a complete exact baseline was measured.
    pub disposition: RecallSampleDisposition,
}

/// An optional, derived hierarchical navigable small-world index.
#[derive(Debug, Clone)]
pub struct HnswIndex {
    collection: String,
    generation: IndexGeneration,
    dimension: usize,
    config: HnswConfig,
    entry: Option<String>,
    highest_level: usize,
    nodes: BTreeMap<String, HnswNode>,
}

impl HnswIndex {
    /// Rebuilds the index and emits one bounded terminal observation.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::rebuild`]. Observation delivery
    /// failures never change the rebuild result.
    pub fn rebuild_with_observer<S: KeyValueStore>(
        engine: &VectorEngine<S>,
        collection: &str,
        generation: IndexGeneration,
        config: HnswConfig,
        observer: &Observer,
    ) -> Result<Self, IndexError> {
        observe_rebuild(
            observer,
            Subject::VectorHnswIndex,
            || Self::rebuild(engine, collection, generation, config),
            |index| index.nodes.len(),
        )
    }

    /// Rebuilds the complete index deterministically from a vector collection.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration, malformed items, or vector
    /// storage failures.
    pub fn rebuild<S: KeyValueStore>(
        engine: &VectorEngine<S>,
        collection: &str,
        generation: IndexGeneration,
        config: HnswConfig,
    ) -> Result<Self, IndexError> {
        if config.max_neighbors == 0 {
            return Err(IndexError::InvalidHnswConfiguration);
        }
        let info = engine.collection(collection)?;
        let mut index = Self {
            collection: collection.to_owned(),
            generation,
            dimension: info.dimension(),
            config,
            entry: None,
            highest_level: 0,
            nodes: BTreeMap::new(),
        };
        for item in engine.items(collection)? {
            index.insert(&item)?;
        }
        Ok(index)
    }

    /// Returns the source generation.
    #[must_use]
    pub const fn generation(&self) -> IndexGeneration {
        self.generation
    }

    /// Returns the source collection represented by this index.
    #[must_use]
    pub fn collection(&self) -> &str {
        &self.collection
    }

    /// Marks a key as deleted without changing graph topology.
    pub fn delete(&mut self, key: &str) -> bool {
        self.nodes.get_mut(key).is_some_and(|node| {
            let was_live = !node.deleted;
            node.deleted = true;
            was_live
        })
    }

    /// Searches with bounded candidate expansion and an optional key filter.
    ///
    /// # Errors
    ///
    /// Returns an error for incompatible dimensions or invalid cosine inputs.
    pub fn search_filtered(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
        accept: impl Fn(&str) -> bool,
    ) -> Result<Vec<ApproximateResult>, IndexError> {
        self.search_filtered_with_count(query, k, ef_search, accept)
            .map(|(results, _)| results)
    }

    fn search_filtered_with_count(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
        accept: impl Fn(&str) -> bool,
    ) -> Result<(Vec<ApproximateResult>, usize), IndexError> {
        if query.dimension() != self.dimension {
            return Err(IndexError::DimensionMismatch {
                expected: self.dimension,
                actual: query.dimension(),
            });
        }
        let Some(mut current) = self.entry.clone() else {
            return Ok((Vec::new(), 0));
        };
        let mut current_score = self.score(query, &current)?;
        for layer in (1..=self.highest_level).rev() {
            loop {
                let mut improved = false;
                for neighbor in self.layer_neighbors(&current, layer) {
                    let score = self.score(query, neighbor)?;
                    if score
                        .total_cmp(&current_score)
                        .then_with(|| current.cmp(neighbor))
                        == Ordering::Greater
                    {
                        current.clone_from(neighbor);
                        current_score = score;
                        improved = true;
                    }
                }
                if !improved {
                    break;
                }
            }
        }
        let bound = ef_search.max(k).max(1);
        let mut frontier = BinaryHeap::from([ScoredKey::new(current_score, current.clone())]);
        let mut visited = BTreeSet::from([current]);
        let mut scored = Vec::new();
        while let Some(candidate) = frontier.pop() {
            let node = self
                .nodes
                .get(&candidate.key)
                .ok_or_else(|| IndexError::MissingVectorNode(candidate.key.clone()))?;
            if !node.deleted && accept(&candidate.key) {
                scored.push(ApproximateResult {
                    key: candidate.key.clone(),
                    score: candidate.score,
                });
            }
            if visited.len() >= bound {
                continue;
            }
            for neighbor in self.layer_neighbors(&candidate.key, 0) {
                if visited.len() >= bound {
                    break;
                }
                if visited.insert(neighbor.clone()) {
                    frontier.push(ScoredKey::new(
                        self.score(query, neighbor)?,
                        neighbor.clone(),
                    ));
                }
            }
        }
        scored.sort_by(best_approximate_order);
        scored.truncate(k);
        Ok((scored, visited.len()))
    }

    /// Searches without a key filter.
    ///
    /// # Errors
    ///
    /// Returns an error for incompatible dimensions or invalid cosine inputs.
    pub fn search(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
    ) -> Result<Vec<ApproximateResult>, IndexError> {
        self.search_filtered(query, k, ef_search, |_| true)
    }

    /// Searches and returns the measured layer-zero candidate count.
    ///
    /// # Errors
    ///
    /// Returns an error for incompatible dimensions or invalid cosine inputs.
    pub fn search_with_stats(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
    ) -> Result<SearchOutcome, IndexError> {
        let (results, visited) = self.search_filtered_with_count(query, k, ef_search, |_| true)?;
        Ok(SearchOutcome { results, visited })
    }

    /// Searches and emits bounded terminal work and result measurements.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search_with_stats`]. Observation
    /// delivery failures never change the search result.
    pub fn search_with_stats_and_observer(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
        observer: &Observer,
    ) -> Result<SearchOutcome, IndexError> {
        let started = Instant::now();
        let result = self.search_with_stats(query, k, ef_search);
        let (outcome, visited, results) = match &result {
            Ok(search) => (Outcome::Success, search.visited, search.results.len()),
            Err(_) => (Outcome::Error, 0, 0),
        };
        record_index_observation(
            observer,
            EventName::ApproximateSearch,
            Labels::new(Layer::Index, Operation::Search, outcome)
                .with_subject(Subject::VectorHnswIndex),
            [
                Measurement::new(MetricName::ApproximateSearches, 1),
                Measurement::new(
                    MetricName::ApproximateSearchDuration,
                    duration_micros(started.elapsed()),
                ),
                Measurement::new(
                    MetricName::ApproximateSearchVisited,
                    u64::try_from(visited).unwrap_or(u64::MAX),
                ),
                Measurement::new(
                    MetricName::ApproximateSearchResults,
                    u64::try_from(results).unwrap_or(u64::MAX),
                ),
            ],
        );
        result
    }

    /// Searches and emits a terminal observation with sampled recall against an
    /// exact top-k baseline selected by the caller.
    ///
    /// This method is intended only for requests selected by a bounded sampling
    /// policy. `exact_keys` must be the complete, non-empty set of distinct keys
    /// from the exact result for the same query. Its length must equal `k` or,
    /// when the live index contains fewer than `k` entries, the live entry count,
    /// and may not exceed [`MAX_RECALL_SAMPLE_RESULTS`]. The comparison does not
    /// allocate an intermediate collection.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search_with_stats`], or
    /// [`IndexError::InvalidRecallSample`] when the baseline is empty,
    /// incomplete, too large, or contains duplicates. Observation delivery
    /// failures never change the search result.
    pub fn search_with_recall_sample_and_observer(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
        exact_keys: &[String],
        observer: &Observer,
    ) -> Result<SearchOutcome, IndexError> {
        let started = Instant::now();
        let expected_exact_results =
            k.min(self.nodes.values().filter(|node| !node.deleted).count());
        let result = validate_recall_sample(exact_keys, expected_exact_results)
            .and_then(|()| self.search_with_stats(query, k, ef_search));
        let (outcome, visited, results, recall_samples, recall) = match &result {
            Ok(search) => (
                Outcome::Success,
                search.visited,
                search.results.len(),
                1,
                recall_basis_points(&search.results, exact_keys),
            ),
            Err(_) => (Outcome::Error, 0, 0, 0, 0),
        };
        record_index_observation(
            observer,
            EventName::ApproximateSearch,
            Labels::new(Layer::Index, Operation::Search, outcome)
                .with_subject(Subject::VectorHnswIndex),
            [
                Measurement::new(MetricName::ApproximateSearches, 1),
                Measurement::new(
                    MetricName::ApproximateSearchDuration,
                    duration_micros(started.elapsed()),
                ),
                Measurement::new(
                    MetricName::ApproximateSearchVisited,
                    u64::try_from(visited).unwrap_or(u64::MAX),
                ),
                Measurement::new(
                    MetricName::ApproximateSearchResults,
                    u64::try_from(results).unwrap_or(u64::MAX),
                ),
                Measurement::new(MetricName::ApproximateSearchRecallSamples, recall_samples),
                Measurement::new(MetricName::ApproximateSearchRecall, recall),
            ],
        );
        result
    }

    /// Searches with a fixed, bounded recall-sampling policy for qualification.
    ///
    /// `query_sequence` must be a stable zero-based sequence assigned by the
    /// qualification workload. Every [`RECALL_SAMPLE_INTERVAL`]th eligible
    /// lookup computes a complete exact top-k baseline from the live index and
    /// delegates observation to [`Self::search_with_recall_sample_and_observer`].
    /// Other lookups still emit the ordinary approximate-search observation.
    /// Sampling is skipped when the retained index entry count exceeds
    /// [`MAX_RECALL_BASELINE_CANDIDATES`], when the effective result count
    /// exceeds [`MAX_RECALL_SAMPLE_RESULTS`], or when the index is empty. The
    /// returned approximate result is produced by the same search in every
    /// case.
    ///
    /// This API is for controlled qualification workloads. The shipped query
    /// router does not currently execute approximate vector searches, so using
    /// it there would not represent live-service traffic.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::search_with_stats_and_observer`] or
    /// [`Self::search_with_recall_sample_and_observer`]. Observation delivery
    /// failures never change the result.
    pub fn search_with_qualification_recall_sampling_and_observer(
        &self,
        query: &Embedding,
        k: usize,
        ef_search: usize,
        query_sequence: u64,
        observer: &Observer,
    ) -> Result<RecallSampleOutcome, IndexError> {
        let disposition = if query_sequence % RECALL_SAMPLE_INTERVAL != 0 {
            RecallSampleDisposition::NotScheduled
        } else if self.nodes.len() > MAX_RECALL_BASELINE_CANDIDATES {
            RecallSampleDisposition::CandidateLimitExceeded
        } else {
            let live_candidates = self
                .nodes
                .values()
                .filter(|candidate| !candidate.deleted)
                .count();
            if live_candidates == 0 {
                return self
                    .search_with_stats_and_observer(query, k, ef_search, observer)
                    .map(|search| RecallSampleOutcome {
                        search,
                        disposition: RecallSampleDisposition::EmptyIndex,
                    });
            }
            if k == 0 || k.min(live_candidates) > MAX_RECALL_SAMPLE_RESULTS {
                return self
                    .search_with_stats_and_observer(query, k, ef_search, observer)
                    .map(|search| RecallSampleOutcome {
                        search,
                        disposition: RecallSampleDisposition::ResultLimitExceeded,
                    });
            }
            let exact_keys = self.exact_top_k_keys(query, k)?;
            let search = self.search_with_recall_sample_and_observer(
                query,
                k,
                ef_search,
                &exact_keys,
                observer,
            )?;
            return Ok(RecallSampleOutcome {
                search,
                disposition: RecallSampleDisposition::Sampled,
            });
        };
        self.search_with_stats_and_observer(query, k, ef_search, observer)
            .map(|search| RecallSampleOutcome {
                search,
                disposition,
            })
    }

    /// Estimates heap bytes owned by graph keys, embeddings, and adjacency.
    #[must_use]
    pub fn estimated_heap_bytes(&self) -> usize {
        self.nodes.iter().fold(0, |total, (key, node)| {
            let embedding = match &node.embedding {
                Embedding::Dense(vector) => vector.len().saturating_mul(size_of::<f32>()),
                Embedding::Sparse(vector) => vector
                    .len()
                    .saturating_mul(size_of::<u32>() + size_of::<f32>()),
            };
            let adjacency = node
                .neighbors
                .iter()
                .flatten()
                .map(String::len)
                .sum::<usize>();
            total
                .saturating_add(key.len())
                .saturating_add(embedding)
                .saturating_add(adjacency)
        })
    }

    /// Checks generation and topology against a deterministic source rebuild.
    ///
    /// Callers must prevent concurrent source mutations for the duration of the
    /// check so the item scan represents one stable source state.
    ///
    /// # Errors
    ///
    /// Returns an error when the authoritative collection cannot be scanned.
    pub fn check_invariants<S: KeyValueStore>(
        &self,
        engine: &VectorEngine<S>,
        current_generation: IndexGeneration,
    ) -> Result<DerivedIndexInvariantReport, IndexError> {
        let expected = Self::rebuild(engine, &self.collection, current_generation, self.config)?;
        let contents_match = self.dimension == expected.dimension
            && self.entry == expected.entry
            && self.highest_level == expected.highest_level
            && self.nodes == expected.nodes;
        Ok(DerivedIndexInvariantReport::for_index(
            &self.collection,
            self.generation,
            current_generation,
            self.nodes.len(),
            contents_match,
        ))
    }

    fn insert(&mut self, item: &VectorItem) -> Result<(), IndexError> {
        let key = item.key().to_owned();
        let level = deterministic_level(&key, self.config.max_level);
        let mut node = HnswNode {
            embedding: item.embedding().clone(),
            level,
            neighbors: vec![Vec::new(); level + 1],
            deleted: false,
        };
        for layer in 0..=level.min(self.highest_level) {
            let mut candidates = self
                .nodes
                .iter()
                .filter(|(_, existing)| existing.level >= layer && !existing.deleted)
                .map(|(candidate, existing)| {
                    similarity(&node.embedding, &existing.embedding)
                        .map(|score| (candidate.clone(), score))
                })
                .collect::<Result<Vec<_>, _>>()?;
            candidates.sort_by(|left, right| {
                right
                    .1
                    .total_cmp(&left.1)
                    .then_with(|| left.0.cmp(&right.0))
            });
            node.neighbors[layer] = candidates
                .into_iter()
                .take(self.config.max_neighbors)
                .map(|(candidate, _)| candidate)
                .collect();
        }
        let reciprocal = node.neighbors.clone();
        self.nodes.insert(key.clone(), node);
        for (layer, neighbors) in reciprocal.into_iter().enumerate() {
            for neighbor in neighbors {
                self.add_and_prune(&neighbor, &key, layer)?;
            }
        }
        if self.entry.is_none() || level > self.highest_level {
            self.entry = Some(key);
            self.highest_level = level;
        }
        Ok(())
    }

    fn exact_top_k_keys(&self, query: &Embedding, k: usize) -> Result<Vec<String>, IndexError> {
        if query.dimension() != self.dimension {
            return Err(IndexError::DimensionMismatch {
                expected: self.dimension,
                actual: query.dimension(),
            });
        }
        let mut exact = Vec::with_capacity(self.nodes.len());
        for (key, node) in self.nodes.iter().filter(|(_, node)| !node.deleted) {
            exact.push(ApproximateResult {
                key: key.clone(),
                score: similarity(query, &node.embedding)?,
            });
        }
        exact.sort_by(best_approximate_order);
        exact.truncate(k);
        Ok(exact.into_iter().map(|candidate| candidate.key).collect())
    }

    fn add_and_prune(
        &mut self,
        owner: &str,
        candidate: &str,
        layer: usize,
    ) -> Result<(), IndexError> {
        let owner_embedding = self
            .nodes
            .get(owner)
            .ok_or_else(|| IndexError::MissingVectorNode(owner.to_owned()))?
            .embedding
            .clone();
        let mut neighbors = self
            .nodes
            .get(owner)
            .and_then(|node| node.neighbors.get(layer))
            .cloned()
            .unwrap_or_default();
        if !neighbors.iter().any(|value| value == candidate) {
            neighbors.push(candidate.to_owned());
        }
        let mut scored = neighbors
            .into_iter()
            .map(|key| {
                let embedding = &self
                    .nodes
                    .get(&key)
                    .ok_or_else(|| IndexError::MissingVectorNode(key.clone()))?
                    .embedding;
                Ok((key, similarity(&owner_embedding, embedding)?))
            })
            .collect::<Result<Vec<_>, IndexError>>()?;
        scored.sort_by(|left, right| {
            right
                .1
                .total_cmp(&left.1)
                .then_with(|| left.0.cmp(&right.0))
        });
        let pruned = scored
            .into_iter()
            .take(self.config.max_neighbors)
            .map(|(key, _)| key)
            .collect();
        if let Some(owner) = self.nodes.get_mut(owner) {
            if let Some(layer_neighbors) = owner.neighbors.get_mut(layer) {
                *layer_neighbors = pruned;
            }
        }
        Ok(())
    }

    fn score(&self, query: &Embedding, key: &str) -> Result<f64, IndexError> {
        let node = self
            .nodes
            .get(key)
            .ok_or_else(|| IndexError::MissingVectorNode(key.to_owned()))?;
        similarity(query, &node.embedding)
    }

    fn layer_neighbors(&self, key: &str, layer: usize) -> &[String] {
        self.nodes
            .get(key)
            .and_then(|node| node.neighbors.get(layer))
            .map_or(&[], Vec::as_slice)
    }
}

#[derive(Debug, Clone)]
struct ScoredKey {
    score: f64,
    key: String,
}

impl ScoredKey {
    const fn new(score: f64, key: String) -> Self {
        Self { score, key }
    }
}

impl PartialEq for ScoredKey {
    fn eq(&self, other: &Self) -> bool {
        self.score.total_cmp(&other.score) == Ordering::Equal && self.key == other.key
    }
}

impl Eq for ScoredKey {}

impl PartialOrd for ScoredKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScoredKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| other.key.cmp(&self.key))
    }
}

/// Computes set recall for approximate results against exact top-k keys.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn recall_at_k(approximate: &[ApproximateResult], exact_keys: &[String]) -> f64 {
    if exact_keys.is_empty() {
        return 1.0;
    }
    let hits = exact_keys
        .iter()
        .filter(|exact| {
            approximate
                .iter()
                .any(|candidate| candidate.key == exact.as_str())
        })
        .count();
    hits as f64 / exact_keys.len() as f64
}

fn recall_basis_points(approximate: &[ApproximateResult], exact_keys: &[String]) -> u64 {
    if exact_keys.is_empty() {
        return 0;
    }
    let hits = exact_keys
        .iter()
        .filter(|exact| {
            approximate
                .iter()
                .any(|candidate| candidate.key == exact.as_str())
        })
        .count();
    let hits = u128::try_from(hits).unwrap_or(u128::MAX);
    let denominator = u128::try_from(exact_keys.len()).unwrap_or(u128::MAX);
    let basis_points = hits.saturating_mul(u128::from(PERFECT_RECALL_BASIS_POINTS)) / denominator;
    u64::try_from(basis_points).unwrap_or(PERFECT_RECALL_BASIS_POINTS)
}

fn validate_recall_sample(
    exact_keys: &[String],
    expected_results: usize,
) -> Result<(), IndexError> {
    if exact_keys.is_empty()
        || exact_keys.len() > MAX_RECALL_SAMPLE_RESULTS
        || exact_keys.len() != expected_results
    {
        return Err(IndexError::InvalidRecallSample);
    }
    for (position, key) in exact_keys.iter().enumerate() {
        if exact_keys[..position].contains(key) {
            return Err(IndexError::InvalidRecallSample);
        }
    }
    Ok(())
}

fn deterministic_level(key: &str, maximum: usize) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    usize::try_from(hash.trailing_zeros())
        .unwrap_or(maximum)
        .min(maximum)
}

fn similarity(left: &Embedding, right: &Embedding) -> Result<f64, IndexError> {
    let left = match left {
        Embedding::Dense(vector) => VectorRef::from(vector),
        Embedding::Sparse(vector) => VectorRef::from(vector),
    };
    let right = match right {
        Embedding::Dense(vector) => VectorRef::from(vector),
        Embedding::Sparse(vector) => VectorRef::from(vector),
    };
    Ok(cosine_similarity(left, right)?)
}

fn best_approximate_order(left: &ApproximateResult, right: &ApproximateResult) -> Ordering {
    right
        .score
        .total_cmp(&left.score)
        .then_with(|| left.key.cmp(&right.key))
}

fn compare_scalar(left: &ScalarValue, right: &ScalarValue) -> Result<Ordering, IndexError> {
    match (left, right) {
        (ScalarValue::Int(left), ScalarValue::Int(right)) => Ok(left.cmp(right)),
        (ScalarValue::Float(left), ScalarValue::Float(right)) => {
            Ok(left.get().total_cmp(&right.get()))
        }
        (ScalarValue::String(left), ScalarValue::String(right)) => Ok(left.cmp(right)),
        (ScalarValue::Bool(left), ScalarValue::Bool(right)) => Ok(left.cmp(right)),
        (ScalarValue::Bytes(left), ScalarValue::Bytes(right)) => Ok(left.cmp(right)),
        _ => Err(IndexError::IncomparableValues),
    }
}

const fn matches_column_type(value: &ScalarValue, column_type: ColumnType) -> bool {
    matches!(
        (value, column_type),
        (ScalarValue::Int(_), ColumnType::Integer)
            | (ScalarValue::Float(_), ColumnType::Float)
            | (ScalarValue::String(_), ColumnType::String)
            | (ScalarValue::Bool(_), ColumnType::Bool)
            | (ScalarValue::Bytes(_), ColumnType::Bytes)
    )
}

fn build_column(values: Vec<&ScalarValue>) -> Result<ColumnVector, IndexError> {
    let first = values
        .iter()
        .find(|value| !matches!(value, ScalarValue::Null));
    match first {
        Some(ScalarValue::Int(_)) => values
            .into_iter()
            .map(|value| match value {
                ScalarValue::Int(value) => Ok(Some(*value)),
                ScalarValue::Null => Ok(None),
                _ => Err(IndexError::IncomparableValues),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ColumnVector::Integer),
        Some(ScalarValue::Float(_)) => values
            .into_iter()
            .map(|value| match value {
                ScalarValue::Float(value) => Ok(Some(*value)),
                ScalarValue::Null => Ok(None),
                _ => Err(IndexError::IncomparableValues),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ColumnVector::Float),
        Some(ScalarValue::String(_)) | None => values
            .into_iter()
            .map(|value| match value {
                ScalarValue::String(value) => Ok(Some(value.clone())),
                ScalarValue::Null => Ok(None),
                _ => Err(IndexError::IncomparableValues),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ColumnVector::String),
        Some(ScalarValue::Bool(_)) => values
            .into_iter()
            .map(|value| match value {
                ScalarValue::Bool(value) => Ok(Some(*value)),
                ScalarValue::Null => Ok(None),
                _ => Err(IndexError::IncomparableValues),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ColumnVector::Bool),
        Some(ScalarValue::Bytes(_)) => values
            .into_iter()
            .map(|value| match value {
                ScalarValue::Bytes(value) => Ok(Some(value.clone())),
                ScalarValue::Null => Ok(None),
                _ => Err(IndexError::IncomparableValues),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ColumnVector::Bytes),
        Some(ScalarValue::Null) => Err(IndexError::IncomparableValues),
    }
}

fn column_value(
    columns: &BTreeMap<String, ColumnVector>,
    name: &str,
    position: usize,
) -> Result<ScalarValue, IndexError> {
    let column = columns
        .get(name)
        .ok_or_else(|| IndexError::UnknownColumn(name.to_owned()))?;
    Ok(match column {
        ColumnVector::Integer(values) => {
            values[position].map_or(ScalarValue::Null, ScalarValue::Int)
        }
        ColumnVector::Float(values) => {
            values[position].map_or(ScalarValue::Null, ScalarValue::Float)
        }
        ColumnVector::String(values) => values[position]
            .clone()
            .map_or(ScalarValue::Null, ScalarValue::String),
        ColumnVector::Bool(values) => values[position].map_or(ScalarValue::Null, ScalarValue::Bool),
        ColumnVector::Bytes(values) => values[position]
            .clone()
            .map_or(ScalarValue::Null, ScalarValue::Bytes),
    })
}

fn evaluate_columnar(
    condition: &Condition,
    columns: &BTreeMap<String, ColumnVector>,
    position: usize,
) -> Result<bool, IndexError> {
    match condition {
        Condition::True => Ok(true),
        Condition::Equal { column, value } => {
            Ok(column_value(columns, column, position)? == *value)
        }
        Condition::LessThan { column, value } => {
            Ok(compare_scalar(&column_value(columns, column, position)?, value)? == Ordering::Less)
        }
        Condition::LessThanOrEqual { column, value } => Ok(compare_scalar(
            &column_value(columns, column, position)?,
            value,
        )? != Ordering::Greater),
        Condition::GreaterThan { column, value } => Ok(compare_scalar(
            &column_value(columns, column, position)?,
            value,
        )? == Ordering::Greater),
        Condition::GreaterThanOrEqual { column, value } => {
            Ok(compare_scalar(&column_value(columns, column, position)?, value)? != Ordering::Less)
        }
        Condition::And(conditions) => {
            for condition in conditions {
                if !evaluate_columnar(condition, columns, position)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Condition::Or(conditions) => {
            for condition in conditions {
                if evaluate_columnar(condition, columns, position)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Condition::Not(condition) => {
            evaluate_columnar(condition, columns, position).map(|value| !value)
        }
    }
}

fn observe_rebuild<T>(
    observer: &Observer,
    subject: Subject,
    rebuild: impl FnOnce() -> Result<T, IndexError>,
    entry_count: impl FnOnce(&T) -> usize,
) -> Result<T, IndexError> {
    let mut span = observer.start_span(
        SpanSpec::new(
            SpanName::DerivedIndexRebuild,
            Layer::Index,
            Operation::Rebuild,
        )
        .with_subject(subject),
        current_correlation(),
    );
    let started = Instant::now();
    let result = rebuild();
    let outcome = if result.is_ok() {
        Outcome::Success
    } else {
        Outcome::Error
    };
    let entries = result.as_ref().map_or(0, entry_count);
    record_index_observation(
        observer,
        EventName::DerivedIndexRebuild,
        Labels::new(Layer::Index, Operation::Rebuild, outcome).with_subject(subject),
        [
            Measurement::new(MetricName::DerivedIndexRebuilds, 1),
            Measurement::new(
                MetricName::DerivedIndexRebuildDuration,
                duration_micros(started.elapsed()),
            ),
            Measurement::new(
                MetricName::DerivedIndexEntries,
                u64::try_from(entries).unwrap_or(u64::MAX),
            ),
        ],
    );
    if result.is_ok() {
        span.finish(SpanOutcome::Success);
    }
    result
}

fn record_index_observation<const N: usize>(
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

/// Errors raised by derived index construction and search.
#[derive(Debug, Error)]
pub enum IndexError {
    /// A sampled exact baseline was empty, incomplete, too large, or contained duplicate keys.
    #[error("invalid approximate-search recall sample")]
    InvalidRecallSample,
    /// A relational column does not exist.
    #[error("unknown column `{0}`")]
    UnknownColumn(String),
    /// A stored row is missing an expected column.
    #[error("row is missing column `{0}`")]
    MissingColumnValue(String),
    /// Scalar types cannot be compared.
    #[error("index values are not comparable")]
    IncomparableValues,
    /// A graph endpoint is absent.
    #[error("graph endpoint {} is absent", .0.get())]
    MissingGraphEndpoint(NodeId),
    /// HNSW configuration requires at least one neighbor.
    #[error("small-world index requires at least one neighbor")]
    InvalidHnswConfiguration,
    /// A vector node expected by adjacency is absent.
    #[error("vector node `{0}` is absent")]
    MissingVectorNode(String),
    /// A query embedding has the wrong dimension.
    #[error("query dimension {actual} does not match index dimension {expected}")]
    DimensionMismatch {
        /// Index dimension.
        expected: usize,
        /// Query dimension.
        actual: usize,
    },
    /// Relational source access failed.
    #[error(transparent)]
    Relational(#[from] RelationalError),
    /// Graph source access failed.
    #[error(transparent)]
    Graph(#[from] GraphError),
    /// Vector source access failed.
    #[error(transparent)]
    VectorEngine(#[from] VectorEngineError),
    /// Vector mathematics failed.
    #[error(transparent)]
    Vector(#[from] moirai_core_types::VectorError),
}

#[cfg(test)]
mod invariant_tests {
    use super::*;
    use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc};

    use moirai_core_types::DenseVector;
    use moirai_graph_engine::Properties;
    use moirai_observability::{InMemorySink, MetricName, SpanBoundary};
    use moirai_relational_engine::{Column, Row, Schema};
    use moirai_tensor_store::MemoryStore;
    use moirai_vector_engine::DistanceMetric;

    fn relational_source() -> RelationalEngine<MemoryStore> {
        let engine = RelationalEngine::new(MemoryStore::new());
        engine
            .create_table(
                "items",
                Schema::new(vec![
                    Column::new("value", ColumnType::Integer, false).expect("column"),
                ])
                .expect("schema"),
            )
            .expect("table");
        let mut row = Row::new();
        row.insert("value", ScalarValue::Int(7)).expect("value");
        engine.insert("items", row).expect("row");
        engine
    }

    #[test]
    fn valid_reports_are_deterministic_for_empty_and_populated_indexes() {
        let generation = IndexGeneration::new(4);
        let graph = GraphEngine::new(MemoryStore::new());
        let csr = CsrGraph::rebuild(&graph, generation).expect("empty graph index");
        let empty = csr
            .check_invariants(&graph, generation)
            .expect("empty graph audit");
        assert!(empty.is_valid());
        assert_eq!(empty.checked_entries(), 0);
        assert_eq!(
            csr.check_invariants(&graph, generation)
                .expect("repeat empty graph audit"),
            empty
        );

        let relational = relational_source();
        let range = RelationalRangeIndex::rebuild(&relational, "items", "value", generation)
            .expect("range index");
        let range_report = range
            .check_invariants(&relational, generation)
            .expect("range audit");
        assert!(range_report.is_valid());
        assert_eq!(range_report.checked_entries(), 1);

        let columnar =
            ColumnarSnapshot::rebuild(&relational, "items", generation).expect("columnar index");
        assert!(
            columnar
                .check_invariants(&relational, generation)
                .expect("columnar audit")
                .is_valid()
        );

        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        vectors
            .upsert(
                "items",
                "item:1",
                Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("vector");
        let hnsw = HnswIndex::rebuild(&vectors, "items", generation, HnswConfig::default())
            .expect("small-world index");
        let first = hnsw
            .check_invariants(&vectors, generation)
            .expect("small-world audit");
        assert!(first.is_valid());
        assert_eq!(
            hnsw.check_invariants(&vectors, generation)
                .expect("repeat small-world audit"),
            first
        );
    }

    #[test]
    fn injected_stale_and_mismatched_states_have_stable_diagnostics() {
        let source_generation = IndexGeneration::new(9);
        let relational = relational_source();
        let mut range =
            RelationalRangeIndex::rebuild(&relational, "items", "value", IndexGeneration::new(8))
                .expect("range index");
        range.entries.clear();
        let report = range
            .check_invariants(&relational, source_generation)
            .expect("range audit");
        assert_eq!(
            report
                .violations()
                .iter()
                .map(DerivedIndexInvariantViolation::code)
                .collect::<Vec<_>>(),
            vec![
                DerivedIndexInvariantCode::GenerationMismatch,
                DerivedIndexInvariantCode::ContentsMismatch,
            ]
        );
        assert_eq!(report.violations()[0].identifier(), "items.value");
        assert!(report.violations()[0].message().contains("generation 8"));

        let mut columnar = ColumnarSnapshot::rebuild(&relational, "items", source_generation)
            .expect("columnar index");
        columnar.row_ids.clear();
        let report = columnar
            .check_invariants(&relational, source_generation)
            .expect("columnar audit");
        assert_eq!(report.violations().len(), 1);
        assert_eq!(
            report.violations()[0].code(),
            DerivedIndexInvariantCode::ContentsMismatch
        );

        let graph = GraphEngine::new(MemoryStore::new());
        graph
            .create_node("node", Properties::new())
            .expect("graph node");
        let mut csr = CsrGraph::rebuild(&graph, source_generation).expect("graph index");
        csr.nodes.clear();
        assert_eq!(
            csr.check_invariants(&graph, source_generation)
                .expect("graph audit")
                .violations()[0]
                .code(),
            DerivedIndexInvariantCode::ContentsMismatch
        );

        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        vectors
            .upsert(
                "items",
                "item:1",
                Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("vector");
        let mut hnsw =
            HnswIndex::rebuild(&vectors, "items", source_generation, HnswConfig::default())
                .expect("small-world index");
        hnsw.nodes.clear();
        assert_eq!(
            hnsw.check_invariants(&vectors, source_generation)
                .expect("small-world audit")
                .violations()[0]
                .identifier(),
            "items"
        );
    }

    #[test]
    fn rebuild_and_search_emit_bounded_terminal_observations() {
        let sink = Arc::new(InMemorySink::new(
            NonZeroUsize::new(8).expect("non-zero capacity"),
        ));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        vectors
            .upsert(
                "items",
                "item:1",
                Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("vector");
        let index = HnswIndex::rebuild_with_observer(
            &vectors,
            "items",
            IndexGeneration::new(1),
            HnswConfig::default(),
            &observer,
        )
        .expect("index");
        index
            .search_with_stats_and_observer(
                &Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("query")),
                1,
                1,
                &observer,
            )
            .expect("search");
        index
            .search_with_recall_sample_and_observer(
                &Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("sample query")),
                1,
                1,
                &["item:1".to_owned()],
                &observer,
            )
            .expect("sampled search");

        let observations = sink.observations().expect("observation snapshot");
        let rebuild = observations
            .iter()
            .find(|observation| observation.event() == EventName::DerivedIndexRebuild)
            .expect("rebuild observation");
        let searches = observations
            .iter()
            .filter(|observation| observation.event() == EventName::ApproximateSearch)
            .collect::<Vec<_>>();
        assert_eq!(searches.len(), 2);
        assert!(observations.iter().all(|observation| {
            observation.labels().subject() == Subject::VectorHnswIndex
                && (observation.event() == EventName::SpanLifecycle
                    || observation.labels().outcome() == Outcome::Success)
        }));
        let spans = observations
            .iter()
            .filter_map(|observation| observation.span().map(|span| (observation, span)))
            .collect::<Vec<_>>();
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].1.name(), SpanName::DerivedIndexRebuild);
        assert_eq!(spans[0].1.boundary(), SpanBoundary::Started);
        assert_eq!(spans[1].1.boundary(), SpanBoundary::Finished);
        assert_eq!(spans[1].0.labels().outcome(), Outcome::Success);
        assert_eq!(
            spans[0].1.context().span_id(),
            spans[1].1.context().span_id()
        );
        assert_eq!(rebuild.labels().subject(), Subject::VectorHnswIndex);
        assert_eq!(
            searches[0]
                .measurements()
                .iter()
                .find(|measurement| measurement.name() == MetricName::ApproximateSearchResults)
                .expect("result count")
                .value(),
            1
        );
        assert_eq!(
            searches[1]
                .measurements()
                .iter()
                .find(|measurement| {
                    measurement.name() == MetricName::ApproximateSearchRecallSamples
                })
                .expect("recall sample count")
                .value(),
            1
        );
        assert_eq!(
            searches[1]
                .measurements()
                .iter()
                .find(|measurement| measurement.name() == MetricName::ApproximateSearchRecall)
                .expect("sampled recall")
                .value(),
            PERFECT_RECALL_BASIS_POINTS
        );
    }

    #[test]
    fn recall_sampling_is_bounded_and_does_not_change_search_on_delivery_failure() {
        let sink = Arc::new(InMemorySink::new(
            NonZeroUsize::new(1).expect("non-zero capacity"),
        ));
        let observer = Observer::new(sink).expect("observer namespace");
        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        vectors
            .upsert(
                "items",
                "item:1",
                Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("vector");
        let index = HnswIndex::rebuild_with_observer(
            &vectors,
            "items",
            IndexGeneration::new(1),
            HnswConfig::default(),
            &observer,
        )
        .expect("index");
        let result = index
            .search_with_recall_sample_and_observer(
                &Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("query")),
                1,
                1,
                &["item:1".to_owned()],
                &observer,
            )
            .expect("search survives full sink");
        assert_eq!(result.results[0].key, "item:1");
        assert!(observer.dropped() >= 1);

        let duplicate = ["item:1".to_owned(), "item:1".to_owned()];
        assert!(matches!(
            index.search_with_recall_sample_and_observer(
                &Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("duplicate query")),
                2,
                2,
                &duplicate,
                &Observer::default(),
            ),
            Err(IndexError::InvalidRecallSample)
        ));
        let oversized = vec![String::new(); MAX_RECALL_SAMPLE_RESULTS + 1];
        assert!(matches!(
            validate_recall_sample(&oversized, oversized.len()),
            Err(IndexError::InvalidRecallSample)
        ));
        assert!(matches!(
            index.search_with_recall_sample_and_observer(
                &Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("empty query")),
                1,
                1,
                &[],
                &Observer::default(),
            ),
            Err(IndexError::InvalidRecallSample)
        ));
        assert!(matches!(
            validate_recall_sample(&["item:1".to_owned()], 2),
            Err(IndexError::InvalidRecallSample)
        ));
    }

    #[test]
    fn qualification_sampling_is_deterministic_complete_and_bounded() {
        let sink = Arc::new(InMemorySink::new(
            NonZeroUsize::new(8).expect("non-zero capacity"),
        ));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        for (key, values) in [
            ("item:a", vec![1.0, 0.0]),
            ("item:b", vec![0.8, 0.2]),
            ("item:c", vec![0.0, 1.0]),
        ] {
            vectors
                .upsert(
                    "items",
                    key,
                    Embedding::Dense(DenseVector::new(values).expect("embedding")),
                    BTreeMap::new(),
                )
                .expect("vector");
        }
        let index = HnswIndex::rebuild(
            &vectors,
            "items",
            IndexGeneration::new(1),
            HnswConfig::default(),
        )
        .expect("small-world index");
        let query = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("query"));
        let ordinary = index
            .search_with_stats(&query, 2, 3)
            .expect("ordinary search");

        let sampled = index
            .search_with_qualification_recall_sampling_and_observer(&query, 2, 3, 0, &observer)
            .expect("sampled search");
        assert_eq!(sampled.search, ordinary);
        assert_eq!(sampled.disposition, RecallSampleDisposition::Sampled);

        let skipped = index
            .search_with_qualification_recall_sampling_and_observer(
                &query,
                2,
                3,
                RECALL_SAMPLE_INTERVAL - 1,
                &observer,
            )
            .expect("unsampled search");
        assert_eq!(skipped.search, ordinary);
        assert_eq!(skipped.disposition, RecallSampleDisposition::NotScheduled);

        let observations = sink.observations().expect("observation snapshot");
        assert_eq!(observations.len(), 2);
        assert!(observations[0].measurements().iter().any(|measurement| {
            measurement.name() == MetricName::ApproximateSearchRecallSamples
                && measurement.value() == 1
        }));
        assert!(observations[1].measurements().iter().all(|measurement| {
            measurement.name() != MetricName::ApproximateSearchRecallSamples
                && measurement.name() != MetricName::ApproximateSearchRecall
        }));
    }

    #[test]
    fn qualification_sampling_skips_exact_work_above_candidate_bound() {
        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        vectors
            .upsert(
                "items",
                "item:seed",
                Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("embedding")),
                BTreeMap::new(),
            )
            .expect("vector");
        let mut index = HnswIndex::rebuild(
            &vectors,
            "items",
            IndexGeneration::new(1),
            HnswConfig::default(),
        )
        .expect("small-world index");
        let node = index.nodes["item:seed"].clone();
        for ordinal in 0..MAX_RECALL_BASELINE_CANDIDATES {
            index
                .nodes
                .insert(format!("item:extra:{ordinal}"), node.clone());
        }
        let query = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("query"));

        let outcome = index
            .search_with_qualification_recall_sampling_and_observer(
                &query,
                1,
                1,
                0,
                &Observer::default(),
            )
            .expect("bounded search");
        assert_eq!(
            outcome.disposition,
            RecallSampleDisposition::CandidateLimitExceeded
        );
        assert_eq!(outcome.search.results[0].key, "item:seed");
    }

    #[test]
    fn qualification_sampling_builds_exact_baseline_from_every_live_candidate() {
        let sink = Arc::new(InMemorySink::new(
            NonZeroUsize::new(2).expect("non-zero capacity"),
        ));
        let observer = Observer::new(sink.clone()).expect("observer namespace");
        let vectors = VectorEngine::new(MemoryStore::new());
        vectors
            .create_collection("items", 2, DistanceMetric::Cosine)
            .expect("collection");
        for (key, values) in [
            ("item:best", vec![1.0, 0.0]),
            ("item:entry", vec![0.0, 1.0]),
        ] {
            vectors
                .upsert(
                    "items",
                    key,
                    Embedding::Dense(DenseVector::new(values).expect("embedding")),
                    BTreeMap::new(),
                )
                .expect("vector");
        }
        let mut index = HnswIndex::rebuild(
            &vectors,
            "items",
            IndexGeneration::new(1),
            HnswConfig::default(),
        )
        .expect("small-world index");
        index.entry = Some("item:entry".to_owned());
        index.highest_level = 0;
        for node in index.nodes.values_mut() {
            node.neighbors = vec![Vec::new()];
        }
        let query = Embedding::Dense(DenseVector::new(vec![1.0, 0.0]).expect("query"));

        let outcome = index
            .search_with_qualification_recall_sampling_and_observer(&query, 1, 1, 0, &observer)
            .expect("sampled search");
        assert_eq!(outcome.search.results[0].key, "item:entry");
        assert_eq!(outcome.disposition, RecallSampleDisposition::Sampled);
        let observation = sink
            .observations()
            .expect("observation snapshot")
            .into_iter()
            .next()
            .expect("sample observation");
        assert_eq!(
            observation
                .measurements()
                .iter()
                .find(|measurement| measurement.name() == MetricName::ApproximateSearchRecall)
                .expect("recall measurement")
                .value(),
            0
        );
    }

    #[test]
    fn recall_basis_points_are_deterministic_without_intermediate_sets() {
        let approximate = vec![
            ApproximateResult {
                key: "a".to_owned(),
                score: 1.0,
            },
            ApproximateResult {
                key: "b".to_owned(),
                score: 0.5,
            },
        ];
        let exact = vec!["a".to_owned(), "c".to_owned()];
        assert_eq!(recall_basis_points(&approximate, &exact), 5_000);
        assert!((recall_at_k(&approximate, &exact) - 0.5).abs() < f64::EPSILON);
        assert_eq!(recall_basis_points(&approximate, &[]), 0);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use moirai_core_types::{DenseVector, ScalarValue};
    use moirai_graph_engine::{Direction, GraphEngine, NodeId, Properties};
    use moirai_relational_engine::{
        Column, ColumnType, Condition, RelationalEngine, Row, RowId, Schema,
    };
    use moirai_tensor_store::MemoryStore;
    use moirai_vector_engine::{DistanceMetric, Embedding, VectorEngine};

    use super::{
        ColumnarSnapshot, CsrGraph, HnswConfig, HnswIndex, IndexError, IndexGeneration, RangeQuery,
        RelationalRangeIndex, recall_at_k,
    };

    fn engine(values: &[i64]) -> RelationalEngine<MemoryStore> {
        let engine = RelationalEngine::new(MemoryStore::new());
        engine
            .create_table(
                "numbers",
                Schema::new(vec![
                    Column::new("value", ColumnType::Integer, false).expect("column"),
                ])
                .expect("schema"),
            )
            .expect("table");
        for value in values {
            let mut row = Row::new();
            row.insert("value", ScalarValue::Int(*value))
                .expect("field");
            engine.insert("numbers", row).expect("row");
        }
        engine
    }

    fn scan(engine: &RelationalEngine<MemoryStore>, condition: &Condition) -> Vec<RowId> {
        engine
            .select("numbers", condition)
            .expect("scan")
            .into_iter()
            .map(|row| row.id())
            .collect()
    }

    #[test]
    fn stage_range_bounds_match_an_authoritative_scan() {
        let engine = engine(&[5, -3, 9, 5, 0, 12, -7]);
        let index =
            RelationalRangeIndex::rebuild(&engine, "numbers", "value", IndexGeneration::new(4))
                .expect("index");
        assert_eq!(index.generation().get(), 4);
        assert_eq!((index.table(), index.column()), ("numbers", "value"));
        let query = RangeQuery {
            lower: Some((ScalarValue::Int(0), true)),
            upper: Some((ScalarValue::Int(9), false)),
        };
        let mut expected = scan(
            &engine,
            &Condition::And(vec![
                Condition::GreaterThanOrEqual {
                    column: "value".into(),
                    value: ScalarValue::Int(0),
                },
                Condition::LessThan {
                    column: "value".into(),
                    value: ScalarValue::Int(9),
                },
            ]),
        );
        let found = index.search(&query).expect("search");
        assert_eq!(found.len(), 3);
        let mut sorted = found.clone();
        sorted.sort();
        expected.sort();
        assert_eq!(sorted, expected);
        assert_eq!(index.search(&RangeQuery::all()).expect("all").len(), 7);
        let empty = RangeQuery {
            lower: Some((ScalarValue::Int(9), false)),
            upper: Some((ScalarValue::Int(9), false)),
        };
        assert!(index.search(&empty).expect("empty range").is_empty());
    }

    #[test]
    fn stage_mistyped_bounds_and_unknown_columns_are_typed_errors() {
        let engine = engine(&[1]);
        let index =
            RelationalRangeIndex::rebuild(&engine, "numbers", "value", IndexGeneration::new(1))
                .expect("index");
        let wrong = RangeQuery {
            lower: Some((ScalarValue::String("1".into()), true)),
            upper: None,
        };
        assert!(matches!(
            index.search(&wrong),
            Err(IndexError::IncomparableValues)
        ));
        assert!(matches!(
            RelationalRangeIndex::rebuild(&engine, "numbers", "missing", IndexGeneration::new(1)),
            Err(IndexError::UnknownColumn(column)) if column == "missing"
        ));
    }

    #[test]
    fn stage_columnar_selection_matches_row_scans_for_every_operator() {
        let engine = engine(&[4, -2, 7, 0, 4, 11]);
        let snapshot = ColumnarSnapshot::rebuild(&engine, "numbers", IndexGeneration::new(2))
            .expect("snapshot");
        assert_eq!(
            (snapshot.table(), snapshot.generation().get()),
            ("numbers", 2)
        );
        let value = |v| ScalarValue::Int(v);
        let column = || "value".to_owned();
        let conditions = vec![
            Condition::True,
            Condition::Equal {
                column: column(),
                value: value(4),
            },
            Condition::LessThan {
                column: column(),
                value: value(4),
            },
            Condition::LessThanOrEqual {
                column: column(),
                value: value(4),
            },
            Condition::GreaterThan {
                column: column(),
                value: value(0),
            },
            Condition::GreaterThanOrEqual {
                column: column(),
                value: value(0),
            },
            Condition::Or(vec![
                Condition::Equal {
                    column: column(),
                    value: value(-2),
                },
                Condition::Equal {
                    column: column(),
                    value: value(11),
                },
            ]),
            Condition::Not(Box::new(Condition::Equal {
                column: column(),
                value: value(4),
            })),
        ];
        for condition in conditions {
            assert_eq!(
                snapshot.select(&condition).expect("columnar select"),
                scan(&engine, &condition),
                "{condition:?}"
            );
        }
        assert!(matches!(
            snapshot.select(&Condition::Equal {
                column: "missing".into(),
                value: value(1)
            }),
            Err(IndexError::UnknownColumn(_))
        ));
    }

    #[test]
    fn stage_csr_matches_graph_adjacency_and_traversal() {
        let graph = GraphEngine::new(MemoryStore::new());
        let nodes = (0..6)
            .map(|index| {
                graph
                    .create_node(format!("n{index}"), Properties::new())
                    .expect("node")
                    .id()
            })
            .collect::<Vec<_>>();
        for (from, to, directed) in [(0, 1, true), (0, 2, true), (2, 3, false), (3, 4, true)] {
            graph
                .create_edge(nodes[from], nodes[to], "link", directed, Properties::new())
                .expect("edge");
        }
        let csr = CsrGraph::rebuild(&graph, IndexGeneration::new(9)).expect("csr");
        assert_eq!(csr.generation().get(), 9);
        for node in &nodes {
            let expected = graph
                .neighbors(*node, Direction::Outgoing)
                .expect("neighbors")
                .into_iter()
                .map(|neighbor| neighbor.id())
                .collect::<Vec<_>>();
            assert_eq!(csr.neighbors(*node).expect("csr neighbors"), expected);
        }
        assert_eq!(
            csr.neighbors(nodes[3]).expect("undirected"),
            [nodes[2], nodes[4]]
        );
        assert_eq!(
            csr.breadth_first(nodes[0], 1).expect("depth one"),
            [nodes[0], nodes[1], nodes[2]]
        );
        assert!(matches!(
            csr.neighbors(NodeId::new(999)),
            Err(IndexError::MissingGraphEndpoint(_))
        ));
    }

    fn dense(values: &[f32]) -> Embedding {
        Embedding::Dense(DenseVector::new(values.to_vec()).expect("embedding"))
    }

    #[test]
    fn stage_small_world_search_is_deterministic_and_honors_tombstones() {
        let engine = VectorEngine::new(MemoryStore::new());
        engine
            .create_collection("points", 3, DistanceMetric::Cosine)
            .expect("collection");
        for index in 0_u8..40 {
            let angle = f32::from(index) / 10.0;
            engine
                .upsert(
                    "points",
                    format!("p{index:02}"),
                    dense(&[angle.cos() + 1.5, angle.sin() + 1.5, 1.0]),
                    BTreeMap::new(),
                )
                .expect("item");
        }
        let config = HnswConfig::default();
        let mut index =
            HnswIndex::rebuild(&engine, "points", IndexGeneration::new(5), config).expect("index");
        let again = HnswIndex::rebuild(&engine, "points", IndexGeneration::new(5), config)
            .expect("same index");
        assert_eq!(index.collection(), "points");
        let query = dense(&[2.5, 1.5, 1.0]);
        let exact = engine
            .search("points", &query, 5, None)
            .expect("exact")
            .into_iter()
            .map(|result| result.key().to_owned())
            .collect::<Vec<_>>();
        let found = index.search(&query, 5, 40).expect("search");
        assert_eq!(found, again.search(&query, 5, 40).expect("repeat"));
        assert!((recall_at_k(&found, &exact) - 1.0).abs() < f64::EPSILON);
        assert!(found.windows(2).all(|pair| pair[0].score >= pair[1].score));

        let best = found[0].key.clone();
        assert!(index.delete(&best));
        assert!(!index.delete(&best));
        assert!(
            index
                .search(&query, 5, 40)
                .expect("search")
                .iter()
                .all(|r| r.key != best)
        );
        assert!(matches!(
            index.search(&dense(&[1.0, 1.0]), 1, 4),
            Err(IndexError::DimensionMismatch {
                expected: 3,
                actual: 2
            })
        ));
        assert!(matches!(
            HnswIndex::rebuild(
                &engine,
                "points",
                IndexGeneration::new(5),
                HnswConfig {
                    max_neighbors: 0,
                    max_level: 1
                },
            ),
            Err(IndexError::InvalidHnswConfiguration)
        ));
    }
}
