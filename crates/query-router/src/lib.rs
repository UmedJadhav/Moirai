//! Bounded dispatch from parsed statements to storage-backed engines.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use moirai_core_types::{DenseVector, FiniteF64, ScalarValue, TensorDataError, VectorError};
use moirai_observability::{
    EventName, Labels, Layer, Measurement, MetricName, Observation, Observer, Operation, Outcome,
    SpanGuard, SpanName, SpanOutcome, SpanSpec, Subject, current_correlation, duration_micros,
};
use moirai_query_language::{
    Assignment, AstColumnType, BinaryOp, ColumnDef, Diagnostic, Expr, ExprKind, Literal,
    LiteralKind, Statement, StatementKind, UnaryOp, parse,
};
use moirai_relational_engine::{
    Column, ColumnType, Condition, RelationalEngine, RelationalError, Row, Schema, StoredRow,
};
use moirai_spatial_index::{BoundingBox, SpatialError, SpatialIndex};
use moirai_tensor_store::KeyValueStore;
use moirai_unified_engine::{
    CombinedOrder, CombinedQuery, Entity, EntityKey, PropertyFilter, UnifiedEngine, UnifiedError,
    UnifiedResult,
};
use moirai_vector_engine::Embedding;
use thiserror::Error;

/// A routed query result with stable categories for callers.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryResult {
    /// Relational rows.
    Rows(Vec<StoredRow>),
    /// Entity nodes.
    Nodes(Vec<Entity>),
    /// Entity-key paths.
    Paths(Vec<Vec<EntityKey>>),
    /// Vector-ranked items.
    SimilarItems(Vec<UnifiedResult>),
    /// An affected-record count.
    Count(usize),
    /// Combined structured, graph, and vector results.
    Unified(Vec<UnifiedResult>),
    /// A successful write without a payload.
    EmptyWrite,
    /// A logical plan produced by `EXPLAIN`.
    Plan(ExplainPlan),
}

/// Resource limits enforced by the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionLimits {
    /// Maximum number of materialized result records.
    pub max_results: usize,
    /// Maximum wall-clock execution time.
    pub max_elapsed: Duration,
}

/// Monotonic time source used to enforce execution deadlines.
pub trait MonotonicClock: std::fmt::Debug + Send + Sync {
    /// Returns a nondecreasing duration in an arbitrary monotonic epoch.
    fn now(&self) -> Duration;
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
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

impl Default for ExecutionLimits {
    fn default() -> Self {
        Self {
            max_results: 1_000,
            max_elapsed: Duration::from_secs(30),
        }
    }
}

/// A stage in a small logical candidate-set plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStage {
    /// Operation performed by the stage.
    pub kind: PlanStageKind,
    /// Estimated rows remaining after the stage.
    pub estimated_cardinality: usize,
}

/// Operations represented by the logical planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanStageKind {
    /// Scan one entity label.
    ScanLabel(String),
    /// Apply a structured predicate.
    Filter,
    /// Rank candidates against a reference embedding.
    VectorRank {
        /// Reference entity key.
        reference: String,
        /// Internal candidate bound.
        top: usize,
    },
    /// Retain candidates adjacent to one entity.
    GraphConnectedTo(String),
    /// Apply the final result bound.
    Limit(usize),
}

/// A deterministic explanation of stage order and cardinality estimates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainPlan {
    /// Ordered candidate transformations.
    pub stages: Vec<PlanStage>,
    /// Whether selective graph filtering is placed before vector ranking.
    pub optimized: bool,
}

impl std::fmt::Display for ExplainPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, stage) in self.stages.iter().enumerate() {
            if index > 0 {
                formatter.write_str("\n  -> ")?;
            }
            write!(
                formatter,
                "{:?} [estimated={}]",
                stage.kind, stage.estimated_cardinality
            )?;
        }
        Ok(())
    }
}

/// Coordinates syntax lowering and engine dispatch over one shared store.
#[derive(Debug, Clone)]
pub struct QueryRouter<S> {
    relational: RelationalEngine<S>,
    unified: UnifiedEngine<S>,
    limits: ExecutionLimits,
    observer: Observer,
    clock: Arc<dyn MonotonicClock>,
}

#[derive(Debug, Clone)]
struct Deadline {
    clock: Arc<dyn MonotonicClock>,
    started: Duration,
    limit: Duration,
}

#[derive(Debug, Clone, Copy)]
struct CombinedExecutionContext<'a> {
    order: CombinedOrder,
    deadline: &'a Deadline,
}

impl Deadline {
    fn new(clock: Arc<dyn MonotonicClock>, limit: Duration) -> Self {
        let started = clock.now();
        Self {
            clock,
            started,
            limit,
        }
    }

    fn elapsed(&self) -> Duration {
        self.clock.now().saturating_sub(self.started)
    }

    fn expired(&self) -> bool {
        self.elapsed() >= self.limit
    }

    fn error(&self) -> RouterError {
        RouterError::TimeLimitExceeded {
            elapsed: self.elapsed(),
            limit: self.limit,
        }
    }
}

impl<S: KeyValueStore> QueryRouter<S> {
    /// Creates a router with default execution limits.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self::with_limits(store, ExecutionLimits::default())
    }

    /// Creates a router with explicit execution limits.
    #[must_use]
    pub fn with_limits(store: S, limits: ExecutionLimits) -> Self {
        Self::with_limits_and_observer(store, limits, Observer::default())
    }

    /// Creates a router with explicit limits and a best-effort observer.
    #[must_use]
    pub fn with_limits_and_observer(store: S, limits: ExecutionLimits, observer: Observer) -> Self {
        Self::with_limits_observer_and_clock(
            store,
            limits,
            observer,
            Arc::new(SystemMonotonicClock::new()),
        )
    }

    /// Creates a router with explicit limits, observer, and monotonic clock.
    #[must_use]
    pub fn with_limits_observer_and_clock(
        store: S,
        limits: ExecutionLimits,
        observer: Observer,
        clock: Arc<dyn MonotonicClock>,
    ) -> Self {
        Self {
            relational: RelationalEngine::new(store.clone()),
            unified: UnifiedEngine::new(store),
            limits,
            observer,
            clock,
        }
    }

    /// Parses and executes one statement.
    ///
    /// # Errors
    ///
    /// Returns a structured syntax, lowering, engine, or limit error.
    pub fn execute_text(&self, source: &str) -> Result<QueryResult, RouterError> {
        let mut span = self.start_execution_span();
        let statement = match parse(source) {
            Ok(statement) => statement,
            Err(error) => {
                span.finish(SpanOutcome::Rejected);
                self.record_execution(Outcome::Rejected, Duration::ZERO);
                return Err(error.into());
            }
        };
        self.execute_with_span(&statement, &mut span)
    }

    /// Executes one parsed statement.
    ///
    /// # Errors
    ///
    /// Returns a structured lowering, engine, or limit error.
    pub fn execute(&self, statement: &Statement) -> Result<QueryResult, RouterError> {
        let mut span = self.start_execution_span();
        self.execute_with_span(statement, &mut span)
    }

    fn execute_with_span(
        &self,
        statement: &Statement,
        span: &mut SpanGuard,
    ) -> Result<QueryResult, RouterError> {
        let deadline = Deadline::new(Arc::clone(&self.clock), self.limits.max_elapsed);
        let result = match self.dispatch(statement, &deadline) {
            Ok(result) => result,
            Err(error) => {
                self.record_execution(Outcome::Error, deadline.elapsed());
                return Err(error);
            }
        };
        let elapsed = deadline.elapsed();
        if deadline.expired() {
            self.record_execution(Outcome::Error, elapsed);
            return Err(RouterError::TimeLimitExceeded {
                elapsed,
                limit: self.limits.max_elapsed,
            });
        }
        self.record_execution(Outcome::Success, elapsed);
        span.finish(SpanOutcome::Success);
        Ok(result)
    }

    /// Executes a combined query using either logical stage order.
    ///
    /// # Errors
    ///
    /// Returns an error when the statement is not a combined query or when
    /// lowering, limits, or an engine operation fails.
    pub fn execute_planned(
        &self,
        statement: &Statement,
        optimized: bool,
    ) -> Result<QueryResult, RouterError> {
        let mut span = self.start_execution_span();
        let deadline = Deadline::new(Arc::clone(&self.clock), self.limits.max_elapsed);
        let StatementKind::FindNode {
            label,
            filter,
            similar_to,
            connected_to,
            limit,
        } = &statement.kind
        else {
            span.finish(SpanOutcome::Rejected);
            self.record_execution(Outcome::Rejected, deadline.elapsed());
            return Err(RouterError::NotPlannable);
        };
        let order = if optimized {
            CombinedOrder::GraphThenVector
        } else {
            CombinedOrder::VectorThenGraph
        };
        let result = match self.find_node(
            label,
            filter,
            similar_to,
            connected_to,
            *limit,
            CombinedExecutionContext {
                order,
                deadline: &deadline,
            },
        ) {
            Ok(result) => result,
            Err(error) => {
                self.record_execution(Outcome::Error, deadline.elapsed());
                return Err(error);
            }
        };
        let elapsed = deadline.elapsed();
        if deadline.expired() {
            self.record_execution(Outcome::Error, elapsed);
            return Err(RouterError::TimeLimitExceeded {
                elapsed,
                limit: self.limits.max_elapsed,
            });
        }
        self.record_execution(Outcome::Success, elapsed);
        span.finish(SpanOutcome::Success);
        Ok(result)
    }

    /// Creates a logical plan without executing its data operations.
    ///
    /// # Errors
    ///
    /// Returns an error when the statement is not a combined query, a key is
    /// invalid, or entity state cannot be inspected.
    pub fn explain(
        &self,
        statement: &Statement,
        optimized: bool,
    ) -> Result<ExplainPlan, RouterError> {
        self.explain_with_deadline(statement, optimized, None)
    }

    fn explain_with_deadline(
        &self,
        statement: &Statement,
        optimized: bool,
        deadline: Option<&Deadline>,
    ) -> Result<ExplainPlan, RouterError> {
        let StatementKind::FindNode {
            label,
            filter,
            similar_to,
            connected_to,
            limit,
        } = &statement.kind
        else {
            return Err(RouterError::NotPlannable);
        };
        self.ensure_result_limit(*limit)?;
        let similar_key = EntityKey::new(similar_to.clone())?;
        let connected_key = EntityKey::new(connected_to.clone())?;
        let property_filter = lower_property_filter(filter)?;
        let mut is_expired = || deadline.is_some_and(Deadline::expired);
        let entities = self
            .unified
            .entities_with_cancellation(&mut is_expired)
            .map_err(|error| map_optional_unified_error(error, deadline))?;
        let mut label_count = 0_usize;
        let mut filtered_count = 0_usize;
        for entity in &entities {
            if is_expired() {
                return Err(deadline.map_or_else(
                    || RouterError::Unified(UnifiedError::ExecutionInterrupted),
                    Deadline::error,
                ));
            }
            if entity.label() == label {
                label_count = label_count.saturating_add(1);
                if property_filter_matches(&property_filter, entity.properties()) {
                    filtered_count = filtered_count.saturating_add(1);
                }
            }
        }
        let connected = self
            .unified
            .neighbors_with_cancellation(&connected_key, &mut is_expired)
            .map_err(|error| map_optional_unified_error(error, deadline))?;
        let mut connected_count = 0_usize;
        for entity in &connected {
            if is_expired() {
                return Err(deadline.map_or_else(
                    || RouterError::Unified(UnifiedError::ExecutionInterrupted),
                    Deadline::error,
                ));
            }
            if entity.label() == label
                && property_filter_matches(&property_filter, entity.properties())
            {
                connected_count = connected_count.saturating_add(1);
            }
        }
        let expanded = limit
            .saturating_mul(4)
            .max(*limit)
            .min(self.limits.max_results);
        let vector_count = filtered_count.min(expanded);
        let mut stages = vec![
            PlanStage {
                kind: PlanStageKind::ScanLabel(label.clone()),
                estimated_cardinality: label_count,
            },
            PlanStage {
                kind: PlanStageKind::Filter,
                estimated_cardinality: filtered_count,
            },
        ];
        let vector = PlanStage {
            kind: PlanStageKind::VectorRank {
                reference: similar_key.as_str().to_owned(),
                top: expanded,
            },
            estimated_cardinality: vector_count,
        };
        let graph = PlanStage {
            kind: PlanStageKind::GraphConnectedTo(connected_key.as_str().to_owned()),
            estimated_cardinality: connected_count.min(vector_count),
        };
        if optimized && connected_count < vector_count {
            stages.push(graph);
            stages.push(PlanStage {
                estimated_cardinality: connected_count.min(expanded),
                ..vector
            });
        } else {
            stages.push(vector);
            stages.push(graph);
        }
        stages.push(PlanStage {
            kind: PlanStageKind::Limit(*limit),
            estimated_cardinality: connected_count.min(*limit),
        });
        Ok(ExplainPlan { stages, optimized })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "dispatch keeps every statement-to-engine mapping together for auditability"
    )]
    fn dispatch(
        &self,
        statement: &Statement,
        deadline: &Deadline,
    ) -> Result<QueryResult, RouterError> {
        if deadline.expired() {
            return Err(deadline.error());
        }
        match &statement.kind {
            StatementKind::CreateTable { name, columns } => {
                self.create_table(name, columns, deadline)
            }
            StatementKind::Insert {
                table,
                columns,
                values,
            } => self.insert(table, columns, values, deadline),
            StatementKind::Select { table, filter } => {
                let condition = filter
                    .as_ref()
                    .map(lower_condition)
                    .transpose()?
                    .unwrap_or(Condition::True);
                Ok(QueryResult::Rows(
                    self.relational
                        .select_limited_with_cancellation(
                            table,
                            &condition,
                            self.limits.max_results,
                            || deadline.expired(),
                        )
                        .map_err(|error| map_relational_error(error, deadline))?,
                ))
            }
            StatementKind::NodeCreate {
                key,
                label,
                properties,
            } => self.create_node(key, label, properties, deadline),
            StatementKind::EdgeCreate {
                from,
                to,
                label,
                directed,
            } => {
                self.unified
                    .connect_with_cancellation(
                        &EntityKey::new(from.clone())?,
                        &EntityKey::new(to.clone())?,
                        label.clone(),
                        *directed,
                        || deadline.expired(),
                    )
                    .map_err(|error| map_unified_error(error, deadline))?;
                Ok(QueryResult::Count(1))
            }
            StatementKind::Neighbors { key } => Ok(QueryResult::Nodes(
                self.unified
                    .neighbors_with_cancellation(&EntityKey::new(key.clone())?, || {
                        deadline.expired()
                    })
                    .map_err(|error| map_unified_error(error, deadline))?,
            )),
            StatementKind::EmbedStore { key, values } => {
                self.unified
                    .set_embedding_with_cancellation(
                        &EntityKey::new(key.clone())?,
                        Embedding::Dense(DenseVector::new(values.clone())?),
                        || deadline.expired(),
                    )
                    .map_err(|error| map_unified_error(error, deadline))?;
                Ok(QueryResult::EmptyWrite)
            }
            StatementKind::Similar { key, top } => {
                self.ensure_result_limit(*top)?;
                Ok(QueryResult::SimilarItems(
                    self.unified
                        .find_similar_with_cancellation(&EntityKey::new(key.clone())?, *top, || {
                            deadline.expired()
                        })
                        .map_err(|error| map_unified_error(error, deadline))?,
                ))
            }
            StatementKind::SpatialIntersects {
                fields,
                bounds,
                limit,
            } => self.spatial_intersects(fields, *bounds, *limit, deadline),
            StatementKind::FindNode {
                label,
                filter,
                similar_to,
                connected_to,
                limit,
            } => self.find_node(
                label,
                filter,
                similar_to,
                connected_to,
                *limit,
                CombinedExecutionContext {
                    order: CombinedOrder::VectorThenGraph,
                    deadline,
                },
            ),
            StatementKind::Explain(nested) => self
                .explain_with_deadline(nested, true, Some(deadline))
                .map(QueryResult::Plan),
        }
    }

    fn record_execution(&self, outcome: Outcome, elapsed: Duration) {
        let observation = Observation::with_measurements(
            EventName::RouterExecution,
            Labels::new(Layer::Router, Operation::Route, outcome),
            current_correlation(),
            [
                Measurement::new(MetricName::RouterExecutions, 1),
                Measurement::new(
                    MetricName::RouterExecutionDuration,
                    duration_micros(elapsed),
                ),
            ],
        )
        .expect("router observations have a fixed bounded schema");
        let _delivery = self.observer.record(observation);
    }

    fn start_execution_span(&self) -> SpanGuard {
        self.observer.start_span(
            SpanSpec::new(SpanName::RouterExecution, Layer::Router, Operation::Route),
            current_correlation(),
        )
    }

    fn create_table(
        &self,
        name: &str,
        columns: &[ColumnDef],
        deadline: &Deadline,
    ) -> Result<QueryResult, RouterError> {
        let columns = columns
            .iter()
            .map(|column| {
                Column::new(
                    column.name.clone(),
                    lower_column_type(column.kind),
                    column.nullable,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.relational
            .create_table_with_cancellation(name, Schema::new(columns)?, || deadline.expired())
            .map_err(|error| map_relational_error(error, deadline))?;
        Ok(QueryResult::EmptyWrite)
    }

    fn insert(
        &self,
        table: &str,
        columns: &[String],
        values: &[Literal],
        deadline: &Deadline,
    ) -> Result<QueryResult, RouterError> {
        if columns.len() != values.len() {
            return Err(RouterError::ArityMismatch {
                columns: columns.len(),
                values: values.len(),
            });
        }
        let schema = self.relational.schema(table)?;
        let types = schema
            .columns()
            .iter()
            .map(|column| (column.name(), column.column_type()))
            .collect::<BTreeMap<_, _>>();
        let mut row = Row::new();
        for (name, value) in columns.iter().zip(values) {
            let kind = types
                .get(name.as_str())
                .ok_or_else(|| RouterError::UnknownColumn(name.clone()))?;
            row.insert(name.clone(), lower_typed_literal(value, *kind)?)?;
        }
        self.relational
            .insert_batch_with_cancellation(table, vec![row], || deadline.expired())
            .map_err(|error| map_relational_error(error, deadline))?;
        Ok(QueryResult::Count(1))
    }

    fn create_node(
        &self,
        key: &str,
        label: &str,
        properties: &[Assignment],
        deadline: &Deadline,
    ) -> Result<QueryResult, RouterError> {
        let properties = properties
            .iter()
            .map(|assignment| {
                lower_literal(&assignment.value).map(|value| (assignment.name.clone(), value))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let entity = self
            .unified
            .create_with_cancellation(
                EntityKey::new(key.to_owned())?,
                label.to_owned(),
                properties,
                None,
                None,
                || deadline.expired(),
            )
            .map_err(|error| map_unified_error(error, deadline))?;
        Ok(QueryResult::Nodes(vec![entity]))
    }

    fn find_node(
        &self,
        label: &str,
        filter: &Expr,
        similar_to: &str,
        connected_to: &str,
        limit: usize,
        context: CombinedExecutionContext<'_>,
    ) -> Result<QueryResult, RouterError> {
        self.ensure_result_limit(limit)?;
        let similar_to = EntityKey::new(similar_to.to_owned())?;
        let connected_to = EntityKey::new(connected_to.to_owned())?;
        let filter = lower_property_filter(filter)?;
        Ok(QueryResult::Unified(
            self.unified
                .execute_combined_with_cancellation(
                    &CombinedQuery {
                        label,
                        filter: &filter,
                        similar_to: &similar_to,
                        connected_to: &connected_to,
                        limit,
                    },
                    context.order,
                    || context.deadline.expired(),
                )
                .map_err(|error| map_unified_error(error, context.deadline))?
                .into_results(),
        ))
    }

    fn spatial_intersects(
        &self,
        fields: &[String; 6],
        bounds: [f64; 4],
        limit: usize,
        deadline: &Deadline,
    ) -> Result<QueryResult, RouterError> {
        self.ensure_result_limit(limit)?;
        let query = BoundingBox::new(bounds[0], bounds[1], bounds[2], bounds[3])
            .map_err(|error| RouterError::InvalidSpatialQuery(error.to_string()))?;
        let mut index = SpatialIndex::with_geometry_fields(
            fields[0].clone(),
            fields[1].clone(),
            fields[2].clone(),
            fields[3].clone(),
            fields[4].clone(),
            fields[5].clone(),
        )
        .map_err(|error| RouterError::InvalidSpatialQuery(error.to_string()))?;
        let entities = self
            .unified
            .entities_with_cancellation(|| deadline.expired())
            .map_err(|error| map_unified_error(error, deadline))?;
        let mut rebuild_span = self.observer.start_span(
            SpanSpec::new(
                SpanName::DerivedIndexRebuild,
                Layer::Index,
                Operation::Rebuild,
            )
            .with_subject(Subject::SpatialIndex),
            current_correlation(),
        );
        index
            .rebuild_from_entities_with_cancellation(&entities, 0, || deadline.expired())
            .map_err(|error| map_spatial_error(error, deadline))?;
        rebuild_span.finish(SpanOutcome::Success);
        drop(rebuild_span);
        let mut entities_by_key = BTreeMap::new();
        for entity in entities {
            if deadline.expired() {
                return Err(deadline.error());
            }
            entities_by_key.insert(entity.key().clone(), entity);
        }
        index
            .intersecting_limited_with_cancellation(query, limit, || deadline.expired())
            .map_err(|error| map_spatial_error(error, deadline))?
            .into_iter()
            .map(|(key, _)| {
                if deadline.expired() {
                    return Err(deadline.error());
                }
                entities_by_key
                    .remove(&key)
                    .ok_or_else(|| RouterError::SpatialSourceChanged(key.as_str().to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(QueryResult::Nodes)
    }

    fn ensure_result_limit(&self, requested: usize) -> Result<(), RouterError> {
        if requested > self.limits.max_results {
            Err(RouterError::ResultLimitExceeded {
                requested,
                limit: self.limits.max_results,
            })
        } else {
            Ok(())
        }
    }
}

const fn lower_column_type(kind: AstColumnType) -> ColumnType {
    match kind {
        AstColumnType::Integer => ColumnType::Integer,
        AstColumnType::Float => ColumnType::Float,
        AstColumnType::String => ColumnType::String,
        AstColumnType::Bool => ColumnType::Bool,
        AstColumnType::Bytes => ColumnType::Bytes,
    }
}

fn lower_literal(value: &Literal) -> Result<ScalarValue, RouterError> {
    Ok(match &value.kind {
        LiteralKind::Null => ScalarValue::Null,
        LiteralKind::Bool(value) => ScalarValue::Bool(*value),
        LiteralKind::Integer(value) => ScalarValue::Int(*value),
        LiteralKind::Float(value) => ScalarValue::Float(FiniteF64::new(*value)?),
        LiteralKind::String(value) => ScalarValue::String(value.clone()),
    })
}

fn lower_typed_literal(value: &Literal, kind: ColumnType) -> Result<ScalarValue, RouterError> {
    if matches!(kind, ColumnType::Bytes) {
        return match &value.kind {
            LiteralKind::Null => Ok(ScalarValue::Null),
            LiteralKind::String(value) => Ok(ScalarValue::Bytes(value.as_bytes().to_vec())),
            _ => Err(RouterError::InvalidExpression(
                "byte columns require string literals".into(),
            )),
        };
    }
    lower_literal(value)
}

fn lower_condition(expression: &Expr) -> Result<Condition, RouterError> {
    match &expression.kind {
        ExprKind::Literal(Literal {
            kind: LiteralKind::Bool(true),
            ..
        }) => Ok(Condition::True),
        ExprKind::Literal(Literal {
            kind: LiteralKind::Bool(false),
            ..
        }) => Ok(Condition::Not(Box::new(Condition::True))),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr,
        } => Ok(Condition::Not(Box::new(lower_condition(expr)?))),
        ExprKind::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => Ok(Condition::And(vec![
            lower_condition(left)?,
            lower_condition(right)?,
        ])),
        ExprKind::Binary {
            left,
            op: BinaryOp::Or,
            right,
        } => Ok(Condition::Or(vec![
            lower_condition(left)?,
            lower_condition(right)?,
        ])),
        ExprKind::Binary { left, op, right } => lower_comparison(left, *op, right),
        _ => Err(RouterError::InvalidExpression(
            "expected a Boolean condition".into(),
        )),
    }
}

fn lower_comparison(left: &Expr, op: BinaryOp, right: &Expr) -> Result<Condition, RouterError> {
    let (column, value, op) = match (&left.kind, &right.kind) {
        (ExprKind::Identifier(column), _) => (column.clone(), expression_literal(right)?, op),
        (_, ExprKind::Identifier(column)) => (
            column.clone(),
            expression_literal(left)?,
            reverse_comparison(op)?,
        ),
        _ => {
            return Err(RouterError::InvalidExpression(
                "comparison requires one identifier and one literal".into(),
            ));
        }
    };
    Ok(match op {
        BinaryOp::Equal => Condition::Equal { column, value },
        BinaryOp::Less => Condition::LessThan { column, value },
        BinaryOp::LessEqual => Condition::LessThanOrEqual { column, value },
        BinaryOp::Greater => Condition::GreaterThan { column, value },
        BinaryOp::GreaterEqual => Condition::GreaterThanOrEqual { column, value },
        BinaryOp::And | BinaryOp::Or => {
            return Err(RouterError::InvalidExpression(
                "Boolean operator used as comparison".into(),
            ));
        }
    })
}

fn reverse_comparison(operator: BinaryOp) -> Result<BinaryOp, RouterError> {
    Ok(match operator {
        BinaryOp::Equal => BinaryOp::Equal,
        BinaryOp::Less => BinaryOp::Greater,
        BinaryOp::LessEqual => BinaryOp::GreaterEqual,
        BinaryOp::Greater => BinaryOp::Less,
        BinaryOp::GreaterEqual => BinaryOp::LessEqual,
        BinaryOp::And | BinaryOp::Or => {
            return Err(RouterError::InvalidExpression(
                "Boolean operator used as comparison".into(),
            ));
        }
    })
}

fn expression_literal(expression: &Expr) -> Result<ScalarValue, RouterError> {
    match &expression.kind {
        ExprKind::Literal(value) => lower_literal(value),
        ExprKind::Unary {
            op: UnaryOp::Negate,
            expr,
        } => match expression_literal(expr)? {
            ScalarValue::Int(value) => value
                .checked_neg()
                .map(ScalarValue::Int)
                .ok_or_else(|| RouterError::InvalidExpression("integer negation overflow".into())),
            ScalarValue::Float(value) => Ok(ScalarValue::Float(FiniteF64::new(-value.get())?)),
            _ => Err(RouterError::InvalidExpression(
                "negation requires a numeric literal".into(),
            )),
        },
        _ => Err(RouterError::InvalidExpression("expected literal".into())),
    }
}

fn lower_property_filter(expression: &Expr) -> Result<PropertyFilter, RouterError> {
    match &expression.kind {
        ExprKind::Literal(Literal {
            kind: LiteralKind::Bool(true),
            ..
        }) => Ok(PropertyFilter::True),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr,
        } => Ok(PropertyFilter::Not(Box::new(lower_property_filter(expr)?))),
        ExprKind::Binary {
            left,
            op: BinaryOp::And,
            right,
        } => Ok(PropertyFilter::And(vec![
            lower_property_filter(left)?,
            lower_property_filter(right)?,
        ])),
        ExprKind::Binary {
            left,
            op: BinaryOp::Or,
            right,
        } => Ok(PropertyFilter::Or(vec![
            lower_property_filter(left)?,
            lower_property_filter(right)?,
        ])),
        ExprKind::Binary {
            left,
            op: BinaryOp::Equal,
            right,
        } => {
            let condition = lower_comparison(left, BinaryOp::Equal, right)?;
            if let Condition::Equal { column, value } = condition {
                Ok(PropertyFilter::Equal {
                    field: column,
                    value,
                })
            } else {
                Err(RouterError::InvalidExpression("expected equality".into()))
            }
        }
        _ => Err(RouterError::InvalidExpression(
            "entity filters support equality, AND, OR, and NOT".into(),
        )),
    }
}

fn property_filter_matches(
    filter: &PropertyFilter,
    properties: &BTreeMap<String, ScalarValue>,
) -> bool {
    match filter {
        PropertyFilter::True => true,
        PropertyFilter::Equal { field, value } => properties.get(field) == Some(value),
        PropertyFilter::And(filters) => filters
            .iter()
            .all(|filter| property_filter_matches(filter, properties)),
        PropertyFilter::Or(filters) => filters
            .iter()
            .any(|filter| property_filter_matches(filter, properties)),
        PropertyFilter::Not(filter) => !property_filter_matches(filter, properties),
    }
}

fn map_relational_error(error: RelationalError, deadline: &Deadline) -> RouterError {
    if matches!(error, RelationalError::ExecutionInterrupted) {
        deadline.error()
    } else {
        RouterError::Relational(error)
    }
}

fn map_unified_error(error: UnifiedError, deadline: &Deadline) -> RouterError {
    if matches!(error, UnifiedError::ExecutionInterrupted) {
        deadline.error()
    } else {
        RouterError::Unified(error)
    }
}

fn map_spatial_error(error: SpatialError, deadline: &Deadline) -> RouterError {
    if matches!(
        error,
        SpatialError::ExecutionInterrupted
            | SpatialError::Unified(UnifiedError::ExecutionInterrupted)
    ) {
        deadline.error()
    } else {
        RouterError::Spatial(error)
    }
}

fn map_optional_unified_error(error: UnifiedError, deadline: Option<&Deadline>) -> RouterError {
    if matches!(error, UnifiedError::ExecutionInterrupted) {
        deadline.map_or(RouterError::Unified(error), Deadline::error)
    } else {
        RouterError::Unified(error)
    }
}

/// Errors raised while lowering, planning, or routing a query.
#[derive(Debug, Error)]
pub enum RouterError {
    /// Parsing failed with source context.
    #[error(transparent)]
    Parse(#[from] Diagnostic),
    /// Relational execution failed.
    #[error(transparent)]
    Relational(#[from] RelationalError),
    /// Unified execution failed.
    #[error(transparent)]
    Unified(#[from] UnifiedError),
    /// Spatial geometry validation or execution failed.
    #[error(transparent)]
    Spatial(#[from] SpatialError),
    /// An authoritative entity disappeared between index rebuild and materialization.
    #[error("spatial source entity `{0}` changed during query execution")]
    SpatialSourceChanged(String),
    /// Tensor value construction failed.
    #[error(transparent)]
    Tensor(#[from] TensorDataError),
    /// Vector construction failed.
    #[error(transparent)]
    Vector(#[from] VectorError),
    /// Insert columns and values have different lengths.
    #[error("insert has {columns} columns but {values} values")]
    ArityMismatch {
        /// Number of columns.
        columns: usize,
        /// Number of values.
        values: usize,
    },
    /// A named column does not occur in the target schema.
    #[error("unknown column `{0}`")]
    UnknownColumn(String),
    /// An expression cannot be lowered into the target engine.
    #[error("invalid query expression: {0}")]
    InvalidExpression(String),
    /// Spatial query fields or bounds are invalid.
    #[error("invalid spatial query: {0}")]
    InvalidSpatialQuery(String),
    /// The requested result count exceeds the configured bound.
    #[error("requested {requested} results exceeds limit {limit}")]
    ResultLimitExceeded {
        /// Requested count.
        requested: usize,
        /// Configured count.
        limit: usize,
    },
    /// Execution exceeded the configured wall-clock bound.
    #[error("execution took {elapsed:?}, exceeding {limit:?}")]
    TimeLimitExceeded {
        /// Observed elapsed time.
        elapsed: Duration,
        /// Configured bound.
        limit: Duration,
    },
    /// The statement has no logical plan representation.
    #[error("statement cannot be explained")]
    NotPlannable,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use moirai_tensor_store::{KeyValueStore, MemoryStore};

    use super::{ExecutionLimits, QueryResult, QueryRouter, RouterError};

    #[test]
    fn stage_insert_lowers_typed_literals_and_rejects_bad_columns() {
        let router = QueryRouter::new(MemoryStore::new());
        router
            .execute_text("CREATE TABLE files (name STRING NOT NULL, body BYTES NULL)")
            .expect("table");
        assert!(matches!(
            router.execute_text("INSERT INTO files (name, body) VALUES ('a', 'raw')"),
            Ok(QueryResult::Count(1))
        ));
        assert!(matches!(
            router.execute_text("INSERT INTO files (name, body) VALUES ('b')"),
            Err(RouterError::ArityMismatch {
                columns: 2,
                values: 1
            })
        ));
        assert!(matches!(
            router.execute_text("INSERT INTO files (title) VALUES ('c')"),
            Err(RouterError::UnknownColumn(column)) if column == "title"
        ));
        assert!(matches!(
            router.execute_text("INSERT INTO files (name, body) VALUES ('d', 7)"),
            Err(RouterError::InvalidExpression(_))
        ));
    }

    #[test]
    fn stage_expired_deadline_rejects_before_any_mutation() {
        let store = MemoryStore::new();
        let expired = QueryRouter::with_limits(
            store.clone(),
            ExecutionLimits {
                max_results: 1,
                max_elapsed: Duration::ZERO,
            },
        );
        assert!(matches!(
            expired.execute_text("CREATE TABLE late (value INTEGER NOT NULL)"),
            Err(RouterError::TimeLimitExceeded { .. })
        ));
        assert!(store.scan_prefix("").expect("inspect store").is_empty());
    }
    #[test]
    fn stage_entity_graph_and_vector_routes_reach_unified_engine() {
        let router = QueryRouter::new(MemoryStore::new());
        for source in [
            "NODE CREATE 'user:a' LABEL person SET role = 'engineer'",
            "NODE CREATE 'user:b' LABEL person",
            "EMBED STORE 'user:a' [1, 0]",
            "EMBED STORE 'user:b' [0.8, 0.2]",
        ] {
            router.execute_text(source).expect(source);
        }
        assert!(matches!(
            router.execute_text("EDGE CREATE 'user:a' TO 'user:b' LABEL knows DIRECTED"),
            Ok(QueryResult::Count(1))
        ));
        assert!(matches!(
            router.execute_text("NEIGHBORS 'user:a'"),
            Ok(QueryResult::Nodes(nodes))
                if nodes.iter().map(|node| node.key().as_str()).collect::<Vec<_>>() == ["user:b"]
        ));
        assert!(matches!(
            router.execute_text("SIMILAR 'user:a' TOP 1"),
            Ok(QueryResult::SimilarItems(items)) if items.len() == 1
        ));
        assert!(matches!(
            router.execute_text("NODE CREATE 'user:a' LABEL person"),
            Err(RouterError::Unified(_))
        ));
    }
}
