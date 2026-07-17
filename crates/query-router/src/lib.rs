//! Bounded dispatch from parsed statements to storage-backed engines.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use moirai_core_types::{FiniteF64, ScalarValue, TensorDataError};
use moirai_observability::{
    EventName, Labels, Layer, Measurement, MetricName, Observation, Observer, Operation, Outcome,
    SpanGuard, SpanName, SpanOutcome, SpanSpec, current_correlation, duration_micros,
};
use moirai_query_language::{
    AstColumnType, BinaryOp, ColumnDef, Diagnostic, Expr, ExprKind, Literal, LiteralKind,
    Statement, StatementKind, UnaryOp, parse,
};
use moirai_relational_engine::{
    Column, ColumnType, Condition, RelationalEngine, RelationalError, Row, Schema, StoredRow,
};
use moirai_tensor_store::KeyValueStore;
use thiserror::Error;

/// A routed query result with stable categories for callers.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryResult {
    /// Relational rows.
    Rows(Vec<StoredRow>),
    /// An affected-record count.
    Count(usize),
    /// A successful write without a payload.
    EmptyWrite,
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

/// Coordinates syntax lowering and engine dispatch over one shared store.
#[derive(Debug, Clone)]
pub struct QueryRouter<S> {
    relational: RelationalEngine<S>,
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
            relational: RelationalEngine::new(store),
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
            StatementKind::NodeCreate { .. }
            | StatementKind::EdgeCreate { .. }
            | StatementKind::Neighbors { .. }
            | StatementKind::EmbedStore { .. }
            | StatementKind::Similar { .. }
            | StatementKind::SpatialIntersects { .. }
            | StatementKind::FindNode { .. }
            | StatementKind::Explain(_) => Err(RouterError::InvalidExpression(
                "entity statements arrive in a later course lesson".into(),
            )),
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

fn map_relational_error(error: RelationalError, deadline: &Deadline) -> RouterError {
    if matches!(error, RelationalError::ExecutionInterrupted) {
        deadline.error()
    } else {
        RouterError::Relational(error)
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
    /// Tensor value construction failed.
    #[error(transparent)]
    Tensor(#[from] TensorDataError),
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
}
