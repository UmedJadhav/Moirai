//! Rebuildable query indexes derived from authoritative engine data.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

use moirai_core_types::{FiniteF64, ScalarValue};
use moirai_graph_engine::{GraphEngine, GraphError, NodeId};
use moirai_relational_engine::{
    ColumnType, Condition, RelationalEngine, RelationalError, RowId, StoredRow,
};
use moirai_tensor_store::KeyValueStore;
use thiserror::Error;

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

/// Errors raised by derived index construction and search.
#[derive(Debug, Error)]
pub enum IndexError {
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
    /// Relational source access failed.
    #[error(transparent)]
    Relational(#[from] RelationalError),
    /// Graph source access failed.
    #[error(transparent)]
    Graph(#[from] GraphError),
}

#[cfg(test)]
mod tests {
    use moirai_core_types::ScalarValue;
    use moirai_graph_engine::{Direction, GraphEngine, NodeId, Properties};
    use moirai_relational_engine::{
        Column, ColumnType, Condition, RelationalEngine, Row, RowId, Schema,
    };
    use moirai_tensor_store::MemoryStore;

    use super::{
        ColumnarSnapshot, CsrGraph, IndexError, IndexGeneration, RangeQuery, RelationalRangeIndex,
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
}
