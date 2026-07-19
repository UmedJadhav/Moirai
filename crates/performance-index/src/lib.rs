//! Rebuildable query indexes derived from authoritative engine data.

use std::cmp::Ordering;

use moirai_core_types::ScalarValue;
use moirai_relational_engine::{ColumnType, Condition, RelationalEngine, RelationalError, RowId};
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

/// Errors raised by derived index construction and search.
#[derive(Debug, Error)]
pub enum IndexError {
    /// A relational column does not exist.
    #[error("unknown column `{0}`")]
    UnknownColumn(String),
    /// Scalar types cannot be compared.
    #[error("index values are not comparable")]
    IncomparableValues,
    /// Relational source access failed.
    #[error(transparent)]
    Relational(#[from] RelationalError),
}

#[cfg(test)]
mod tests {
    use moirai_core_types::ScalarValue;
    use moirai_relational_engine::{
        Column, ColumnType, Condition, RelationalEngine, Row, RowId, Schema,
    };
    use moirai_tensor_store::MemoryStore;

    use super::{IndexError, IndexGeneration, RangeQuery, RelationalRangeIndex};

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
}
