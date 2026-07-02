//! A deterministic relational view over a shared tensor store.

use std::collections::{BTreeMap, BTreeSet};

use moirai_core_types::ScalarValue;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A row value.
pub type Value = ScalarValue;

/// Supported relational column types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnType {
    /// Signed 64-bit integer.
    Integer,
    /// Finite 64-bit floating-point number.
    Float,
    /// UTF-8 text.
    String,
    /// Boolean.
    Bool,
    /// Arbitrary bytes.
    Bytes,
}

/// A named field in a table schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    name: String,
    kind: ColumnType,
    nullable: bool,
}

impl Column {
    /// Creates a validated column.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::InvalidIdentifier`] for an invalid name.
    pub fn new(
        name: impl Into<String>,
        column_type: ColumnType,
        nullable: bool,
    ) -> Result<Self, RelationalError> {
        let name = name.into();
        validate_identifier(&name)?;
        Ok(Self {
            name,
            kind: column_type,
            nullable,
        })
    }

    /// Returns the column name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the column type.
    #[must_use]
    pub const fn column_type(&self) -> ColumnType {
        self.kind
    }

    /// Reports whether the column accepts null values.
    #[must_use]
    pub const fn is_nullable(&self) -> bool {
        self.nullable
    }
}

/// An ordered, non-empty collection of uniquely named columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schema {
    columns: Vec<Column>,
}

impl Schema {
    /// Creates and validates a schema.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty schema or duplicate column name.
    pub fn new(columns: Vec<Column>) -> Result<Self, RelationalError> {
        if columns.is_empty() {
            return Err(RelationalError::EmptySchema);
        }
        let mut names = BTreeSet::new();
        for column in &columns {
            if !names.insert(column.name()) {
                return Err(RelationalError::DuplicateColumn(column.name.clone()));
            }
        }
        Ok(Self { columns })
    }

    /// Returns columns in declaration order.
    #[must_use]
    pub fn columns(&self) -> &[Column] {
        &self.columns
    }
}

/// A set of named relational values.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Row {
    values: BTreeMap<String, Value>,
}

impl Row {
    /// Creates an empty row builder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    /// Inserts a named value.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::InvalidIdentifier`] for an invalid name.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: Value,
    ) -> Result<Option<Value>, RelationalError> {
        let name = name.into();
        validate_identifier(&name)?;
        Ok(self.values.insert(name, value))
    }

    /// Returns a named value.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }

    /// Iterates through values in lexical column order.
    #[must_use]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &Value)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }
}

/// A stable table-local row identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowId(u64);

impl RowId {
    /// Creates an identifier from its integer representation.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the integer representation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

fn validate_identifier(value: &str) -> Result<(), RelationalError> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(())
    } else {
        Err(RelationalError::InvalidIdentifier(value.to_owned()))
    }
}

/// Errors raised by relational operations.
#[derive(Debug, Error)]
pub enum RelationalError {
    /// An identifier contains unsupported characters or is empty.
    #[error("invalid identifier `{0}`")]
    InvalidIdentifier(String),
    /// A table schema must contain at least one column.
    #[error("schema must contain at least one column")]
    EmptySchema,
    /// Column names must be unique.
    #[error("duplicate column `{0}`")]
    DuplicateColumn(String),
}
