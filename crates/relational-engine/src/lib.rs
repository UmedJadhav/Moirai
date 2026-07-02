//! A deterministic relational view over a shared tensor store.

use std::collections::{BTreeMap, BTreeSet};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, StoreError};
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

/// A relational engine backed entirely by a key-value store.
#[derive(Debug, Clone)]
pub struct RelationalEngine<S> {
    store: S,
}

impl<S: KeyValueStore> RelationalEngine<S> {
    /// Creates an engine over `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Creates a table whose schema and identifier allocator are store-resident.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name, existing table, or storage failure.
    pub fn create_table(&self, name: &str, schema: Schema) -> Result<(), RelationalError> {
        self.create_table_with_cancellation(name, schema, || false)
    }

    /// Creates a table while cooperatively observing cancellation.
    ///
    /// Cancellation is checked before storage inspection and immediately before
    /// the single authoritative mutation.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::ExecutionInterrupted`] when `should_cancel`
    /// requests cancellation. Otherwise returns the same errors as
    /// [`Self::create_table`].
    pub fn create_table_with_cancellation(
        &self,
        name: &str,
        schema: Schema,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<(), RelationalError> {
        check_cancellation(&mut should_cancel)?;
        validate_identifier(name)?;
        let key = metadata_key(name);
        if self.store.get(&key)?.is_some() {
            return Err(RelationalError::TableExists(name.to_owned()));
        }
        let metadata = encode_metadata(&TableMetadata::new(schema))?;
        check_cancellation(&mut should_cancel)?;
        self.store.put(key, metadata)?;
        Ok(())
    }

    /// Returns a table schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the table is missing or metadata is invalid.
    pub fn schema(&self, name: &str) -> Result<Schema, RelationalError> {
        Ok(self.metadata(name)?.schema)
    }

    /// Lists table names in lexical order.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be scanned.
    pub fn list_tables(&self) -> Result<Vec<String>, RelationalError> {
        self.store
            .scan_prefix(METADATA_PREFIX)?
            .into_iter()
            .map(|(key, _)| {
                key.strip_prefix(METADATA_PREFIX)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        RelationalError::CorruptData("invalid table metadata key".into())
                    })
            })
            .collect()
    }

    fn metadata(&self, table: &str) -> Result<TableMetadata, RelationalError> {
        validate_identifier(table)?;
        self.store
            .get(&metadata_key(table))?
            .ok_or_else(|| RelationalError::TableNotFound(table.to_owned()))
            .and_then(|data| decode_metadata(&data))
    }
}

const METADATA_PREFIX: &str = "_meta:table:";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TableMetadata {
    schema: Schema,
    next_row_id: u64,
    indexes: BTreeSet<String>,
}

impl TableMetadata {
    fn new(schema: Schema) -> Self {
        Self {
            schema,
            next_row_id: 1,
            indexes: BTreeSet::new(),
        }
    }
}

fn metadata_key(table: &str) -> String {
    format!("{METADATA_PREFIX}{table}")
}

fn encode_metadata(metadata: &TableMetadata) -> Result<TensorData, RelationalError> {
    let mut data = TensorData::new();
    data.insert(
        "metadata",
        TensorValue::Scalar(ScalarValue::Bytes(
            serde_json::to_vec(metadata).map_err(|error| codec_error(&error))?,
        )),
    )?;
    Ok(data)
}

fn decode_metadata(data: &TensorData) -> Result<TableMetadata, RelationalError> {
    let Some(TensorValue::Scalar(ScalarValue::Bytes(bytes))) = data.get("metadata") else {
        return Err(RelationalError::CorruptData(
            "table metadata payload is missing".into(),
        ));
    };
    serde_json::from_slice(bytes).map_err(|error| codec_error(&error))
}

fn codec_error(error: &serde_json::Error) -> RelationalError {
    RelationalError::Codec(error.to_string())
}

fn check_cancellation(should_cancel: &mut impl FnMut() -> bool) -> Result<(), RelationalError> {
    if should_cancel() {
        Err(RelationalError::ExecutionInterrupted)
    } else {
        Ok(())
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
    /// Cooperative query execution was interrupted before a result or mutation.
    #[error("relational execution was interrupted")]
    ExecutionInterrupted,
    /// An identifier contains unsupported characters or is empty.
    #[error("invalid identifier `{0}`")]
    InvalidIdentifier(String),
    /// A table schema must contain at least one column.
    #[error("schema must contain at least one column")]
    EmptySchema,
    /// Column names must be unique.
    #[error("duplicate column `{0}`")]
    DuplicateColumn(String),
    /// The requested table already exists.
    #[error("table `{0}` already exists")]
    TableExists(String),
    /// The requested table does not exist.
    #[error("table `{0}` does not exist")]
    TableNotFound(String),
    /// Stored data violates an engine invariant.
    #[error("corrupt relational data: {0}")]
    CorruptData(String),
    /// Encoding or decoding failed.
    #[error("relational codec failed: {0}")]
    Codec(String),
    /// Tensor field validation failed.
    #[error(transparent)]
    Tensor(#[from] moirai_core_types::TensorDataError),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}
