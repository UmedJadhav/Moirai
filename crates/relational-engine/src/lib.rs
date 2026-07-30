//! A deterministic relational view over a shared tensor store.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_tensor_store::{KeyValueStore, StoreError, StoreMutation};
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

    fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|column| column.name == name)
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

/// A row returned by a table operation.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredRow {
    id: RowId,
    row: Row,
}

macro_rules! define_relational_invariant_codes {
    ($($(#[$attribute:meta])* $variant:ident = $discriminant:literal => $label:literal),+ $(,)?) => {
        /// Stable categories reported by the relational invariant checker.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        #[repr(u8)]
        pub enum RelationalInvariantCode {
            $(
                $(#[$attribute])*
                $variant = $discriminant,
            )+
        }

        impl RelationalInvariantCode {
            /// Number of relational invariant categories.
            pub const COUNT: usize = [$(stringify!($variant)),+].len();

            /// Every relational invariant category in deterministic audit order.
            pub const ALL: [Self; Self::COUNT] = [$(Self::$variant),+];

            /// Returns the stable machine-readable label for this category.
            #[must_use]
            pub const fn machine_label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }

        const _: () = {
            let mut seen = [false; RelationalInvariantCode::COUNT];
            let mut index = 0;
            while index < RelationalInvariantCode::COUNT {
                let discriminant = RelationalInvariantCode::ALL[index] as usize;
                assert!(discriminant < RelationalInvariantCode::COUNT);
                assert!(!seen[discriminant]);
                seen[discriminant] = true;
                index += 1;
            }
            index = 0;
            while index < RelationalInvariantCode::COUNT {
                assert!(seen[index]);
                index += 1;
            }
        };
    };
}

define_relational_invariant_codes! {
    /// A table metadata key or its embedded table identity is invalid.
    TableIdentifier = 0 => "table_identifier",
    /// Stored table metadata or its schema is invalid.
    Schema = 1 => "schema",
    /// A row storage key or row identifier is invalid.
    RowIdentifier = 2 => "row_identifier",
    /// A stored row does not conform to its table schema.
    RowSchema = 3 => "row_schema",
    /// An equality-index declaration is invalid.
    IndexDefinition = 4 => "index_definition",
    /// Equality-index contents do not exactly match authoritative rows.
    IndexContents = 5 => "index_contents",
    /// The next row identifier could reuse an existing identifier.
    IdentifierAllocator = 6 => "identifier_allocator",
    /// A relational storage key is not owned by a declared table structure.
    UnexpectedRecord = 7 => "unexpected_record",
}

/// Structured context for one relational invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{engine} invariant {code:?} at `{identifier}`: {message}")]
pub struct RelationalInvariantViolation {
    engine: &'static str,
    code: RelationalInvariantCode,
    identifier: String,
    message: String,
}

impl RelationalInvariantViolation {
    fn new(
        code: RelationalInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine: "relational",
            code,
            identifier: identifier.into(),
            message: message.into(),
        }
    }

    /// Returns the engine that detected the violation.
    #[must_use]
    pub const fn engine(&self) -> &'static str {
        self.engine
    }

    /// Returns the stable machine-readable invariant code.
    #[must_use]
    pub const fn code(&self) -> RelationalInvariantCode {
        self.code
    }

    /// Returns a safe storage key or logical identifier for the failing record.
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

/// Deterministic results from a complete relational invariant audit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelationalInvariantReport {
    tables: usize,
    rows: usize,
    indexes: usize,
    index_entries: usize,
    violations: Vec<RelationalInvariantViolation>,
}

impl RelationalInvariantReport {
    /// Returns the number of checked tables.
    #[must_use]
    pub const fn tables(&self) -> usize {
        self.tables
    }

    /// Returns the number of checked rows.
    #[must_use]
    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// Returns the number of checked index definitions.
    #[must_use]
    pub const fn indexes(&self) -> usize {
        self.indexes
    }

    /// Returns the number of checked index records.
    #[must_use]
    pub const fn index_entries(&self) -> usize {
        self.index_entries
    }

    /// Returns violations in deterministic storage-key and invariant order.
    #[must_use]
    pub fn violations(&self) -> &[RelationalInvariantViolation] {
        &self.violations
    }

    /// Reports whether the audited relational state satisfies every checked invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    fn record_violation(
        &mut self,
        code: RelationalInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.violations
            .push(RelationalInvariantViolation::new(code, identifier, message));
    }
}

impl StoredRow {
    /// Returns the row identifier.
    #[must_use]
    pub const fn id(&self) -> RowId {
        self.id
    }

    /// Borrows the row values.
    #[must_use]
    pub const fn row(&self) -> &Row {
        &self.row
    }
}

/// A condition evaluated against a row.
#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    /// Always matches.
    True,
    /// Tests value equality.
    Equal {
        /// Column name.
        column: String,
        /// Required value.
        value: Value,
    },
    /// Tests strict ordering.
    LessThan {
        /// Column name.
        column: String,
        /// Exclusive upper bound.
        value: Value,
    },
    /// Tests inclusive ordering.
    LessThanOrEqual {
        /// Column name.
        column: String,
        /// Inclusive upper bound.
        value: Value,
    },
    /// Tests strict ordering.
    GreaterThan {
        /// Column name.
        column: String,
        /// Exclusive lower bound.
        value: Value,
    },
    /// Tests inclusive ordering.
    GreaterThanOrEqual {
        /// Column name.
        column: String,
        /// Inclusive lower bound.
        value: Value,
    },
    /// Requires every nested condition to match.
    And(Vec<Self>),
    /// Requires at least one nested condition to match.
    Or(Vec<Self>),
    /// Negates a nested condition.
    Not(Box<Self>),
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

    /// Audits every relational table, row, equality index, and identifier allocator.
    ///
    /// Independent record failures do not stop the audit. Violations are returned
    /// in deterministic storage-key and invariant order. Callers must prevent
    /// concurrent writes or provide a store backed by one stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error only when storage cannot be inspected.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered routine makes audit continuation and violation ordering explicit"
    )]
    pub fn audit_invariants(&self) -> Result<RelationalInvariantReport, RelationalError> {
        let metadata_records = self.store.scan_prefix(METADATA_PREFIX)?;
        let mut report = RelationalInvariantReport {
            tables: metadata_records.len(),
            ..RelationalInvariantReport::default()
        };
        let mut owned_keys = BTreeSet::new();
        for (metadata_storage_key, data) in metadata_records {
            owned_keys.insert(metadata_storage_key.clone());
            let table = metadata_storage_key
                .strip_prefix(METADATA_PREFIX)
                .unwrap_or_default()
                .to_owned();
            if let Err(error) = validate_identifier(&table) {
                report.record_violation(
                    RelationalInvariantCode::TableIdentifier,
                    &metadata_storage_key,
                    error.to_string(),
                );
                continue;
            }
            let metadata = match decode_metadata(&data) {
                Ok(metadata) => metadata,
                Err(error) => {
                    report.record_violation(
                        RelationalInvariantCode::Schema,
                        &table,
                        error.to_string(),
                    );
                    continue;
                }
            };
            let schema_is_valid = match validate_stored_schema(&metadata.schema) {
                Ok(()) => true,
                Err(message) => {
                    report.record_violation(RelationalInvariantCode::Schema, &table, message);
                    false
                }
            };
            report.indexes = report.indexes.saturating_add(metadata.indexes.len());
            let mut valid_indexes = BTreeSet::new();
            for column in &metadata.indexes {
                if schema_is_valid {
                    if metadata.schema.column(column).is_some() {
                        valid_indexes.insert(column.clone());
                    } else {
                        report.record_violation(
                            RelationalInvariantCode::IndexDefinition,
                            format!("{table}.{column}"),
                            "index refers to an unknown column",
                        );
                    }
                }
            }

            let mut max_row_id = None::<u64>;
            let mut expected_indexes = BTreeMap::<String, Vec<String>>::new();
            let row_records = self.store.scan_prefix(&row_prefix(&table))?;
            report.rows = report.rows.saturating_add(row_records.len());
            let mut index_expectations_complete = schema_is_valid;
            for (key, row_data) in row_records {
                owned_keys.insert(key.clone());
                let id = match parse_row_id(&key) {
                    Ok(id) => Some(id),
                    Err(error) => {
                        report.record_violation(
                            RelationalInvariantCode::RowIdentifier,
                            &key,
                            error.to_string(),
                        );
                        None
                    }
                };
                if id.is_some_and(|id| id.get() == 0 || row_key(&table, id) != key) {
                    report.record_violation(
                        RelationalInvariantCode::RowIdentifier,
                        &key,
                        "row key is not the canonical non-zero identifier encoding",
                    );
                }

                let row = match decode_row(&row_data) {
                    Ok(row) => Some(row),
                    Err(error) => {
                        report.record_violation(
                            RelationalInvariantCode::RowSchema,
                            &key,
                            error.to_string(),
                        );
                        index_expectations_complete = false;
                        None
                    }
                };
                let canonical_row = if schema_is_valid {
                    row.as_ref()
                        .and_then(|row| match validate_row(&metadata.schema, row) {
                            Ok(canonical) if canonical == *row => Some(row),
                            Ok(_) => {
                                report.record_violation(
                                    RelationalInvariantCode::RowSchema,
                                    &key,
                                    "row does not contain the canonical schema field set",
                                );
                                index_expectations_complete = false;
                                None
                            }
                            Err(error) => {
                                report.record_violation(
                                    RelationalInvariantCode::RowSchema,
                                    &key,
                                    error.to_string(),
                                );
                                index_expectations_complete = false;
                                None
                            }
                        })
                } else {
                    None
                };
                if let Some(row) = canonical_row {
                    for column in &valid_indexes {
                        let Some(value) = row.get(column) else {
                            report.record_violation(
                                RelationalInvariantCode::RowSchema,
                                &key,
                                "row is missing an indexed column",
                            );
                            index_expectations_complete = false;
                            continue;
                        };
                        expected_indexes
                            .entry(index_key(&table, column, value)?)
                            .or_default()
                            .push(key.clone());
                    }
                }
                if let Some(id) = id {
                    max_row_id = Some(max_row_id.map_or(id.get(), |current| current.max(id.get())));
                }
            }

            if metadata.next_row_id == 0
                || max_row_id.is_some_and(|maximum| metadata.next_row_id <= maximum)
            {
                report.record_violation(
                    RelationalInvariantCode::IdentifierAllocator,
                    &table,
                    "next row identifier does not exceed every stored row identifier",
                );
            }

            for column in &metadata.indexes {
                let index_records = self.store.scan_prefix(&index_prefix(&table, column))?;
                report.index_entries = report.index_entries.saturating_add(index_records.len());
                for (key, index_data) in index_records {
                    owned_keys.insert(key.clone());
                    let pointers = match decode_index_pointers(&index_data) {
                        Ok(pointers) => pointers,
                        Err(error) => {
                            expected_indexes.remove(&key);
                            report.record_violation(
                                RelationalInvariantCode::IndexContents,
                                &key,
                                error.to_string(),
                            );
                            continue;
                        }
                    };
                    if !valid_indexes.contains(column) {
                        continue;
                    }
                    match expected_indexes.remove(&key) {
                        Some(expected) if expected == pointers => {}
                        Some(expected)
                            if !index_expectations_complete
                                && expected.iter().all(|required| {
                                    pointers.iter().any(|actual| actual == required)
                                }) => {}
                        Some(_) => report.record_violation(
                            RelationalInvariantCode::IndexContents,
                            &key,
                            "index pointers do not match authoritative rows",
                        ),
                        None if index_expectations_complete => report.record_violation(
                            RelationalInvariantCode::IndexContents,
                            &key,
                            "index record has no matching authoritative row value",
                        ),
                        None => {}
                    }
                }
            }
            for (key, _) in expected_indexes {
                report.record_violation(
                    RelationalInvariantCode::IndexContents,
                    key,
                    "required index record is missing",
                );
            }
        }

        for (key, _) in self.store.scan_prefix("table:")? {
            if !owned_keys.contains(&key) {
                report.record_violation(
                    RelationalInvariantCode::UnexpectedRecord,
                    key,
                    "record is not owned by a declared table structure",
                );
            }
        }
        Ok(report)
    }

    /// Checks every relational table, row, equality index, and identifier allocator.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::InvariantViolation`] for the first deterministic
    /// violation, or a storage error if state cannot be inspected. Use
    /// [`Self::audit_invariants`] to collect every safe-to-continue violation.
    pub fn check_invariants(&self) -> Result<RelationalInvariantReport, RelationalError> {
        let report = self.audit_invariants()?;
        if let Some(violation) = report.violations.first() {
            Err(RelationalError::InvariantViolation(violation.clone()))
        } else {
            Ok(report)
        }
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

    /// Drops a table, all rows, and every derived index entry.
    ///
    /// # Errors
    ///
    /// Returns an error when the table is missing or storage fails.
    pub fn drop_table(&self, name: &str) -> Result<(), RelationalError> {
        self.metadata(name)?;
        let mut mutations = self
            .store
            .scan_prefix(&table_prefix(name))?
            .into_iter()
            .map(|(key, _)| StoreMutation::Delete { key })
            .collect::<Vec<_>>();
        mutations.push(StoreMutation::Delete {
            key: metadata_key(name),
        });
        self.store.apply_batch(&mutations)?;
        Ok(())
    }

    /// Inserts one row and returns its allocated identifier.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid data, exhausted identifiers, or storage
    /// failure.
    pub fn insert(&self, table: &str, row: Row) -> Result<RowId, RelationalError> {
        self.insert_batch(table, vec![row])?
            .into_iter()
            .next()
            .ok_or_else(|| RelationalError::CorruptData("single insert returned no id".into()))
    }

    /// Inserts every row atomically and returns allocated identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid data, exhausted identifiers, or storage
    /// failure. Failed batches leave table state unchanged.
    pub fn insert_batch(&self, table: &str, rows: Vec<Row>) -> Result<Vec<RowId>, RelationalError> {
        self.insert_batch_with_cancellation(table, rows, || false)
    }

    /// Inserts every row atomically while cooperatively observing cancellation.
    ///
    /// All row and index mutations remain staged until the final cancellation
    /// check and one atomic store batch.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::ExecutionInterrupted`] when `should_cancel`
    /// requests cancellation. Otherwise returns the same errors as
    /// [`Self::insert_batch`].
    pub fn insert_batch_with_cancellation(
        &self,
        table: &str,
        rows: Vec<Row>,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<RowId>, RelationalError> {
        check_cancellation(&mut should_cancel)?;
        let mut metadata = self.metadata(table)?;
        let mut canonical = Vec::with_capacity(rows.len());
        for row in rows {
            check_cancellation(&mut should_cancel)?;
            canonical.push(validate_row(&metadata.schema, &row)?);
        }
        if canonical.is_empty() {
            return Ok(Vec::new());
        }

        let mut ids = Vec::with_capacity(canonical.len());
        let mut indexed_entries = BTreeMap::new();
        let mut mutations = Vec::with_capacity(canonical.len() + metadata.indexes.len() + 1);
        for row in &canonical {
            check_cancellation(&mut should_cancel)?;
            let id = RowId(metadata.next_row_id);
            metadata.next_row_id = metadata
                .next_row_id
                .checked_add(1)
                .ok_or(RelationalError::IdentifierExhausted)?;
            let key = row_key(table, id);
            for column in &metadata.indexes {
                check_cancellation(&mut should_cancel)?;
                let value = row.get(column).ok_or_else(|| {
                    RelationalError::CorruptData("canonical row is missing a column".into())
                })?;
                self.add_index_pointer(table, column, value, &key, &mut indexed_entries)?;
            }
            mutations.push(StoreMutation::Put {
                key,
                value: encode_row(row)?,
            });
            ids.push(id);
        }
        mutations.extend(
            indexed_entries
                .into_iter()
                .map(|(key, value)| StoreMutation::Put {
                    key,
                    value: encode_index_pointers(&value),
                }),
        );
        mutations.push(StoreMutation::Put {
            key: metadata_key(table),
            value: encode_metadata(&metadata)?,
        });
        check_cancellation(&mut should_cancel)?;
        self.store.apply_batch(&mutations)?;
        Ok(ids)
    }

    /// Fetches a row by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error when the table is missing, storage fails, or stored data
    /// is malformed.
    pub fn get(&self, table: &str, id: RowId) -> Result<Option<StoredRow>, RelationalError> {
        self.metadata(table)?;
        self.store
            .get(&row_key(table, id))?
            .map(|data| decode_row(&data).map(|row| StoredRow { id, row }))
            .transpose()
    }

    /// Selects matching rows in ascending identifier order.
    ///
    /// Equality conditions use a derived index when available; results remain
    /// observationally identical to a full scan.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid condition, malformed data, or storage
    /// failure.
    pub fn select(
        &self,
        table: &str,
        condition: &Condition,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        let metadata = self.metadata(table)?;
        validate_condition(&metadata.schema, condition)?;
        let candidates = match condition {
            Condition::Equal { column, value } if metadata.indexes.contains(column) => {
                self.rows_from_index(table, column, value)?
            }
            _ => self.scan_rows(table)?,
        };
        candidates
            .into_iter()
            .filter_map(|stored| match evaluate(condition, &stored.row) {
                Ok(true) => Some(Ok(stored)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    /// Selects at most `limit` matching rows in ascending identifier order.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid condition, malformed data, or storage
    /// failure.
    pub fn select_limited(
        &self,
        table: &str,
        condition: &Condition,
        limit: usize,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        self.select_limited_with_cancellation(table, condition, limit, || false)
    }

    /// Selects at most `limit` matching rows while observing cancellation.
    ///
    /// Cancellation is checked while decoding candidates and while evaluating
    /// the condition, so a long materialization stops without publishing a
    /// partial result.
    ///
    /// # Errors
    ///
    /// Returns [`RelationalError::ExecutionInterrupted`] when `should_cancel`
    /// requests cancellation. Otherwise returns the same errors as
    /// [`Self::select_limited`].
    pub fn select_limited_with_cancellation(
        &self,
        table: &str,
        condition: &Condition,
        limit: usize,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        check_cancellation(&mut should_cancel)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let metadata = self.metadata(table)?;
        validate_condition(&metadata.schema, condition)?;
        let candidates = match condition {
            Condition::Equal { column, value } if metadata.indexes.contains(column) => {
                self.rows_from_index_with_cancellation(table, column, value, &mut should_cancel)?
            }
            _ => self.scan_rows_with_cancellation(table, &mut should_cancel)?,
        };
        let mut selected = Vec::with_capacity(limit.min(candidates.len()));
        for stored in candidates {
            check_cancellation(&mut should_cancel)?;
            if evaluate(condition, &stored.row)? {
                selected.push(stored);
                if selected.len() == limit {
                    break;
                }
            }
        }
        Ok(selected)
    }

    /// Replaces selected fields after validating the complete resulting row.
    ///
    /// # Errors
    ///
    /// Returns an error when the row is missing, changes are invalid, or storage
    /// fails.
    pub fn update(&self, table: &str, id: RowId, changes: Row) -> Result<Row, RelationalError> {
        let metadata = self.metadata(table)?;
        let stored = self
            .get(table, id)?
            .ok_or(RelationalError::RowNotFound(id))?;
        let mut updated = stored.row.clone();
        for (name, value) in changes.values {
            updated.values.insert(name, value);
        }
        let updated = validate_row(&metadata.schema, &updated)?;
        let key = row_key(table, id);
        let mut index_entries = BTreeMap::new();
        for column in &metadata.indexes {
            let old = stored.row.get(column).ok_or_else(|| {
                RelationalError::CorruptData("stored row is missing an indexed column".into())
            })?;
            let new = updated.get(column).ok_or_else(|| {
                RelationalError::CorruptData("updated row is missing an indexed column".into())
            })?;
            self.remove_index_pointer(table, column, old, &key, &mut index_entries)?;
            self.add_index_pointer(table, column, new, &key, &mut index_entries)?;
        }
        let mut mutations = vec![StoreMutation::Put {
            key,
            value: encode_row(&updated)?,
        }];
        mutations.extend(index_mutations(index_entries));
        self.store.apply_batch(&mutations)?;
        Ok(updated)
    }

    /// Deletes a row and returns it when present.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed stored data or storage failure.
    pub fn delete(&self, table: &str, id: RowId) -> Result<Option<Row>, RelationalError> {
        let metadata = self.metadata(table)?;
        let Some(stored) = self.get(table, id)? else {
            return Ok(None);
        };
        let key = row_key(table, id);
        let mut index_entries = BTreeMap::new();
        for column in &metadata.indexes {
            let value = stored.row.get(column).ok_or_else(|| {
                RelationalError::CorruptData("stored row is missing an indexed column".into())
            })?;
            self.remove_index_pointer(table, column, value, &key, &mut index_entries)?;
        }
        let mut mutations = vec![StoreMutation::Delete { key }];
        mutations.extend(index_mutations(index_entries));
        self.store.apply_batch(&mutations)?;
        Ok(Some(stored.row))
    }

    /// Creates a rebuildable equality index.
    ///
    /// Returns `false` when the index already exists.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown column, malformed rows, or storage
    /// failure.
    pub fn create_index(&self, table: &str, column: &str) -> Result<bool, RelationalError> {
        let mut metadata = self.metadata(table)?;
        if metadata.schema.column(column).is_none() {
            return Err(RelationalError::UnknownColumn(column.to_owned()));
        }
        if metadata.indexes.contains(column) {
            return Ok(false);
        }
        metadata.indexes.insert(column.to_owned());
        self.rebuild_index_with_metadata(table, column, &metadata)?;
        Ok(true)
    }

    /// Rebuilds an equality index solely from authoritative rows.
    ///
    /// # Errors
    ///
    /// Returns an error when the table or index is missing, rows are malformed,
    /// or storage fails.
    pub fn rebuild_index(&self, table: &str, column: &str) -> Result<(), RelationalError> {
        let metadata = self.metadata(table)?;
        if !metadata.indexes.contains(column) {
            return Err(RelationalError::IndexNotFound(column.to_owned()));
        }
        self.rebuild_index_with_metadata(table, column, &metadata)
    }

    fn metadata(&self, table: &str) -> Result<TableMetadata, RelationalError> {
        validate_identifier(table)?;
        self.store
            .get(&metadata_key(table))?
            .ok_or_else(|| RelationalError::TableNotFound(table.to_owned()))
            .and_then(|data| decode_metadata(&data))
    }

    fn scan_rows(&self, table: &str) -> Result<Vec<StoredRow>, RelationalError> {
        self.store
            .scan_prefix(&row_prefix(table))?
            .into_iter()
            .map(|(key, data)| {
                let id = parse_row_id(&key)?;
                decode_row(&data).map(|row| StoredRow { id, row })
            })
            .collect()
    }

    fn scan_rows_with_cancellation(
        &self,
        table: &str,
        should_cancel: &mut impl FnMut() -> bool,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        let records = self
            .store
            .scan_prefix_with_cancellation(&row_prefix(table), should_cancel)?
            .ok_or(RelationalError::ExecutionInterrupted)?;
        let mut rows = Vec::with_capacity(records.len());
        for (key, data) in records {
            check_cancellation(should_cancel)?;
            let id = parse_row_id(&key)?;
            rows.push(StoredRow {
                id,
                row: decode_row(&data)?,
            });
        }
        Ok(rows)
    }

    fn rows_from_index(
        &self,
        table: &str,
        column: &str,
        value: &Value,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        let Some(data) = self.store.get(&index_key(table, column, value)?)? else {
            return Ok(Vec::new());
        };
        decode_index_pointers(&data)?
            .into_iter()
            .map(|key| {
                let id = parse_row_id(&key)?;
                self.store
                    .get(&key)?
                    .ok_or_else(|| {
                        RelationalError::CorruptData("index points to a missing row".into())
                    })
                    .and_then(|data| decode_row(&data))
                    .map(|row| StoredRow { id, row })
            })
            .collect()
    }

    fn rows_from_index_with_cancellation(
        &self,
        table: &str,
        column: &str,
        value: &Value,
        should_cancel: &mut impl FnMut() -> bool,
    ) -> Result<Vec<StoredRow>, RelationalError> {
        let Some(data) = self.store.get(&index_key(table, column, value)?)? else {
            return Ok(Vec::new());
        };
        let pointers = decode_index_pointers(&data)?;
        let mut rows = Vec::with_capacity(pointers.len());
        for key in pointers {
            check_cancellation(should_cancel)?;
            let id = parse_row_id(&key)?;
            let data = self.store.get(&key)?.ok_or_else(|| {
                RelationalError::CorruptData("index points to a missing row".into())
            })?;
            rows.push(StoredRow {
                id,
                row: decode_row(&data)?,
            });
        }
        Ok(rows)
    }

    fn add_index_pointer(
        &self,
        table: &str,
        column: &str,
        value: &Value,
        row_key: &str,
        entries: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<(), RelationalError> {
        let key = index_key(table, column, value)?;
        if !entries.contains_key(&key) {
            let pointers = self
                .store
                .get(&key)?
                .map_or_else(|| Ok(Vec::new()), |data| decode_index_pointers(&data))?;
            entries.insert(key.clone(), pointers);
        }
        let pointers = entries.get_mut(&key).ok_or_else(|| {
            RelationalError::CorruptData("index entry disappeared during mutation".into())
        })?;
        if let Err(position) = pointers.binary_search_by(|probe| probe.as_str().cmp(row_key)) {
            pointers.insert(position, row_key.to_owned());
        }
        Ok(())
    }

    fn remove_index_pointer(
        &self,
        table: &str,
        column: &str,
        value: &Value,
        row_key: &str,
        entries: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<(), RelationalError> {
        let key = index_key(table, column, value)?;
        if !entries.contains_key(&key) {
            let pointers = self
                .store
                .get(&key)?
                .map_or_else(|| Ok(Vec::new()), |data| decode_index_pointers(&data))?;
            entries.insert(key.clone(), pointers);
        }
        if let Some(pointers) = entries.get_mut(&key) {
            if let Ok(position) = pointers.binary_search_by(|probe| probe.as_str().cmp(row_key)) {
                pointers.remove(position);
            }
        }
        Ok(())
    }

    fn rebuild_index_with_metadata(
        &self,
        table: &str,
        column: &str,
        metadata: &TableMetadata,
    ) -> Result<(), RelationalError> {
        let mut mutations = self
            .store
            .scan_prefix(&index_prefix(table, column))?
            .into_iter()
            .map(|(key, _)| StoreMutation::Delete { key })
            .collect::<Vec<_>>();
        let mut entries = BTreeMap::<String, Vec<String>>::new();
        for (key, data) in self.store.scan_prefix(&row_prefix(table))? {
            let row = decode_row(&data)?;
            let value = row.get(column).ok_or_else(|| {
                RelationalError::CorruptData("stored row is missing indexed column".into())
            })?;
            entries
                .entry(index_key(table, column, value)?)
                .or_default()
                .push(key);
        }
        mutations.extend(
            entries
                .into_iter()
                .map(|(key, pointers)| StoreMutation::Put {
                    key,
                    value: encode_index_pointers(&pointers),
                }),
        );
        mutations.push(StoreMutation::Put {
            key: metadata_key(table),
            value: encode_metadata(metadata)?,
        });
        self.store.apply_batch(&mutations)?;
        Ok(())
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

fn validate_stored_schema(schema: &Schema) -> Result<(), String> {
    if schema.columns.is_empty() {
        return Err("schema contains no columns".to_owned());
    }
    let mut names = BTreeSet::new();
    for column in &schema.columns {
        validate_identifier(&column.name).map_err(|error| error.to_string())?;
        if !names.insert(column.name.as_str()) {
            return Err(format!(
                "schema contains duplicate column `{}`",
                column.name
            ));
        }
    }
    Ok(())
}

fn metadata_key(table: &str) -> String {
    format!("{METADATA_PREFIX}{table}")
}

fn table_prefix(table: &str) -> String {
    format!("table:{table}:")
}

fn row_prefix(table: &str) -> String {
    format!("{}row:", table_prefix(table))
}

fn row_key(table: &str, id: RowId) -> String {
    format!("{}{:020}", row_prefix(table), id.get())
}

fn index_prefix(table: &str, column: &str) -> String {
    format!("{}index:{column}:", table_prefix(table))
}

fn index_key(table: &str, column: &str, value: &Value) -> Result<String, RelationalError> {
    let encoded = serde_json::to_vec(value).map_err(|error| codec_error(&error))?;
    Ok(format!(
        "{}{}",
        index_prefix(table, column),
        encode_hex(&encoded)
    ))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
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

fn encode_row(row: &Row) -> Result<TensorData, RelationalError> {
    let mut data = TensorData::new();
    for (name, value) in &row.values {
        data.insert(name.clone(), TensorValue::Scalar(value.clone()))?;
    }
    Ok(data)
}

fn decode_row(data: &TensorData) -> Result<Row, RelationalError> {
    let mut row = Row::new();
    for (name, value) in data.iter() {
        let TensorValue::Scalar(value) = value else {
            return Err(RelationalError::CorruptData(
                "row contains a non-scalar value".into(),
            ));
        };
        row.values.insert(name.to_owned(), value.clone());
    }
    Ok(row)
}

fn encode_index_pointers(pointers: &[String]) -> TensorData {
    let mut data = TensorData::new();
    data.insert("rows", TensorValue::Pointers(pointers.to_vec()))
        .expect("constant field name is valid");
    data
}

fn decode_index_pointers(data: &TensorData) -> Result<Vec<String>, RelationalError> {
    let Some(TensorValue::Pointers(pointers)) = data.get("rows") else {
        return Err(RelationalError::CorruptData(
            "index pointer list is missing".into(),
        ));
    };
    Ok(pointers.clone())
}

fn parse_row_id(key: &str) -> Result<RowId, RelationalError> {
    let value = key
        .rsplit(':')
        .next()
        .ok_or_else(|| RelationalError::CorruptData("row key has no identifier".into()))?
        .parse::<u64>()
        .map_err(|_| RelationalError::CorruptData("row key has invalid identifier".into()))?;
    Ok(RowId(value))
}

fn validate_row(schema: &Schema, row: &Row) -> Result<Row, RelationalError> {
    for name in row.values.keys() {
        if schema.column(name).is_none() {
            return Err(RelationalError::UnknownColumn(name.clone()));
        }
    }
    let mut canonical = Row::new();
    for column in schema.columns() {
        let value = row.get(column.name()).cloned().unwrap_or(Value::Null);
        if matches!(value, Value::Null) {
            if !column.is_nullable() {
                return Err(RelationalError::MissingOrNullColumn(
                    column.name().to_owned(),
                ));
            }
        } else if !matches_column_type(&value, column.column_type()) {
            return Err(RelationalError::TypeMismatch {
                column: column.name().to_owned(),
                expected: column.column_type(),
            });
        }
        canonical.values.insert(column.name().to_owned(), value);
    }
    Ok(canonical)
}

fn matches_column_type(value: &Value, column_type: ColumnType) -> bool {
    matches!(
        (value, column_type),
        (Value::Int(_), ColumnType::Integer)
            | (Value::Float(_), ColumnType::Float)
            | (Value::String(_), ColumnType::String)
            | (Value::Bool(_), ColumnType::Bool)
            | (Value::Bytes(_), ColumnType::Bytes)
    )
}

fn validate_condition(schema: &Schema, condition: &Condition) -> Result<(), RelationalError> {
    match condition {
        Condition::True => Ok(()),
        Condition::Equal { column, value }
        | Condition::LessThan { column, value }
        | Condition::LessThanOrEqual { column, value }
        | Condition::GreaterThan { column, value }
        | Condition::GreaterThanOrEqual { column, value } => {
            let schema_column = schema
                .column(column)
                .ok_or_else(|| RelationalError::UnknownColumn(column.clone()))?;
            if matches!(value, Value::Null)
                || matches_column_type(value, schema_column.column_type())
            {
                Ok(())
            } else {
                Err(RelationalError::TypeMismatch {
                    column: column.clone(),
                    expected: schema_column.column_type(),
                })
            }
        }
        Condition::And(conditions) | Condition::Or(conditions) => conditions
            .iter()
            .try_for_each(|nested| validate_condition(schema, nested)),
        Condition::Not(condition) => validate_condition(schema, condition),
    }
}

fn evaluate(condition: &Condition, row: &Row) -> Result<bool, RelationalError> {
    match condition {
        Condition::True => Ok(true),
        Condition::Equal { column, value } => Ok(row.get(column) == Some(value)),
        Condition::LessThan { column, value } => {
            compare(row, column, value).map(|order| order == Ordering::Less)
        }
        Condition::LessThanOrEqual { column, value } => {
            compare(row, column, value).map(|order| order != Ordering::Greater)
        }
        Condition::GreaterThan { column, value } => {
            compare(row, column, value).map(|order| order == Ordering::Greater)
        }
        Condition::GreaterThanOrEqual { column, value } => {
            compare(row, column, value).map(|order| order != Ordering::Less)
        }
        Condition::And(conditions) => {
            for nested in conditions {
                if !evaluate(nested, row)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Condition::Or(conditions) => {
            for nested in conditions {
                if evaluate(nested, row)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Condition::Not(condition) => evaluate(condition, row).map(|matches| !matches),
    }
}

fn compare(row: &Row, column: &str, expected: &Value) -> Result<Ordering, RelationalError> {
    let actual = row
        .get(column)
        .ok_or_else(|| RelationalError::UnknownColumn(column.to_owned()))?;
    let ordering = match (actual, expected) {
        (Value::Int(left), Value::Int(right)) => left.cmp(right),
        (Value::Float(left), Value::Float(right)) => left.get().total_cmp(&right.get()),
        (Value::String(left), Value::String(right)) => left.cmp(right),
        (Value::Bool(left), Value::Bool(right)) => left.cmp(right),
        (Value::Bytes(left), Value::Bytes(right)) => left.cmp(right),
        _ => return Err(RelationalError::IncomparableValues(column.to_owned())),
    };
    Ok(ordering)
}

fn index_mutations(entries: BTreeMap<String, Vec<String>>) -> impl Iterator<Item = StoreMutation> {
    entries.into_iter().map(|(key, pointers)| {
        if pointers.is_empty() {
            StoreMutation::Delete { key }
        } else {
            StoreMutation::Put {
                key,
                value: encode_index_pointers(&pointers),
            }
        }
    })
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
    /// A row or condition refers to an unknown column.
    #[error("unknown column `{0}`")]
    UnknownColumn(String),
    /// A required column is missing or null.
    #[error("column `{0}` is required and cannot be null")]
    MissingOrNullColumn(String),
    /// A value does not match its declared type.
    #[error("column `{column}` requires type {expected:?}")]
    TypeMismatch {
        /// Column name.
        column: String,
        /// Required type.
        expected: ColumnType,
    },
    /// The requested row does not exist.
    #[error("row {} does not exist", .0.get())]
    RowNotFound(RowId),
    /// A comparison includes null or mismatched value types.
    #[error("column `{0}` contains incomparable values")]
    IncomparableValues(String),
    /// The requested index does not exist.
    #[error("index on column `{0}` does not exist")]
    IndexNotFound(String),
    /// No additional row identifier can be allocated.
    #[error("row identifier space is exhausted")]
    IdentifierExhausted,
    /// A complete relational audit found inconsistent stored state.
    #[error(transparent)]
    InvariantViolation(#[from] RelationalInvariantViolation),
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

#[cfg(test)]
mod invariant_tests {
    use std::cell::Cell;

    use moirai_tensor_store::MemoryStore;

    use super::*;

    #[test]
    fn cancellation_interrupts_row_scan_before_result_publication() {
        let engine = RelationalEngine::new(MemoryStore::new());
        engine.create_table("people", schema()).expect("table");
        engine
            .insert_batch(
                "people",
                vec![row("ada", 1), row("grace", 2), row("linus", 3)],
            )
            .expect("rows");
        let checks = Cell::new(0_usize);

        let error = engine
            .select_limited_with_cancellation("people", &Condition::True, 10, || {
                let next = checks.get() + 1;
                checks.set(next);
                next >= 3
            })
            .expect_err("scan must be interrupted");

        assert!(matches!(error, RelationalError::ExecutionInterrupted));
        assert!(checks.get() >= 3);
    }

    #[test]
    fn invariant_code_catalog_has_exact_order_and_labels() {
        assert_eq!(RelationalInvariantCode::COUNT, 8);
        assert_eq!(
            RelationalInvariantCode::ALL,
            [
                RelationalInvariantCode::TableIdentifier,
                RelationalInvariantCode::Schema,
                RelationalInvariantCode::RowIdentifier,
                RelationalInvariantCode::RowSchema,
                RelationalInvariantCode::IndexDefinition,
                RelationalInvariantCode::IndexContents,
                RelationalInvariantCode::IdentifierAllocator,
                RelationalInvariantCode::UnexpectedRecord,
            ]
        );
        assert_eq!(
            RelationalInvariantCode::ALL.map(RelationalInvariantCode::machine_label),
            [
                "table_identifier",
                "schema",
                "row_identifier",
                "row_schema",
                "index_definition",
                "index_contents",
                "identifier_allocator",
                "unexpected_record",
            ]
        );
    }

    fn schema() -> Schema {
        Schema::new(vec![
            Column::new("name", ColumnType::String, false).expect("valid column"),
            Column::new("rank", ColumnType::Integer, false).expect("valid column"),
        ])
        .expect("valid schema")
    }

    fn row(name: &str, rank: i64) -> Row {
        let mut row = Row::new();
        row.insert("name", Value::String(name.to_owned()))
            .expect("valid field");
        row.insert("rank", Value::Int(rank)).expect("valid field");
        row
    }

    fn violation_code(error: RelationalError) -> RelationalInvariantCode {
        match error {
            RelationalError::InvariantViolation(violation) => violation.code(),
            other => panic!("expected invariant violation, got {other}"),
        }
    }

    fn audit_codes(report: &RelationalInvariantReport) -> Vec<RelationalInvariantCode> {
        report
            .violations()
            .iter()
            .map(RelationalInvariantViolation::code)
            .collect()
    }

    fn inject_record_violations(store: &MemoryStore, engine: &RelationalEngine<MemoryStore>) {
        engine
            .create_table("a_allocator", schema())
            .expect("create allocator table");
        engine
            .insert("a_allocator", row("ada", 1))
            .expect("insert allocator row");
        let mut allocator_metadata = engine.metadata("a_allocator").expect("metadata");
        allocator_metadata.next_row_id = 1;
        store
            .put(
                metadata_key("a_allocator"),
                encode_metadata(&allocator_metadata).expect("encode allocator metadata"),
            )
            .expect("inject allocator regression");

        let mut invalid_index_metadata = TableMetadata::new(schema());
        invalid_index_metadata.indexes.insert("missing".to_owned());
        store
            .put(
                metadata_key("b_bad_index_definition"),
                encode_metadata(&invalid_index_metadata).expect("encode index metadata"),
            )
            .expect("inject invalid index definition");
        store
            .put(
                metadata_key("bad-name"),
                encode_metadata(&TableMetadata::new(schema())).expect("encode table metadata"),
            )
            .expect("inject invalid table identifier");

        let mut row_metadata = TableMetadata::new(schema());
        row_metadata.next_row_id = 2;
        store
            .put(
                metadata_key("c_bad_row_identifier"),
                encode_metadata(&row_metadata).expect("encode row metadata"),
            )
            .expect("inject row metadata");
        store
            .put(
                "table:c_bad_row_identifier:row:1".to_owned(),
                encode_row(&row("grace", 2)).expect("encode row"),
            )
            .expect("inject noncanonical row key");
        store
            .put(
                metadata_key("d_bad_row_schema"),
                encode_metadata(&row_metadata).expect("encode row metadata"),
            )
            .expect("inject malformed row metadata");
        store
            .put(
                row_key("d_bad_row_schema", RowId::new(1)),
                TensorData::new(),
            )
            .expect("inject malformed row");
    }

    fn inject_index_violations(store: &MemoryStore, engine: &RelationalEngine<MemoryStore>) {
        engine
            .create_table("e_missing_index", schema())
            .expect("create missing-index table");
        engine
            .insert("e_missing_index", row("katherine", 3))
            .expect("insert indexed row");
        engine
            .create_index("e_missing_index", "rank")
            .expect("create missing index");
        store
            .delete(
                &index_key("e_missing_index", "rank", &Value::Int(3)).expect("missing index key"),
            )
            .expect("remove required index entry");

        engine
            .create_table("f_orphan_index", schema())
            .expect("create orphan-index table");
        engine
            .create_index("f_orphan_index", "rank")
            .expect("create orphan index");
        store
            .put(
                index_key("f_orphan_index", "rank", &Value::Int(4)).expect("orphan index key"),
                encode_index_pointers(&[]),
            )
            .expect("inject orphan index entry");

        engine
            .create_table("g_malformed_index", schema())
            .expect("create malformed-index table");
        engine
            .create_index("g_malformed_index", "rank")
            .expect("create malformed index");
        store
            .put(
                index_key("g_malformed_index", "rank", &Value::Int(5))
                    .expect("malformed index key"),
                TensorData::new(),
            )
            .expect("inject malformed index entry");
    }

    #[test]
    fn audit_reports_empty_minimal_and_populated_state_counts() {
        let engine = RelationalEngine::new(MemoryStore::new());
        let empty = engine.audit_invariants().expect("audit empty state");
        assert_eq!(empty, RelationalInvariantReport::default());
        assert!(empty.is_valid());

        engine
            .create_table("people", schema())
            .expect("create table");
        let minimal = engine.audit_invariants().expect("audit minimal state");
        assert_eq!(minimal.tables(), 1);
        assert_eq!(minimal.rows(), 0);
        assert_eq!(minimal.indexes(), 0);
        assert_eq!(minimal.index_entries(), 0);
        assert!(minimal.is_valid());

        engine
            .insert_batch("people", vec![row("ada", 1), row("grace", 2)])
            .expect("insert rows");
        engine.create_index("people", "rank").expect("create index");
        let populated = engine.audit_invariants().expect("audit populated state");
        assert_eq!(populated.tables(), 1);
        assert_eq!(populated.rows(), 2);
        assert_eq!(populated.indexes(), 1);
        assert_eq!(populated.index_entries(), 2);
        assert!(populated.is_valid());
        assert_eq!(engine.audit_invariants().expect("repeat audit"), populated);
    }

    #[test]
    fn audit_aggregates_every_violation_class_in_deterministic_order() {
        let store = MemoryStore::new();
        let engine = RelationalEngine::new(store.clone());
        inject_record_violations(&store, &engine);
        inject_index_violations(&store, &engine);
        store
            .put(metadata_key("h_bad_schema"), TensorData::new())
            .expect("inject malformed metadata");
        store
            .put(
                "table:ghost:row:00000000000000000001".to_owned(),
                TensorData::new(),
            )
            .expect("inject unexpected record");

        let report = engine.audit_invariants().expect("audit corrupt state");
        assert_eq!(report.tables(), 9);
        assert_eq!(report.rows(), 4);
        assert_eq!(report.indexes(), 4);
        assert_eq!(report.index_entries(), 2);
        assert_eq!(
            audit_codes(&report),
            [
                RelationalInvariantCode::IdentifierAllocator,
                RelationalInvariantCode::IndexDefinition,
                RelationalInvariantCode::TableIdentifier,
                RelationalInvariantCode::RowIdentifier,
                RelationalInvariantCode::RowSchema,
                RelationalInvariantCode::IndexContents,
                RelationalInvariantCode::IndexContents,
                RelationalInvariantCode::IndexContents,
                RelationalInvariantCode::Schema,
                RelationalInvariantCode::UnexpectedRecord,
            ]
        );
        assert!(!report.is_valid());
        assert_eq!(
            engine.audit_invariants().expect("repeat corrupt audit"),
            report
        );
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("check must fail")),
            RelationalInvariantCode::IdentifierAllocator
        );
    }

    #[test]
    fn audit_reports_provable_index_failure_with_a_malformed_sibling_row() {
        let store = MemoryStore::new();
        let engine = RelationalEngine::new(store.clone());
        engine
            .create_table("people", schema())
            .expect("create table");
        engine
            .insert_batch("people", vec![row("ada", 1), row("grace", 2)])
            .expect("insert rows");
        engine.create_index("people", "rank").expect("create index");
        store
            .put(row_key("people", RowId::new(1)), TensorData::new())
            .expect("inject malformed row");
        store
            .delete(&index_key("people", "rank", &Value::Int(2)).expect("index key"))
            .expect("remove required index entry");

        let report = engine.audit_invariants().expect("audit state");
        assert_eq!(
            audit_codes(&report),
            [
                RelationalInvariantCode::RowSchema,
                RelationalInvariantCode::IndexContents,
            ]
        );
        assert_eq!(
            report.violations()[1].message(),
            "required index record is missing"
        );
    }

    #[test]
    fn invariant_report_is_deterministic_for_valid_state() {
        let engine = RelationalEngine::new(MemoryStore::new());
        assert_eq!(
            engine.check_invariants().expect("empty state is valid"),
            RelationalInvariantReport::default()
        );
        engine
            .create_table("people", schema())
            .expect("create table");
        engine
            .insert_batch("people", vec![row("ada", 1), row("grace", 2)])
            .expect("insert rows");
        engine.create_index("people", "rank").expect("create index");

        let report = engine.check_invariants().expect("state is valid");
        assert_eq!(report.tables(), 1);
        assert_eq!(report.rows(), 2);
        assert_eq!(report.indexes(), 1);
        assert_eq!(report.index_entries(), 2);
        assert_eq!(engine.check_invariants().expect("repeat audit"), report);
    }

    #[test]
    fn invariant_checker_classifies_schema_row_and_identifier_corruption() {
        let store = MemoryStore::new();
        let engine = RelationalEngine::new(store.clone());
        engine
            .create_table("people", schema())
            .expect("create table");
        engine.insert("people", row("ada", 1)).expect("insert row");

        let mut incomplete = TensorData::new();
        incomplete
            .insert(
                "name".to_owned(),
                TensorValue::Scalar(Value::String("ada".to_owned())),
            )
            .expect("valid tensor field");
        store
            .put(row_key("people", RowId::new(1)), incomplete)
            .expect("inject incomplete row");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("row must fail")),
            RelationalInvariantCode::RowSchema
        );

        store
            .put(
                row_key("people", RowId::new(1)),
                encode_row(&row("ada", 1)).expect("encode"),
            )
            .expect("restore row");
        let mut metadata = engine.metadata("people").expect("metadata");
        metadata.next_row_id = 1;
        store
            .put(
                metadata_key("people"),
                encode_metadata(&metadata).expect("encode"),
            )
            .expect("inject allocator");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("allocator must fail")),
            RelationalInvariantCode::IdentifierAllocator
        );

        store
            .put(
                "_meta:table:bad-name".to_owned(),
                encode_metadata(&TableMetadata::new(schema())).expect("encode"),
            )
            .expect("inject invalid identifier");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("identifier must fail")),
            RelationalInvariantCode::TableIdentifier
        );
    }

    #[test]
    fn invariant_checker_detects_missing_index_and_orphan_records() {
        let store = MemoryStore::new();
        let engine = RelationalEngine::new(store.clone());
        engine
            .create_table("people", schema())
            .expect("create table");
        engine.insert("people", row("ada", 1)).expect("insert row");
        engine.create_index("people", "rank").expect("create index");
        let index_storage_key = index_key("people", "rank", &Value::Int(1)).expect("index key");
        store.delete(&index_storage_key).expect("remove index");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("index must fail")),
            RelationalInvariantCode::IndexContents
        );

        engine
            .rebuild_index("people", "rank")
            .expect("restore index");
        store
            .put(
                "table:ghost:row:00000000000000000001".to_owned(),
                TensorData::new(),
            )
            .expect("inject orphan");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("orphan must fail")),
            RelationalInvariantCode::UnexpectedRecord
        );
    }

    #[test]
    fn invariant_checker_classifies_stored_schema_row_id_and_index_definition() {
        let store = MemoryStore::new();
        let engine = RelationalEngine::new(store.clone());
        engine
            .create_table("people", schema())
            .expect("create table");
        let mut metadata = engine.metadata("people").expect("metadata");
        metadata.schema.columns.clear();
        store
            .put(
                metadata_key("people"),
                encode_metadata(&metadata).expect("encode metadata"),
            )
            .expect("inject schema");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("schema must fail")),
            RelationalInvariantCode::Schema
        );

        let metadata = TableMetadata::new(schema());
        store
            .put(
                metadata_key("people"),
                encode_metadata(&metadata).expect("encode metadata"),
            )
            .expect("restore metadata");
        store
            .put(
                "table:people:row:1".to_owned(),
                encode_row(&row("ada", 1)).expect("encode row"),
            )
            .expect("inject row identifier");
        assert_eq!(
            violation_code(engine.check_invariants().expect_err("row id must fail")),
            RelationalInvariantCode::RowIdentifier
        );

        store
            .delete("table:people:row:1")
            .expect("remove invalid row");
        let mut metadata = TableMetadata::new(schema());
        metadata.indexes.insert("missing".to_owned());
        store
            .put(
                metadata_key("people"),
                encode_metadata(&metadata).expect("encode metadata"),
            )
            .expect("inject index definition");
        assert_eq!(
            violation_code(
                engine
                    .check_invariants()
                    .expect_err("index definition must fail")
            ),
            RelationalInvariantCode::IndexDefinition
        );
    }
}
