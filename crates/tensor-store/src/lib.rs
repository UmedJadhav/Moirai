//! Thread-safe ordered storage for tensor records.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    sync::{Arc, RwLock},
};

use moirai_core_types::{MAX_TENSOR_FIELDS, TensorData};
use thiserror::Error;

/// Maximum UTF-8 byte length of a storage key.
pub const MAX_KEY_BYTES: usize = 1_024;

/// Maximum serialized byte length of an authoritative record.
pub const MAX_RECORD_BYTES: usize = 256 * 1_024;

/// A cloneable key-value contract that returns owned record snapshots.
pub trait KeyValueStore: Clone + Send + Sync + 'static {
    /// Returns the current value associated with `key`.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is empty or storage cannot be accessed.
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError>;

    /// Stores `value` and returns the previous value associated with `key`.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is empty or storage cannot be accessed.
    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError>;

    /// Deletes `key` and returns the previous value, if present.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is empty or storage cannot be accessed.
    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError>;

    /// Returns owned key-value snapshots whose keys begin with `prefix`.
    ///
    /// Results are ordered lexicographically by key. An empty prefix scans all
    /// records.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be accessed.
    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError>;

    /// Returns owned prefix-matching records, stopping before the next record
    /// when `should_cancel` requests cancellation.
    ///
    /// A `None` result means cancellation was observed and no partial snapshot
    /// is published. Implementations should override this method when they can
    /// check cancellation while materializing their native scan.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be accessed.
    fn scan_prefix_with_cancellation(
        &self,
        prefix: &str,
        should_cancel: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<(String, TensorData)>>, StoreError> {
        if should_cancel() {
            return Ok(None);
        }
        let records = self.scan_prefix(prefix)?;
        if should_cancel() {
            Ok(None)
        } else {
            Ok(Some(records))
        }
    }

    /// Applies mutations as one logical operation and returns previous values.
    ///
    /// The default implementation records inverse operations and rolls back a
    /// partially applied batch when a mutation fails. Stores with a stronger
    /// native atomicity mechanism should override this method.
    ///
    /// # Errors
    ///
    /// Returns an error when a key is invalid, a mutation fails, or rollback
    /// cannot restore the prior state.
    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        for mutation in mutations {
            validate_mutation(mutation)?;
        }

        let mut previous = Vec::with_capacity(mutations.len());
        let mut undo = Vec::with_capacity(mutations.len());
        for mutation in mutations {
            let result = match mutation {
                StoreMutation::Put { key, value } => self.put(key.clone(), value.clone()),
                StoreMutation::Delete { key } => self.delete(key),
            };
            match result {
                Ok(old_value) => {
                    if let Some(inverse) = mutation.inverse(old_value.clone()) {
                        undo.push(inverse);
                    }
                    previous.push(old_value);
                }
                Err(error) => {
                    for inverse in undo.iter().rev() {
                        let rollback = match inverse {
                            StoreMutation::Put { key, value } => {
                                self.put(key.clone(), value.clone()).map(|_| ())
                            }
                            StoreMutation::Delete { key } => self.delete(key).map(|_| ()),
                        };
                        if rollback.is_err() {
                            return Err(StoreError::RollbackFailed);
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(previous)
    }
}

/// A single operation in an atomic storage batch.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreMutation {
    /// Insert or replace a record.
    Put {
        /// Record key.
        key: String,
        /// New record value.
        value: TensorData,
    },
    /// Delete a record if it exists.
    Delete {
        /// Record key.
        key: String,
    },
}

impl StoreMutation {
    fn key(&self) -> &str {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }

    fn inverse(&self, previous: Option<TensorData>) -> Option<Self> {
        match previous {
            Some(value) => Some(Self::Put {
                key: self.key().to_owned(),
                value,
            }),
            None if matches!(self, Self::Put { .. }) => Some(Self::Delete {
                key: self.key().to_owned(),
            }),
            None => None,
        }
    }
}

/// A cloneable, thread-safe, ordered in-memory store.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    records: Arc<RwLock<BTreeMap<String, TensorData>>>,
}

impl MemoryStore {
    /// Creates an empty store independent from every existing store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of records currently stored.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be accessed.
    pub fn len(&self) -> Result<usize, StoreError> {
        self.records
            .read()
            .map(|records| records.len())
            .map_err(|_| StoreError::LockPoisoned)
    }

    /// Reports whether the store currently contains no records.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot be accessed.
    pub fn is_empty(&self) -> Result<bool, StoreError> {
        self.len().map(|length| length == 0)
    }
}

impl KeyValueStore for MemoryStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        validate_key(key)?;
        self.records
            .read()
            .map_err(|_| StoreError::LockPoisoned)
            .map(|records| records.get(key).cloned())
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        validate_key(&key)?;
        validate_value(&value)?;
        self.records
            .write()
            .map_err(|_| StoreError::LockPoisoned)
            .map(|mut records| records.insert(key, value))
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        validate_key(key)?;
        self.records
            .write()
            .map_err(|_| StoreError::LockPoisoned)
            .map(|mut records| records.remove(key))
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        let records = self.records.read().map_err(|_| StoreError::LockPoisoned)?;
        Ok(records
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    fn scan_prefix_with_cancellation(
        &self,
        prefix: &str,
        should_cancel: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Vec<(String, TensorData)>>, StoreError> {
        let records = self.records.read().map_err(|_| StoreError::LockPoisoned)?;
        let mut snapshot = Vec::new();
        for (key, value) in records
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
        {
            if should_cancel() {
                return Ok(None);
            }
            snapshot.push((key.clone(), value.clone()));
        }
        Ok(Some(snapshot))
    }

    fn apply_batch(
        &self,
        mutations: &[StoreMutation],
    ) -> Result<Vec<Option<TensorData>>, StoreError> {
        for mutation in mutations {
            validate_mutation(mutation)?;
        }
        let mut records = self.records.write().map_err(|_| StoreError::LockPoisoned)?;
        let mut previous = Vec::with_capacity(mutations.len());
        for mutation in mutations {
            previous.push(match mutation {
                StoreMutation::Put { key, value } => records.insert(key.clone(), value.clone()),
                StoreMutation::Delete { key } => records.remove(key),
            });
        }
        Ok(previous)
    }
}

/// Validates a storage key against the supported envelope.
///
/// # Errors
///
/// Returns an error when the key is empty or exceeds [`MAX_KEY_BYTES`].
pub fn validate_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() {
        Err(StoreError::EmptyKey)
    } else if key.len() > MAX_KEY_BYTES {
        Err(StoreError::KeyTooLong {
            maximum: MAX_KEY_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Validates a record against the supported envelope.
///
/// # Errors
///
/// Returns an error when the record has too many fields or its serialized form
/// exceeds [`MAX_RECORD_BYTES`].
pub fn validate_value(value: &TensorData) -> Result<(), StoreError> {
    if value.len() > MAX_TENSOR_FIELDS {
        return Err(StoreError::TooManyFields {
            maximum: MAX_TENSOR_FIELDS,
        });
    }
    let mut writer = BoundedWriter::new(MAX_RECORD_BYTES);
    serde_json::to_writer(&mut writer, value).map_err(|_| StoreError::RecordTooLarge {
        maximum: MAX_RECORD_BYTES,
    })?;
    Ok(())
}

/// Validates every key and value carried by a storage mutation.
///
/// # Errors
///
/// Returns an error when the mutation exceeds the supported envelope.
pub fn validate_mutation(mutation: &StoreMutation) -> Result<(), StoreError> {
    validate_key(mutation.key())?;
    if let StoreMutation::Put { value, .. } = mutation {
        validate_value(value)?;
    }
    Ok(())
}

struct BoundedWriter {
    written: usize,
    maximum: usize,
}

impl BoundedWriter {
    const fn new(maximum: usize) -> Self {
        Self {
            written: 0,
            maximum,
        }
    }
}

impl Write for BoundedWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let projected = self
            .written
            .checked_add(buffer.len())
            .ok_or_else(|| io::Error::other("serialized record size overflow"))?;
        if projected > self.maximum {
            return Err(io::Error::other(
                "serialized record exceeds supported maximum",
            ));
        }
        self.written = projected;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Errors raised by a key-value store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// Keys are required to be non-empty.
    #[error("key must not be empty")]
    EmptyKey,
    /// Keys have a bounded UTF-8 byte length.
    #[error("key is longer than {maximum} bytes")]
    KeyTooLong {
        /// Supported byte length.
        maximum: usize,
    },
    /// Records have a bounded number of fields.
    #[error("record has more than {maximum} fields")]
    TooManyFields {
        /// Supported field count.
        maximum: usize,
    },
    /// Records have a bounded serialized representation.
    #[error("serialized record is larger than {maximum} bytes")]
    RecordTooLarge {
        /// Supported byte length.
        maximum: usize,
    },
    /// A panic occurred while the in-memory store lock was held.
    #[error("store lock is poisoned")]
    LockPoisoned,
    /// An inverse operation failed while restoring a partially applied batch.
    #[error("storage batch rollback failed")]
    RollbackFailed,
    /// A durable backend operation failed.
    #[error("durable backend operation failed")]
    DurabilityFailure,
}
