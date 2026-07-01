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
}
