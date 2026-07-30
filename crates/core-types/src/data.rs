use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thiserror::Error;

use crate::{DenseVector, SparseVector};

/// Maximum number of fields in one authoritative record.
pub const MAX_TENSOR_FIELDS: usize = 1_024;

/// A finite 64-bit floating-point value.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Creates a value when `value` is neither NaN nor infinite.
    ///
    /// # Errors
    ///
    /// Returns [`TensorDataError::NonFiniteFloat`] for non-finite input.
    pub fn new(value: f64) -> Result<Self, TensorDataError> {
        if value.is_finite() {
            Ok(Self(if value == 0.0 { 0.0 } else { value }))
        } else {
            Err(TensorDataError::NonFiniteFloat)
        }
    }

    /// Returns the contained floating-point value.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl TryFrom<f64> for FiniteF64 {
    type Error = TensorDataError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<FiniteF64> for f64 {
    fn from(value: FiniteF64) -> Self {
        value.get()
    }
}

impl<'de> Deserialize<'de> for FiniteF64 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = f64::deserialize(deserializer)?;
        Self::new(value).map_err(D::Error::custom)
    }
}

/// Scalar data supported by a tensor record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarValue {
    /// An explicitly absent value.
    Null,
    /// A Boolean value.
    Bool(bool),
    /// A signed 64-bit integer.
    Int(i64),
    /// A finite 64-bit floating-point value.
    Float(FiniteF64),
    /// UTF-8 text.
    String(String),
    /// Arbitrary bytes.
    Bytes(Vec<u8>),
}

/// A value stored in a named tensor field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TensorValue {
    /// A scalar value.
    Scalar(ScalarValue),
    /// A validated dense vector.
    DenseVector(DenseVector),
    /// A validated sparse vector.
    SparseVector(SparseVector),
    /// A logical pointer to another key.
    Pointer(String),
    /// Logical pointers to other keys.
    Pointers(Vec<String>),
}

impl TensorValue {
    fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Scalar(ScalarValue::String(value)) | Self::Pointer(value) => value.len(),
            Self::Scalar(ScalarValue::Bytes(value)) => value.len(),
            Self::DenseVector(value) => value.len().saturating_mul(size_of::<f32>()),
            Self::SparseVector(value) => value
                .len()
                .saturating_mul(size_of::<u32>() + size_of::<f32>()),
            Self::Pointers(values) => values
                .iter()
                .map(String::len)
                .sum::<usize>()
                .saturating_add(values.len().saturating_mul(size_of::<String>())),
            Self::Scalar(_) => 0,
        }
    }
}

/// An ordered collection of named tensor fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TensorData {
    fields: BTreeMap<String, TensorValue>,
}

impl TensorData {
    /// Creates an empty record.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }

    /// Inserts a field and returns the previous value, if present.
    ///
    /// # Errors
    ///
    /// Returns [`TensorDataError::EmptyFieldName`] when `name` is empty, or
    /// [`TensorDataError::TooManyFields`] when a new field would exceed the
    /// supported record shape.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        value: TensorValue,
    ) -> Result<Option<TensorValue>, TensorDataError> {
        let name = name.into();
        if name.is_empty() {
            return Err(TensorDataError::EmptyFieldName);
        }
        if !self.fields.contains_key(&name) && self.fields.len() >= MAX_TENSOR_FIELDS {
            return Err(TensorDataError::TooManyFields {
                maximum: MAX_TENSOR_FIELDS,
            });
        }
        Ok(self.fields.insert(name, value))
    }

    /// Returns a field by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TensorValue> {
        self.fields.get(name)
    }

    /// Removes a field and returns its value, if present.
    pub fn remove(&mut self, name: &str) -> Option<TensorValue> {
        self.fields.remove(name)
    }

    /// Iterates over fields in lexical name order.
    #[must_use]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &TensorValue)> {
        self.fields
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// Returns the number of fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Reports whether the record contains no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Estimates heap bytes owned directly by names and field values.
    #[must_use]
    pub fn estimated_heap_bytes(&self) -> usize {
        self.fields.iter().fold(0, |total, (name, value)| {
            total
                .saturating_add(name.len())
                .saturating_add(value.estimated_heap_bytes())
        })
    }
}

/// Errors raised while constructing tensor data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TensorDataError {
    /// Field names must be non-empty.
    #[error("field name must not be empty")]
    EmptyFieldName,
    /// Records have a bounded number of fields.
    #[error("record has more than {maximum} fields")]
    TooManyFields {
        /// Supported field count.
        maximum: usize,
    },
    /// Floating-point values must be finite.
    #[error("floating-point value must be finite")]
    NonFiniteFloat,
}
