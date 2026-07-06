//! Authoritative entities exposed through structured, graph, and vector views.

use std::collections::BTreeMap;

use moirai_core_types::ScalarValue;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ordered scalar properties belonging to an entity.
pub type Properties = BTreeMap<String, ScalarValue>;

/// A validated canonical entity identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityKey(String);

impl EntityKey {
    /// Creates a canonical key.
    ///
    /// # Errors
    ///
    /// Returns [`UnifiedError::InvalidEntityKey`] for an empty key, a key
    /// without a namespace separator, or a key containing control characters.
    pub fn new(value: impl Into<String>) -> Result<Self, UnifiedError> {
        let value = value.into();
        if value.is_empty()
            || !value.contains(':')
            || value.chars().any(char::is_control)
            || value.starts_with('_')
        {
            return Err(UnifiedError::InvalidEntityKey(value));
        }
        Ok(Self(value))
    }

    /// Returns the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors raised by authoritative entity operations.
#[derive(Debug, Error)]
pub enum UnifiedError {
    /// A canonical key is malformed.
    #[error("invalid entity key: {0}")]
    InvalidEntityKey(String),
}
