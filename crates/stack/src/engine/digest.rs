//! Canonical JSON serialization and SHA-256 digest helpers for the reconcile engine.

use crate::engine::error::EngineError;
use crate::engine::types::Digest;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// Recursively normalizes a JSON value so object keys are emitted in deterministic sorted order.
fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k, v);
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        primitive => primitive,
    }
}

/// Serializes any `Serialize` value into canonical compact JSON bytes with recursively sorted keys.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    let raw = serde_json::to_value(value).map_err(|e| EngineError::Serialization(e.to_string()))?;
    let normalized = canonicalize_value(raw);
    serde_json::to_vec(&normalized).map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Computes the lowercase hex SHA-256 digest of a value's canonical JSON representation.
pub fn canonical_json_digest<T: Serialize>(value: &T) -> Result<Digest, EngineError> {
    let bytes = canonical_json_bytes(value)?;
    let hash = Sha256::digest(&bytes);
    Ok(Digest(model::hex::encode(&hash)))
}
