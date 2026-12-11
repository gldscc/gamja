use super::{PolicyDocument, SpecError, SpecErrorKind, StackSpec, ValidatedStack};
use serde_json::Value;
use std::fmt;

pub const MAX_SPEC_BYTES: usize = 1024 * 1024;

/// Parse the shared serde form. Keep parser diagnostics free of supplied values
/// (which might include a rejected plaintext credential).
pub fn parse_toml(input: &str) -> Result<StackSpec, SpecError> {
    if input.len() > MAX_SPEC_BYTES {
        return Err(SpecError::new(
            "",
            SpecErrorKind::InputTooLarge,
            "stack TOML exceeds 1 MiB",
        ));
    }
    let mut spec = toml::from_str(input).map_err(|error| {
        let message = if let Some(span) = error.span() {
            format!("invalid stack TOML at bytes {}..{}", span.start, span.end)
        } else {
            "invalid stack TOML".to_owned()
        };
        SpecError::new("", SpecErrorKind::Parse, message)
    })?;
    canonicalize_policies(&mut spec);
    Ok(spec)
}

/// Encode the canonical stack wire form. IAM documents use the existing JSON
/// string representation in TOML because JSON values (e.g. null) do not all
/// have a native TOML encoding. Both inline and JSON-string input normalize to
/// the same policy object; no new policy grammar is introduced.
pub fn to_toml(spec: &StackSpec) -> String {
    let mut wire = spec.clone();
    canonicalize_policies(&mut wire);
    for policy in wire.policies_mut() {
        if let PolicyDocument::Object(value) = policy {
            sort_json(value);
            *policy = PolicyDocument::JsonString(value.to_string());
        }
    }
    match toml::to_string_pretty(&wire) {
        Ok(value) => value,
        Err(_) => unreachable!("canonical stack fields are TOML-serializable"),
    }
}

pub(super) fn canonicalize_policies(spec: &mut StackSpec) {
    for policy in spec.policies_mut() {
        if let PolicyDocument::JsonString(raw) = policy
            && let Ok(value) = serde_json::from_str(raw)
        {
            *policy = PolicyDocument::Object(value);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpecDigest([u8; 32]);

impl SpecDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for SpecDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&model::hex::encode(&self.0))
    }
}

/// SHA-256 over the canonical JSON wire representation (lexicographic keys
/// at every depth, including embedded policy documents).
pub fn digest(stack: &ValidatedStack) -> SpecDigest {
    let mut value = match serde_json::to_value(stack.as_spec()) {
        Ok(value) => value,
        Err(_) => unreachable!("validated StackSpec is JSON-serializable"),
    };
    sort_json(&mut value);
    SpecDigest(model::crypto::sha256(value.to_string().as_bytes()))
}

fn sort_json(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.sort_keys();
            for child in map.values_mut() {
                sort_json(child);
            }
        }
        Value::Array(items) => {
            for child in items {
                sort_json(child);
            }
        }
        _ => {}
    }
}

/// The generated CRD schema must not ask the API server to apply defaults.
pub fn json_schema() -> Value {
    let schema = schemars::schema_for!(StackSpec);
    let mut value = schema.to_value();
    strip_defaults(&mut value);
    sort_json(&mut value);
    value
}

fn strip_defaults(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("default");
            for child in map.values_mut() {
                strip_defaults(child);
            }
        }
        Value::Array(items) => {
            for child in items {
                strip_defaults(child);
            }
        }
        _ => {}
    }
}
