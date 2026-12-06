//! Pure safe-Rust secret wrapper without external dependencies or `unsafe` code.
//!
//! Provides a workspace-wide single source of truth for redacted secret strings
//! (`SecretString`) backed by `model::crypto::ct_eq` constant-time equality.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt,
    hint::black_box,
    sync::atomic::{Ordering, compiler_fence},
};

/// Placeholder emitted whenever a [`SecretString`] is formatted or serialized.
pub const REDACTED: &str = "[REDACTED]";

/// Mask a secret string for safe display and API responses without leaking key material.
pub fn mask_secret(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let char_count = raw.chars().count();
    if char_count <= 4 {
        return "****".to_owned();
    }
    let suffix: String = raw
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("****{suffix}")
}

/// Heap-backed secret string with best-effort pure safe-Rust buffer zeroization on `Drop`,
/// constant-time equality, and redacted `Debug`, `Display`, and `Serialize` output.
#[derive(Clone, Default)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a raw secret string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly expose the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Return the byte length of the wrapped secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` if the secret is empty or contains only whitespace.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    /// Best-effort overwrite of the active heap buffer with zeroes in pure safe Rust.
    pub fn zeroize(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        black_box(&mut bytes);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        model::crypto::ct_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(REDACTED)
    }
}

/// Serialize a [`SecretString`] with its raw secret value preserved for explicit wire/persistence schemas.
pub fn serialize_exposed<S>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(secret.expose_secret())
}

/// Serialize an `Option<SecretString>` with its raw secret value preserved for explicit wire/persistence schemas.
pub fn serialize_option_exposed<S>(
    secret: &Option<SecretString>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match secret {
        Some(value) => serializer.serialize_some(value.expose_secret()),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_display_and_serialize_and_supports_deserialize() {
        let raw = "sk-live-super-secret-value-987654";
        let secret = SecretString::new(raw);

        assert_eq!(secret.expose_secret(), raw);
        assert_eq!(secret.len(), raw.len());
        assert!(!secret.is_empty());

        let dbg = format!("{secret:?}");
        let disp = format!("{secret}");
        assert_eq!(dbg, REDACTED);
        assert_eq!(disp, REDACTED);
        assert!(!dbg.contains(raw));
        assert!(!disp.contains(raw));

        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(json, "\"[REDACTED]\"");
        assert!(!json.contains(raw));

        let parsed: SecretString = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
        assert_eq!(parsed, secret);
        assert_eq!(parsed.expose_secret(), raw);
    }

    #[test]
    fn secret_string_equality_conversions_blank_checks_and_zeroize() {
        let a = SecretString::from("token-alpha-1");
        let b = SecretString::from(String::from("token-alpha-1"));
        let c = SecretString::new("token-alpha-2");
        let d = SecretString::new("token-alpha-10");

        assert_eq!(a, b);
        assert_eq!(a.clone(), b);
        assert_ne!(a, c);
        assert_ne!(a, d);

        assert!(SecretString::default().is_empty());
        assert_eq!(format!("{:?}", SecretString::default()), REDACTED);
        assert!(SecretString::new("   \t\n ").is_empty());

        let mut wiped = SecretString::new("ephemeral-secret");
        assert!(!wiped.is_empty());
        wiped.zeroize();
        assert_eq!(wiped.expose_secret(), "");
        assert_eq!(wiped.len(), 0);
        assert!(wiped.is_empty());
    }

    #[test]
    fn serialize_exposed_helpers_preserve_wire_values() {
        #[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
        struct Wire {
            #[serde(serialize_with = "serialize_exposed")]
            required: SecretString,
            #[serde(default, serialize_with = "serialize_option_exposed")]
            optional: Option<SecretString>,
        }

        let wire = Wire {
            required: SecretString::new("raw-secret-1"),
            optional: Some(SecretString::new("raw-secret-2")),
        };
        let dbg = format!("{wire:?}");
        assert!(!dbg.contains("raw-secret-1") && !dbg.contains("raw-secret-2"));
        let json = serde_json::to_string(&wire).unwrap();
        assert!(json.contains("\"raw-secret-1\"") && json.contains("\"raw-secret-2\""));
        let decoded: Wire = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, wire);
    }
}
