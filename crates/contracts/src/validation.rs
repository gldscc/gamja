//! Single-source-of-truth validation helpers for identifiers, bucket names,
//! object keys, POSIX shared paths, OCI repositories, and bounded UTF-8 strings.

use model::{Error, Result};

/// Maximum UTF-8 byte length of a TOML/JSON configuration file read by daemons, gateways, or CLI.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length of an object key across storage, pool, and gateways.
pub const MAX_OBJECT_KEY_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a single POSIX path component.
pub const MAX_POSIX_COMPONENT_BYTES: usize = 255;

/// Maximum ASCII byte length of a standard bucket label.
pub const MAX_BUCKET_NAME_BYTES: usize = 63;

/// Maximum ASCII byte length of a standard resource or URL path segment identifier.
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// Maximum ASCII byte length of an OCI repository name.
pub const MAX_REPO_NAME_BYTES: usize = 255;

/// Maximum ASCII byte length of a validated branch identifier.
pub const MAX_BRANCH_ID_BYTES: usize = 128;

/// Trim surrounding whitespace and return `Some(trimmed)` when non-empty and within `max_bytes`.
pub fn trim_non_empty_max_len(raw: &str, max_bytes: usize) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        None
    } else {
        Some(trimmed)
    }
}

/// Validate that `value` is non-empty and has byte length `<= max_bytes`.
pub fn validate_non_empty_len(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate that `value` has byte length `<= max_bytes` (empty values allowed).
pub fn validate_max_len(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.len() > max_bytes {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate that `value` has byte length `<= max_bytes` and contains no Unicode control characters.
pub fn validate_no_control_chars(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate that `value` is non-empty, `<= max_bytes`, and contains no Unicode control characters.
pub fn validate_non_empty_no_control_chars(
    value: &str,
    max_bytes: usize,
    err: &'static str,
) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidArgument(err));
    }
    validate_no_control_chars(value, max_bytes, err)
}

/// Validate an ASCII identifier (`1..=max_bytes`, `[A-Za-z0-9._-]`, neither `"."` nor `".."`).
pub fn validate_identifier(id: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if id.is_empty()
        || id.len() > max_bytes
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate a standard `1..=128`-byte URL path segment or resource identifier.
pub fn validate_segment_id(id: &str) -> Result<()> {
    validate_identifier(id, MAX_IDENTIFIER_BYTES, "invalid resource identifier")
}

/// Validate that an object key contains `1..=4096` UTF-8 bytes.
pub fn validate_object_key_len(key: &str) -> Result<()> {
    validate_non_empty_len(
        key,
        MAX_OBJECT_KEY_BYTES,
        "key must contain 1..=4096 UTF-8 bytes",
    )
}

/// Validate an object key is `1..=4096` bytes, NUL-free, and has no `".."` path traversal segment.
pub fn validate_object_key_no_traversal(key: &str, err: &'static str) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
        || key.contains('\0')
        || key.split('/').any(|seg| seg == "..")
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate a shared POSIX-backed object key (`1..=4096` bytes total, each `/`-separated
/// component non-empty, `<= 255` bytes, NUL-free, and neither `"."` nor `".."`).
pub fn validate_posix_object_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
        || key.split('/').any(|component| {
            component.is_empty()
                || component.len() > MAX_POSIX_COMPONENT_BYTES
                || matches!(component, "." | "..")
                || component.contains('\0')
        })
    {
        return Err(Error::InvalidArgument(
            "shared keys require nonempty POSIX components, each <=255 bytes, total <=4096",
        ));
    }
    Ok(())
}

/// Validate a bucket label (`1..=63` ASCII `[a-z0-9.-]`).
pub fn validate_bucket_label(bucket: &str, err: &'static str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > MAX_BUCKET_NAME_BYTES
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate a source bucket identifier (`1..=max_bytes`, no `'/'`, no control characters).
pub fn validate_source_bucket(bucket: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > max_bytes
        || bucket.contains('/')
        || bucket.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Validate an OCI repository name (`1..=255` ASCII `[a-z0-9._-/]`, no leading/trailing/empty
/// or dot-traversal segments).
pub fn validate_oci_repository_name(repo: &str) -> Result<()> {
    if repo.is_empty()
        || repo.len() > MAX_REPO_NAME_BYTES
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || repo
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || !repo.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(Error::InvalidArgument("invalid OCI repository name"));
    }
    Ok(())
}

/// Validate a branch identifier (`1..=128` ASCII `[a-zA-Z0-9._/-]`, no leading/trailing/empty
/// or `.`/`..` path segments).
pub fn validate_branch_id(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_BRANCH_ID_BYTES {
        return Err(Error::InvalidArgument(
            "branch_id must be 1..=128 ASCII bytes",
        ));
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(Error::InvalidArgument(
            "branch_id must not have leading, trailing, or consecutive '/'",
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(Error::InvalidArgument(
            "branch_id must contain only ASCII [a-zA-Z0-9._/-]",
        ));
    }
    for segment in s.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::InvalidArgument(
                "branch_id must not contain empty, '.', or '..' segments",
            ));
        }
    }
    Ok(())
}

/// Zero-allocation serde marker that rejects any unconsumed keys after `#[serde(flatten)]`.
///
/// Serde forbids combining `#[serde(deny_unknown_fields)]` directly with `#[serde(flatten)]`
/// and ignores `deny_unknown_fields` on flattened sub-structs. Placing a `#[serde(flatten)]`
/// field of this type as the final field of a private deserialization wrapper restores strict
/// unknown-field rejection for JSON, TOML, and other serde formats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RejectUnknownFields;

impl<'de> serde::Deserialize<'de> for RejectUnknownFields {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RejectUnknownFields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("no unknown fields")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                if let Some(key) = map.next_key::<String>()? {
                    return Err(serde::de::Error::custom(format!("unknown field `{key}`")));
                }
                Ok(RejectUnknownFields)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_and_length_helpers_enforce_bounds() {
        assert_eq!(trim_non_empty_max_len("  alice  ", 16), Some("alice"));
        assert_eq!(trim_non_empty_max_len("   ", 16), None);
        assert_eq!(trim_non_empty_max_len("abcdef", 5), None);
        assert_eq!(trim_non_empty_max_len("abcde", 5), Some("abcde"));

        assert!(validate_non_empty_len("a", 4, "bad").is_ok());
        assert!(validate_non_empty_len("", 4, "bad").is_err());
        assert!(validate_non_empty_len("abcde", 4, "bad").is_err());

        assert!(validate_max_len("", 4, "bad").is_ok());
        assert!(validate_max_len("abcd", 4, "bad").is_ok());
        assert!(validate_max_len("abcde", 4, "bad").is_err());
    }

    #[test]
    fn control_char_and_identifier_validators_reject_unsafe_inputs() {
        assert!(validate_no_control_chars("", 16, "bad").is_ok());
        assert!(validate_no_control_chars("docs/prefix", 16, "bad").is_ok());
        assert!(validate_no_control_chars("bad\nline", 16, "bad").is_err());
        assert!(validate_non_empty_no_control_chars("", 16, "bad").is_err());
        assert!(validate_non_empty_no_control_chars("ok\0", 16, "bad").is_err());
        assert!(validate_non_empty_no_control_chars("ok", 16, "bad").is_ok());

        assert!(validate_segment_id("valid-id_1.0").is_ok());
        assert!(validate_segment_id("").is_err());
        assert!(validate_segment_id(".").is_err());
        assert!(validate_segment_id("..").is_err());
        assert!(validate_segment_id("bad/id").is_err());
        assert!(validate_segment_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn object_key_and_posix_validators_enforce_boundaries() {
        let max_key = "k".repeat(MAX_OBJECT_KEY_BYTES);
        let over_key = "k".repeat(MAX_OBJECT_KEY_BYTES + 1);
        assert!(validate_object_key_len(&max_key).is_ok());
        assert!(validate_object_key_len(&over_key).is_err());
        assert!(validate_object_key_len("").is_err());

        assert!(validate_object_key_no_traversal("dir/file.txt", "bad").is_ok());
        assert!(validate_object_key_no_traversal("dir/..hidden", "bad").is_ok());
        assert!(validate_object_key_no_traversal("dir/../secret", "bad").is_err());
        assert!(validate_object_key_no_traversal("bad\0key", "bad").is_err());

        assert!(validate_posix_object_key("a/b/c.txt").is_ok());
        assert!(validate_posix_object_key(&"x".repeat(MAX_POSIX_COMPONENT_BYTES)).is_ok());
        assert!(validate_posix_object_key(&"x".repeat(MAX_POSIX_COMPONENT_BYTES + 1)).is_err());
        assert!(validate_posix_object_key("/leading").is_err());
        assert!(validate_posix_object_key("trailing/").is_err());
        assert!(validate_posix_object_key("a//b").is_err());
        assert!(validate_posix_object_key("a/./b").is_err());
        assert!(validate_posix_object_key("a/../b").is_err());
        assert!(validate_posix_object_key("a/b\0c").is_err());
    }

    #[test]
    fn bucket_and_oci_repository_validators_enforce_naming_rules() {
        assert!(validate_bucket_label("my-bucket.1", "bad").is_ok());
        assert!(validate_bucket_label("", "bad").is_err());
        assert!(validate_bucket_label("UpperCase", "bad").is_err());
        assert!(validate_bucket_label(&"b".repeat(64), "bad").is_err());

        assert!(validate_source_bucket("knowledge-base", 256, "bad").is_ok());
        assert!(validate_source_bucket("bad/bucket", 256, "bad").is_err());
        assert!(validate_source_bucket("bad\tname", 256, "bad").is_err());

        assert!(validate_oci_repository_name("team/app_v1.2-rc").is_ok());
        assert!(validate_oci_repository_name("/leading").is_err());
        assert!(validate_oci_repository_name("trailing/").is_err());
        assert!(validate_oci_repository_name("a//b").is_err());
        assert!(validate_oci_repository_name("a/../b").is_err());
        assert!(validate_oci_repository_name("Team/App").is_err());
        assert!(validate_oci_repository_name(&"r".repeat(256)).is_err());
    }
}
