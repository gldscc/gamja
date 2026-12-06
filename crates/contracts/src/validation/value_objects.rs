//! Validated boundary Value Objects (`AsciiIdent`, `ObjectKey`, `PosixRelPath`).

use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{borrow::Borrow, fmt, ops::Deref, str::FromStr};

macro_rules! validated_value_object {
    ($(#[$meta:meta])* $vis:vis struct $name:ident, $validator:path) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $vis struct $name(String);

        impl $name {
            /// Validate and wrap `raw` into a canonical [`Self`], failing closed on invalid input.
            pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
                let s = raw.as_ref();
                $validator(s)?;
                Ok(Self(s.to_owned()))
            }

            /// Borrow the validated inner string slice.
            #[inline]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume this value object and return the underlying [`String`].
            #[inline]
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl Deref for $name {
            type Target = str;

            #[inline]
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            #[inline]
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            #[inline]
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self> {
                Self::parse(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;

            fn try_from(value: &str) -> Result<Self> {
                Self::parse(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self> {
                $validator(&value)?;
                Ok(Self(value))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::try_from(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

validated_value_object!(
    /// Validated `1..=128`-byte ASCII resource/segment identifier (`[A-Za-z0-9._-]`, not `.` or `..`).
    pub struct AsciiIdent, super::validate_segment_id
);

validated_value_object!(
    /// Validated canonical object key (`1..=4096` UTF-8 bytes, no control chars, no `..` traversal).
    pub struct ObjectKey, super::validate_object_key
);

validated_value_object!(
    /// Validated relative POSIX path (`1..=4096` bytes, non-empty `<=255`-byte components, no `.`/`..` or control chars).
    pub struct PosixRelPath, super::validate_posix_rel_path
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::{
        MAX_IDENTIFIER_BYTES, MAX_OBJECT_KEY_BYTES, MAX_POSIX_COMPONENT_BYTES,
    };

    #[test]
    fn ascii_ident_enforces_charset_bounds_and_serde_invariants() {
        let id = AsciiIdent::parse("node-01_a.b").unwrap();
        assert_eq!(id.as_str(), "node-01_a.b");
        assert_eq!(id.to_string(), "node-01_a.b");
        let max_id = "a".repeat(MAX_IDENTIFIER_BYTES);
        assert!(AsciiIdent::parse(&max_id).is_ok());

        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a b",
            "bad\nid",
            "한글",
            &"a".repeat(MAX_IDENTIFIER_BYTES + 1),
        ] {
            assert!(AsciiIdent::parse(bad).is_err(), "expected err for {bad:?}");
            let json = serde_json::to_string(bad).unwrap();
            assert!(
                serde_json::from_str::<AsciiIdent>(&json).is_err(),
                "expected serde rejection for {bad:?}"
            );
        }
        let roundtrip: AsciiIdent =
            serde_json::from_str(&serde_json::to_string(&id).unwrap()).unwrap();
        assert_eq!(roundtrip, id);
    }

    #[test]
    fn object_key_enforces_bounds_control_chars_and_traversal() {
        let key = ObjectKey::parse("logs/2026/app.log").unwrap();
        assert_eq!(key.as_str(), "logs/2026/app.log");
        assert!(ObjectKey::parse("dir/..hidden").is_ok());
        assert!(ObjectKey::parse("한글/키.txt").is_ok());
        assert!(ObjectKey::parse("k".repeat(MAX_OBJECT_KEY_BYTES)).is_ok());

        for bad in [
            "",
            "dir/../secret",
            "../secret",
            "bad\0key",
            "bad\nkey",
            "bad\x1ekey",
            &"k".repeat(MAX_OBJECT_KEY_BYTES + 1),
        ] {
            assert!(ObjectKey::parse(bad).is_err(), "expected err for {bad:?}");
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<ObjectKey>(&json).is_err());
        }
        assert_eq!(
            serde_json::from_str::<ObjectKey>(&serde_json::to_string(&key).unwrap()).unwrap(),
            key
        );
    }

    #[test]
    fn posix_rel_path_enforces_component_bounds_traversal_and_control_chars() {
        let path = PosixRelPath::parse("team/sub_dir/file.bin").unwrap();
        assert_eq!(path.as_str(), "team/sub_dir/file.bin");
        assert!(PosixRelPath::parse("x".repeat(MAX_POSIX_COMPONENT_BYTES)).is_ok());

        for bad in [
            "",
            "/leading",
            "trailing/",
            "a//b",
            ".",
            "..",
            "a/./b",
            "a/../b",
            "a/b\0c",
            "a/b\nc",
            "a/b\x1ec",
            &"x".repeat(MAX_POSIX_COMPONENT_BYTES + 1),
            &format!("{}/{}", "a".repeat(200), "b".repeat(MAX_OBJECT_KEY_BYTES)),
        ] {
            assert!(
                PosixRelPath::parse(bad).is_err(),
                "expected err for {bad:?}"
            );
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<PosixRelPath>(&json).is_err());
        }
        assert_eq!(
            serde_json::from_str::<PosixRelPath>(&serde_json::to_string(&path).unwrap()).unwrap(),
            path
        );
    }
}
