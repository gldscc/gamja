#![forbid(unsafe_code)]
//! Canonical AWS-standard 20-character access-key formatting and grammar validation.

use model::{Error, Result};

pub(crate) const ACCESS_KEY_PREFIX_LEN: usize = 4;
pub(crate) const ACCESS_KEY_RANDOM_BYTES: usize = 8;
pub(crate) const ACCESS_KEY_LEN: usize = ACCESS_KEY_PREFIX_LEN + ACCESS_KEY_RANDOM_BYTES * 2;

/// Access-key kind distinguishing static IAM keys (`AKIA`) and temporary STS keys (`ASIA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessKeyKind {
    Static,
    Sts,
}

impl AccessKeyKind {
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Static => "AKIA",
            Self::Sts => "ASIA",
        }
    }
}

const _: () = {
    assert!(AccessKeyKind::Static.prefix().len() == ACCESS_KEY_PREFIX_LEN);
    assert!(AccessKeyKind::Sts.prefix().len() == ACCESS_KEY_PREFIX_LEN);
};

/// Validated AWS-standard 20-character access key (`<4-char prefix>` + 16 uppercase hex chars).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccessKey<'a>(&'a str);

impl<'a> AccessKey<'a> {
    /// Parses `raw` if and only if it matches `kind.prefix()` followed by 16 uppercase ASCII hex
    /// characters (total length `20`).
    pub(crate) fn parse(kind: AccessKeyKind, raw: &'a str) -> Option<Self> {
        let suffix = raw.strip_prefix(kind.prefix())?;
        if raw.len() == ACCESS_KEY_LEN
            && suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Formats the storage record key by prepending `namespace_prefix` to the validated access key.
    pub(crate) fn storage_key(self, namespace_prefix: &str) -> String {
        format!("{namespace_prefix}{}", self.0)
    }

    /// Formats a deterministic access key from `kind` and 8 random bytes as uppercase hex.
    pub(crate) fn format(kind: AccessKeyKind, random: &[u8; ACCESS_KEY_RANDOM_BYTES]) -> String {
        let hex = model::hex::encode(random).to_ascii_uppercase();
        format!("{}{hex}", kind.prefix())
    }

    /// Generates a new random access key for `kind` using the OS CSPRNG.
    pub(crate) fn generate(kind: AccessKeyKind) -> Result<String> {
        let mut random = [0u8; ACCESS_KEY_RANDOM_BYTES];
        getrandom::fill(&mut random).map_err(Error::backend)?;
        Ok(Self::format(kind, &random))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::{
        static_key::{
            STATIC_ACCESS_KEY_LEN, STATIC_ACCESS_KEY_PREFIX, generate_access_key,
            is_static_access_key, static_storage_key,
        },
        sts::{STS_ACCESS_KEY_LEN, STS_ACCESS_KEY_PREFIX, is_sts_access_key, key as sts_key},
    };

    #[test]
    fn constants_match_canonical_grammar() {
        assert_eq!(STATIC_ACCESS_KEY_PREFIX, "AKIA");
        assert_eq!(STS_ACCESS_KEY_PREFIX, "ASIA");
        assert_eq!(STATIC_ACCESS_KEY_LEN, 20);
        assert_eq!(STS_ACCESS_KEY_LEN, 20);
        assert_eq!(ACCESS_KEY_LEN, 20);
    }

    #[test]
    fn deterministic_formatting_round_trips_for_both_kinds() {
        let cases: &[(AccessKeyKind, [u8; 8], &str)] = &[
            (
                AccessKeyKind::Static,
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
                "AKIA0011223344556677",
            ),
            (
                AccessKeyKind::Static,
                [0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98],
                "AKIA89ABCDEFFEDCBA98",
            ),
            (
                AccessKeyKind::Sts,
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
                "ASIA0011223344556677",
            ),
            (
                AccessKeyKind::Sts,
                [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
                "ASIADEADBEEFCAFEBABE",
            ),
        ];

        for &(kind, bytes, expected) in cases {
            let formatted = AccessKey::format(kind, &bytes);
            assert_eq!(formatted, expected);
            assert_eq!(formatted.len(), ACCESS_KEY_LEN);
            assert!(AccessKey::parse(kind, &formatted).is_some());
            match kind {
                AccessKeyKind::Static => {
                    assert!(is_static_access_key(&formatted));
                    assert!(!is_sts_access_key(&formatted));
                    assert_eq!(
                        static_storage_key(&formatted).unwrap(),
                        format!("auth/v1/static/{expected}")
                    );
                    assert!(matches!(sts_key(&formatted), Err(Error::Unauthorized)));
                }
                AccessKeyKind::Sts => {
                    assert!(is_sts_access_key(&formatted));
                    assert!(!is_static_access_key(&formatted));
                    assert_eq!(
                        sts_key(&formatted).unwrap(),
                        format!("auth/v1/credential/{expected}")
                    );
                    assert!(matches!(
                        static_storage_key(&formatted),
                        Err(Error::InvalidArgument(_))
                    ));
                }
            }
        }
    }

    #[test]
    fn generated_keys_satisfy_canonical_grammar_and_are_strictly_typed() {
        let static_key = generate_access_key().unwrap();
        assert_eq!(static_key.len(), STATIC_ACCESS_KEY_LEN);
        assert!(static_key.starts_with(STATIC_ACCESS_KEY_PREFIX));
        assert!(is_static_access_key(&static_key));
        assert!(!is_sts_access_key(&static_key));

        let sts = AccessKey::generate(AccessKeyKind::Sts).unwrap();
        assert_eq!(sts.len(), STS_ACCESS_KEY_LEN);
        assert!(sts.starts_with(STS_ACCESS_KEY_PREFIX));
        assert!(is_sts_access_key(&sts));
        assert!(!is_static_access_key(&sts));
    }

    #[test]
    fn table_driven_validation_covers_static_sts_and_invalid_shapes() {
        // (input, expect_static, expect_sts, label)
        let cases: &[(&str, bool, bool, &str)] = &[
            // Valid static keys
            ("AKIA0123456789ABCDEF", true, false, "valid static hex"),
            (
                "AKIA0000000000000000",
                true,
                false,
                "valid static all zeros",
            ),
            ("AKIAFFFFFFFFFFFFFFFF", true, false, "valid static all Fs"),
            // Valid temporary STS keys
            ("ASIA0123456789ABCDEF", false, true, "valid sts hex"),
            ("ASIA0000000000000000", false, true, "valid sts all zeros"),
            ("ASIAFFFFFFFFFFFFFFFF", false, true, "valid sts all Fs"),
            // Empty & short boundary lengths
            ("", false, false, "empty"),
            ("AKI", false, false, "3 chars"),
            ("AKIA", false, false, "prefix only static"),
            ("ASIA", false, false, "prefix only sts"),
            ("AKIA0123456789ABCDE", false, false, "19 chars static"),
            ("ASIA0123456789ABCDE", false, false, "19 chars sts"),
            // Too long boundary lengths
            ("AKIA0123456789ABCDEF0", false, false, "21 chars static"),
            ("ASIA0123456789ABCDEF0", false, false, "21 chars sts"),
            (
                "AKIA0123456789ABCDEF0123456789ABCDEF",
                false,
                false,
                "36 chars static",
            ),
            // Lowercase hex rejected
            ("AKIA0123456789abcdef", false, false, "lowercase hex static"),
            ("ASIA0123456789abcdef", false, false, "lowercase hex sts"),
            (
                "AKIA0123456789ABCDEf",
                false,
                false,
                "single lowercase static",
            ),
            ("ASIA0123456789ABCDEf", false, false, "single lowercase sts"),
            // Lowercase or wrong prefix rejected
            (
                "akia0123456789ABCDEF",
                false,
                false,
                "lowercase prefix static",
            ),
            ("asia0123456789ABCDEF", false, false, "lowercase prefix sts"),
            ("AIIA0123456789ABCDEF", false, false, "unknown prefix"),
            ("ABIA0123456789ABCDEF", false, false, "other AWS prefix"),
            // Non-hex ASCII boundaries around '0'-'9' and 'A'-'F'
            ("AKIA0123456789ABCDEG", false, false, "non-hex G static"),
            ("ASIA0123456789ABCDEG", false, false, "non-hex G sts"),
            ("AKIA0123456789ABCDE/", false, false, "char before 0 static"),
            ("ASIA0123456789ABCDE:", false, false, "char after 9 sts"),
            ("AKIA0123456789ABCDE@", false, false, "char before A static"),
            ("ASIA0123456789ABCDE_", false, false, "underscore sts"),
            // Whitespace & control characters
            (
                " AKIA0123456789ABCDEF",
                false,
                false,
                "leading space static",
            ),
            ("ASIA0123456789ABCDEF ", false, false, "trailing space sts"),
            ("AKIA0123456789ABCDE\n", false, false, "newline static"),
            // Non-ASCII multi-byte UTF-8 (20 bytes total: 4 prefix + 14 hex + 2-byte char)
            ("AKIA0123456789ABCDé", false, false, "utf8 20-byte static"),
            ("ASIA0123456789ABCDé", false, false, "utf8 20-byte sts"),
        ];

        for &(input, expect_static, expect_sts, label) in cases {
            assert_eq!(
                is_static_access_key(input),
                expect_static,
                "is_static_access_key mismatch for case '{label}' ({input:?})"
            );
            assert_eq!(
                AccessKey::parse(AccessKeyKind::Static, input).is_some(),
                expect_static,
                "AccessKey::parse(Static) mismatch for case '{label}' ({input:?})"
            );
            assert_eq!(
                is_sts_access_key(input),
                expect_sts,
                "is_sts_access_key mismatch for case '{label}' ({input:?})"
            );
            assert_eq!(
                AccessKey::parse(AccessKeyKind::Sts, input).is_some(),
                expect_sts,
                "AccessKey::parse(Sts) mismatch for case '{label}' ({input:?})"
            );
            assert_eq!(
                static_storage_key(input).is_ok(),
                expect_static,
                "static_storage_key mismatch for case '{label}' ({input:?})"
            );
            assert_eq!(
                sts_key(input).is_ok(),
                expect_sts,
                "sts_key mismatch for case '{label}' ({input:?})"
            );
        }
    }
}
