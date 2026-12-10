//! OIDC claims extraction, AWS session tags, and configured claim-to-tag / claim-capture helpers.

use super::verify::Claims;
use model::{Error, Result};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

enum ClaimValues<'a> {
    Empty,
    One(Option<Cow<'a, str>>),
    Strings(std::slice::Iter<'a, String>),
    JsonArray {
        iter: std::slice::Iter<'a, Value>,
        remaining: usize,
    },
}

impl<'a> Iterator for ClaimValues<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(slot) => slot.take(),
            Self::Strings(iter) => iter.next().map(|s| Cow::Borrowed(s.as_str())),
            Self::JsonArray { iter, remaining } => {
                if *remaining == 0 {
                    return None;
                }
                for value in iter.by_ref() {
                    if let Some(s) = value.as_str() {
                        *remaining -= 1;
                        return Some(Cow::Borrowed(s));
                    }
                }
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty => (0, Some(0)),
            Self::One(slot) => {
                let len = usize::from(slot.is_some());
                (len, Some(len))
            }
            Self::Strings(iter) => iter.size_hint(),
            Self::JsonArray { iter, remaining } => (0, Some(iter.len().min(*remaining))),
        }
    }
}

fn claim_values<'a>(claims: &'a Claims, key: &str) -> ClaimValues<'a> {
    match key {
        "groups" => ClaimValues::Strings(claims.groups.iter()),
        "roles" => ClaimValues::Strings(claims.roles.iter()),
        "sub" => ClaimValues::One(Some(Cow::Borrowed(claims.sub.as_str()))),
        "iss" => ClaimValues::One(Some(Cow::Borrowed(claims.iss.as_str()))),
        "aud" => ClaimValues::Strings(claims.aud.values().iter()),
        _ => match claims.extra.get(key) {
            Some(Value::String(s)) => ClaimValues::One(Some(Cow::Borrowed(s.as_str()))),
            Some(Value::Bool(b)) => {
                ClaimValues::One(Some(Cow::Borrowed(if *b { "true" } else { "false" })))
            }
            Some(Value::Number(n)) => ClaimValues::One(Some(Cow::Owned(n.to_string()))),
            Some(Value::Array(arr)) => ClaimValues::JsonArray {
                iter: arr.iter(),
                remaining: contracts::authz::MAX_CLAIM_VALUES_PER_KEY,
            },
            _ => ClaimValues::Empty,
        },
    }
}

pub(super) fn claim_strings(claims: &Claims, key: &str) -> Vec<String> {
    claim_values(claims, key).map(Cow::into_owned).collect()
}

fn first_claim_string(claims: &Claims, key: &str) -> Option<String> {
    claim_values(claims, key).next().map(Cow::into_owned)
}

pub(super) fn capture_configured_claims(
    claim_capture: &[String],
    claims: &Claims,
    captured: &mut BTreeMap<String, Vec<String>>,
) {
    for key in claim_capture {
        if captured.len() >= contracts::authz::MAX_PRINCIPAL_CLAIMS {
            break;
        }
        if captured.contains_key(key) {
            continue;
        }
        let vals = claim_strings(claims, key);
        if !vals.is_empty() {
            captured.insert(key.clone(), vals);
        }
    }
}

pub(super) fn extract_aws_oidc_tags(
    extra: &BTreeMap<String, Value>,
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut tags = BTreeMap::new();
    let mut transitive = Vec::new();
    let Some(raw) = extra.get("https://aws.amazon.com/tags") else {
        return Ok((tags, transitive));
    };
    let obj = raw.as_object().ok_or_else(|| {
        Error::InvalidArgument("OIDC https://aws.amazon.com/tags must be an object".into())
    })?;
    if let Some(ptags) = obj.get("principal_tags") {
        let map = ptags
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("principal_tags must be an object".into()))?;
        for (k, v) in map {
            let val = match v {
                Value::String(s) => s.clone(),
                Value::Array(arr) => arr
                    .first()
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "principal_tags array entries must be strings".into(),
                        )
                    })?
                    .to_owned(),
                _ => {
                    return Err(Error::InvalidArgument(
                        "principal_tags values must be strings".into(),
                    ));
                }
            };
            if tags.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
                return Err(Error::InvalidArgument(
                    "OIDC principal_tags exceed maximum".into(),
                ));
            }
            tags.insert(k.clone(), val);
        }
    }
    if let Some(tkeys) = obj.get("transitive_tag_keys") {
        let arr = tkeys
            .as_array()
            .ok_or_else(|| Error::InvalidArgument("transitive_tag_keys must be an array".into()))?;
        for item in arr {
            let key = item.as_str().ok_or_else(|| {
                Error::InvalidArgument("transitive_tag_keys entries must be strings".into())
            })?;
            if transitive.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
                return Err(Error::InvalidArgument(
                    "OIDC transitive_tag_keys exceed maximum".into(),
                ));
            }
            transitive.push(key.to_owned());
        }
    }
    Ok((tags, transitive))
}

pub(super) fn apply_claim_to_tag(
    claim_to_tag: &BTreeMap<String, String>,
    claims: &Claims,
    tags: &mut BTreeMap<String, String>,
) {
    for (claim_key, tag_key) in claim_to_tag {
        if tags.contains_key(tag_key) {
            continue;
        }
        if tags.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
            break;
        }
        if let Some(first) = first_claim_string(claims, claim_key) {
            tags.insert(tag_key.clone(), first);
        }
    }
}

pub(super) fn extract_source_identity(extra: &BTreeMap<String, Value>) -> Result<Option<String>> {
    match extra.get("https://aws.amazon.com/source_identity") {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::InvalidArgument(
            "https://aws.amazon.com/source_identity must be a string".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_claims(extra: Value) -> Claims {
        let mut obj = json!({
            "iss": "https://issuer.example.com",
            "sub": "user-42",
            "aud": ["aud-primary", "aud-secondary"],
            "exp": 1_900_000_000u64,
            "iat": 1_899_999_000u64,
            "groups": ["team-a", "team-b", "team-c"],
            "roles": ["admin", "viewer"],
        });
        if let (Some(base), Some(more)) = (obj.as_object_mut(), extra.as_object()) {
            for (k, v) in more {
                base.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(obj).expect("valid test claims")
    }

    #[test]
    fn claim_values_borrows_lazily_without_consuming_unselected_elements() {
        let claims = sample_claims(json!({
            "department": "platform",
            "active": true,
            "disabled": false,
            "tier": 7,
            "mixed_array": [123, null, {"nested": true}, "first-str", "second-str", "third-str"],
        }));

        let mut groups_iter = claim_values(&claims, "groups");
        assert_eq!(groups_iter.size_hint(), (3, Some(3)));
        assert!(matches!(groups_iter.next(), Some(Cow::Borrowed("team-a"))));
        assert_eq!(groups_iter.size_hint(), (2, Some(2)));

        let mut roles_iter = claim_values(&claims, "roles");
        assert!(matches!(roles_iter.next(), Some(Cow::Borrowed("admin"))));
        assert_eq!(roles_iter.size_hint(), (1, Some(1)));

        let mut aud_iter = claim_values(&claims, "aud");
        assert!(matches!(
            aud_iter.next(),
            Some(Cow::Borrowed("aud-primary"))
        ));
        assert_eq!(aud_iter.size_hint(), (1, Some(1)));

        let mut arr_iter = claim_values(&claims, "mixed_array");
        assert!(matches!(arr_iter.next(), Some(Cow::Borrowed("first-str"))));
        // Two trailing elements remain unvisited after selecting the first string.
        assert_eq!(arr_iter.size_hint(), (0, Some(2)));

        assert!(matches!(
            claim_values(&claims, "department").next(),
            Some(Cow::Borrowed("platform"))
        ));
        assert!(matches!(
            claim_values(&claims, "active").next(),
            Some(Cow::Borrowed("true"))
        ));
        assert!(matches!(
            claim_values(&claims, "disabled").next(),
            Some(Cow::Borrowed("false"))
        ));
        assert!(matches!(
            claim_values(&claims, "tier").next(),
            Some(Cow::Owned(ref s)) if s == "7"
        ));
    }

    #[test]
    fn first_claim_string_matches_claim_strings_across_all_types() {
        let oversized: Vec<Value> = (0..contracts::authz::MAX_CLAIM_VALUES_PER_KEY + 10)
            .map(|i| Value::String(format!("v{i}")))
            .collect();
        let claims = sample_claims(json!({
            "str_claim": "alpha",
            "bool_true": true,
            "bool_false": false,
            "int_num": 42,
            "neg_num": -9,
            "float_num": 3.5,
            "str_arr": ["one", "two", "three"],
            "mixed_arr": [false, 1, null, "picked", "ignored"],
            "non_string_arr": [1, true, null, {"a": 1}],
            "empty_arr": [],
            "null_claim": null,
            "obj_claim": {"k": "v"},
            "oversized_arr": oversized,
        }));

        let keys = [
            "groups",
            "roles",
            "sub",
            "iss",
            "aud",
            "str_claim",
            "bool_true",
            "bool_false",
            "int_num",
            "neg_num",
            "float_num",
            "str_arr",
            "mixed_arr",
            "non_string_arr",
            "empty_arr",
            "null_claim",
            "obj_claim",
            "oversized_arr",
            "missing_claim",
        ];

        for key in keys {
            assert_eq!(
                first_claim_string(&claims, key),
                claim_strings(&claims, key).into_iter().next(),
                "mismatch for claim key `{key}`"
            );
        }

        assert_eq!(
            claim_strings(&claims, "oversized_arr").len(),
            contracts::authz::MAX_CLAIM_VALUES_PER_KEY
        );
        assert_eq!(
            first_claim_string(&claims, "oversized_arr").as_deref(),
            Some("v0")
        );
        assert_eq!(first_claim_string(&claims, "non_string_arr"), None);
        assert_eq!(first_claim_string(&claims, "empty_arr"), None);
        assert_eq!(first_claim_string(&claims, "null_claim"), None);
        assert_eq!(first_claim_string(&claims, "obj_claim"), None);
        assert_eq!(first_claim_string(&claims, "missing_claim"), None);
    }

    #[test]
    fn apply_claim_to_tag_preserves_precedence_conversions_and_tag_limit() {
        let claims = sample_claims(json!({
            "department": "platform",
            "active": true,
            "level": 99,
            "teams": [123, "core", "infra"],
            "empty": [],
            "obj": {"ignored": true},
        }));

        let mut tags = BTreeMap::from([("dept".to_owned(), "aws-session-tag".to_owned())]);
        let claim_to_tag = BTreeMap::from([
            ("department".to_owned(), "dept".to_owned()),
            ("active".to_owned(), "is_active".to_owned()),
            ("level".to_owned(), "lvl".to_owned()),
            ("groups".to_owned(), "primary_group".to_owned()),
            ("roles".to_owned(), "primary_role".to_owned()),
            ("aud".to_owned(), "primary_aud".to_owned()),
            ("sub".to_owned(), "subject".to_owned()),
            ("iss".to_owned(), "issuer".to_owned()),
            ("teams".to_owned(), "team".to_owned()),
            ("empty".to_owned(), "should_skip_empty".to_owned()),
            ("obj".to_owned(), "should_skip_obj".to_owned()),
            ("missing".to_owned(), "should_skip_missing".to_owned()),
        ]);

        apply_claim_to_tag(&claim_to_tag, &claims, &mut tags);

        // Existing AWS tag takes precedence over mapped claim.
        assert_eq!(
            tags.get("dept").map(String::as_str),
            Some("aws-session-tag")
        );
        assert_eq!(tags.get("is_active").map(String::as_str), Some("true"));
        assert_eq!(tags.get("lvl").map(String::as_str), Some("99"));
        assert_eq!(
            tags.get("primary_group").map(String::as_str),
            Some("team-a")
        );
        assert_eq!(tags.get("primary_role").map(String::as_str), Some("admin"));
        assert_eq!(
            tags.get("primary_aud").map(String::as_str),
            Some("aud-primary")
        );
        assert_eq!(tags.get("subject").map(String::as_str), Some("user-42"));
        assert_eq!(
            tags.get("issuer").map(String::as_str),
            Some("https://issuer.example.com")
        );
        assert_eq!(tags.get("team").map(String::as_str), Some("core"));
        assert!(!tags.contains_key("should_skip_empty"));
        assert!(!tags.contains_key("should_skip_obj"));
        assert!(!tags.contains_key("should_skip_missing"));
    }

    #[test]
    fn apply_claim_to_tag_respects_max_principal_tags_while_skipping_existing() {
        let claims = sample_claims(json!({
            "a_existing": "should-not-overwrite",
            "b_new_fits": "fits",
            "c_new_overflow": "overflow",
        }));

        let mut tags = BTreeMap::new();
        for i in 0..contracts::authz::MAX_PRINCIPAL_TAGS - 1 {
            tags.insert(format!("existing_{i}"), format!("val_{i}"));
        }

        let claim_to_tag = BTreeMap::from([
            ("a_existing".to_owned(), "existing_0".to_owned()),
            ("b_new_fits".to_owned(), "added".to_owned()),
            ("c_new_overflow".to_owned(), "rejected".to_owned()),
        ]);

        apply_claim_to_tag(&claim_to_tag, &claims, &mut tags);

        assert_eq!(tags.len(), contracts::authz::MAX_PRINCIPAL_TAGS);
        assert_eq!(tags.get("existing_0").map(String::as_str), Some("val_0"));
        assert_eq!(tags.get("added").map(String::as_str), Some("fits"));
        assert!(!tags.contains_key("rejected"));
    }

    #[test]
    fn capture_configured_claims_materializes_bounded_vectors() {
        let oversized: Vec<Value> = (0..contracts::authz::MAX_CLAIM_VALUES_PER_KEY + 5)
            .map(|i| Value::String(format!("g{i}")))
            .collect();
        let claims = sample_claims(json!({
            "custom_list": oversized,
            "flag": false,
            "empty": [],
        }));

        let mut captured = BTreeMap::from([("groups".to_owned(), vec!["preexisting".to_owned()])]);
        let config = vec![
            "groups".to_owned(),
            "roles".to_owned(),
            "custom_list".to_owned(),
            "flag".to_owned(),
            "empty".to_owned(),
        ];

        capture_configured_claims(&config, &claims, &mut captured);

        assert_eq!(captured["groups"], vec!["preexisting"]);
        assert_eq!(captured["roles"], vec!["admin", "viewer"]);
        assert_eq!(
            captured["custom_list"].len(),
            contracts::authz::MAX_CLAIM_VALUES_PER_KEY
        );
        assert_eq!(captured["flag"], vec!["false"]);
        assert!(!captured.contains_key("empty"));
    }
}
