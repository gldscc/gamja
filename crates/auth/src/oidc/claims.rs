//! OIDC claims extraction, AWS session tags, and configured claim-to-tag / claim-capture helpers.

use super::verify::Claims;
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn claim_strings(claims: &Claims, key: &str) -> Vec<String> {
    match key {
        "groups" => claims.groups.clone(),
        "roles" => claims.roles.clone(),
        "sub" => vec![claims.sub.clone()],
        "iss" => vec![claims.iss.clone()],
        "aud" => claims.aud.values().to_vec(),
        _ => match claims.extra.get(key) {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Bool(b)) => vec![b.to_string()],
            Some(Value::Number(n)) => vec![n.to_string()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .take(contracts::authz::MAX_CLAIM_VALUES_PER_KEY)
                .collect(),
            _ => Vec::new(),
        },
    }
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
        if tags.len() >= contracts::authz::MAX_PRINCIPAL_TAGS && !tags.contains_key(tag_key) {
            break;
        }
        if let Some(first) = claim_strings(claims, claim_key).into_iter().next() {
            tags.entry(tag_key.clone()).or_insert(first);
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
