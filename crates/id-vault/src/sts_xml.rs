//! STS Query XML formatters, request param validators, and external JWK conversion.

use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result, encoding::xml_escape};
use serde::Deserialize;
use std::collections::BTreeMap;

pub(crate) const DEFAULT_STS_DURATION_SECS: u64 = 3600;
const MIN_STS_DURATION_SECS: u64 = 900;

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct JwkEntry {
    pub kid: Option<String>,
    pub kty: String,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct JwksDoc {
    pub keys: Vec<JwkEntry>,
}

pub fn format_sts_error_xml(code: &str, message: &str) -> String {
    let req_id = new_request_id().unwrap_or_else(|_| "req-0".to_owned());
    format!(
        "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <Error><Type>Sender</Type><Code>{}</Code><Message>{}</Message></Error>\
         <RequestId>{}</RequestId></ErrorResponse>",
        xml_escape(code),
        xml_escape(message),
        xml_escape(&req_id),
    )
}

pub(crate) fn jwk_to_decoding_key(jwk: &JwkEntry, alg: Algorithm) -> Result<DecodingKey> {
    match (jwk.kty.as_str(), alg) {
        ("RSA", Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512) => {
            let (n, e) = (
                jwk.n.as_deref().ok_or(Error::Unauthorized)?,
                jwk.e.as_deref().ok_or(Error::Unauthorized)?,
            );
            DecodingKey::from_rsa_components(n, e).map_err(|_| Error::Unauthorized)
        }
        ("EC", Algorithm::ES256 | Algorithm::ES384) => {
            if jwk
                .crv
                .as_deref()
                .is_some_and(|c| !matches!(c, "P-256" | "P-384"))
            {
                return Err(Error::Unauthorized);
            }
            let (x, y) = (
                jwk.x.as_deref().ok_or(Error::Unauthorized)?,
                jwk.y.as_deref().ok_or(Error::Unauthorized)?,
            );
            DecodingKey::from_ec_components(x, y).map_err(|_| Error::Unauthorized)
        }
        ("OKP", Algorithm::EdDSA) => {
            if jwk.crv.as_deref().is_some_and(|c| c != "Ed25519") {
                return Err(Error::Unauthorized);
            }
            let x = jwk.x.as_deref().ok_or(Error::Unauthorized)?;
            DecodingKey::from_ed_components(x).map_err(|_| Error::Unauthorized)
        }
        _ => Err(Error::Unauthorized),
    }
}

pub(crate) fn req_param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing STS parameter: {key}").into()))
}

pub(crate) fn validate_session_name(name: &str) -> Result<()> {
    if !(2..=64).contains(&name.len())
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'=' | b',' | b'.' | b'@' | b'-' | b'_')
        })
    {
        return Err(Error::InvalidArgument("invalid RoleSessionName".into()));
    }
    Ok(())
}

pub(crate) fn parse_duration(raw: Option<&String>, max_secs: u64) -> Result<u64> {
    let dur = match raw {
        None => DEFAULT_STS_DURATION_SECS,
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| Error::InvalidArgument("invalid DurationSeconds".into()))?,
    };
    let cap = max_secs.max(MIN_STS_DURATION_SECS);
    if dur < MIN_STS_DURATION_SECS || dur > cap {
        return Err(Error::InvalidArgument(
            "DurationSeconds exceeds role MaxSessionDuration".into(),
        ));
    }
    Ok(dur)
}

pub(crate) fn parse_sts_tags(
    params: &BTreeMap<String, String>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut tags_by_idx: BTreeMap<u32, (Option<String>, Option<String>)> = BTreeMap::new();
    let mut trans_by_idx: BTreeMap<u32, String> = BTreeMap::new();
    for (k, v) in params {
        if let Some(rest) = k.strip_prefix("Tags.member.") {
            if let Some((idx_s, field)) = rest.split_once('.')
                && let Ok(idx) = idx_s.parse::<u32>()
            {
                let entry = tags_by_idx.entry(idx).or_default();
                match field {
                    "Key" => entry.0 = Some(v.clone()),
                    "Value" => entry.1 = Some(v.clone()),
                    _ => {}
                }
            }
        } else if let Some(idx_s) = k.strip_prefix("TransitiveTagKeys.member.")
            && let Ok(idx) = idx_s.parse::<u32>()
        {
            trans_by_idx.insert(idx, v.clone());
        }
    }
    let tags = tags_by_idx
        .into_values()
        .filter_map(|(k, v)| match (k, v) {
            (Some(k), Some(v)) => Some((k, v)),
            _ => None,
        })
        .collect();
    let trans = trans_by_idx.into_values().collect();
    (tags, trans)
}

pub(crate) fn tags_vec_to_map(tags: &[(String, String)]) -> BTreeMap<String, String> {
    tags.iter().cloned().collect()
}

pub(crate) fn new_request_id() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    Ok(model::hex::encode(&raw))
}
