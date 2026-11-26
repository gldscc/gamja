//! AWS SigV4 HMAC-SHA256 verification, `crates/auth` credential lookup, and IAM Deny-wins policy evaluation.

#[path = "iam_policy.rs"]
mod iam_policy;

pub use iam_policy::IamPolicy;
use iam_policy::glob_match;

use crate::{
    config::StaticTableCredential,
    error::{DynamoError, DynamoErrorCode},
};
use constant_time_eq::constant_time_eq;
use hmac::{Hmac, Mac};
use http::HeaderMap;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const SIGV4_ALGO: &str = "AWS4-HMAC-SHA256";
const ALLOWED_SERVICES: &[&str] = &["dynamodb", "gamjavector"];

/// Authenticated caller identity attached to validated requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthIdentity {
    pub access_key: String,
    pub principal: String,
}

#[derive(Clone, Debug)]
struct StaticEntry {
    access_key: String,
    secret_key: String,
    tables: Vec<String>,
    read: bool,
    write: bool,
    policy: Option<IamPolicy>,
}

/// SigV4 authenticator and IAM policy verifier backed by static credentials and/or `auth::Authority`.
pub struct SigV4Verifier {
    region: String,
    require_sigv4: bool,
    max_clock_skew_secs: u64,
    static_creds: BTreeMap<String, StaticEntry>,
    policies: BTreeMap<String, IamPolicy>,
    authority: Option<Arc<auth::Authority>>,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        require_sigv4: bool,
        max_clock_skew_secs: u64,
        static_credentials: &[StaticTableCredential],
        iam_policies: &BTreeMap<String, String>,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        let mut static_creds = BTreeMap::new();
        for c in static_credentials {
            let policy = c
                .policy_json
                .as_deref()
                .map(IamPolicy::from_json)
                .transpose()?;
            static_creds.insert(
                c.access_key.clone(),
                StaticEntry {
                    access_key: c.access_key.clone(),
                    secret_key: c.secret_key.clone(),
                    tables: c.tables.clone(),
                    read: c.read,
                    write: c.write,
                    policy,
                },
            );
        }
        let mut policies = BTreeMap::new();
        for (k, json) in iam_policies {
            policies.insert(k.clone(), IamPolicy::from_json(json)?);
        }
        Ok(Self {
            region: region.into(),
            require_sigv4,
            max_clock_skew_secs,
            static_creds,
            policies,
            authority,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn verify_and_authorize(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = unix_now_secs();
        self.verify_and_authorize_at(
            method, path, query, headers, body, action, table_name, is_write, now_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn verify_and_authorize_at(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        now_secs: u64,
    ) -> Result<AuthIdentity, DynamoError> {
        if !self.require_sigv4 && !headers.contains_key(http::header::AUTHORIZATION) {
            return Ok(AuthIdentity {
                access_key: "anonymous".to_owned(),
                principal: "anonymous".to_owned(),
            });
        }

        let auth_raw = header_str(headers, http::header::AUTHORIZATION)?.ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::AccessDeniedException,
                "missing Authorization header",
            )
        })?;
        let parsed = parse_authorization(auth_raw)?;
        if parsed.region != self.region || !ALLOWED_SERVICES.contains(&parsed.service) {
            return Err(DynamoError::new(
                DynamoErrorCode::InvalidSignatureException,
                "credential scope region or service mismatch",
            ));
        }

        let amz_date = header_str(headers, "x-amz-date")?.ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::InvalidSignatureException,
                "missing x-amz-date header",
            )
        })?;
        let req_epoch = parse_amz_date(amz_date, parsed.date)?;
        if self.max_clock_skew_secs > 0 && now_secs.abs_diff(req_epoch) > self.max_clock_skew_secs {
            return Err(DynamoError::new(
                DynamoErrorCode::InvalidSignatureException,
                "request timestamp skew exceeds limit",
            ));
        }

        let payload_hash = match header_str(headers, "x-amz-content-sha256")? {
            Some("UNSIGNED-PAYLOAD") => "UNSIGNED-PAYLOAD".to_owned(),
            Some(supplied) => {
                let actual = sha256_hex(body);
                if !constant_time_eq(supplied.as_bytes(), actual.as_bytes()) {
                    return Err(DynamoError::new(
                        DynamoErrorCode::InvalidSignatureException,
                        "x-amz-content-sha256 payload digest mismatch",
                    ));
                }
                actual
            }
            None => sha256_hex(body),
        };

        let supplied_token = header_str(headers, "x-amz-security-token")?;
        let resource = self.resource_arn(table_name);

        if let Some(entry) = self.static_creds.get(parsed.access_key) {
            if supplied_token.is_some() {
                return Err(DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "unexpected security token for static credential",
                ));
            }
            verify_hmac_signature(
                &entry.secret_key,
                method,
                path,
                query,
                headers,
                &parsed,
                amz_date,
                &payload_hash,
            )?;
            self.authorize_static(entry, action, &resource, table_name, is_write)?;
            self.check_attached_policy(&entry.access_key, &entry.access_key, action, &resource)?;
            return Ok(AuthIdentity {
                access_key: entry.access_key.clone(),
                principal: entry.access_key.clone(),
            });
        }

        let Some(authority) = &self.authority else {
            return Err(DynamoError::new(
                DynamoErrorCode::UnrecognizedClientException,
                "unknown AWS access key",
            ));
        };
        let session = authority
            .signing_session(parsed.access_key)
            .await
            .map_err(|e| DynamoError::access_denied(e.to_string()))?
            .ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid or expired AWS access key",
                )
            })?;

        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(DynamoError::access_denied("security token expired"));
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(supplied))
                if constant_time_eq(expected.as_bytes(), supplied.as_bytes()) => {}
            (None, None) => {}
            _ => {
                return Err(DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid security token",
                ));
            }
        }
        verify_hmac_signature(
            &session.credential.secret_key,
            method,
            path,
            query,
            headers,
            &parsed,
            amz_date,
            &payload_hash,
        )?;

        let allowed = session
            .allows(action, &resource)
            .map_err(|e| DynamoError::access_denied(e.to_string()))?;
        if !allowed {
            return Err(DynamoError::access_denied(
                "caller policy denies requested table operation",
            ));
        }
        self.check_attached_policy(
            parsed.access_key,
            &session.credential.principal,
            action,
            &resource,
        )?;

        Ok(AuthIdentity {
            access_key: parsed.access_key.to_owned(),
            principal: session.credential.principal,
        })
    }

    fn authorize_static(
        &self,
        entry: &StaticEntry,
        action: &str,
        resource: &str,
        table_name: Option<&str>,
        is_write: bool,
    ) -> Result<(), DynamoError> {
        if let Some(policy) = &entry.policy
            && !policy.allows(action, resource)
        {
            return Err(DynamoError::access_denied(
                "IAM policy denies table operation",
            ));
        }
        if is_write && !entry.write {
            return Err(DynamoError::access_denied(
                "credential lacks write permission",
            ));
        }
        if !is_write && !entry.read {
            return Err(DynamoError::access_denied(
                "credential lacks read permission",
            ));
        }
        if let Some(table) = table_name
            && !entry.tables.is_empty()
            && !entry.tables.iter().any(|pat| glob_match(pat, table))
        {
            return Err(DynamoError::access_denied(format!(
                "credential lacks access to table '{table}'"
            )));
        }
        Ok(())
    }

    fn check_attached_policy(
        &self,
        access_key: &str,
        principal: &str,
        action: &str,
        resource: &str,
    ) -> Result<(), DynamoError> {
        if let Some(policy) = self
            .policies
            .get(access_key)
            .or_else(|| self.policies.get(principal))
            && !policy.allows(action, resource)
        {
            return Err(DynamoError::access_denied(
                "IAM policy explicitly or implicitly denies operation",
            ));
        }
        Ok(())
    }

    pub fn resource_arn(&self, table_name: Option<&str>) -> String {
        match table_name {
            Some(t) => format!("arn:aws:dynamodb:{}:000000000000:table/{t}", self.region),
            None => "*".to_owned(),
        }
    }
}

struct ParsedAuth<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    signed_headers: Vec<&'a str>,
    signature: &'a str,
}

fn parse_authorization(raw: &str) -> Result<ParsedAuth<'_>, DynamoError> {
    let rest = raw
        .strip_prefix(SIGV4_ALGO)
        .map(str::trim_start)
        .ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::InvalidSignatureException,
                "Authorization must use AWS4-HMAC-SHA256",
            )
        })?;
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for part in rest.split(',').map(str::trim) {
        if let Some(v) = part.strip_prefix("Credential=") {
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = Some(v);
        }
    }
    let (Some(cred), Some(signed), Some(sig)) = (cred, signed, sig) else {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "malformed SigV4 Authorization header",
        ));
    };
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[0].is_empty() {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "invalid SigV4 Credential scope",
        ));
    }
    let signed_headers: Vec<&str> = signed.split(';').filter(|h| !h.is_empty()).collect();
    if signed_headers.is_empty() || !signed_headers.contains(&"host") {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "SigV4 SignedHeaders must include host",
        ));
    }
    if sig.len() != 64 || !sig.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "invalid SigV4 hex signature",
        ));
    }
    Ok(ParsedAuth {
        access_key: parts[0],
        date: parts[1],
        region: parts[2],
        service: parts[3],
        signed_headers,
        signature: sig,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_hmac_signature(
    secret_key: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    parsed: &ParsedAuth<'_>,
    amz_date: &str,
    payload_hash: &str,
) -> Result<(), DynamoError> {
    let mut canonical_headers = String::new();
    for h_name in &parsed.signed_headers {
        let vals: Vec<String> = headers
            .get_all(*h_name)
            .iter()
            .map(|v| {
                v.to_str()
                    .map(normalize_header_val)
                    .map_err(|_| DynamoError::validation("non-ASCII signed header"))
            })
            .collect::<Result<_, _>>()?;
        if vals.is_empty() {
            return Err(DynamoError::new(
                DynamoErrorCode::InvalidSignatureException,
                format!("missing signed header '{h_name}'"),
            ));
        }
        canonical_headers.push_str(&h_name.to_ascii_lowercase());
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
    }
    let signed_headers_str = parsed
        .signed_headers
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_uri = if path.is_empty() { "/" } else { path };
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );
    let scope = format!(
        "{}/{}/{}/aws4_request",
        parsed.date, parsed.region, parsed.service
    );
    let string_to_sign = format!(
        "{SIGV4_ALGO}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let expected = compute_sigv4_signature(
        secret_key,
        parsed.date,
        parsed.region,
        parsed.service,
        &string_to_sign,
    );
    let supplied_lower = parsed.signature.to_ascii_lowercase();
    if !constant_time_eq(expected.as_bytes(), supplied_lower.as_bytes()) {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "The request signature we calculated does not match the signature you provided.",
        ));
    }
    Ok(())
}

/// Sign an HTTP request with AWS SigV4 (used by tests and client helpers).
#[allow(clippy::too_many_arguments)]
pub fn sign_v4(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    let date = &amz_date[..8];
    let payload_hash = sha256_hex(body);
    let mut header_pairs = vec![
        ("host", host),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date),
    ];
    if let Some(t) = target {
        header_pairs.push(("x-amz-target", t));
    }
    header_pairs.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(header_pairs.len());
    for (k, v) in &header_pairs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
        signed_names.push(*k);
    }
    let signed_headers = signed_names.join(";");
    let canonical_request =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGO}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = compute_sigv4_signature(secret_key, date, region, service, &string_to_sign);
    format!(
        "{SIGV4_ALGO} Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn compute_sigv4_signature(
    secret_key: &str,
    date: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, DynamoError> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    val.to_str()
        .map(Some)
        .map_err(|_| DynamoError::validation("non-ASCII request header"))
}

fn normalize_header_val(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_amz_date(raw: &str, expected_date: &str) -> Result<u64, DynamoError> {
    if raw.len() != 16 || !raw.ends_with('Z') || &raw[8..9] != "T" || &raw[..8] != expected_date {
        return Err(DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "invalid x-amz-date or credential date scope",
        ));
    }
    let bad = || {
        DynamoError::new(
            DynamoErrorCode::InvalidSignatureException,
            "invalid x-amz-date",
        )
    };
    let year: i64 = raw[0..4].parse().map_err(|_| bad())?;
    let month: u32 = raw[4..6].parse().map_err(|_| bad())?;
    let day: u32 = raw[6..8].parse().map_err(|_| bad())?;
    let hour: u64 = raw[9..11].parse().map_err(|_| bad())?;
    let min: u64 = raw[11..13].parse().map_err(|_| bad())?;
    let sec: u64 = raw[13..15].parse().map_err(|_| bad())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return Err(bad());
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month as i64 + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return Err(bad());
    }
    Ok((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
