//! SigV4 signature verification, pre-authorization, quarantine checks, and RBAC helpers.

use super::framing::{ParsedRequestHead, RawHttpRequest, header_value};
use crate::branch::BranchProxyState;
use auth::sigv4::{
    UNSIGNED_PAYLOAD, canonical_query, canonical_uri, hex_decode_32, normalize_header_value,
    parse_amz_date, sha256_hex,
};
use model::{Error, Result};
use zeroize::Zeroizing;

pub(crate) struct PreAuthContext {
    pub principal: String,
    pub secret_key: Option<Zeroizing<String>>,
    pub content_sha256_header: Option<String>,
    pub is_write: bool,
}

type AuthErr = (u16, &'static str, &'static str, String);

struct ParsedSigV4Fields<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    signed_headers: &'a str,
    expected_sig: [u8; 32],
    amz_date: &'a str,
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = hex_decode_32(&sha256_hex(key))
            .map_err(|_| Error::Corruption("sha256_hex length mismatch".into()))?;
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for b in k_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = hex_decode_32(&sha256_hex(&ipad))
        .map_err(|_| Error::Corruption("sha256_hex inner mismatch".into()))?;
    opad.extend_from_slice(&inner);
    hex_decode_32(&sha256_hex(&opad))
        .map_err(|_| Error::Corruption("sha256_hex outer mismatch".into()))
}

fn parse_sigv4_fields<'a>(headers: &'a [(String, String)]) -> Result<ParsedSigV4Fields<'a>> {
    let auth_hdr = header_value(headers, "authorization").ok_or(Error::Unauthorized)?;
    let rest = auth_hdr
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or(Error::Unauthorized)?;
    let (mut cred_str, mut signed_hdrs, mut sig_hex) = (None, None, None);
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            cred_str = Some(v);
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_hdrs = Some(v);
        } else if let Some(v) = p.strip_prefix("Signature=") {
            sig_hex = Some(v);
        }
    }
    let cred = cred_str.ok_or(Error::Unauthorized)?;
    let signed_headers = signed_hdrs.ok_or(Error::Unauthorized)?;
    let expected_sig =
        hex_decode_32(sig_hex.ok_or(Error::Unauthorized)?).map_err(|_| Error::Unauthorized)?;

    let mut cparts = cred.splitn(5, '/');
    let access_key = cparts.next().ok_or(Error::Unauthorized)?;
    let date = cparts.next().ok_or(Error::Unauthorized)?;
    let region = cparts.next().ok_or(Error::Unauthorized)?;
    let service = cparts.next().ok_or(Error::Unauthorized)?;
    let term = cparts.next().ok_or(Error::Unauthorized)?;
    if term != "aws4_request" || service != "s3" {
        return Err(Error::Unauthorized);
    }

    let amz_date = header_value(headers, "x-amz-date").ok_or(Error::Unauthorized)?;
    let _epoch = parse_amz_date(amz_date, date).map_err(|_| Error::Unauthorized)?;
    if amz_date.len() < 8 || &amz_date[..8] != date {
        return Err(Error::Unauthorized);
    }

    Ok(ParsedSigV4Fields {
        access_key,
        date,
        region,
        service,
        signed_headers,
        expected_sig,
        amz_date,
    })
}

pub(crate) fn verify_sigv4_headers(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    secret_key: &str,
    payload_hash: &str,
) -> Result<(String, Option<String>)> {
    let fields = parse_sigv4_fields(headers)?;
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
    let canon_uri = canonical_uri(raw_path);
    let canon_query = canonical_query(raw_query);

    let mut canon_hdrs = String::new();
    for hname in fields.signed_headers.split(';') {
        let vals: Vec<String> = headers
            .iter()
            .filter(|(k, _)| k == hname)
            .map(|(_, v)| normalize_header_value(v))
            .collect();
        if vals.is_empty() {
            return Err(Error::Unauthorized);
        }
        canon_hdrs.push_str(hname);
        canon_hdrs.push(':');
        canon_hdrs.push_str(&vals.join(","));
        canon_hdrs.push('\n');
    }
    let canon_req = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canon_uri, canon_query, canon_hdrs, fields.signed_headers, payload_hash
    );
    let canon_hash = sha256_hex(canon_req.as_bytes());
    let scope = format!(
        "{}/{}/{}/aws4_request",
        fields.date, fields.region, fields.service
    );
    let sts = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        fields.amz_date, scope, canon_hash
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        fields.date.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, fields.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, fields.service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let actual_sig = hmac_sha256(&k_signing, sts.as_bytes())?;

    if !model::crypto::ct_eq_32(&actual_sig, &fields.expected_sig) {
        return Err(Error::Unauthorized);
    }
    Ok((
        fields.access_key.to_owned(),
        header_value(headers, "x-amz-security-token").map(str::to_owned),
    ))
}

pub(crate) fn verify_sigv4_signature(
    req: &RawHttpRequest,
    secret_key: &str,
) -> Result<(String, Option<String>)> {
    let payload_hash = req
        .header("x-amz-content-sha256")
        .map(str::to_owned)
        .unwrap_or_else(|| sha256_hex(&req.body));
    if payload_hash != UNSIGNED_PAYLOAD && payload_hash != sha256_hex(&req.body) {
        return Err(Error::Unauthorized);
    }
    verify_sigv4_headers(
        &req.method,
        &req.target,
        &req.headers,
        secret_key,
        &payload_hash,
    )
}

fn verify_preauth_sigv4_head(
    head: &ParsedRequestHead,
    secret_key: &str,
    content_sha256_header: Option<&str>,
) -> std::result::Result<(String, Option<String>), AuthErr> {
    if let Some(payload_hash) = content_sha256_header {
        verify_sigv4_headers(
            &head.method,
            &head.target,
            &head.headers,
            secret_key,
            payload_hash,
        )
        .map_err(|_| {
            (
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            )
        })
    } else {
        let fields = parse_sigv4_fields(&head.headers).map_err(|_| {
            (
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            )
        })?;
        Ok((
            fields.access_key.to_owned(),
            header_value(&head.headers, "x-amz-security-token").map(str::to_owned),
        ))
    }
}

pub(crate) async fn pre_authorize_request(
    state: &BranchProxyState,
    head: &ParsedRequestHead,
    bucket: &str,
    key: Option<&str>,
) -> std::result::Result<PreAuthContext, AuthErr> {
    let authority = state.authority.as_deref();
    let quarantine = &state.quarantine;
    let shield = &state.shield;
    let static_credentials = &state.static_credentials;
    let auth_hdr = header_value(&head.headers, "authorization").ok_or((
        403,
        "Forbidden",
        "AccessDenied",
        "missing authorization".to_owned(),
    ))?;
    let cred_part = auth_hdr
        .split("Credential=")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .ok_or((
            403,
            "Forbidden",
            "AccessDenied",
            "malformed credential".to_owned(),
        ))?;

    let is_write = !matches!(head.method.as_str(), "GET" | "HEAD");
    let action = match (head.method.as_str(), key) {
        ("GET" | "HEAD", None) => "s3:ListBucket",
        ("GET" | "HEAD", Some(_)) => "s3:GetObject",
        ("PUT", Some(_)) => "s3:PutObject",
        ("DELETE", Some(_)) => "s3:DeleteObject",
        _ => "s3:PutObject",
    };
    let resource = match key {
        Some(k) => format!("arn:aws:s3:::{bucket}/{k}"),
        None => format!("arn:aws:s3:::{bucket}"),
    };
    let content_sha256_header =
        header_value(&head.headers, "x-amz-content-sha256").map(str::to_owned);

    if let Some(auth) = authority {
        let session = auth
            .signing_session(cred_part)
            .await
            .map_err(|_| {
                (
                    503,
                    "Service Unavailable",
                    "ServiceUnavailable",
                    "auth error".to_owned(),
                )
            })?
            .ok_or((
                403,
                "Forbidden",
                "InvalidAccessKeyId",
                "unknown access key".to_owned(),
            ))?;
        let principal = session.credential.principal.clone();
        let secret_key = Zeroizing::new(session.credential.secret_key.clone());

        let (ak, tok) =
            verify_preauth_sigv4_head(head, &secret_key, content_sha256_header.as_deref())?;

        let exempt = shield.is_exempt(&principal, bucket) || shield.is_exempt(&ak, bucket);
        if !exempt
            && (quarantine.is_quarantined(&principal)
                || quarantine.is_quarantined(&ak)
                || auth.is_quarantined(&principal)
                || auth.is_quarantined(&ak))
            && (is_write || quarantine.block_reads() || auth.quarantine_blocks_reads())
        {
            return Err((
                403,
                "Forbidden",
                "AccessDenied",
                contracts::QUARANTINED_PRINCIPAL_MESSAGE.to_owned(),
            ));
        }
        let allowed = auth
            .authorize(&ak, tok.as_deref(), action, &resource)
            .await
            .map_err(|_| {
                (
                    503,
                    "Service Unavailable",
                    "ServiceUnavailable",
                    "authz error".to_owned(),
                )
            })?;
        if !allowed {
            return Err((403, "Forbidden", "AccessDenied", "access denied".to_owned()));
        }

        return Ok(PreAuthContext {
            principal,
            secret_key: content_sha256_header.is_none().then_some(secret_key),
            content_sha256_header,
            is_write,
        });
    }

    let grant = static_credentials
        .iter()
        .find(|c| c.access_key == cred_part)
        .ok_or((
            403,
            "Forbidden",
            "InvalidAccessKeyId",
            "unknown access key".to_owned(),
        ))?;
    let secret_key = Zeroizing::new(grant.secret_key.clone());

    let _ = verify_preauth_sigv4_head(head, &secret_key, content_sha256_header.as_deref())?;

    if !shield.is_exempt(&grant.access_key, bucket)
        && quarantine.is_quarantined(&grant.access_key)
        && (is_write || quarantine.block_reads())
    {
        return Err((
            403,
            "Forbidden",
            "AccessDenied",
            contracts::QUARANTINED_PRINCIPAL_MESSAGE.to_owned(),
        ));
    }
    let allowed = grant.buckets.iter().any(|b| b == bucket)
        && if is_write { grant.write } else { grant.read };
    if !allowed {
        return Err((
            403,
            "Forbidden",
            "AccessDenied",
            "bucket access denied".to_owned(),
        ));
    }

    Ok(PreAuthContext {
        principal: grant.access_key.clone(),
        secret_key: content_sha256_header.is_none().then_some(secret_key),
        content_sha256_header,
        is_write,
    })
}

pub(crate) fn verify_payload_or_signature(
    state: &BranchProxyState,
    req: &RawHttpRequest,
    bucket: &str,
    key: Option<&str>,
    pre_auth: &PreAuthContext,
) -> std::result::Result<(), AuthErr> {
    if let Some(expected_hash) = pre_auth.content_sha256_header.as_deref() {
        if expected_hash != UNSIGNED_PAYLOAD && expected_hash != sha256_hex(&req.body) {
            return Err((
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            ));
        }
    } else if let Some(secret_key) = pre_auth.secret_key.as_deref() {
        verify_sigv4_signature(req, secret_key).map_err(|_| {
            (
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            )
        })?;
    } else {
        return Err((
            403,
            "Forbidden",
            "SignatureDoesNotMatch",
            "signature mismatch".to_owned(),
        ));
    }

    if pre_auth.is_write
        && let Some(k) = key
    {
        state.writers.record(bucket, k, &pre_auth.principal);
    }
    Ok(())
}
