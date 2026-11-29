use super::{
    SIGV4_ALGORITHM, SigV4Error, SigV4ErrorKind, UNSIGNED_PAYLOAD,
    crypto::{constant_time_eq_32, hex_decode_32, hex_encode_lower, hex_nibble, sha256_hex},
};
use http::HeaderMap;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) struct ParsedAuth<'a> {
    pub access_key: &'a str,
    pub date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub signed_headers: Vec<&'a str>,
    pub signature: [u8; 32],
}

pub(super) fn parse_authorization(raw: &str) -> Result<ParsedAuth<'_>, SigV4Error> {
    let rest = raw
        .strip_prefix(SIGV4_ALGORITHM)
        .filter(|s| s.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .ok_or_else(|| {
            SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                "Authorization must use AWS4-HMAC-SHA256",
            )
        })?;
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for part in rest.split(',').map(str::trim) {
        if let Some(v) = part.strip_prefix("Credential=") {
            if cred.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate Credential in SigV4 Authorization header",
                ));
            }
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            if signed.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate SignedHeaders in SigV4 Authorization header",
                ));
            }
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            if sig.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate Signature in SigV4 Authorization header",
                ));
            }
            sig = Some(v);
        }
    }
    let (Some(cred), Some(signed), Some(sig)) = (cred, signed, sig) else {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "malformed SigV4 Authorization header",
        ));
    };

    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[0].is_empty() {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid SigV4 Credential scope",
        ));
    }

    let signed_headers: Vec<&str> = signed.split(';').collect();
    if signed_headers.is_empty()
        || signed_headers.iter().any(|h| h.is_empty())
        || !signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("host"))
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "SigV4 SignedHeaders must be non-empty and include host",
        ));
    }

    let signature = hex_decode_32(sig).map_err(|_| {
        SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "invalid SigV4 hex signature",
        )
    })?;

    Ok(ParsedAuth {
        access_key: parts[0],
        date: parts[1],
        region: parts[2],
        service: parts[3],
        signed_headers,
        signature,
    })
}

pub(super) fn verify_payload_hash(headers: &HeaderMap, body: &[u8]) -> Result<String, SigV4Error> {
    match single_header_str(headers, "x-amz-content-sha256")? {
        Some(UNSIGNED_PAYLOAD) => Ok(UNSIGNED_PAYLOAD.to_owned()),
        Some(supplied) => {
            let supplied_bytes = hex_decode_32(supplied).map_err(|_| {
                SigV4Error::new(
                    SigV4ErrorKind::PayloadDigestMismatch,
                    "invalid x-amz-content-sha256 hex digest",
                )
            })?;
            let actual: [u8; 32] = Sha256::digest(body).into();
            if !constant_time_eq_32(&supplied_bytes, &actual) {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::PayloadDigestMismatch,
                    "x-amz-content-sha256 payload digest mismatch",
                ));
            }
            Ok(hex_encode_lower(&actual))
        }
        None => Ok(sha256_hex(body)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_string_to_sign(
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    signed_headers: &[&str],
    amz_date: &str,
    date: &str,
    region: &str,
    service: &str,
    payload_hash: &str,
) -> Result<String, SigV4Error> {
    let mut header_entries: Vec<(String, String)> = Vec::with_capacity(signed_headers.len());
    for h_name in signed_headers {
        let lower = h_name.to_ascii_lowercase();
        let mut joined_val = String::new();
        let mut found = false;
        for v in headers.get_all(lower.as_str()) {
            let s = v.to_str().map_err(|_| {
                SigV4Error::new(SigV4ErrorKind::InvalidHeader, "non-ASCII signed header")
            })?;
            if found {
                joined_val.push(',');
            }
            push_normalized_header_value(s, &mut joined_val);
            found = true;
        }
        if !found {
            return Err(SigV4Error::new(
                SigV4ErrorKind::MissingSignedHeader,
                format!("missing signed header '{h_name}'"),
            ));
        }
        header_entries.push((lower, joined_val));
    }

    header_entries.sort_by(|a, b| a.0.cmp(&b.0));
    for pair in header_entries.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                format!("duplicate signed header '{}'", pair[0].0),
            ));
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update(b"\n");
    if path.is_empty() || path == "/" {
        hasher.update(b"/");
    } else {
        hasher.update(canonical_uri(path).as_bytes());
    }
    hasher.update(b"\n");
    if !query.is_empty() {
        hasher.update(canonical_query(query).as_bytes());
    }
    hasher.update(b"\n");
    for (name, val) in &header_entries {
        hasher.update(name.as_bytes());
        hasher.update(b":");
        hasher.update(val.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"\n");
    for (idx, (name, _)) in header_entries.iter().enumerate() {
        if idx > 0 {
            hasher.update(b";");
        }
        hasher.update(name.as_bytes());
    }
    hasher.update(b"\n");
    hasher.update(payload_hash.as_bytes());

    let digest: [u8; 32] = hasher.finalize().into();
    let canonical_hash = hex_encode_lower(&digest);
    Ok(format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{date}/{region}/{service}/aws4_request\n{canonical_hash}"
    ))
}

/// Canonicalize request URI path segments per AWS SigV4 (preserving `/` separators).
pub fn canonical_uri(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len());
    if !path.starts_with('/') {
        out.push('/');
    }
    let mut first = true;
    for seg in path.split('/') {
        if !first {
            out.push('/');
        }
        first = false;
        let decoded = percent_decode_bytes(seg);
        uri_encode_bytes(&decoded, &mut out);
    }
    out
}

/// Canonicalize request query string per AWS SigV4 (percent-encoded, sorted by key then value).
pub fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
            let mut k = String::new();
            let mut v = String::new();
            uri_encode_bytes(&percent_decode_bytes(raw_k), &mut k);
            uri_encode_bytes(&percent_decode_bytes(raw_v), &mut v);
            (k, v)
        })
        .collect();
    pairs.sort();
    let mut out = String::with_capacity(query.len());
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn percent_decode_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn uri_encode_bytes(bytes: &[u8], out: &mut String) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
        }
    }
}

fn push_normalized_header_value(raw: &str, out: &mut String) {
    let mut first = true;
    for part in raw.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        out.push_str(part);
    }
}

/// Normalize HTTP header value per AWS SigV4: trim and collapse internal whitespace runs.
pub fn normalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    push_normalized_header_value(raw, &mut out);
    out
}

pub(super) fn single_header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, SigV4Error> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidHeader,
            "duplicate SigV4 control header",
        ));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| SigV4Error::new(SigV4ErrorKind::InvalidHeader, "non-ASCII request header"))
}

/// Parse `YYYYMMDDTHHMMSSZ` and verify its `YYYYMMDD` prefix matches `expected_date`.
pub fn parse_amz_date(raw: &str, expected_date: &str) -> Result<u64, SigV4Error> {
    if !raw.is_ascii()
        || raw.len() != 16
        || !raw.ends_with('Z')
        || &raw[8..9] != "T"
        || &raw[..8] != expected_date
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidDate,
            "invalid x-amz-date or credential date scope",
        ));
    }
    let bad = || SigV4Error::new(SigV4ErrorKind::InvalidDate, "invalid x-amz-date");
    let year: i64 = raw[0..4].parse().map_err(|_| bad())?;
    let month: u32 = raw[4..6].parse().map_err(|_| bad())?;
    let day: u32 = raw[6..8].parse().map_err(|_| bad())?;
    let hour: u64 = raw[9..11].parse().map_err(|_| bad())?;
    let min: u64 = raw[11..13].parse().map_err(|_| bad())?;
    let sec: u64 = raw[13..15].parse().map_err(|_| bad())?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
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

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

pub(super) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
