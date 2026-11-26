//! Service-parameterized AWS SigV4 (`AWS4-HMAC-SHA256`) request verification and signing.

use hmac::{Hmac, Mac};
use http::HeaderMap;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// SigV4 signing algorithm identifier.
pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// Special `x-amz-content-sha256` value indicating an unsigned payload.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Classification of SigV4 verification failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigV4ErrorKind {
    MissingAuthorization,
    InvalidHeader,
    MalformedAuthorization,
    InvalidScope,
    MissingDate,
    InvalidDate,
    ClockSkewExceeded,
    PayloadDigestMismatch,
    MissingSignedHeader,
    SignatureMismatch,
}

/// Structured error returned by [`SigV4Verifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Error {
    pub kind: SigV4ErrorKind,
    pub message: String,
}

impl SigV4Error {
    fn new(kind: SigV4ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for SigV4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SigV4Error {}

impl From<SigV4Error> for model::Error {
    fn from(_err: SigV4Error) -> Self {
        Self::Unauthorized
    }
}

/// Service-parameterized AWS SigV4 (`AWS4-HMAC-SHA256`) request verifier.
#[derive(Clone, Debug)]
pub struct SigV4Verifier {
    region: String,
    allowed_services: Vec<String>,
    max_clock_skew_secs: u64,
}

/// Pre-validated SigV4 request awaiting credential lookup and HMAC signature verification.
#[derive(Clone, Debug)]
pub struct ValidatedRequest<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    epoch_secs: u64,
    payload_hash: String,
    string_to_sign: String,
    signature: [u8; 32],
}

/// Fully verified SigV4 caller identity metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRequest {
    pub access_key: String,
    pub region: String,
    pub service: String,
    pub date: String,
    pub epoch_secs: u64,
}

impl SigV4Verifier {
    /// Construct a verifier bound to `region`, `allowed_services` (e.g. `&["s3"]` or
    /// `&["dynamodb", "gamjavector"]`), and `max_clock_skew_secs` (`0` disables skew enforcement).
    pub fn new(
        region: impl Into<String>,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
    ) -> Self {
        Self {
            region: region.into(),
            allowed_services: allowed_services.iter().map(|s| (*s).to_owned()).collect(),
            max_clock_skew_secs,
        }
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn allowed_services(&self) -> &[String] {
        &self.allowed_services
    }

    pub fn max_clock_skew_secs(&self) -> u64 {
        self.max_clock_skew_secs
    }

    /// Parse headers, validate credential scope, timestamp skew, payload digest, and signed
    /// headers against the current system clock, returning a [`ValidatedRequest`] ready for
    /// HMAC verification once the caller resolves the secret key.
    pub fn parse_and_validate<'a>(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &'a HeaderMap,
        body: &[u8],
    ) -> Result<ValidatedRequest<'a>, SigV4Error> {
        self.parse_and_validate_at(method, path, query, headers, body, unix_now_secs())
    }

    /// Deterministic timestamp variant of [`Self::parse_and_validate`].
    pub fn parse_and_validate_at<'a>(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &'a HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Result<ValidatedRequest<'a>, SigV4Error> {
        let auth_raw =
            single_header_str(headers, http::header::AUTHORIZATION)?.ok_or_else(|| {
                SigV4Error::new(
                    SigV4ErrorKind::MissingAuthorization,
                    "missing Authorization header",
                )
            })?;
        let parsed = parse_authorization(auth_raw)?;
        if parsed.region != self.region
            || !self.allowed_services.iter().any(|s| s == parsed.service)
        {
            return Err(SigV4Error::new(
                SigV4ErrorKind::InvalidScope,
                "credential scope region or service mismatch",
            ));
        }

        let amz_date = single_header_str(headers, "x-amz-date")?.ok_or_else(|| {
            SigV4Error::new(SigV4ErrorKind::MissingDate, "missing x-amz-date header")
        })?;
        let epoch_secs = parse_amz_date(amz_date, parsed.date)?;
        if self.max_clock_skew_secs > 0 && now_secs.abs_diff(epoch_secs) > self.max_clock_skew_secs
        {
            return Err(SigV4Error::new(
                SigV4ErrorKind::ClockSkewExceeded,
                "request timestamp skew exceeds limit",
            ));
        }

        let payload_hash = verify_payload_hash(headers, body)?;
        let string_to_sign = build_string_to_sign(
            method,
            path,
            query,
            headers,
            &parsed.signed_headers,
            amz_date,
            parsed.date,
            parsed.region,
            parsed.service,
            &payload_hash,
        )?;

        Ok(ValidatedRequest {
            access_key: parsed.access_key,
            date: parsed.date,
            region: parsed.region,
            service: parsed.service,
            epoch_secs,
            payload_hash,
            string_to_sign,
            signature: parsed.signature,
        })
    }

    /// One-shot SigV4 verification using the current system clock.
    pub fn verify(
        &self,
        secret_key: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<VerifiedRequest, SigV4Error> {
        self.verify_at(
            secret_key,
            method,
            path,
            query,
            headers,
            body,
            unix_now_secs(),
        )
    }

    /// One-shot SigV4 verification at an explicit Unix epoch timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_at(
        &self,
        secret_key: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &HeaderMap,
        body: &[u8],
        now_secs: u64,
    ) -> Result<VerifiedRequest, SigV4Error> {
        let validated = self.parse_and_validate_at(method, path, query, headers, body, now_secs)?;
        validated.verify_signature(secret_key)?;
        Ok(VerifiedRequest {
            access_key: validated.access_key.to_owned(),
            region: validated.region.to_owned(),
            service: validated.service.to_owned(),
            date: validated.date.to_owned(),
            epoch_secs: validated.epoch_secs,
        })
    }
}

impl ValidatedRequest<'_> {
    pub fn access_key(&self) -> &str {
        self.access_key
    }

    pub fn date(&self) -> &str {
        self.date
    }

    pub fn region(&self) -> &str {
        self.region
    }

    pub fn service(&self) -> &str {
        self.service
    }

    pub fn epoch_secs(&self) -> u64 {
        self.epoch_secs
    }

    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }

    /// Derive the SigV4 signing key and verify the request signature in constant time via `Mac::verify_slice`.
    pub fn verify_signature(&self, secret_key: &str) -> Result<(), SigV4Error> {
        let k_signing = derive_signing_key(secret_key, self.date, self.region, self.service);
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&*k_signing).expect("HMAC accepts any key length");
        mac.update(self.string_to_sign.as_bytes());
        mac.verify_slice(&self.signature).map_err(|_| {
            SigV4Error::new(
                SigV4ErrorKind::SignatureMismatch,
                "The request signature we calculated does not match the signature you provided.",
            )
        })
    }
}

struct ParsedAuth<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    signed_headers: Vec<&'a str>,
    signature: [u8; 32],
}

fn parse_authorization(raw: &str) -> Result<ParsedAuth<'_>, SigV4Error> {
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

fn verify_payload_hash(headers: &HeaderMap, body: &[u8]) -> Result<String, SigV4Error> {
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
fn build_string_to_sign(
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
        let vals: Vec<String> = headers
            .get_all(lower.as_str())
            .iter()
            .map(|v| {
                v.to_str().map(normalize_header_value).map_err(|_| {
                    SigV4Error::new(SigV4ErrorKind::InvalidHeader, "non-ASCII signed header")
                })
            })
            .collect::<Result<_, _>>()?;
        if vals.is_empty() {
            return Err(SigV4Error::new(
                SigV4ErrorKind::MissingSignedHeader,
                format!("missing signed header '{h_name}'"),
            ));
        }
        header_entries.push((lower, vals.join(",")));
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

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(header_entries.len());
    for (name, val) in &header_entries {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(val);
        canonical_headers.push('\n');
        signed_names.push(name.as_str());
    }
    let signed_headers_str = signed_names.join(";");
    let uri = canonical_uri(path);
    let qs = canonical_query(query);
    let canonical_request =
        format!("{method}\n{uri}\n{qs}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    Ok(format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    ))
}

/// Sign an HTTP request and return the full `AWS4-HMAC-SHA256 ...` `Authorization` header value.
#[allow(clippy::too_many_arguments)]
pub fn sign_v4(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    amz_date: &str,
    payload_hash: &str,
) -> String {
    let date = &amz_date[..8];
    let mut normalized: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), normalize_header_value(v)))
        .collect();
    normalized.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(normalized.len());
    for (k, v) in &normalized {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");
    let uri = canonical_uri(path);
    let qs = canonical_query(query);
    let canonical_request =
        format!("{method}\n{uri}\n{qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = derive_signing_key(secret_key, date, region, service);
    let signature = hex_encode_lower(&hmac_sha256(&*k_signing, string_to_sign.as_bytes()));
    format!(
        "{SIGV4_ALGORITHM} Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// Derive the AWS SigV4 `aws4_request` signing key wrapped in [`Zeroizing`].
pub fn derive_signing_key(
    secret_key: &str,
    date: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, service.as_bytes()));
    Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request"))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(b"gamja-sigv4-digest-eq").expect("HMAC accepts any key");
    mac.update(b);
    let expected = mac.finalize().into_bytes();

    let mut verify =
        Hmac::<Sha256>::new_from_slice(b"gamja-sigv4-digest-eq").expect("HMAC accepts any key");
    verify.update(a);
    verify.verify_slice(&expected).is_ok()
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode_lower(&Sha256::digest(bytes))
}

/// Pure-Rust lowercase hex encoder.
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-character hex string into `[u8; 32]`.
pub fn hex_decode_32(hex: &str) -> Result<[u8; 32], SigV4Error> {
    if hex.len() != 64 {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "expected 64-character hex digest",
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            SigV4Error::new(SigV4ErrorKind::MalformedAuthorization, "invalid hex digit")
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            SigV4Error::new(SigV4ErrorKind::MalformedAuthorization, "invalid hex digit")
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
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

/// Normalize HTTP header value per AWS SigV4: trim and collapse internal whitespace runs.
pub fn normalize_header_value(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn single_header_str(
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
    if raw.len() != 16 || !raw.ends_with('Z') || &raw[8..9] != "T" || &raw[..8] != expected_date {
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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AK: &str = "AKIAEXAMPLE123";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const NOW: u64 = 1_700_000_000; // 2023-11-14T22:13:20Z
    const AMZ_DATE: &str = "20231114T221320Z";

    fn signed_headers(
        service: &str,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        amz_date: &str,
    ) -> HeaderMap {
        let payload_hash = sha256_hex(body);
        let auth = sign_v4(
            AK,
            SK,
            "us-east-1",
            service,
            method,
            path,
            query,
            &[
                ("host", "127.0.0.1:8000"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", amz_date),
            ],
            amz_date,
            &payload_hash,
        );
        let mut map = HeaderMap::new();
        map.insert("host", "127.0.0.1:8000".parse().unwrap());
        map.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        map.insert("x-amz-date", amz_date.parse().unwrap());
        map.insert("authorization", auth.parse().unwrap());
        map
    }

    #[test]
    fn verifies_parameterized_services_and_rejects_disallowed_service() {
        let s3_verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
        let table_verifier = SigV4Verifier::new("us-east-1", &["dynamodb", "gamjavector"], 300);

        let s3_headers = signed_headers(
            "s3",
            "PUT",
            "/bucket/my file.txt",
            "partNumber=1&uploadId=abc",
            b"hello",
            AMZ_DATE,
        );
        let verified = s3_verifier
            .verify_at(
                SK,
                "PUT",
                "/bucket/my file.txt",
                "uploadId=abc&partNumber=1",
                &s3_headers,
                b"hello",
                NOW,
            )
            .unwrap();
        assert_eq!(verified.access_key, AK);
        assert_eq!(verified.service, "s3");

        let err = table_verifier
            .verify_at(
                SK,
                "PUT",
                "/bucket/my file.txt",
                "uploadId=abc&partNumber=1",
                &s3_headers,
                b"hello",
                NOW,
            )
            .unwrap_err();
        assert_eq!(err.kind, SigV4ErrorKind::InvalidScope);

        let dynamo_headers = signed_headers(
            "dynamodb",
            "POST",
            "/",
            "",
            br#"{"TableName":"t"}"#,
            AMZ_DATE,
        );
        assert!(
            table_verifier
                .verify_at(
                    SK,
                    "POST",
                    "/",
                    "",
                    &dynamo_headers,
                    br#"{"TableName":"t"}"#,
                    NOW
                )
                .is_ok()
        );
        let vec_headers = signed_headers(
            "gamjavector",
            "POST",
            "/v1/tables/t/vectors/query",
            "",
            b"{}",
            AMZ_DATE,
        );
        assert!(
            table_verifier
                .verify_at(
                    SK,
                    "POST",
                    "/v1/tables/t/vectors/query",
                    "",
                    &vec_headers,
                    b"{}",
                    NOW
                )
                .is_ok()
        );
    }

    #[test]
    fn enforces_clock_skew_payload_digest_signed_headers_and_signature() {
        let verifier = SigV4Verifier::new("us-east-1", &["dynamodb"], 300);
        let body = br#"{"TableName":"items"}"#;
        let headers = signed_headers("dynamodb", "POST", "/", "", body, AMZ_DATE);

        // Skew out of bounds
        let skew_err = verifier
            .verify_at(SK, "POST", "/", "", &headers, body, NOW + 301)
            .unwrap_err();
        assert_eq!(skew_err.kind, SigV4ErrorKind::ClockSkewExceeded);

        // Tampered body fails payload digest check
        let body_err = verifier
            .verify_at(
                SK,
                "POST",
                "/",
                "",
                &headers,
                br#"{"TableName":"evil"}"#,
                NOW,
            )
            .unwrap_err();
        assert_eq!(body_err.kind, SigV4ErrorKind::PayloadDigestMismatch);

        // Wrong secret fails constant-time signature check
        let sig_err = verifier
            .verify_at("wrong-secret", "POST", "/", "", &headers, body, NOW)
            .unwrap_err();
        assert_eq!(sig_err.kind, SigV4ErrorKind::SignatureMismatch);

        // Missing host in SignedHeaders rejected
        let mut bad_signed = headers.clone();
        bad_signed.insert(
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/dynamodb/aws4_request, SignedHeaders=x-amz-date, Signature={}",
                "00".repeat(32)
            )
            .parse()
            .unwrap(),
        );
        let hdr_err = verifier
            .verify_at(SK, "POST", "/", "", &bad_signed, body, NOW)
            .unwrap_err();
        assert_eq!(hdr_err.kind, SigV4ErrorKind::MalformedAuthorization);
    }

    #[test]
    fn canonicalizes_uri_query_and_dates_accurately() {
        assert_eq!(canonical_uri(""), "/");
        assert_eq!(canonical_uri("/"), "/");
        assert_eq!(canonical_uri("/bucket/a b/c%2fd"), "/bucket/a%20b/c%2Fd");
        assert_eq!(
            canonical_query("b=2&a=hello%20world&a=1&flag"),
            "a=1&a=hello%20world&b=2&flag="
        );
        assert_eq!(
            parse_amz_date("20240229T000000Z", "20240229").unwrap(),
            1_709_164_800
        );
        assert!(parse_amz_date("20230229T000000Z", "20230229").is_err());
    }
}
