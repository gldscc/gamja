//! Standard AWS SigV4 (`AWS4-HMAC-SHA256`) query-string URL presigner.

use super::{
    SIGV4_ALGORITHM, SigV4Credentials, UNSIGNED_PAYLOAD,
    canonical::{canonical_uri, normalize_header_value},
    crypto::{hmac_sha256, sha256_hex},
    derive_signing_key,
};
use contracts::headers::amz;
use model::{
    Error, Result,
    encoding::{uri_encode, uri_encode_bytes},
};
use std::{collections::BTreeMap, fmt};

/// Maximum AWS SigV4 presigned URL lifetime (`X-Amz-Expires`), 7 days in seconds.
pub const MAX_PRESIGN_EXPIRES_SECS: u64 = 604_800;

const RESERVED_PRESIGN_PARAMS: &[&str] = &[
    "x-amz-algorithm",
    "x-amz-credential",
    amz::DATE,
    "x-amz-expires",
    amz::SECURITY_TOKEN,
    "x-amz-signature",
    "x-amz-signedheaders",
];

/// Inputs for signing a standard AWS SigV4 query-string presigned URL.
#[derive(Clone, Copy)]
pub struct SigV4PresignRequest<'a> {
    /// Access key, secret key, region, and service scope.
    pub credentials: SigV4Credentials<'a>,
    /// Optional STS temporary session token (`X-Amz-Security-Token`).
    pub session_token: Option<&'a str>,
    /// HTTP method (e.g. `"GET"`, `"PUT"`).
    pub method: &'a str,
    /// Endpoint origin (e.g. `"https://s3.example.com"` or `"http://127.0.0.1:9000"`).
    pub endpoint: &'a str,
    /// Unencoded URI path (e.g. `"/my-bucket/dir/my file.txt"`).
    /// Each `/`-delimited segment is RFC 3986 percent-encoded once for both the
    /// emitted URL and the SigV4 canonical URI.
    pub path: &'a str,
    /// Optional additional query parameters signed into the canonical query string.
    pub extra_query: &'a [(&'a str, &'a str)],
    /// Optional additional headers to sign beyond `host`.
    /// `host` is derived automatically from `endpoint` unless explicitly provided here.
    pub extra_headers: &'a [(&'a str, &'a str)],
    /// Signing UTC timestamp formatted as `YYYYMMDDTHHMMSSZ` (see [`format_amz_date`]).
    pub amz_date: &'a str,
    /// URL validity duration in seconds (`1..=604_800`).
    pub expires_secs: u64,
}

impl fmt::Debug for SigV4PresignRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4PresignRequest")
            .field("credentials", &self.credentials)
            .field(
                "session_token",
                &self.session_token.map(|_| contracts::secret::REDACTED),
            )
            .field("method", &self.method)
            .field("endpoint", &self.endpoint)
            .field("path", &self.path)
            .field("extra_query", &self.extra_query)
            .field("extra_headers", &self.extra_headers)
            .field("amz_date", &self.amz_date)
            .field("expires_secs", &self.expires_secs)
            .finish()
    }
}

/// Format Unix epoch seconds as an AWS SigV4 timestamp (`YYYYMMDDTHHMMSSZ`).
pub fn format_amz_date(unix_secs: u64) -> String {
    model::time::format_amz_date(unix_secs)
}

/// Generate a standard AWS SigV4 (`AWS4-HMAC-SHA256`) query-string presigned URL.
///
/// Signs `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`,
/// `X-Amz-SignedHeaders`, optional `X-Amz-Security-Token`, and any `extra_query`
/// parameters using `UNSIGNED-PAYLOAD` and RFC 3986 canonical query sorting.
pub fn presign_v4(request: SigV4PresignRequest<'_>) -> Result<String> {
    let method = validate_method(request.method)?;
    validate_credentials(&request.credentials, request.session_token)?;
    if !(1..=MAX_PRESIGN_EXPIRES_SECS).contains(&request.expires_secs) {
        return Err(Error::InvalidArgument(
            "SigV4 presign expires_secs must be within 1..=604800".into(),
        ));
    }
    let short_date = validate_amz_date(request.amz_date)?;
    let (base_origin, base_prefix, default_host) = parse_endpoint(request.endpoint)?;
    let encoded_path = encode_raw_uri_path(&base_prefix, request.path);
    let (canonical_headers, signed_headers) =
        build_presign_headers(request.extra_headers, &default_host)?;

    let scope = format!(
        "{short_date}/{}/{}/aws4_request",
        request.credentials.region, request.credentials.service
    );
    let credential = format!("{}/{scope}", request.credentials.access_key);
    let expires_str = request.expires_secs.to_string();

    let mut query_pairs: Vec<(String, String)> = Vec::with_capacity(6 + request.extra_query.len());
    query_pairs.push((
        uri_encode(b"X-Amz-Algorithm"),
        uri_encode(SIGV4_ALGORITHM.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Credential"),
        uri_encode(credential.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Date"),
        uri_encode(request.amz_date.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Expires"),
        uri_encode(expires_str.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-SignedHeaders"),
        uri_encode(signed_headers.as_bytes()),
    ));
    if let Some(token) = request.session_token {
        query_pairs.push((
            uri_encode(b"X-Amz-Security-Token"),
            uri_encode(token.as_bytes()),
        ));
    }
    for (k, v) in request.extra_query {
        if k.is_empty()
            || RESERVED_PRESIGN_PARAMS
                .iter()
                .any(|reserved| k.eq_ignore_ascii_case(reserved))
        {
            return Err(Error::InvalidArgument(
                "invalid or reserved SigV4 presign query parameter".into(),
            ));
        }
        query_pairs.push((uri_encode(k.as_bytes()), uri_encode(v.as_bytes())));
    }
    query_pairs.sort();

    let canonical_qs = join_encoded_query(&query_pairs);
    let canonical_request = format!(
        "{method}\n{encoded_path}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{UNSIGNED_PAYLOAD}"
    );
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{}\n{scope}\n{}",
        request.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = derive_signing_key(
        request.credentials.secret_key,
        short_date,
        request.credentials.region,
        request.credentials.service,
    );
    let signature = model::hex::encode(&hmac_sha256(&*k_signing, string_to_sign.as_bytes()));

    Ok(format!(
        "{base_origin}{encoded_path}?{canonical_qs}&X-Amz-Signature={signature}"
    ))
}

fn validate_method(raw: &str) -> Result<String> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::InvalidArgument(
            "invalid HTTP method for SigV4 presign".into(),
        ));
    }
    Ok(raw.to_ascii_uppercase())
}

fn validate_credentials(creds: &SigV4Credentials<'_>, session_token: Option<&str>) -> Result<()> {
    let valid_scope_part =
        |s: &str| !s.is_empty() && !s.contains('/') && s.bytes().all(|b| b > 0x20 && b < 0x7f);
    if !valid_scope_part(creds.access_key)
        || creds.secret_key.is_empty()
        || !valid_scope_part(creds.region)
        || !valid_scope_part(creds.service)
    {
        return Err(Error::InvalidArgument(
            "invalid SigV4 presign credentials or scope".into(),
        ));
    }
    if session_token.is_some_and(str::is_empty) {
        return Err(Error::InvalidArgument(
            "SigV4 presign session_token must not be empty".into(),
        ));
    }
    Ok(())
}

fn validate_amz_date(amz_date: &str) -> Result<&str> {
    model::time::parse_amz_date_utc(amz_date)
        .map_err(|_| Error::InvalidArgument("invalid SigV4 amz_date".into()))?;
    Ok(&amz_date[..8])
}

fn parse_endpoint(endpoint: &str) -> Result<(String, String, String)> {
    let parsed = url::Url::parse(endpoint)
        .map_err(|_| Error::InvalidArgument("invalid SigV4 presign endpoint URL".into()))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "SigV4 presign endpoint must be an http(s) origin without credentials or query".into(),
        ));
    }
    let host_str = parsed.host_str().ok_or(Error::InvalidArgument(
        "SigV4 presign endpoint missing host".into(),
    ))?;
    let default_host = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_owned(),
    };
    let base_origin = format!("{}://{default_host}", parsed.scheme());
    let base_prefix = parsed.path().trim_end_matches('/').to_owned();
    Ok((base_origin, base_prefix, default_host))
}

fn encode_raw_uri_path(base_prefix: &str, raw_path: &str) -> String {
    let mut out = String::with_capacity(base_prefix.len() + raw_path.len() + 1);
    if !base_prefix.is_empty() {
        out.push_str(&canonical_uri(base_prefix));
    }
    let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
    if trimmed.is_empty() {
        if out.is_empty() {
            out.push('/');
        }
        return out;
    }
    for seg in trimmed.split('/') {
        out.push('/');
        uri_encode_bytes(seg.as_bytes(), &mut out);
    }
    out
}

fn build_presign_headers(
    extra_headers: &[(&str, &str)],
    default_host: &str,
) -> Result<(String, String)> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if lower.is_empty()
            || !lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidArgument(
                "invalid SigV4 signed header name".into(),
            ));
        }
        grouped
            .entry(lower)
            .or_default()
            .push(normalize_header_value(value));
    }
    grouped
        .entry("host".to_owned())
        .or_insert_with(|| vec![normalize_header_value(default_host)]);

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(grouped.len());
    for (name, values) in &grouped {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        for (idx, value) in values.iter().enumerate() {
            if idx > 0 {
                canonical_headers.push(',');
            }
            canonical_headers.push_str(value);
        }
        canonical_headers.push('\n');
        signed_names.push(name.as_str());
    }
    Ok((canonical_headers, signed_names.join(";")))
}

fn join_encoded_query(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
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
