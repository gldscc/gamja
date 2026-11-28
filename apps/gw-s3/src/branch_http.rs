//! HTTP/1.1 parsing, XML responses, and SigV4/RBAC verification for `x-gamja-branch` requests.

use auth::sigv4::{
    UNSIGNED_PAYLOAD, canonical_query, canonical_uri, hex_decode_32, normalize_header_value,
    parse_amz_date, sha256_hex,
};
use contracts::branch::{BranchSelector, MAIN_BRANCH};
use model::{Error, Result};
use std::{collections::BTreeMap, net::SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;

pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct RawHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_double_crlf(&buf) {
            return Ok((buf, pos));
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(Error::InvalidArgument("HTTP header exceeds 64 KiB limit"));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::InvalidArgument(
                "unexpected EOF reading HTTP request",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) type HttpHead = (String, String, Vec<(String, String)>);

pub(crate) fn parse_request_head(head_bytes: &[u8]) -> Result<HttpHead> {
    let text = std::str::from_utf8(head_bytes)
        .map_err(|_| Error::InvalidArgument("HTTP headers must be UTF-8"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(Error::InvalidArgument("missing HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(Error::InvalidArgument("missing HTTP method"))?
        .to_owned();
    let target = parts
        .next()
        .ok_or(Error::InvalidArgument("missing HTTP target"))?
        .to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(Error::InvalidArgument("malformed HTTP header line"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok((method, target, headers))
}

pub(crate) async fn read_full_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    already_read: &[u8],
) -> Result<Vec<u8>> {
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        let mut raw = already_read.to_vec();
        let mut tmp = [0u8; 8192];
        loop {
            if let Some(decoded) = try_decode_chunked(&raw)? {
                return Ok(decoded);
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(Error::InvalidArgument("truncated chunked body"));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
    }
    let content_len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .map(|(_, v)| {
            v.trim()
                .parse::<usize>()
                .map_err(|_| Error::InvalidArgument("invalid Content-Length"))
        })
        .transpose()?
        .unwrap_or(0);
    let mut body = Vec::with_capacity(content_len.min(1024 * 1024));
    let take = already_read.len().min(content_len);
    body.extend_from_slice(&already_read[..take]);
    while body.len() < content_len {
        let mut chunk = vec![0u8; (content_len - body.len()).min(64 * 1024)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(Error::InvalidArgument("truncated HTTP body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

fn try_decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&raw[pos..pos + crlf_rel])
            .map_err(|_| Error::InvalidArgument("invalid chunk size line"))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(hex, 16)
            .map_err(|_| Error::InvalidArgument("invalid chunk hex size"))?;
        pos += crlf_rel + 2;
        if sz == 0 {
            if raw.len() < pos + 2 {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if raw.len() < pos + sz + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&raw[pos..pos + sz]);
        pos += sz + 2;
    }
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

pub(crate) fn verify_sigv4_signature(
    req: &RawHttpRequest,
    secret_key: &str,
) -> Result<(String, Option<String>)> {
    let auth_hdr = req.header("authorization").ok_or(Error::Unauthorized)?;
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
    let signed = signed_hdrs.ok_or(Error::Unauthorized)?;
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

    let amz_date = req.header("x-amz-date").ok_or(Error::Unauthorized)?;
    let _epoch = parse_amz_date(amz_date, date).map_err(|_| Error::Unauthorized)?;
    if &amz_date[..8] != date {
        return Err(Error::Unauthorized);
    }

    let payload_hash = req
        .header("x-amz-content-sha256")
        .map(str::to_owned)
        .unwrap_or_else(|| sha256_hex(&req.body));
    if payload_hash != UNSIGNED_PAYLOAD && payload_hash != sha256_hex(&req.body) {
        return Err(Error::Unauthorized);
    }

    let (raw_path, raw_query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let canon_uri = canonical_uri(raw_path);
    let canon_query = canonical_query(raw_query);

    let mut canon_hdrs = String::new();
    for hname in signed.split(';') {
        let mut vals: Vec<String> = req
            .headers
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
        vals.clear();
    }
    let canon_req = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method, canon_uri, canon_query, canon_hdrs, signed, payload_hash
    );
    let canon_hash = sha256_hex(canon_req.as_bytes());
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canon_hash}");

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let actual_sig = hmac_sha256(&k_signing, sts.as_bytes())?;

    let mut diff = 0u8;
    for (a, b) in actual_sig.iter().zip(expected_sig.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(Error::Unauthorized);
    }
    Ok((
        access_key.to_owned(),
        req.header("x-amz-security-token").map(str::to_owned),
    ))
}

pub(crate) fn percent_decode(s: &str) -> Result<String> {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(Error::InvalidArgument("invalid percent-encoding"));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| Error::InvalidArgument("invalid percent-encoding"))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| Error::InvalidArgument("invalid percent-encoding"))?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::InvalidArgument("invalid UTF-8 in URL path/query"))
}

pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) async fn write_error_xml(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
) {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{}</Code><Message>{}</Message></Error>",
        xml_escape(code),
        xml_escape(message)
    );
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        xml.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(xml.as_bytes()).await;
}

pub(crate) async fn proxy_to_inner(
    client: &mut TcpStream,
    head_bytes: &[u8],
    body_prefix: &[u8],
    inner: SocketAddr,
) {
    let Ok(mut upstream) = TcpStream::connect(inner).await else {
        write_error_xml(
            client,
            503,
            "Service Unavailable",
            "ServiceUnavailable",
            "inner gateway down",
        )
        .await;
        return;
    };
    let head_str = String::from_utf8_lossy(head_bytes);
    let mut forwarded = Vec::with_capacity(head_bytes.len() + 32 + body_prefix.len());
    for (idx, line) in head_str.split("\r\n").enumerate() {
        if idx > 0
            && let Some((name, _)) = line.split_once(':')
        {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "connection" || lower == "proxy-connection" {
                continue;
            }
        }
        forwarded.extend_from_slice(line.as_bytes());
        forwarded.extend_from_slice(b"\r\n");
    }
    forwarded.extend_from_slice(b"Connection: close\r\n\r\n");
    forwarded.extend_from_slice(body_prefix);
    if upstream.write_all(&forwarded).await.is_err() {
        return;
    }
    let _ = copy_bidirectional(client, &mut upstream).await;
}

pub(crate) fn parse_bucket_key_query(
    req: &RawHttpRequest,
) -> Result<(String, Option<String>, BTreeMap<String, String>)> {
    let (raw_path, raw_query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let decoded_path = percent_decode(raw_path)?;
    let trimmed = decoded_path.trim_start_matches('/');
    let (bucket, key) = if let Some((b, k)) = trimmed.split_once('/') {
        let key_opt = (!k.is_empty()).then(|| k.to_owned());
        (b.to_owned(), key_opt)
    } else if !trimmed.is_empty() {
        (trimmed.to_owned(), None)
    } else {
        return Err(Error::InvalidArgument("missing bucket in S3 request path"));
    };
    let mut query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(k)?, percent_decode(v)?);
    }
    Ok((bucket, key, query))
}

pub(crate) fn branch_response_headers(selector: &BranchSelector) -> String {
    let mut s = format!(
        "x-gamja-branch: {}\r\n",
        selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH)
    );
    if let Some(ts) = selector.as_of_ms {
        s.push_str(&format!("x-gamja-as-of: {ts}\r\n"));
    }
    s
}

pub(crate) async fn map_object_error(client: &mut TcpStream, err: Error) {
    match err {
        Error::NotFound => {
            write_error_xml(client, 404, "Not Found", "NoSuchKey", "key not found").await
        }
        Error::InvalidArgument(msg) => {
            write_error_xml(client, 400, "Bad Request", "InvalidArgument", msg).await
        }
        Error::Unauthorized => {
            write_error_xml(client, 403, "Forbidden", "AccessDenied", "unauthorized").await
        }
        Error::Conflict(msg) => {
            write_error_xml(client, 409, "Conflict", "OperationAborted", &msg).await
        }
        other => {
            write_error_xml(
                client,
                500,
                "Internal Server Error",
                "InternalError",
                &other.to_string(),
            )
            .await
        }
    }
}

pub(crate) async fn authorize_and_verify(
    state: &crate::branch::BranchProxyState,
    req: &RawHttpRequest,
    bucket: &str,
    key: Option<&str>,
) -> std::result::Result<(), (u16, &'static str, &'static str, String)> {
    let authority = state.authority.as_deref();
    let quarantine = &state.quarantine;
    let writers = &state.writers;
    let shield = &state.shield;
    let static_credentials = &state.static_credentials;
    let auth_hdr = req.header("authorization").ok_or((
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

    let is_write = !matches!(req.method.as_str(), "GET" | "HEAD");
    let action = match (req.method.as_str(), key) {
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
        let (ak, tok) =
            verify_sigv4_signature(req, &session.credential.secret_key).map_err(|_| {
                (
                    403,
                    "Forbidden",
                    "SignatureDoesNotMatch",
                    "signature mismatch".to_owned(),
                )
            })?;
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
        if is_write && let Some(k) = key {
            writers.record(bucket, k, &principal);
        }
        return Ok(());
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
    verify_sigv4_signature(req, &grant.secret_key).map_err(|_| {
        (
            403,
            "Forbidden",
            "SignatureDoesNotMatch",
            "signature mismatch".to_owned(),
        )
    })?;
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
    if is_write && let Some(k) = key {
        writers.record(bucket, k, &grant.access_key);
    }
    Ok(())
}
