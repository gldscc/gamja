//! HTTP/1.1 parsing, XML responses, and SigV4/RBAC verification for `x-gamja-branch` requests.

use auth::sigv4::{
    UNSIGNED_PAYLOAD, canonical_query, canonical_uri, hex_decode_32, normalize_header_value,
    parse_amz_date, sha256_hex,
};
use contracts::branch::{BranchSelector, MAIN_BRANCH};
use model::{Error, Result};
use std::{collections::BTreeMap, net::SocketAddr, num::IntErrorKind, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    time::Instant,
};
use zeroize::Zeroizing;

pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_BRANCH_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 64 * 1024;
const IO_BUF_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyTimeouts {
    pub head_read: Duration,
    pub body_read: Duration,
    pub idle_keepalive: Duration,
    pub upstream_io: Duration,
    pub write: Duration,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        Self {
            head_read: HEAD_READ_TIMEOUT,
            body_read: BODY_READ_TIMEOUT,
            idle_keepalive: IDLE_KEEPALIVE_TIMEOUT,
            upstream_io: UPSTREAM_IO_TIMEOUT,
            write: WRITE_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RawHttpRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedRequestHead {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug)]
pub(crate) enum ReadHeadError {
    CleanEof,
    Timeout,
    BadRequest(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyReadError {
    InvalidArgument(&'static str),
    InvalidMessage(String),
    PayloadTooLarge,
    Timeout,
}

impl BodyReadError {
    pub fn status_and_code(&self) -> (u16, &'static str, &'static str, String) {
        match self {
            Self::PayloadTooLarge => (
                413,
                "Payload Too Large",
                "EntityTooLarge",
                "request body exceeds maximum allowed size".to_owned(),
            ),
            Self::Timeout => (
                408,
                "Request Timeout",
                "RequestTimeout",
                "request body timeout".to_owned(),
            ),
            Self::InvalidArgument(msg) => {
                (400, "Bad Request", "InvalidArgument", (*msg).to_owned())
            }
            Self::InvalidMessage(msg) => (400, "Bad Request", "InvalidArgument", msg.clone()),
        }
    }
}

pub(crate) enum RequestFraming {
    Empty,
    ContentLength(u64),
    Chunked,
}

pub(crate) struct PreAuthContext {
    pub principal: String,
    pub secret_key: Option<Zeroizing<String>>,
    pub content_sha256_header: Option<String>,
    pub is_write: bool,
}

pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn take_complete_head(carry: &mut Vec<u8>) -> std::result::Result<Option<Vec<u8>>, ReadHeadError> {
    if let Some(pos) = find_double_crlf(carry) {
        if pos > MAX_HEAD_BYTES {
            return Err(ReadHeadError::BadRequest(
                "HTTP header exceeds 64 KiB limit".into(),
            ));
        }
        let head = carry[..pos].to_vec();
        carry.drain(..pos + 4);
        return Ok(Some(head));
    }
    if carry.len() >= MAX_HEAD_BYTES {
        return Err(ReadHeadError::BadRequest(
            "HTTP header exceeds 64 KiB limit".into(),
        ));
    }
    Ok(None)
}

pub(crate) async fn read_http_head_from(
    stream: &mut TcpStream,
    carry: &mut Vec<u8>,
    is_keepalive_idle: bool,
    timeouts: ProxyTimeouts,
    stopping: &mut watch::Receiver<bool>,
) -> std::result::Result<Vec<u8>, ReadHeadError> {
    if let Some(head) = take_complete_head(carry)? {
        return Ok(head);
    }
    if *stopping.borrow() {
        return Err(ReadHeadError::CleanEof);
    }

    let mut tmp = [0u8; 4096];
    if is_keepalive_idle && carry.is_empty() {
        let first_read = tokio::select! {
            biased;
            _ = stopping.changed() => {
                return Err(ReadHeadError::CleanEof);
            }
            res = tokio::time::timeout(timeouts.idle_keepalive, stream.read(&mut tmp)) => res,
        };
        match first_read {
            Err(_) | Ok(Ok(0)) => return Err(ReadHeadError::CleanEof),
            Ok(Err(err)) => return Err(ReadHeadError::BadRequest(err.to_string())),
            Ok(Ok(n)) => carry.extend_from_slice(&tmp[..n]),
        }
        if let Some(head) = take_complete_head(carry)? {
            return Ok(head);
        }
    }

    let fut = async {
        loop {
            if let Some(head) = take_complete_head(carry)? {
                return Ok(head);
            }
            let n = if carry.is_empty() {
                tokio::select! {
                    biased;
                    _ = stopping.changed() => {
                        if *stopping.borrow() {
                            return Err(ReadHeadError::CleanEof);
                        }
                        continue;
                    }
                    res = stream.read(&mut tmp) => res,
                }
            } else {
                stream.read(&mut tmp).await
            }
            .map_err(|err| ReadHeadError::BadRequest(err.to_string()))?;

            if n == 0 {
                if carry.is_empty() && !is_keepalive_idle {
                    return Err(ReadHeadError::CleanEof);
                }
                return Err(ReadHeadError::BadRequest(
                    "unexpected EOF reading HTTP request".into(),
                ));
            }
            carry.extend_from_slice(&tmp[..n]);
        }
    };

    match tokio::time::timeout(timeouts.head_read, fut).await {
        Ok(res) => res,
        Err(_) => Err(ReadHeadError::Timeout),
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn parse_request_head(head_bytes: &[u8]) -> Result<ParsedRequestHead> {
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
    let version = parts
        .next()
        .ok_or(Error::InvalidArgument("missing HTTP version"))?;
    if parts.next().is_some()
        || (!version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0"))
    {
        return Err(Error::InvalidArgument("unsupported HTTP version"));
    }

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
    Ok(ParsedRequestHead {
        method,
        target,
        version: version.to_ascii_uppercase(),
        headers,
    })
}

pub(crate) fn should_keep_alive(version: &str, headers: &[(String, String)]) -> bool {
    let mut has_keep_alive = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let tok = token.trim();
                if tok.eq_ignore_ascii_case("close") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
    }
    if version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else if version.eq_ignore_ascii_case("HTTP/1.0") {
        has_keep_alive
    } else {
        false
    }
}

pub(crate) fn validate_request_framing(
    headers: &[(String, String)],
) -> std::result::Result<RequestFraming, BodyReadError> {
    let mut is_chunked = false;
    for (k, v) in headers {
        if k == "transfer-encoding" {
            if v.trim().eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(BodyReadError::InvalidArgument(
                    "unsupported Transfer-Encoding",
                ));
            }
        }
    }

    let mut content_len: Option<u64> = None;
    for (k, v) in headers {
        if k == "content-length" {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BodyReadError::InvalidArgument("invalid Content-Length"));
            }
            let parsed = match trimmed.parse::<u64>() {
                Ok(n) => n,
                Err(err) if *err.kind() == IntErrorKind::PosOverflow => {
                    return Err(BodyReadError::PayloadTooLarge);
                }
                Err(_) => return Err(BodyReadError::InvalidArgument("invalid Content-Length")),
            };
            if let Some(prev) = content_len
                && prev != parsed
            {
                return Err(BodyReadError::InvalidArgument(
                    "conflicting Content-Length headers",
                ));
            }
            content_len = Some(parsed);
        }
    }

    if is_chunked && content_len.is_some() {
        return Err(BodyReadError::InvalidArgument(
            "conflicting Transfer-Encoding and Content-Length",
        ));
    }
    if is_chunked {
        return Ok(RequestFraming::Chunked);
    }
    match content_len {
        None | Some(0) => Ok(RequestFraming::Empty),
        Some(n) => Ok(RequestFraming::ContentLength(n)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChunkState {
    SizeLine,
    Data { remaining: usize },
    DataCrlf { seen_cr: bool },
    Trailers,
    Done,
}

#[derive(Debug)]
pub(crate) struct ChunkedDecoder {
    state: ChunkState,
    line_buf: Vec<u8>,
    max_body_bytes: usize,
    total_decoded: usize,
    total_trailer_bytes: usize,
}

impl ChunkedDecoder {
    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            state: ChunkState::SizeLine,
            line_buf: Vec::new(),
            max_body_bytes,
            total_decoded: 0,
            total_trailer_bytes: 0,
        }
    }

    pub fn push(
        &mut self,
        input: &[u8],
        mut out: Option<&mut Vec<u8>>,
    ) -> std::result::Result<(usize, bool), BodyReadError> {
        let mut i = 0usize;
        while i < input.len() {
            match self.state {
                ChunkState::Done => break,
                ChunkState::SizeLine => {
                    i = self.step_size_line(input, i)?;
                }
                ChunkState::Data { remaining } => {
                    let avail = input.len() - i;
                    let take = avail.min(remaining);
                    if let Some(buf) = out.as_deref_mut() {
                        buf.extend_from_slice(&input[i..i + take]);
                    }
                    i += take;
                    let left = remaining - take;
                    self.state = if left == 0 {
                        ChunkState::DataCrlf { seen_cr: false }
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                }
                ChunkState::DataCrlf { seen_cr } => {
                    let b = input[i];
                    i += 1;
                    if !seen_cr {
                        if b != b'\r' {
                            return Err(BodyReadError::InvalidArgument(
                                "missing CR after chunk data",
                            ));
                        }
                        self.state = ChunkState::DataCrlf { seen_cr: true };
                    } else {
                        if b != b'\n' {
                            return Err(BodyReadError::InvalidArgument(
                                "missing LF after chunk data",
                            ));
                        }
                        self.state = ChunkState::SizeLine;
                    }
                }
                ChunkState::Trailers => {
                    i = self.step_trailers(input, i)?;
                }
            }
        }
        Ok((i, matches!(self.state, ChunkState::Done)))
    }

    fn step_size_line(
        &mut self,
        input: &[u8],
        start: usize,
    ) -> std::result::Result<usize, BodyReadError> {
        let slice = &input[start..];
        let Some(nl) = slice.iter().position(|&b| b == b'\n') else {
            let next_len = self
                .line_buf
                .len()
                .checked_add(slice.len())
                .ok_or(BodyReadError::InvalidArgument("chunk size line overflow"))?;
            if next_len > MAX_CHUNK_LINE_BYTES {
                return Err(BodyReadError::InvalidArgument(
                    "chunk size line exceeds limit",
                ));
            }
            self.line_buf.extend_from_slice(slice);
            return Ok(input.len());
        };

        let next_len = self
            .line_buf
            .len()
            .checked_add(nl)
            .ok_or(BodyReadError::InvalidArgument("chunk size line overflow"))?;
        if next_len > MAX_CHUNK_LINE_BYTES {
            return Err(BodyReadError::InvalidArgument(
                "chunk size line exceeds limit",
            ));
        }
        self.line_buf.extend_from_slice(&slice[..nl]);

        let line_bytes =
            self.line_buf
                .strip_suffix(b"\r")
                .ok_or(BodyReadError::InvalidArgument(
                    "invalid chunk size line ending",
                ))?;
        let line_str = std::str::from_utf8(line_bytes)
            .map_err(|_| BodyReadError::InvalidArgument("invalid chunk size line"))?;
        let hex = line_str.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyReadError::InvalidArgument("invalid chunk hex size"));
        }
        let sz = usize::from_str_radix(hex, 16)
            .map_err(|_| BodyReadError::InvalidArgument("invalid chunk hex size"))?;
        let _ = sz
            .checked_add(2)
            .ok_or(BodyReadError::InvalidArgument("chunk size overflow"))?;
        let new_total = self
            .total_decoded
            .checked_add(sz)
            .ok_or(BodyReadError::InvalidArgument("chunked body size overflow"))?;
        if new_total > self.max_body_bytes {
            return Err(BodyReadError::PayloadTooLarge);
        }
        self.total_decoded = new_total;
        self.line_buf.clear();
        self.state = if sz == 0 {
            ChunkState::Trailers
        } else {
            ChunkState::Data { remaining: sz }
        };
        Ok(start + nl + 1)
    }

    fn step_trailers(
        &mut self,
        input: &[u8],
        start: usize,
    ) -> std::result::Result<usize, BodyReadError> {
        let slice = &input[start..];
        let Some(nl) = slice.iter().position(|&b| b == b'\n') else {
            let next_len = self
                .line_buf
                .len()
                .checked_add(slice.len())
                .ok_or(BodyReadError::InvalidArgument("chunk trailer overflow"))?;
            if next_len > MAX_CHUNK_LINE_BYTES {
                return Err(BodyReadError::InvalidArgument(
                    "chunk trailer line exceeds limit",
                ));
            }
            self.line_buf.extend_from_slice(slice);
            return Ok(input.len());
        };

        let next_len = self
            .line_buf
            .len()
            .checked_add(nl)
            .ok_or(BodyReadError::InvalidArgument("chunk trailer overflow"))?;
        if next_len > MAX_CHUNK_LINE_BYTES {
            return Err(BodyReadError::InvalidArgument(
                "chunk trailer line exceeds limit",
            ));
        }
        self.line_buf.extend_from_slice(&slice[..nl]);

        let line_bytes =
            self.line_buf
                .strip_suffix(b"\r")
                .ok_or(BodyReadError::InvalidArgument(
                    "invalid chunk trailer line ending",
                ))?;
        let next_trailer_total = self
            .total_trailer_bytes
            .checked_add(line_bytes.len())
            .and_then(|n| n.checked_add(2))
            .ok_or(BodyReadError::InvalidArgument("chunk trailer overflow"))?;
        if next_trailer_total > MAX_TRAILER_BYTES {
            return Err(BodyReadError::InvalidArgument(
                "chunk trailers exceed limit",
            ));
        }
        self.total_trailer_bytes = next_trailer_total;
        let is_empty = line_bytes.is_empty();
        self.line_buf.clear();
        if is_empty {
            self.state = ChunkState::Done;
        }
        Ok(start + nl + 1)
    }
}

pub(crate) async fn read_full_body_with_limit(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    carry: &mut Vec<u8>,
    max_body_bytes: usize,
    timeout_dur: Duration,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    match validate_request_framing(headers)? {
        RequestFraming::Empty => Ok(Vec::new()),
        RequestFraming::ContentLength(len) => {
            if len > max_body_bytes as u64 {
                return Err(BodyReadError::PayloadTooLarge);
            }
            let content_len = len as usize;
            let mut body = Vec::with_capacity(content_len.min(1024 * 1024));
            let take = carry.len().min(content_len);
            body.extend_from_slice(&carry[..take]);
            carry.drain(..take);
            if body.len() >= content_len {
                return Ok(body);
            }

            let mut buf = [0u8; IO_BUF_BYTES];
            let fut = async {
                while body.len() < content_len {
                    let need = (content_len - body.len()).min(buf.len());
                    let n = stream
                        .read(&mut buf[..need])
                        .await
                        .map_err(|err| BodyReadError::InvalidMessage(err.to_string()))?;
                    if n == 0 {
                        return Err(BodyReadError::InvalidArgument("truncated HTTP body"));
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                Ok(body)
            };
            tokio::time::timeout(timeout_dur, fut)
                .await
                .map_err(|_| BodyReadError::Timeout)?
        }
        RequestFraming::Chunked => {
            let mut decoder = ChunkedDecoder::new(max_body_bytes);
            let mut body = Vec::new();
            if !carry.is_empty() {
                let (consumed, done) = decoder.push(carry, Some(&mut body))?;
                carry.drain(..consumed);
                if done {
                    return Ok(body);
                }
            }

            let mut buf = [0u8; IO_BUF_BYTES];
            let fut = async {
                loop {
                    let n = stream
                        .read(&mut buf)
                        .await
                        .map_err(|err| BodyReadError::InvalidMessage(err.to_string()))?;
                    if n == 0 {
                        return Err(BodyReadError::InvalidArgument("truncated chunked body"));
                    }
                    let (consumed, done) = decoder.push(&buf[..n], Some(&mut body))?;
                    if done {
                        carry.extend_from_slice(&buf[consumed..n]);
                        return Ok(body);
                    }
                }
            };
            tokio::time::timeout(timeout_dur, fut)
                .await
                .map_err(|_| BodyReadError::Timeout)?
        }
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

struct ParsedSigV4Fields<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    signed_headers: &'a str,
    expected_sig: [u8; 32],
    amz_date: &'a str,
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

    let mut diff = 0u8;
    for (a, b) in actual_sig.iter().zip(fields.expected_sig.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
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

pub(crate) async fn write_all_timed(
    stream: &mut TcpStream,
    data: &[u8],
    timeout_dur: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout_dur, stream.write_all(data)).await,
        Ok(Ok(()))
    )
}

pub(crate) async fn write_error_xml(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
    keep_alive: bool,
    write_timeout: Duration,
) -> bool {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{}</Code><Message>{}</Message></Error>",
        xml_escape(code),
        xml_escape(message)
    );
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        xml.len()
    );
    write_all_timed(stream, hdr.as_bytes(), write_timeout).await
        && write_all_timed(stream, xml.as_bytes(), write_timeout).await
}

fn is_hop_by_hop_connection_hdr(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
}

async fn read_upstream_response_head(
    upstream: &mut TcpStream,
    up_carry: &mut Vec<u8>,
    timeout_dur: Duration,
) -> std::result::Result<Vec<u8>, &'static str> {
    let mut tmp = [0u8; 4096];
    let fut = async {
        loop {
            if let Some(pos) = find_double_crlf(up_carry) {
                if pos > MAX_HEAD_BYTES {
                    return Err("upstream response header exceeds limit");
                }
                let head = up_carry[..pos].to_vec();
                up_carry.drain(..pos + 4);
                return Ok(head);
            }
            if up_carry.len() >= MAX_HEAD_BYTES {
                return Err("upstream response header exceeds limit");
            }
            let n = upstream
                .read(&mut tmp)
                .await
                .map_err(|_| "upstream response read error")?;
            if n == 0 {
                return Err("unexpected EOF from upstream");
            }
            up_carry.extend_from_slice(&tmp[..n]);
        }
    };
    tokio::time::timeout(timeout_dur, fut)
        .await
        .map_err(|_| "upstream response header timeout")?
}

struct ParsedResponseHead<'a> {
    status_line: &'a str,
    status_code: u16,
    raw_headers: Vec<&'a str>,
    headers_lower: Vec<(String, String)>,
}

fn parse_response_head(
    head_bytes: &[u8],
) -> std::result::Result<ParsedResponseHead<'_>, &'static str> {
    let text = std::str::from_utf8(head_bytes).map_err(|_| "non-UTF-8 upstream response")?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or("missing upstream status line")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or("missing upstream HTTP version")?;
    if !version.starts_with("HTTP/1.") {
        return Err("invalid upstream HTTP version");
    }
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("invalid upstream HTTP status")?;

    let mut raw_headers = Vec::new();
    let mut headers_lower = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or("malformed upstream header")?;
        raw_headers.push(line);
        headers_lower.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }

    Ok(ParsedResponseHead {
        status_line,
        status_code,
        raw_headers,
        headers_lower,
    })
}

async fn forward_request_body_to_upstream(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    carry: &mut Vec<u8>,
    framing: RequestFraming,
    timeouts: ProxyTimeouts,
) -> std::result::Result<(), (u16, &'static str, &'static str, String)> {
    match framing {
        RequestFraming::Empty | RequestFraming::ContentLength(0) => Ok(()),
        RequestFraming::ContentLength(total) => {
            let mut remaining = total;
            let take = (carry.len() as u64).min(remaining) as usize;
            if take > 0 {
                if !write_all_timed(upstream, &carry[..take], timeouts.upstream_io).await {
                    return Err((
                        502,
                        "Bad Gateway",
                        "BadGateway",
                        "upstream write failed".to_owned(),
                    ));
                }
                carry.drain(..take);
                remaining -= take as u64;
            }
            let deadline = Instant::now() + timeouts.body_read;
            let mut buf = [0u8; IO_BUF_BYTES];
            while remaining > 0 {
                let Some(rem_time) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(BodyReadError::Timeout.status_and_code());
                };
                let need = remaining.min(buf.len() as u64) as usize;
                let n = match tokio::time::timeout(rem_time, client.read(&mut buf[..need])).await {
                    Ok(Ok(0)) => {
                        return Err((
                            400,
                            "Bad Request",
                            "InvalidArgument",
                            "truncated HTTP body".to_owned(),
                        ));
                    }
                    Ok(Ok(n)) => n,
                    Ok(Err(err)) => {
                        return Err((400, "Bad Request", "InvalidArgument", err.to_string()));
                    }
                    Err(_) => return Err(BodyReadError::Timeout.status_and_code()),
                };
                if !write_all_timed(upstream, &buf[..n], timeouts.upstream_io).await {
                    return Err((
                        502,
                        "Bad Gateway",
                        "BadGateway",
                        "upstream write failed".to_owned(),
                    ));
                }
                remaining -= n as u64;
            }
            Ok(())
        }
        RequestFraming::Chunked => {
            let mut decoder = ChunkedDecoder::new(usize::MAX);
            if !carry.is_empty() {
                let (consumed, done) =
                    decoder.push(carry, None).map_err(|e| e.status_and_code())?;
                if consumed > 0
                    && !write_all_timed(upstream, &carry[..consumed], timeouts.upstream_io).await
                {
                    return Err((
                        502,
                        "Bad Gateway",
                        "BadGateway",
                        "upstream write failed".to_owned(),
                    ));
                }
                carry.drain(..consumed);
                if done {
                    return Ok(());
                }
            }
            let deadline = Instant::now() + timeouts.body_read;
            let mut buf = [0u8; IO_BUF_BYTES];
            loop {
                let Some(rem_time) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(BodyReadError::Timeout.status_and_code());
                };
                let n = match tokio::time::timeout(rem_time, client.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        return Err((
                            400,
                            "Bad Request",
                            "InvalidArgument",
                            "truncated chunked body".to_owned(),
                        ));
                    }
                    Ok(Ok(n)) => n,
                    Ok(Err(err)) => {
                        return Err((400, "Bad Request", "InvalidArgument", err.to_string()));
                    }
                    Err(_) => return Err(BodyReadError::Timeout.status_and_code()),
                };
                let (consumed, done) = decoder
                    .push(&buf[..n], None)
                    .map_err(|e| e.status_and_code())?;
                if consumed > 0
                    && !write_all_timed(upstream, &buf[..consumed], timeouts.upstream_io).await
                {
                    return Err((
                        502,
                        "Bad Gateway",
                        "BadGateway",
                        "upstream write failed".to_owned(),
                    ));
                }
                if done {
                    carry.extend_from_slice(&buf[consumed..n]);
                    return Ok(());
                }
            }
        }
    }
}

enum ResponseFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

fn classify_response_framing(
    req_method: &str,
    status_code: u16,
    headers: &[(String, String)],
) -> std::result::Result<ResponseFraming, &'static str> {
    if req_method.eq_ignore_ascii_case("HEAD")
        || status_code == 204
        || status_code == 304
        || (100..200).contains(&status_code)
    {
        return Ok(ResponseFraming::Empty);
    }
    let mut is_chunked = false;
    for (k, v) in headers {
        if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
    }
    if is_chunked {
        return Ok(ResponseFraming::Chunked);
    }
    let mut content_len: Option<u64> = None;
    for (k, v) in headers {
        if k == "content-length" {
            let parsed = v
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid upstream Content-Length")?;
            if let Some(prev) = content_len
                && prev != parsed
            {
                return Err("conflicting upstream Content-Length");
            }
            content_len = Some(parsed);
        }
    }
    Ok(match content_len {
        Some(n) => ResponseFraming::ContentLength(n),
        None => ResponseFraming::CloseDelimited,
    })
}

async fn forward_upstream_response(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    req_method: &str,
    keep_alive: bool,
    timeouts: ProxyTimeouts,
) -> bool {
    let mut up_carry = Vec::with_capacity(4096);
    loop {
        let head_bytes = match read_upstream_response_head(
            upstream,
            &mut up_carry,
            timeouts.upstream_io,
        )
        .await
        {
            Ok(h) => h,
            Err(msg) => {
                write_error_xml(
                    client,
                    502,
                    "Bad Gateway",
                    "BadGateway",
                    msg,
                    false,
                    timeouts.write,
                )
                .await;
                return false;
            }
        };
        let parsed = match parse_response_head(&head_bytes) {
            Ok(p) => p,
            Err(msg) => {
                write_error_xml(
                    client,
                    502,
                    "Bad Gateway",
                    "BadGateway",
                    msg,
                    false,
                    timeouts.write,
                )
                .await;
                return false;
            }
        };

        if (100..200).contains(&parsed.status_code) {
            let mut info_resp = Vec::with_capacity(head_bytes.len() + 4);
            info_resp.extend_from_slice(&head_bytes);
            info_resp.extend_from_slice(b"\r\n\r\n");
            if !write_all_timed(client, &info_resp, timeouts.write).await {
                return false;
            }
            continue;
        }

        let resp_framing = match classify_response_framing(
            req_method,
            parsed.status_code,
            &parsed.headers_lower,
        ) {
            Ok(f) => f,
            Err(msg) => {
                write_error_xml(
                    client,
                    502,
                    "Bad Gateway",
                    "BadGateway",
                    msg,
                    false,
                    timeouts.write,
                )
                .await;
                return false;
            }
        };

        let final_keep_alive =
            keep_alive && !matches!(resp_framing, ResponseFraming::CloseDelimited);
        let conn_val = if final_keep_alive {
            "Connection: keep-alive\r\n\r\n"
        } else {
            "Connection: close\r\n\r\n"
        };

        let mut resp_head = Vec::with_capacity(head_bytes.len() + 32);
        resp_head.extend_from_slice(parsed.status_line.as_bytes());
        resp_head.extend_from_slice(b"\r\n");
        for line in parsed.raw_headers {
            if let Some((name, _)) = line.split_once(':')
                && is_hop_by_hop_connection_hdr(name.trim())
            {
                continue;
            }
            resp_head.extend_from_slice(line.as_bytes());
            resp_head.extend_from_slice(b"\r\n");
        }
        resp_head.extend_from_slice(conn_val.as_bytes());
        if !write_all_timed(client, &resp_head, timeouts.write).await {
            return false;
        }

        match resp_framing {
            ResponseFraming::Empty => return final_keep_alive,
            ResponseFraming::ContentLength(total) => {
                let mut remaining = total;
                let take = (up_carry.len() as u64).min(remaining) as usize;
                if take > 0 {
                    if !write_all_timed(client, &up_carry[..take], timeouts.write).await {
                        return false;
                    }
                    remaining -= take as u64;
                }
                let mut buf = [0u8; IO_BUF_BYTES];
                while remaining > 0 {
                    let need = remaining.min(buf.len() as u64) as usize;
                    let n = match tokio::time::timeout(
                        timeouts.upstream_io,
                        upstream.read(&mut buf[..need]),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
                        Ok(Ok(n)) => n,
                    };
                    if !write_all_timed(client, &buf[..n], timeouts.write).await {
                        return false;
                    }
                    remaining -= n as u64;
                }
                return final_keep_alive;
            }
            ResponseFraming::Chunked => {
                let mut decoder = ChunkedDecoder::new(usize::MAX);
                if !up_carry.is_empty() {
                    let Ok((consumed, done)) = decoder.push(&up_carry, None) else {
                        return false;
                    };
                    if consumed > 0
                        && !write_all_timed(client, &up_carry[..consumed], timeouts.write).await
                    {
                        return false;
                    }
                    if done {
                        return final_keep_alive;
                    }
                }
                let mut buf = [0u8; IO_BUF_BYTES];
                loop {
                    let n =
                        match tokio::time::timeout(timeouts.upstream_io, upstream.read(&mut buf))
                            .await
                        {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
                            Ok(Ok(n)) => n,
                        };
                    let Ok((consumed, done)) = decoder.push(&buf[..n], None) else {
                        return false;
                    };
                    if consumed > 0
                        && !write_all_timed(client, &buf[..consumed], timeouts.write).await
                    {
                        return false;
                    }
                    if done {
                        return final_keep_alive;
                    }
                }
            }
            ResponseFraming::CloseDelimited => {
                if !up_carry.is_empty() && !write_all_timed(client, &up_carry, timeouts.write).await
                {
                    return false;
                }
                let mut buf = [0u8; IO_BUF_BYTES];
                loop {
                    let n =
                        match tokio::time::timeout(timeouts.upstream_io, upstream.read(&mut buf))
                            .await
                        {
                            Ok(Ok(0)) => return false,
                            Ok(Err(_)) | Err(_) => return false,
                            Ok(Ok(n)) => n,
                        };
                    if !write_all_timed(client, &buf[..n], timeouts.write).await {
                        return false;
                    }
                }
            }
        }
    }
}

pub(crate) async fn proxy_single_request_to_inner(
    client: &mut TcpStream,
    carry: &mut Vec<u8>,
    head_bytes: &[u8],
    req_head: &ParsedRequestHead,
    inner: SocketAddr,
    keep_alive: bool,
    timeouts: ProxyTimeouts,
) -> bool {
    let framing = match validate_request_framing(&req_head.headers) {
        Ok(f) => f,
        Err(err) => {
            let (status, reason, code, msg) = err.status_and_code();
            write_error_xml(client, status, reason, code, &msg, false, timeouts.write).await;
            return false;
        }
    };

    let Ok(Ok(mut upstream)) =
        tokio::time::timeout(timeouts.upstream_io, TcpStream::connect(inner)).await
    else {
        write_error_xml(
            client,
            503,
            "Service Unavailable",
            "ServiceUnavailable",
            "inner gateway down",
            false,
            timeouts.write,
        )
        .await;
        return false;
    };
    let _ = upstream.set_nodelay(true);

    let head_str = String::from_utf8_lossy(head_bytes);
    let mut forwarded = Vec::with_capacity(head_bytes.len() + 32);
    for (idx, line) in head_str.split("\r\n").enumerate() {
        if idx > 0 && line.is_empty() {
            continue;
        }
        if idx > 0
            && let Some((name, _)) = line.split_once(':')
            && is_hop_by_hop_connection_hdr(name.trim())
        {
            continue;
        }
        forwarded.extend_from_slice(line.as_bytes());
        forwarded.extend_from_slice(b"\r\n");
    }
    forwarded.extend_from_slice(b"Connection: close\r\n\r\n");
    if !write_all_timed(&mut upstream, &forwarded, timeouts.upstream_io).await {
        write_error_xml(
            client,
            502,
            "Bad Gateway",
            "BadGateway",
            "upstream write failed",
            false,
            timeouts.write,
        )
        .await;
        return false;
    }

    if let Err((status, reason, code, msg)) =
        forward_request_body_to_upstream(client, &mut upstream, carry, framing, timeouts).await
    {
        write_error_xml(client, status, reason, code, &msg, false, timeouts.write).await;
        return false;
    }

    forward_upstream_response(
        client,
        &mut upstream,
        &req_head.method,
        keep_alive,
        timeouts,
    )
    .await
}

pub(crate) fn parse_bucket_key_query_parts(
    target: &str,
) -> Result<(String, Option<String>, BTreeMap<String, String>)> {
    let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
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

pub(crate) async fn map_object_error(
    client: &mut TcpStream,
    err: Error,
    keep_alive: bool,
    write_timeout: Duration,
) -> bool {
    match err {
        Error::NotFound => {
            write_error_xml(
                client,
                404,
                "Not Found",
                "NoSuchKey",
                "key not found",
                keep_alive,
                write_timeout,
            )
            .await
        }
        Error::InvalidArgument(msg) => {
            write_error_xml(
                client,
                400,
                "Bad Request",
                "InvalidArgument",
                msg,
                keep_alive,
                write_timeout,
            )
            .await
        }
        Error::Unauthorized => {
            write_error_xml(
                client,
                403,
                "Forbidden",
                "AccessDenied",
                "unauthorized",
                keep_alive,
                write_timeout,
            )
            .await
        }
        Error::Conflict(msg) => {
            write_error_xml(
                client,
                409,
                "Conflict",
                "OperationAborted",
                &msg,
                keep_alive,
                write_timeout,
            )
            .await
        }
        other => {
            write_error_xml(
                client,
                500,
                "Internal Server Error",
                "InternalError",
                &other.to_string(),
                keep_alive,
                write_timeout,
            )
            .await
        }
    }
}

pub(crate) async fn pre_authorize_request(
    state: &crate::branch::BranchProxyState,
    head: &ParsedRequestHead,
    bucket: &str,
    key: Option<&str>,
) -> std::result::Result<PreAuthContext, (u16, &'static str, &'static str, String)> {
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

        let (ak, tok) = if let Some(payload_hash) = content_sha256_header.as_deref() {
            verify_sigv4_headers(
                &head.method,
                &head.target,
                &head.headers,
                &secret_key,
                payload_hash,
            )
            .map_err(|_| {
                (
                    403,
                    "Forbidden",
                    "SignatureDoesNotMatch",
                    "signature mismatch".to_owned(),
                )
            })?
        } else {
            let fields = parse_sigv4_fields(&head.headers).map_err(|_| {
                (
                    403,
                    "Forbidden",
                    "SignatureDoesNotMatch",
                    "signature mismatch".to_owned(),
                )
            })?;
            (
                fields.access_key.to_owned(),
                header_value(&head.headers, "x-amz-security-token").map(str::to_owned),
            )
        };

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

    if let Some(payload_hash) = content_sha256_header.as_deref() {
        verify_sigv4_headers(
            &head.method,
            &head.target,
            &head.headers,
            &secret_key,
            payload_hash,
        )
        .map_err(|_| {
            (
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            )
        })?;
    } else {
        parse_sigv4_fields(&head.headers).map_err(|_| {
            (
                403,
                "Forbidden",
                "SignatureDoesNotMatch",
                "signature mismatch".to_owned(),
            )
        })?;
    }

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
    state: &crate::branch::BranchProxyState,
    req: &RawHttpRequest,
    bucket: &str,
    key: Option<&str>,
    pre_auth: &PreAuthContext,
) -> std::result::Result<(), (u16, &'static str, &'static str, String)> {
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

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn chunked_decoder_rejects_overflow_size_with_400_no_panic() {
        for malicious in [
            b"ffffffffffffffff\r\n".as_slice(),
            b"fffffffffffffffe\r\n".as_slice(),
            b"10000000000000000\r\n".as_slice(),
            b"+5\r\n".as_slice(),
        ] {
            let mut dec = ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES);
            let mut out = Vec::new();
            let err = dec.push(malicious, Some(&mut out)).unwrap_err();
            assert!(
                matches!(err, BodyReadError::InvalidArgument(_)),
                "expected InvalidArgument for {malicious:?}, got {err:?}"
            );
            assert_eq!(err.status_and_code().0, 400);
        }
    }

    #[test]
    fn chunked_decoder_rejects_oversize_chunk_with_413() {
        let mut dec = ChunkedDecoder::new(64);
        let mut out = Vec::new();
        let err = dec.push(b"41\r\n", Some(&mut out)).unwrap_err();
        assert_eq!(err, BodyReadError::PayloadTooLarge);
        assert_eq!(err.status_and_code().0, 413);
    }

    #[test]
    fn chunked_decoder_incremental_preserves_pipelined_leftover() {
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Tr: v\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut dec = ChunkedDecoder::new(MAX_BRANCH_BODY_BYTES);
        let mut out = Vec::new();
        let mut total_consumed = 0usize;
        for byte in wire.chunks(1) {
            let (consumed, done) = dec.push(byte, Some(&mut out)).unwrap();
            total_consumed += consumed;
            if done {
                break;
            }
        }
        assert_eq!(out, b"hello world");
        assert_eq!(&wire[total_consumed..], b"GET /next HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn read_full_body_with_limit_rejects_oversize_content_length_without_reading() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let _sock = TcpStream::connect(addr).await.unwrap();
            // Intentionally send zero body bytes and hold socket open.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (mut server_sock, _) = listener.accept().await.unwrap();
        let headers = vec![("content-length".to_owned(), "65".to_owned())];
        let mut carry = Vec::new();
        let start = Instant::now();
        let err = read_full_body_with_limit(
            &mut server_sock,
            &headers,
            &mut carry,
            64,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(err, BodyReadError::PayloadTooLarge);
        assert!(start.elapsed() < Duration::from_millis(500));
        client_task.abort();
    }

    #[tokio::test]
    async fn read_http_head_from_slowloris_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.write_all(b"GET /demo/k.txt HTTP/1.1\r\nHost: localhost\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (mut server_sock, _) = listener.accept().await.unwrap();
        let mut carry = Vec::new();
        let (_stop_tx, mut stop_rx) = watch::channel(false);
        let timeouts = ProxyTimeouts {
            head_read: Duration::from_millis(50),
            ..Default::default()
        };
        let start = Instant::now();
        let err = read_http_head_from(&mut server_sock, &mut carry, false, timeouts, &mut stop_rx)
            .await
            .unwrap_err();
        assert!(matches!(err, ReadHeadError::Timeout));
        assert!(start.elapsed() < Duration::from_millis(500));
        client_task.abort();
    }
}
