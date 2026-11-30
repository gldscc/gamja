//! HTTP/1.1 head parsing, keep-alive framing, Content-Length and chunked body decoding.

use model::{Error, Result};
use std::{num::IntErrorKind, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

pub(crate) const MAX_HEAD_BYTES: usize = 64 * 1024;
pub(crate) const MAX_BRANCH_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 64 * 1024;
pub(crate) const IO_BUF_BYTES: usize = 64 * 1024;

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

pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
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

    fn read_line_into_buf(
        &mut self,
        input: &[u8],
        start: usize,
        overflow_msg: &'static str,
        limit_msg: &'static str,
    ) -> std::result::Result<Option<usize>, BodyReadError> {
        let slice = &input[start..];
        let Some(nl) = slice.iter().position(|&b| b == b'\n') else {
            let next_len = self
                .line_buf
                .len()
                .checked_add(slice.len())
                .ok_or(BodyReadError::InvalidArgument(overflow_msg))?;
            if next_len > MAX_CHUNK_LINE_BYTES {
                return Err(BodyReadError::InvalidArgument(limit_msg));
            }
            self.line_buf.extend_from_slice(slice);
            return Ok(None);
        };

        let next_len = self
            .line_buf
            .len()
            .checked_add(nl)
            .ok_or(BodyReadError::InvalidArgument(overflow_msg))?;
        if next_len > MAX_CHUNK_LINE_BYTES {
            return Err(BodyReadError::InvalidArgument(limit_msg));
        }
        self.line_buf.extend_from_slice(&slice[..nl]);
        Ok(Some(start + nl + 1))
    }

    fn step_size_line(
        &mut self,
        input: &[u8],
        start: usize,
    ) -> std::result::Result<usize, BodyReadError> {
        let Some(next_pos) = self.read_line_into_buf(
            input,
            start,
            "chunk size line overflow",
            "chunk size line exceeds limit",
        )?
        else {
            return Ok(input.len());
        };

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
        Ok(next_pos)
    }

    fn step_trailers(
        &mut self,
        input: &[u8],
        start: usize,
    ) -> std::result::Result<usize, BodyReadError> {
        let Some(next_pos) = self.read_line_into_buf(
            input,
            start,
            "chunk trailer overflow",
            "chunk trailer line exceeds limit",
        )?
        else {
            return Ok(input.len());
        };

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
        Ok(next_pos)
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

pub(crate) fn is_hop_by_hop_connection_hdr(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
}

pub(crate) async fn write_all_timed_raw(
    stream: &mut TcpStream,
    data: &[u8],
    timeout_dur: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(timeout_dur, stream.write_all(data)).await,
        Ok(Ok(()))
    )
}
