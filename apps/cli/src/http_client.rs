//! Minimal pure-std HTTP/1.1 + SSE client for `gamja ask`, `gamja hook test`,
//! and `gamja events watch --sse`.

use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADER_LINES: usize = 128;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ParsedHttpUrl {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path_and_query: String,
}

pub fn parse_http_url(url: &str) -> Result<ParsedHttpUrl> {
    let rest = url.strip_prefix("http://").ok_or(Error::InvalidArgument(
        "only http:// URLs are supported for direct Console/SSE HTTP calls",
    ))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(Error::InvalidArgument("missing host in HTTP URL"));
    }
    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or(Error::InvalidArgument("invalid IPv6 host in URL"))?;
        let host = &authority[1..close];
        let after = &authority[close + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|e| Error::invalid_input("invalid port in URL", e))?
        } else if after.is_empty() {
            80
        } else {
            return Err(Error::InvalidArgument("invalid IPv6 authority in URL"));
        };
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|e| Error::invalid_input("invalid port in URL", e))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 80)
    };
    Ok(ParsedHttpUrl {
        host,
        port,
        authority: authority.to_owned(),
        path_and_query: path_and_query.to_owned(),
    })
}

pub fn origin_of(url: &str) -> Result<String> {
    let parsed = parse_http_url(url)?;
    Ok(format!("http://{}", parsed.authority))
}

fn connect_http(parsed: &ParsedHttpUrl, timeout: Duration) -> Result<TcpStream> {
    let addr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()?
        .next()
        .ok_or(Error::InvalidArgument("failed to resolve HTTP host"))?;
    let stream = TcpStream::connect_timeout(&addr, timeout)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Ok(stream)
}

pub fn http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse> {
    let parsed = parse_http_url(url)?;
    let mut stream = connect_http(&parsed, timeout)?;
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.authority
    );
    for &(k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;

    read_http_response(stream)
}

pub fn http_post_json<T: Serialize>(
    url: &str,
    extra_headers: &[(&str, &str)],
    payload: &T,
    timeout: Duration,
) -> Result<HttpResponse> {
    let bytes = serde_json::to_vec(payload).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Content-Type", "application/json"));
    headers.extend_from_slice(extra_headers);
    http_request("POST", url, &headers, &bytes, timeout)
}

#[derive(Clone, Debug, Default)]
pub struct ConsoleSession {
    pub cookie: Option<String>,
    pub csrf_token: Option<String>,
}

pub fn console_login(
    origin: &str,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<ConsoleSession> {
    let clean_origin = origin_of(origin)?;
    let url = format!("{clean_origin}/auth/local/login");
    let resp = http_post_json(
        &url,
        &[("Origin", &clean_origin)],
        &serde_json::json!({
            "username": username,
            "password": password,
        }),
        timeout,
    )?;
    if resp.status != 200 {
        return Err(Error::Unauthorized);
    }
    let cookie = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .and_then(|(_, v)| v.split(';').next().map(str::trim).map(str::to_owned));
    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| Error::Corruption("invalid console login JSON".into()))?;
    let csrf_token = parsed
        .get("csrf_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ConsoleSession { cookie, csrf_token })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Stream Server-Sent Events (`text/event-stream`) from an HTTP/1.1 endpoint.
pub fn stream_sse<F>(
    url: &str,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
    max_events: usize,
    mut on_event: F,
) -> Result<usize>
where
    F: FnMut(SseEvent) -> Result<bool>,
{
    let parsed = parse_http_url(url)?;
    let mut stream = connect_http(&parsed, read_timeout)?;
    let mut head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n",
        parsed.path_and_query, parsed.authority
    );
    for &(k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = parse_status_code(&status_line)?;
    if status != 200 {
        return Err(Error::Backend(Box::new(std::io::Error::other(format!(
            "SSE endpoint returned HTTP {status}"
        )))));
    }
    for _ in 0..MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut count = 0usize;
    let mut cur_id: Option<String> = None;
    let mut cur_event: Option<String> = None;
    let mut cur_data: Vec<String> = Vec::new();
    loop {
        if max_events > 0 && count >= max_events {
            break;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !cur_data.is_empty() {
                let evt = SseEvent {
                    id: cur_id.take(),
                    event: cur_event.take(),
                    data: cur_data.join("\n"),
                };
                cur_data.clear();
                count += 1;
                if !on_event(evt)? {
                    break;
                }
            }
            continue;
        }
        if trimmed.starts_with(':') {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("data:") {
            cur_data.push(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("event:") {
            cur_event = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("id:") {
            cur_id = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        }
    }
    if !cur_data.is_empty() && (max_events == 0 || count < max_events) {
        let evt = SseEvent {
            id: cur_id,
            event: cur_event,
            data: cur_data.join("\n"),
        };
        let _ = on_event(evt)?;
        count += 1;
    }
    Ok(count)
}

fn read_http_response<R: Read>(stream: R) -> Result<HttpResponse> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = parse_status_code(&status_line)?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for _ in 0..MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    val.parse::<usize>()
                        .map_err(|_| Error::Corruption("invalid Content-Length".into()))?,
                );
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((key, val));
        }
    }

    let body = if chunked {
        read_chunked(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(Error::ResourceExhausted(
                "HTTP response exceeds 4 MiB limit".into(),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take((MAX_HTTP_BODY_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(Error::ResourceExhausted(
                "HTTP response exceeds 4 MiB limit".into(),
            ));
        }
        buf
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_status_code(line: &str) -> Result<u16> {
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::Corruption("malformed HTTP status line".into()))
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader.read_line(&mut size_line)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| Error::Corruption("invalid chunked HTTP size".into()))?;
        if len == 0 {
            break;
        }
        if out.len().saturating_add(len) > MAX_HTTP_BODY_BYTES {
            return Err(Error::ResourceExhausted(
                "chunked HTTP response exceeds 4 MiB limit".into(),
            ));
        }
        let mut chunk = vec![0u8; len];
        reader.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        reader.read_line(&mut crlf)?;
    }
    Ok(out)
}
