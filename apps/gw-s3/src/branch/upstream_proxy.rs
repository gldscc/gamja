//! Single-request `main` trunk passthrough proxy to the inner S3 gateway.

use super::http_wire::{
    BodyReadError, ChunkedDecoder, IO_BUF_BYTES, MAX_HEAD_BYTES, ParsedRequestHead, ProxyTimeouts,
    RequestFraming, find_double_crlf, is_hop_by_hop_connection_hdr, validate_request_framing,
    write_all_timed, write_error_xml,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpStream, time::Instant};

struct ParsedResponseHead<'a> {
    status_line: &'a str,
    status_code: u16,
    raw_headers: Vec<&'a str>,
    headers_lower: Vec<(String, String)>,
}

enum ResponseFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

type UpstreamErr = (u16, &'static str, &'static str, String);

fn bad_gateway_err(msg: &str) -> UpstreamErr {
    (502, "Bad Gateway", "BadGateway", msg.to_owned())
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

async fn forward_content_length_body(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    carry: &mut Vec<u8>,
    total: u64,
    timeouts: ProxyTimeouts,
) -> std::result::Result<(), UpstreamErr> {
    let mut remaining = total;
    let take = (carry.len() as u64).min(remaining) as usize;
    if take > 0 {
        if !write_all_timed(upstream, &carry[..take], timeouts.upstream_io).await {
            return Err(bad_gateway_err("upstream write failed"));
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
            return Err(bad_gateway_err("upstream write failed"));
        }
        remaining -= n as u64;
    }
    Ok(())
}

async fn forward_chunked_body(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    carry: &mut Vec<u8>,
    timeouts: ProxyTimeouts,
) -> std::result::Result<(), UpstreamErr> {
    let mut decoder = ChunkedDecoder::new(usize::MAX);
    if !carry.is_empty() {
        let (consumed, done) = decoder.push(carry, None).map_err(|e| e.status_and_code())?;
        if consumed > 0
            && !write_all_timed(upstream, &carry[..consumed], timeouts.upstream_io).await
        {
            return Err(bad_gateway_err("upstream write failed"));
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
        if consumed > 0 && !write_all_timed(upstream, &buf[..consumed], timeouts.upstream_io).await
        {
            return Err(bad_gateway_err("upstream write failed"));
        }
        if done {
            carry.extend_from_slice(&buf[consumed..n]);
            return Ok(());
        }
    }
}

async fn forward_request_body_to_upstream(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    carry: &mut Vec<u8>,
    framing: RequestFraming,
    timeouts: ProxyTimeouts,
) -> std::result::Result<(), UpstreamErr> {
    match framing {
        RequestFraming::Empty | RequestFraming::ContentLength(0) => Ok(()),
        RequestFraming::ContentLength(total) => {
            forward_content_length_body(client, upstream, carry, total, timeouts).await
        }
        RequestFraming::Chunked => forward_chunked_body(client, upstream, carry, timeouts).await,
    }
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
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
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

async fn relay_response_content_length(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up_carry: &[u8],
    total: u64,
    timeouts: ProxyTimeouts,
) -> bool {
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
        let n = match tokio::time::timeout(timeouts.upstream_io, upstream.read(&mut buf[..need]))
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
    true
}

async fn relay_response_chunked(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up_carry: &[u8],
    timeouts: ProxyTimeouts,
) -> bool {
    let mut decoder = ChunkedDecoder::new(usize::MAX);
    if !up_carry.is_empty() {
        let Ok((consumed, done)) = decoder.push(up_carry, None) else {
            return false;
        };
        if consumed > 0 && !write_all_timed(client, &up_carry[..consumed], timeouts.write).await {
            return false;
        }
        if done {
            return true;
        }
    }
    let mut buf = [0u8; IO_BUF_BYTES];
    loop {
        let n = match tokio::time::timeout(timeouts.upstream_io, upstream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => n,
        };
        let Ok((consumed, done)) = decoder.push(&buf[..n], None) else {
            return false;
        };
        if consumed > 0 && !write_all_timed(client, &buf[..consumed], timeouts.write).await {
            return false;
        }
        if done {
            return true;
        }
    }
}

async fn relay_response_close_delimited(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up_carry: &[u8],
    timeouts: ProxyTimeouts,
) -> bool {
    if !up_carry.is_empty() && !write_all_timed(client, up_carry, timeouts.write).await {
        return false;
    }
    let mut buf = [0u8; IO_BUF_BYTES];
    loop {
        let n = match tokio::time::timeout(timeouts.upstream_io, upstream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => n,
        };
        if !write_all_timed(client, &buf[..n], timeouts.write).await {
            return false;
        }
    }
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

        let body_ok = match resp_framing {
            ResponseFraming::Empty => true,
            ResponseFraming::ContentLength(total) => {
                relay_response_content_length(client, upstream, &up_carry, total, timeouts).await
            }
            ResponseFraming::Chunked => {
                relay_response_chunked(client, upstream, &up_carry, timeouts).await
            }
            ResponseFraming::CloseDelimited => {
                relay_response_close_delimited(client, upstream, &up_carry, timeouts).await
            }
        };
        return body_ok && final_keep_alive;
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
