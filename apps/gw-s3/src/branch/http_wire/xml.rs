//! S3 URL query/path parsing, XML escaping, and XML/branch HTTP response helpers.

use super::framing::write_all_timed_raw;
use contracts::branch::{BranchSelector, MAIN_BRANCH};
use model::{Error, Result};
use std::{collections::BTreeMap, time::Duration};
use tokio::net::TcpStream;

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
    write_all_timed_raw(stream, data, timeout_dur).await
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

pub(crate) fn parse_bucket_key_query(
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
