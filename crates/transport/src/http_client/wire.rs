//! HTTP/1.1 URL parsing, request framing, bounded response collection, and error classification.

use super::{HttpClientError, HttpResponse};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
    header::{CONNECTION, CONTENT_LENGTH, HOST},
};
use http_body_util::Full;
use hyper::body::Incoming;
use std::error::Error as StdError;

/// Parsed `http://` or `https://` target URL components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub origin: String,
    pub path_and_query: String,
}

/// Parse and validate an `http://` or `https://` URL without userinfo or fragments.
pub fn parse_http_url(raw: &str) -> std::result::Result<ParsedUrl, HttpClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('#') {
        return Err(HttpClientError::InvalidUrl(
            "HTTP URL must not be empty or contain a fragment",
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|_| HttpClientError::InvalidUrl("malformed HTTP URL"))?;
    let (is_https, default_port) = match uri.scheme_str() {
        Some("http") => (false, 80),
        Some("https") => (true, 443),
        _ => {
            return Err(HttpClientError::InvalidUrl(
                "URL scheme must be http:// or https://",
            ));
        }
    };
    let auth = uri
        .authority()
        .filter(|a| !a.as_str().contains('@'))
        .ok_or(HttpClientError::InvalidUrl(
            "HTTP URL must specify a host without userinfo",
        ))?;
    let raw_host = auth.host();
    if raw_host.is_empty() {
        return Err(HttpClientError::InvalidUrl("HTTP URL missing host"));
    }
    let host = raw_host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(raw_host)
        .to_owned();
    let port = auth.port_u16().unwrap_or(default_port);
    let authority = auth.as_str().to_owned();
    let scheme = if is_https { "https" } else { "http" };
    let origin = format!("{scheme}://{authority}");
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());

    Ok(ParsedUrl {
        is_https,
        host,
        port,
        authority,
        origin,
        path_and_query,
    })
}

pub(super) fn build_hyper_request(
    method: &Method,
    parsed: &ParsedUrl,
    headers: &HeaderMap,
    body: Bytes,
    close_after: bool,
) -> std::result::Result<Request<Full<Bytes>>, HttpClientError> {
    let mut req = Request::new(Full::new(Bytes::new()));
    *req.method_mut() = method.clone();
    *req.uri_mut() = parsed
        .path_and_query
        .parse::<Uri>()
        .map_err(|_| HttpClientError::InvalidUrl("invalid HTTP request path"))?;
    let out_headers = req.headers_mut();
    for (name, value) in headers {
        out_headers.append(name, value.clone());
    }
    if !out_headers.contains_key(HOST) {
        let host_val = HeaderValue::from_str(&parsed.authority)
            .map_err(|_| HttpClientError::InvalidUrl("invalid Host header"))?;
        out_headers.insert(HOST, host_val);
    }
    if close_after {
        out_headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }
    if (!body.is_empty() || *method == Method::POST)
        && !out_headers.contains_key(CONTENT_LENGTH)
        && let Ok(len_val) = HeaderValue::from_str(&body.len().to_string())
    {
        out_headers.insert(CONTENT_LENGTH, len_val);
    }
    *req.body_mut() = Full::new(body);
    Ok(req)
}

pub(super) fn response_requests_close<B>(resp: &Response<B>) -> bool {
    resp.version() == Version::HTTP_10
        || resp
            .headers()
            .get_all(CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

pub(super) async fn read_bounded_response(
    resp: Response<Incoming>,
    max_response_bytes: usize,
) -> std::result::Result<(StatusCode, HeaderMap, Bytes, bool), HttpClientError> {
    let status = resp.status();
    let close_requested = response_requests_close(&resp);
    let headers = resp.headers().clone();
    if let Some(len) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_response_bytes
    {
        return Err(HttpClientError::BodyTooLarge(max_response_bytes));
    }

    let body = streaming::http::collect_limited_body(resp.into_body(), max_response_bytes)
        .await
        .map_err(|err| match err {
            streaming::http::BodyReadError::TooLarge => {
                HttpClientError::BodyTooLarge(max_response_bytes)
            }
            streaming::http::BodyReadError::StreamFailed => {
                HttpClientError::Transport("HTTP response body stream failed".into())
            }
        })?;

    Ok((status, headers, body, close_requested))
}

pub(super) fn response_from_parts(
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    HttpResponse {
        status,
        headers,
        body,
    }
}

pub(super) fn is_stale_connection_error(err: &hyper::Error) -> bool {
    err.is_closed() || err.is_incomplete_message() || err.is_canceled() || has_io_error(err)
}

fn has_io_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur = err.source();
    while let Some(source) = cur {
        if source.is::<std::io::Error>() {
            return true;
        }
        cur = source.source();
    }
    false
}
