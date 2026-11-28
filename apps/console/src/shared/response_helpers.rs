//! Shared HTTP response builders, query/pagination parsers, and JSON body decoders.

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, convert::Infallible};

pub(crate) type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

const MAX_JSON_BODY: usize = 64 * 1024;
const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn unreachable_infallible() -> Infallible {
    unreachable!()
}

pub(crate) async fn read_json_body(req: Request<Incoming>) -> Result<Bytes> {
    Limited::new(req.into_body(), MAX_JSON_BODY)
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|_| Error::InvalidArgument("body exceeds 64 KiB or incomplete"))
}

pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON request body"))
}

pub(crate) fn parse_optional_json<T: DeserializeOwned + Default>(bytes: &[u8]) -> Result<T> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        Ok(T::default())
    } else {
        parse_json(bytes)
    }
}

pub(crate) fn to_val<T: Serialize>(v: T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Backend(Box::new(e)))
}

pub(crate) fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if map.len() >= 16 {
            break;
        }
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

pub(crate) fn query_param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
}

pub(crate) fn parse_seq_limit_query(
    params: &BTreeMap<String, String>,
    default_limit: usize,
) -> (u64, usize) {
    let since_seq = params
        .get("since_seq")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_limit);
    (since_seq, limit)
}

pub(crate) fn parse_bounded_limit(
    requested: Option<usize>,
    default_limit: usize,
    max_limit: usize,
    err_msg: &'static str,
) -> Result<usize> {
    let limit = requested.unwrap_or(default_limit);
    if limit == 0 || limit > max_limit {
        return Err(Error::InvalidArgument(err_msg));
    }
    Ok(limit)
}

pub(crate) fn json_response(val: &serde_json::Value) -> Result<Response<BoxBody>> {
    let encoded = serde_json::to_vec(val).map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(bytes_response(
        StatusCode::OK,
        HeaderValue::from_static("application/json; charset=utf-8"),
        Bytes::from(encoded),
    ))
}

pub(crate) fn bytes_response(
    status: StatusCode,
    content_type: HeaderValue,
    body: Bytes,
) -> Response<BoxBody> {
    let mut resp = Response::new(BoxBody::new(Full::new(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(http::header::CONTENT_TYPE, content_type);
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

pub(crate) fn boxed_text(status: u16, msg: &str) -> Response<BoxBody> {
    bytes_response(
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        HeaderValue::from_static("text/plain; charset=utf-8"),
        Bytes::copy_from_slice(msg.as_bytes()),
    )
}

pub(crate) fn apply_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        ("content-security-policy", CSP_HEADER),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        response.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}
