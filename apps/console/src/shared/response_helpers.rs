//! Shared HTTP response builders, query/pagination parsers, and JSON body decoders.

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, convert::Infallible};
use transport::http_json;

pub(crate) type BoxBody = http_json::BoxHttpBody;

const MAX_JSON_BODY: usize = 64 * 1024;
const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(crate) fn unreachable_infallible() -> Infallible {
    unreachable!()
}

pub(crate) async fn read_json_body(req: Request<Incoming>) -> Result<Bytes> {
    http_json::read_bounded_body(req.into_body(), MAX_JSON_BODY).await
}

pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    http_json::parse_json_body(bytes)
}

pub(crate) fn parse_optional_json<T: DeserializeOwned + Default>(bytes: &[u8]) -> Result<T> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        http_json::parse_optional_json_body(&[])
    } else {
        http_json::parse_json_body(bytes)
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
    let mut resp = http_json::json_response(StatusCode::OK, val)?;
    apply_csp_header(&mut resp);
    Ok(resp)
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

fn apply_csp_header<B>(response: &mut Response<B>) {
    response.headers_mut().insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_HEADER),
    );
}

pub(crate) fn apply_security_headers<B>(response: &mut Response<B>) {
    http_json::apply_default_security_headers(response);
    apply_csp_header(response);
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn json_response_preserves_csp_and_default_security_headers() {
        let payload = serde_json::json!({ "ok": true, "count": 42 });
        let resp = json_response(&payload).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            http_json::JSON_CONTENT_TYPE
        );
        assert_eq!(
            resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let decoded: serde_json::Value = parse_json(&bytes).unwrap();
        assert_eq!(decoded, payload);
    }
}
