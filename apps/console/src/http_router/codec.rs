use crate::ops_proxy::OpsProxyService;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use model::{Error, Result};
use serde::Serialize;
use std::{collections::BTreeMap, convert::Infallible, sync::Arc};

pub(super) type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

const MAX_JSON_BODY: usize = 64 * 1024;

pub(super) fn unreachable_infallible() -> Infallible {
    unreachable!()
}

pub(super) async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::ResourceExhausted("console worker failed".into()))?
}

pub(super) async fn run_ops<T, F>(ops: &Arc<OpsProxyService>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&OpsProxyService) -> Result<T> + Send + 'static,
{
    let ops = Arc::clone(ops);
    run_blocking(move || f(&ops)).await
}

pub(super) async fn read_json_body(req: Request<Incoming>) -> Result<Bytes> {
    Limited::new(req.into_body(), MAX_JSON_BODY)
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|_| Error::InvalidArgument("body exceeds 64 KiB or incomplete"))
}

pub(super) fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON request body"))
}

pub(super) fn parse_optional_json<T: serde::de::DeserializeOwned + Default>(
    bytes: &[u8],
) -> Result<T> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        Ok(T::default())
    } else {
        parse_json(bytes)
    }
}

pub(super) fn to_val<T: Serialize>(v: T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Backend(Box::new(e)))
}

pub(super) fn validate_segment_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid resource identifier"));
    }
    Ok(())
}

pub(super) fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if map.len() >= 16 {
            break;
        }
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

pub(super) fn json_response(val: &serde_json::Value) -> Result<Response<BoxBody>> {
    let encoded = serde_json::to_vec(val).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut resp = Response::new(BoxBody::new(Full::new(Bytes::from(encoded))));
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    Ok(resp)
}

pub(super) fn boxed_text(status: u16, msg: &str) -> Response<BoxBody> {
    let mut resp = Response::new(BoxBody::new(Full::new(Bytes::copy_from_slice(
        msg.as_bytes(),
    ))));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

pub(super) fn map_error_response(err: &Error) -> Response<BoxBody> {
    let status = match err {
        Error::Unauthorized => 401,
        Error::NotFound => 404,
        Error::InvalidArgument(_) => 400,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) => 429,
        _ => 503,
    };
    let msg = if status == 503 {
        "service unavailable"
    } else {
        "request denied"
    };
    boxed_text(status, msg)
}

pub(super) fn apply_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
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

#[cfg(test)]
pub(crate) fn _validate_origin_url(origin: &str) -> bool {
    url::Url::parse(origin).is_ok()
}
