//! Shared bounded JSON HTTP request parsing and response encoding helpers.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Response, StatusCode,
    header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue},
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::convert::Infallible;
use streaming::http::BodyReadError;

/// Boxed infallible HTTP response body used by JSON API servers.
pub type BoxHttpBody = BoxBody<Bytes, Infallible>;

/// Canonical JSON media type with explicit UTF-8 charset.
pub const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Canonical plain-text media type with explicit UTF-8 charset.
pub const TEXT_PLAIN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Map a domain [`Error`] to its internal RPC / controller HTTP status code.
///
/// External gateways use [`Error::http_status`] (`429` for backpressure and `503` for
/// internal faults), whereas internal RPC and controller endpoints map
/// `ResourceExhausted` / `OutcomeUnknown` to `503` and `Corruption` / `Io` / `Backend`
/// to `500`.
pub const fn rpc_error_status(error: &Error) -> u16 {
    match error {
        Error::Unauthorized => 401,
        Error::InvalidArgument(_) | Error::InvalidInput(_) => 400,
        Error::NotFound => 404,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) => 503,
        Error::Corruption(_) | Error::Io(_) | Error::Backend(_) => 500,
    }
}

/// Convert a raw HTTP status code to [`StatusCode`], falling back to `500 Internal Server Error`.
pub fn status_from_u16(status: u16) -> StatusCode {
    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// Canonical client-safe error message for external HTTP API gateways.
pub const fn gateway_error_message(status: u16) -> &'static str {
    if status == 503 {
        "service unavailable"
    } else {
        "request denied"
    }
}

/// Collect an HTTP body into a zero-copy [`Bytes`] buffer bounded by `max_bytes`.
pub async fn read_bounded_body<B>(body: B, max_bytes: usize) -> Result<Bytes>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    streaming::http::collect_limited_body(body, max_bytes)
        .await
        .map_err(|err| match err {
            BodyReadError::TooLarge => Error::InvalidArgument("JSON request body exceeds limit"),
            BodyReadError::StreamFailed => {
                Error::InvalidArgument("incomplete or failed HTTP request body")
            }
        })
}

/// Parse a JSON request body from raw HTTP payload bytes.
pub fn parse_json_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON request body"))
}

/// Parse an optional JSON request body, returning `T::default()` when the body is empty.
pub fn parse_optional_json_body<T: DeserializeOwned + Default>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty() {
        Ok(T::default())
    } else {
        parse_json_body(bytes)
    }
}

/// Collect a bounded HTTP request body and deserialize it as JSON in one step.
pub async fn read_bounded_json<B, T>(body: B, max_bytes: usize) -> Result<T>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: DeserializeOwned,
{
    let bytes = read_bounded_body(body, max_bytes).await?;
    parse_json_body(&bytes)
}

/// Serialize a value to JSON bytes, mapping encoding failures to [`Error::Backend`].
pub fn encode_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|err| Error::Backend(Box::new(err)))
}

/// Encode a canonical `{"error": message}` JSON payload without intermediate DOM allocations.
pub fn encode_json_error_bytes(message: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct ErrorPayload<'a> {
        error: &'a str,
    }
    serde_json::to_vec(&ErrorPayload { error: message })
        .unwrap_or_else(|_| br#"{"error":"internal server error"}"#.to_vec())
}

/// Attach standard API security headers (`nosniff`, `no-referrer`, `DENY`).
pub fn apply_default_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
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

/// Build a JSON HTTP response with `no-store` caching and default security headers.
pub fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Result<Response<BoxHttpBody>> {
    let encoded = encode_json_bytes(value)?;
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::from(encoded))));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    Ok(response)
}

/// Build a canonical `{"error": message}` JSON HTTP response with default security headers.
pub fn json_error_response(status: StatusCode, message: &str) -> Response<BoxHttpBody> {
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::from(
        encode_json_error_bytes(message),
    ))));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    response
}

/// Build a plain-text HTTP response with `no-store` caching and default security headers.
pub fn text_response(status: u16, body: &str) -> Response<BoxHttpBody> {
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::copy_from_slice(
        body.as_bytes(),
    ))));
    *response.status_mut() = status_from_u16(status);
    if let Ok(len_val) = HeaderValue::from_str(&body.len().to_string()) {
        response.headers_mut().insert(CONTENT_LENGTH, len_val);
    }
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(TEXT_PLAIN_CONTENT_TYPE),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    response
}

/// Map a domain [`Error`] to a standard client-safe plain-text HTTP gateway error response.
pub fn gateway_error_response(err: &Error) -> Response<BoxHttpBody> {
    let status = err.http_status();
    text_response(status, gateway_error_message(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        name: String,
        count: u32,
    }

    #[tokio::test]
    async fn read_bounded_json_parses_within_limit_and_rejects_oversized_or_malformed() {
        let ok: SamplePayload = read_bounded_json(
            Full::new(Bytes::from_static(br#"{"name":"gamja","count":7}"#)),
            64,
        )
        .await
        .unwrap();
        assert_eq!(
            ok,
            SamplePayload {
                name: "gamja".into(),
                count: 7,
            }
        );

        let too_large = read_bounded_json::<_, SamplePayload>(
            Full::new(Bytes::from_static(br#"{"name":"gamja","count":7}"#)),
            8,
        )
        .await
        .unwrap_err();
        assert!(matches!(too_large, Error::InvalidArgument(_)));

        let malformed =
            read_bounded_json::<_, SamplePayload>(Full::new(Bytes::from_static(b"{bad")), 64)
                .await
                .unwrap_err();
        assert!(matches!(malformed, Error::InvalidArgument(_)));
    }

    #[test]
    fn parse_optional_json_body_defaults_on_empty_and_parses_non_empty() {
        let empty: SamplePayload = parse_optional_json_body(b"").unwrap();
        assert_eq!(empty, SamplePayload::default());

        let parsed: SamplePayload =
            parse_optional_json_body(br#"{"name":"opt","count":2}"#).unwrap();
        assert_eq!(
            parsed,
            SamplePayload {
                name: "opt".into(),
                count: 2,
            }
        );
        assert!(matches!(
            parse_optional_json_body::<SamplePayload>(b"{"),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn json_response_sets_status_headers_and_body() {
        let payload = SamplePayload {
            name: "ok".into(),
            count: 3,
        };
        let resp = json_response(StatusCode::CREATED, &payload).unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), JSON_CONTENT_TYPE);
        assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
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
        let decoded: SamplePayload = parse_json_body(&bytes).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn rpc_error_status_and_status_from_u16_cover_all_variants() {
        assert_eq!(rpc_error_status(&Error::Unauthorized), 401);
        assert_eq!(rpc_error_status(&Error::InvalidArgument("bad")), 400);
        assert_eq!(
            rpc_error_status(&Error::invalid_input("invalid config", "line 2")),
            400
        );
        assert_eq!(rpc_error_status(&Error::NotFound), 404);
        assert_eq!(rpc_error_status(&Error::Conflict("dup".into())), 409);
        assert_eq!(
            rpc_error_status(&Error::ResourceExhausted("busy".into())),
            503
        );
        assert_eq!(
            rpc_error_status(&Error::OutcomeUnknown("unknown".into())),
            503
        );
        assert_eq!(rpc_error_status(&Error::Corruption("crc".into())), 500);
        assert_eq!(
            rpc_error_status(&Error::Io(std::io::Error::other("io"))),
            500
        );
        assert_eq!(
            rpc_error_status(&Error::Backend(Box::new(std::io::Error::other("be")))),
            500
        );

        assert_eq!(status_from_u16(201), StatusCode::CREATED);
        assert_eq!(status_from_u16(0), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(status_from_u16(9999), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn json_and_gateway_error_responses_set_headers_and_bodies() {
        let json_resp = json_error_response(StatusCode::BAD_REQUEST, "bad \"input\"");
        assert_eq!(json_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_resp.headers().get(CONTENT_TYPE).unwrap(),
            JSON_CONTENT_TYPE
        );
        assert_eq!(json_resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            json_resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let json_bytes = json_resp.into_body().collect().await.unwrap().to_bytes();
        let decoded: serde_json::Value = parse_json_body(&json_bytes).unwrap();
        assert_eq!(decoded["error"], "bad \"input\"");

        let denied = gateway_error_response(&Error::NotFound);
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            denied.headers().get(CONTENT_TYPE).unwrap(),
            TEXT_PLAIN_CONTENT_TYPE
        );
        assert_eq!(
            denied.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"request denied")
        );

        let bad_input = gateway_error_response(&Error::invalid_input("bad toml", "line 3"));
        assert_eq!(bad_input.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_input.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"request denied")
        );

        let unavailable = gateway_error_response(&Error::Io(std::io::Error::other("disk")));
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unavailable.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"service unavailable")
        );
    }
}
