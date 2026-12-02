use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};

pub(super) fn request_cookie<B>(request: &Request<B>, name: &str) -> Option<String> {
    let value = request.headers().get("cookie")?.to_str().ok()?;
    if value.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in value.split(';') {
        if let Some((key, value)) = part.trim().split_once('=')
            && key == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(value.to_owned());
        }
    }
    found
}
pub(super) async fn body<B>(request: Request<B>) -> Result<Bytes>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    streaming::http::collect_limited_body(request.into_body(), 64 * 1024)
        .await
        .map_err(|_| Error::InvalidArgument("body exceeds64KiB or incomplete"))
}
pub(super) async fn body_json<T: serde::de::DeserializeOwned, B>(request: Request<B>) -> Result<T>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    serde_json::from_slice(&body(request).await?)
        .map_err(|_| Error::InvalidArgument("invalid JSON body"))
}
pub(crate) fn form(bytes: &[u8]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(bytes) {
        if fields.len() >= 32
            || key.len() > 128
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(Error::InvalidArgument("duplicate or excessive form fields"));
        }
    }
    Ok(fields)
}
pub(super) fn field<'a>(
    fields: &'a std::collections::BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or(Error::InvalidArgument("missing required form field"))
}
fn bytes_response(
    status: u16,
    content_type: Option<&'static str>,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    if let Some(content_type) = content_type {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static(content_type),
        );
    }
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    response
}

pub(super) fn text(status: u16, value: &str) -> Response<Full<Bytes>> {
    bytes_response(status, None, Bytes::copy_from_slice(value.as_bytes()))
}

pub(super) fn json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(bytes_response(
        200,
        Some("application/json"),
        Bytes::from(encoded),
    ))
}

pub(super) fn checked_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        (
            http::header::CONTENT_SECURITY_POLICY,
            http::HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            ),
        ),
        (
            http::header::X_CONTENT_TYPE_OPTIONS,
            http::HeaderValue::from_static("nosniff"),
        ),
        (
            http::header::REFERRER_POLICY,
            http::HeaderValue::from_static("no-referrer"),
        ),
        (
            http::header::X_FRAME_OPTIONS,
            http::HeaderValue::from_static("DENY"),
        ),
    ] {
        response.headers_mut().insert(name, value);
    }
}

pub(super) fn json_no_store_response(
    bytes: Vec<u8>,
    max_bytes: usize,
    err_msg: &'static str,
) -> Result<Response<Full<Bytes>>> {
    if bytes.len() > max_bytes {
        return Err(Error::ResourceExhausted(err_msg.into()));
    }
    let mut response = bytes_response(
        200,
        Some("application/json; charset=utf-8"),
        Bytes::from(bytes),
    );
    checked_security_headers(&mut response);
    Ok(response)
}

pub(super) fn catalog_json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    struct Buffer(Vec<u8>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0.len().saturating_add(bytes.len()) > 512 * 1024 {
                return Err(std::io::Error::other("catalog response bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut buffer = Buffer(Vec::new());
    serde_json::to_writer(&mut buffer, value)
        .map_err(|_| Error::ResourceExhausted("catalog response exceeds512KiB".into()))?;
    json_no_store_response(buffer.0, usize::MAX, "catalog response exceeds512KiB")
}

impl Authority {
    pub(super) async fn require_console_rbac(
        &self,
        cookie: &str,
        resource: &str,
        action: &str,
        target: &str,
    ) -> Result<()> {
        self.console_session(cookie).await?;
        if self.has_rbac()
            && !self
                .session_access(cookie, None)
                .await?
                .resource(resource, action, target)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub(super) async fn require_admin_rbac(
        &self,
        cookie: &str,
        csrf: &str,
        resource: &str,
        action: &str,
        target: &str,
    ) -> Result<()> {
        self.require_admin(cookie, Some(csrf)).await?;
        if self.has_rbac()
            && !self
                .session_access(cookie, Some(csrf))
                .await?
                .resource(resource, action, target)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
pub(super) fn set_cookie(
    response: &mut Response<Full<Bytes>>,
    name: &str,
    value: &str,
    same_site: &str,
    secure: bool,
    age: u64,
) -> Result<()> {
    response.headers_mut().append(
        "set-cookie",
        format!(
            "{name}={value}; HttpOnly; Path=/; SameSite={same_site}; Max-Age={age}{}",
            if secure { "; Secure" } else { "" }
        )
        .parse()
        .map_err(|_| Error::Unauthorized)?,
    );
    Ok(())
}
pub(super) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub(super) fn sts_error(error: &Error) -> Response<Full<Bytes>> {
    let (status, code, message) = if crate::quarantine::QuarantineSet::is_quarantine_error(error) {
        (
            403,
            "AccessDenied",
            contracts::QUARANTINED_PRINCIPAL_MESSAGE,
        )
    } else {
        let (status, code) = match error {
            Error::Unauthorized => (403, "AccessDenied"),
            Error::InvalidArgument(_) | Error::InvalidInput(_) => {
                (error.http_status(), "ValidationError")
            }
            Error::ResourceExhausted(_) => (error.http_status(), "Throttling"),
            _ => (503, "InternalFailure"),
        };
        (status, code, "Request denied")
    };
    let body = format!(
        "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>unavailable</RequestId></ErrorResponse>"
    );
    bytes_response(status, Some("text/xml; charset=utf-8"), Bytes::from(body))
}

pub(crate) fn iso8601(seconds: u64) -> String {
    model::time::format_rfc3339_utc(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sts_error_maps_variants_and_quarantine_with_xml_headers() {
        let cases = [
            (Error::Unauthorized, 403, "AccessDenied", "Request denied"),
            (
                Error::InvalidArgument("bad"),
                400,
                "ValidationError",
                "Request denied",
            ),
            (
                Error::invalid_input("invalid config", "missing field"),
                400,
                "ValidationError",
                "Request denied",
            ),
            (
                Error::ResourceExhausted("busy".into()),
                429,
                "Throttling",
                "Request denied",
            ),
            (
                Error::Conflict(contracts::QUARANTINED_PRINCIPAL_MESSAGE.into()),
                403,
                "AccessDenied",
                contracts::QUARANTINED_PRINCIPAL_MESSAGE,
            ),
            (Error::NotFound, 503, "InternalFailure", "Request denied"),
        ];
        for (err, expected_status, expected_code, expected_msg) in cases {
            let resp = sts_error(&err);
            assert_eq!(resp.status().as_u16(), expected_status);
            assert_eq!(
                resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
                "text/xml; charset=utf-8"
            );
            assert_eq!(
                resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            assert_eq!(
                resp.headers()
                    .get(http::header::X_CONTENT_TYPE_OPTIONS)
                    .unwrap(),
                "nosniff"
            );
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(text.contains(&format!("<Code>{expected_code}</Code>")));
            assert!(text.contains(&format!("<Message>{expected_msg}</Message>")));
        }
    }

    #[test]
    fn iso8601_delegates_to_model_time_ssot() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
    }
}
