use super::console;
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
pub(super) fn text(status: u16, value: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::copy_from_slice(value.as_bytes())));
    if let Ok(code) = http::StatusCode::from_u16(status) {
        *response.status_mut() = code;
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
pub(super) fn json(value: &impl serde::Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_string(value).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut response = text(200, &encoded);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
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
    let mut response = Response::new(Full::new(Bytes::from(buffer.0)));
    for (name, value) in [
        (
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        ),
        (
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        ),
        (
            http::header::X_CONTENT_TYPE_OPTIONS,
            http::HeaderValue::from_static("nosniff"),
        ),
    ] {
        response.headers_mut().insert(name, value);
    }
    console::security(&mut response);
    Ok(response)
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
    if crate::quarantine::QuarantineSet::is_quarantine_error(error) {
        let mut response = text(
            403,
            &format!(
                "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>{}</Message></Error><RequestId>unavailable</RequestId></ErrorResponse>",
                contracts::QUARANTINED_PRINCIPAL_MESSAGE
            ),
        );
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        return response;
    }
    let (status, code) = match error {
        Error::Unauthorized => (403, "AccessDenied"),
        Error::InvalidArgument(_) => (400, "ValidationError"),
        Error::ResourceExhausted(_) => (429, "Throttling"),
        _ => (503, "InternalFailure"),
    };
    let mut response = text(
        status,
        &format!(
            "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><Error><Type>Sender</Type><Code>{code}</Code><Message>Request denied</Message></Error><RequestId>unavailable</RequestId></ErrorResponse>"
        ),
    );
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    response
}
// Gregorian civil-date conversion, unix seconds (not token parsing or cryptography).
pub(crate) fn iso8601(seconds: u64) -> String {
    let days = (seconds / 86400) as i64 + 719468;
    let era = days / 146097;
    let day = days - era * 146097;
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let mut y = year + era * 400;
    let doy = day - (365 * year + year / 4 - year / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let s = seconds % 86400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}
