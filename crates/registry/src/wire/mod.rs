use bytes::Bytes;
use http::{HeaderValue, Response};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use serde_json::json;
use std::sync::OnceLock;
pub type Body = UnsyncBoxBody<Bytes, std::io::Error>;
pub type Reply = Response<Body>;
pub(crate) type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub(crate) struct Error {
    pub status: u16,
    pub code: &'static str,
    pub message: &'static str,
    pub range: Option<String>,
}
impl Error {
    pub fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        let code = if (400..500).contains(&status)
            && !matches!(
                code,
                "BLOB_UNKNOWN"
                    | "BLOB_UPLOAD_INVALID"
                    | "BLOB_UPLOAD_UNKNOWN"
                    | "DIGEST_INVALID"
                    | "MANIFEST_BLOB_UNKNOWN"
                    | "MANIFEST_INVALID"
                    | "MANIFEST_UNKNOWN"
                    | "NAME_INVALID"
                    | "NAME_UNKNOWN"
                    | "SIZE_INVALID"
                    | "UNAUTHORIZED"
                    | "DENIED"
                    | "UNSUPPORTED"
                    | "TOOMANYREQUESTS"
            ) {
            "UNSUPPORTED"
        } else {
            code
        };
        Self {
            status,
            code,
            message,
            range: None,
        }
    }
    pub fn unknown() -> Self {
        Self::new(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
    }
    pub fn missing_blob() -> Self {
        Self::new(404, "BLOB_UNKNOWN", "blob unknown in repository")
    }
    pub fn invalid_manifest() -> Self {
        Self::new(400, "MANIFEST_INVALID", "invalid manifest")
    }
    pub fn busy() -> Self {
        Self::new(429, "TOOMANYREQUESTS", "registry resource budget exhausted")
    }
    pub fn response(&self) -> Reply {
        let mut response = reply(
            self.status,
            serde_json::to_vec(&json!({"errors":[{"code":self.code,"message":self.message}]}))
                .unwrap_or_else(|_| {
                    br#"{"errors":[{"code":"UNKNOWN","message":"internal error"}]}"#.to_vec()
                }),
            "application/json",
        );
        if let Some(range) = &self.range {
            header(
                &mut response,
                if range.starts_with("bytes */") {
                    "content-range"
                } else {
                    "range"
                },
                range,
            );
        }
        response
    }
}
impl From<model::Error> for Error {
    fn from(error: model::Error) -> Self {
        use model::Error as E;
        match error {
            E::ResourceExhausted(_) => Self::busy(),
            E::NotFound => Self::new(404, "NAME_UNKNOWN", "repository or content unknown"),
            E::Conflict(_) => Self::new(409, "UNKNOWN", "concurrent registry state changed"),
            E::InvalidArgument(_) | E::InvalidInput(_) => {
                Self::new(400, "UNKNOWN", "invalid registry argument")
            }
            E::OutcomeUnknown(_) => Self::new(
                503,
                "UNKNOWN",
                "registry outcome unavailable; query before retry",
            ),
            _ => Self::new(500, "UNKNOWN", "registry storage unavailable"),
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::new(500, "UNKNOWN", "registry I/O unavailable")
    }
}
pub(crate) fn reply(status: u16, bytes: Vec<u8>, media: &str) -> Reply {
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    header(&mut response, "content-type", media);
    header(
        &mut response,
        "docker-distribution-api-version",
        "registry/2.0",
    );
    response
}
pub(crate) fn empty(status: u16) -> Reply {
    reply(status, Vec::new(), "application/json")
}
pub(crate) fn header(response: &mut Reply, key: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(key, value);
    }
}
pub(crate) fn repository(value: &str) -> Result<()> {
    static REGEX: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let Some(regex) = REGEX.get_or_init(|| {
        regex::Regex::new(
            r"^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$",
        )
        .ok()
    }) else {
        return Err(Error::new(500, "UNKNOWN", "invalid repository validator"));
    };
    if value.len() > 255 || !regex.is_match(value) {
        return Err(Error::new(400, "NAME_INVALID", "invalid repository name"));
    }
    Ok(())
}
pub(crate) fn tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_alphanumeric() || b == b'_' || (index > 0 && (b == b'.' || b == b'-'))
        })
}
pub(crate) fn digest(value: &str) -> Result<String> {
    if value.len() != 71
        || !value.starts_with("sha256:")
        || !value[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "expected canonical SHA256 digest",
        ));
    }
    Ok(value.into())
}
pub(crate) fn sha(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}
pub(crate) fn id() -> model::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| model::Error::Backend(Box::new(e)))?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let h = hex::encode(bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
pub(crate) fn valid_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
/// Return the hex portion of a `sha256:<hex>` digest without panicking on short or malformed inputs.
pub(crate) fn digest_hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}
pub(crate) fn repo_key(repo: &str) -> String {
    format!("r/{}", hex::encode(repo))
}
pub(crate) fn blob_key(repo: &str, digest: &str) -> String {
    format!("{}/blobs/{}", repo_key(repo), digest_hex(digest))
}
pub(crate) fn manifest_key(repo: &str, digest: &str) -> String {
    format!("{}/manifests/{}", repo_key(repo), digest_hex(digest))
}
pub(crate) fn range(value: Option<&http::HeaderValue>, size: u64) -> Result<Option<(u64, u64)>> {
    let Some(value) = value else { return Ok(None) };
    let text = value
        .to_str()
        .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    let text = text
        .strip_prefix("bytes=")
        .ok_or_else(|| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    let (start, end) = text
        .split_once('-')
        .ok_or_else(|| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    if text.contains(',') || size == 0 {
        return Err(Error::new(416, "SIZE_INVALID", "range unsatisfiable"));
    }
    let (start, end) = if start.is_empty() {
        let length = end
            .parse::<u64>()
            .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
        if length == 0 {
            return Err(Error::new(416, "SIZE_INVALID", "invalid range"));
        }
        (size.saturating_sub(length), size - 1)
    } else {
        let start = start
            .parse::<u64>()
            .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
        let end = if end.is_empty() {
            size - 1
        } else {
            end.parse::<u64>()
                .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?
                .min(size - 1)
        };
        (start, end)
    };
    if start >= size || end < start {
        return Err(Error::new(416, "SIZE_INVALID", "range unsatisfiable"));
    }
    Ok(Some((start, end - start + 1)))
}

struct HeldBody {
    inner: Body,
    _guard: Box<dyn Send>,
}
impl hyper::body::Body for HeldBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}
pub(crate) fn hold(mut response: Reply, guard: impl Send + 'static) -> Reply {
    let inner = std::mem::replace(
        response.body_mut(),
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.body_mut() = HeldBody {
        inner,
        _guard: Box::new(guard),
    }
    .boxed_unsync();
    response
}
