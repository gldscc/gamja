//! Thin HTTPS adapter over `transport::http_client` shared by Kubernetes and Redfish failover.

use bytes::Bytes;
use http::{Method, StatusCode, Uri};
use model::{Error, Result};
use pki::client_tls_ca;
use std::{path::Path, time::Duration};
use transport::http_client::{HttpClient, HttpClientConfig, HttpClientError, HttpRequest, TlsMode};
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_SEND_REPLY_BYTES: usize = 64 * 1024;

pub(super) struct Agent {
    http: HttpClient,
}

pub(super) struct Response {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

pub(super) fn agent(ca: &Path) -> Result<Agent> {
    let pem = crate::config::read_file(ca, contracts::validation::MAX_PEM_BYTES)?;
    let tls = client_tls_ca(&pem)?;
    let http = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(tls),
        https_only: true,
        connect_timeout: REQUEST_TIMEOUT,
        request_timeout: REQUEST_TIMEOUT,
        pool_max_idle_per_host: 0,
        max_header_bytes: MAX_HEADER_BYTES,
        max_response_bytes: DEFAULT_SEND_REPLY_BYTES,
        ..HttpClientConfig::default()
    })?;
    Ok(Agent { http })
}

impl Agent {
    pub(super) fn get(
        &self,
        uri: &Uri,
        headers: &[(&str, &str)],
        max_body: usize,
        failure: &'static str,
    ) -> Result<Response> {
        self.execute(Method::GET, uri, headers, None, Some(max_body), failure)
    }

    pub(super) fn send(
        &self,
        method: Method,
        uri: &Uri,
        headers: &[(&str, &str)],
        body: &[u8],
        failure: &'static str,
    ) -> Result<Response> {
        self.execute(method, uri, headers, Some(body), None, failure)
    }

    fn execute(
        &self,
        method: Method,
        uri: &Uri,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_body: Option<usize>,
        failure: &'static str,
    ) -> Result<Response> {
        if uri.scheme_str() != Some("https") {
            return Err(Error::InvalidArgument("failover URL must use HTTPS".into()));
        }
        let mut req = HttpRequest::new(method, uri.to_string())
            .timeout(REQUEST_TIMEOUT)
            .max_response_bytes(max_body.unwrap_or(DEFAULT_SEND_REPLY_BYTES));
        for &(name, value) in headers {
            req = req
                .header(name, value)
                .map_err(|_| Error::InvalidArgument("invalid failover HTTP request".into()))?;
        }
        if let Some(payload) = body {
            req = req.body(Bytes::copy_from_slice(payload));
        }

        let resp = self
            .http
            .send_blocking(req)
            .map_err(|err| client_error(failure, err))?;
        let out = if resp.status.is_success() && max_body.is_some() {
            resp.body.to_vec()
        } else {
            Vec::new()
        };
        Ok(Response {
            status: resp.status,
            body: out,
        })
    }
}

pub(super) fn push_query(out: &mut String, key: &str, value: &str) {
    if !out.ends_with('?') && !out.ends_with('&') {
        out.push('&');
    }
    push_component(out, key);
    out.push('=');
    push_component(out, value);
}

fn push_component(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
}

pub(super) fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let bytes = crate::config::read_file(path, 16 * 1024)?;
    let mut text = Zeroizing::new(
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidArgument("failover credential is not UTF-8".into()))?,
    );
    let len = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(len);
    if text.is_empty() {
        return Err(Error::InvalidArgument("empty failover credential".into()));
    }
    Ok(text)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(response: &Response) -> Result<T> {
    if !response.status.is_success() {
        return Err(unavailable("failover authority returned an error status"));
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| unavailable("invalid failover authority reply"))
}

pub(super) fn unavailable(reason: impl Into<model::Message>) -> Error {
    Error::resource_exhausted(reason)
}

/// Failover HTTP failure: the kind comes from the single
/// `From<HttpClientError>` authority, the text keeps the call-site label.
fn client_error(failure: &'static str, err: HttpClientError) -> Error {
    let err = Error::from(err);
    match err.kind() {
        // Kinds without detail text keep their canonical form.
        model::ErrorKind::Unauthorized | model::ErrorKind::NotFound => err,
        kind => {
            let detail = err.message().map_or_else(|| err.to_string(), str::to_owned);
            Error::from_kind(kind, format!("{failure}: {detail}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding_and_ca_validation_work() {
        let mut url = "https://127.0.0.1:6443/api/v1/pods?".to_owned();
        push_query(&mut url, "limit", "32");
        push_query(&mut url, "fieldSelector", "spec.nodeName=worker-a");
        assert_eq!(
            url,
            "https://127.0.0.1:6443/api/v1/pods?limit=32&fieldSelector=spec.nodeName%3Dworker-a"
        );
    }

    #[test]
    fn empty_and_invalid_ca_files_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(agent(&empty), Err(Error::InvalidArgument(_))));

        let garbage = dir.path().join("bad.pem");
        std::fs::write(
            &garbage,
            b"-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(agent(&garbage), Err(Error::InvalidArgument(_))));
    }

    #[test]
    fn client_failures_keep_delivery_kind_and_call_site_label() {
        let cases = [
            (
                HttpClientError::Connect("refused".into()),
                model::ErrorKind::Backend,
            ),
            (HttpClientError::Timeout, model::ErrorKind::OutcomeUnknown),
            (
                HttpClientError::BodyTooLarge(64),
                model::ErrorKind::ResourceExhausted,
            ),
            (
                HttpClientError::InvalidUrl("bad"),
                model::ErrorKind::InvalidArgument,
            ),
        ];
        for (src, kind) in cases {
            let err = client_error("Kubernetes lease update failed", src);
            assert_eq!(err.kind(), kind);
            assert!(
                err.to_string().contains("Kubernetes lease update failed"),
                "{err}"
            );
        }
        assert!(matches!(
            client_error("x", HttpClientError::Untrusted("unknown CA".into())),
            Error::Unauthorized
        ));
        assert!(matches!(
            unavailable("Pod listing exceeds failover bound"),
            Error::ResourceExhausted(m) if m == "Pod listing exceeds failover bound"
        ));
    }
}
