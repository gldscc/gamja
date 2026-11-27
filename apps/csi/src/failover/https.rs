//! HTTPS transport and bounded authority responses shared by Kubernetes and Redfish.
use bytes::Bytes;
use http::{Method, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{future::Future, path::Path, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct Agent {
    tls: Arc<ClientConfig>,
}

pub(super) struct Response {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn agent(ca: &Path) -> Result<Agent> {
    let pem = crate::config::read_file(ca, 128 * 1024)?;
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|_| Error::InvalidArgument("invalid failover CA"))?;
        roots
            .add(cert)
            .map_err(|_| Error::InvalidArgument("invalid failover CA"))?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::InvalidArgument("empty failover CA"));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("invalid failover TLS configuration"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Agent { tls: Arc::new(tls) })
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
            return Err(Error::InvalidArgument("failover URL must use HTTPS"));
        }
        let authority = uri
            .authority()
            .filter(|auth| !auth.as_str().contains('@'))
            .ok_or_else(|| unavailable(failure))?;
        let raw_host = uri.host().ok_or_else(|| unavailable(failure))?;
        let host = raw_host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        let port = uri.port_u16().unwrap_or(443);
        let server_name = ServerName::try_from(host.clone()).map_err(|_| unavailable(failure))?;
        let path_and_query = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);

        let mut builder = http::Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(header::HOST, authority.as_str())
            .header(
                header::CONNECTION,
                header::HeaderValue::from_static("close"),
            );
        for &(name, value) in headers {
            builder = builder.header(name, value);
        }
        let payload = body.map_or_else(Bytes::new, Bytes::copy_from_slice);
        let request = builder
            .body(Full::new(payload))
            .map_err(|_| Error::InvalidArgument("invalid failover HTTP request"))?;

        let tls = self.tls.clone();
        block_on(async move {
            tokio::time::timeout(REQUEST_TIMEOUT, async move {
                let tcp = TcpStream::connect((host.as_str(), port))
                    .await
                    .map_err(|_| unavailable(failure))?;
                let connector = TlsConnector::from(tls);
                let stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|_| unavailable(failure))?;
                let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                    .max_buf_size(MAX_HEADER_BYTES)
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| unavailable(failure))?;
                let _conn = AbortOnDrop(tokio::spawn(async move {
                    let _ = conn.await;
                }));
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| unavailable(failure))?;
                let status = response.status();
                let mut out = Vec::new();
                if status.is_success()
                    && let Some(max) = max_body
                {
                    let mut incoming = response.into_body();
                    while let Some(frame) = incoming.frame().await {
                        let frame = frame.map_err(|_| {
                            unavailable("failover authority reply could not be read")
                        })?;
                        if let Some(chunk) = frame.data_ref() {
                            if out.len().saturating_add(chunk.len()) > max {
                                return Err(unavailable("failover authority reply exceeds bound"));
                            }
                            out.extend_from_slice(chunk);
                        }
                    }
                }
                Ok(Response { status, body: out })
            })
            .await
            .map_err(|_| unavailable(failure))?
        })?
    }
}

fn block_on<F>(fut: F) -> Result<F::Output>
where
    F: Future + Send,
    F::Output: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
            }
            _ => std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_io()
                            .enable_time()
                            .build()
                            .map_err(|_| unavailable("failover runtime init failed"))?;
                        Ok(runtime.block_on(fut))
                    })
                    .join()
                    .map_err(|_| unavailable("failover request thread failed"))?
            }),
        },
        Err(_) => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .map_err(|_| unavailable("failover runtime init failed"))?;
            Ok(runtime.block_on(fut))
        }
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
            .map_err(|_| Error::InvalidArgument("failover credential is not UTF-8"))?,
    );
    let len = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(len);
    if text.is_empty() {
        return Err(Error::InvalidArgument("empty failover credential"));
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

pub(super) fn unavailable(reason: &str) -> Error {
    Error::ResourceExhausted(reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding_and_runtime_bridge_work_in_sync_and_async_contexts() {
        let mut url = "https://127.0.0.1:6443/api/v1/pods?".to_owned();
        push_query(&mut url, "limit", "32");
        push_query(&mut url, "fieldSelector", "spec.nodeName=worker-a");
        assert_eq!(
            url,
            "https://127.0.0.1:6443/api/v1/pods?limit=32&fieldSelector=spec.nodeName%3Dworker-a"
        );

        assert_eq!(block_on(async { 42 }).unwrap(), 42);

        let rt_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(rt_ct.block_on(async { block_on(async { 7 }).unwrap() }), 7);

        let rt_mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(rt_mt.block_on(async { block_on(async { 9 }).unwrap() }), 9);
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
}
