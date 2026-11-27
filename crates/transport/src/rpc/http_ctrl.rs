//! Async/Sync `hyper` + `tokio-rustls` HTTP/1.1 mTLS client for `:7443` `gamja-controller`.

use super::block_on_rpc;
use crate::bootstrap::{parse_https_origin, resolve_first_addr};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use rustls::pki_types::ServerName;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_IDLE_PER_ORIGIN: usize = 4;

/// Bounded HTTP/1.1 response from `:7443` `gamja-controller`.
pub(crate) struct HttpCtrlResponse {
    pub status: u16,
    pub leader_hint: Option<String>,
    pub body: Vec<u8>,
}

type CtrlPool = BTreeMap<String, Vec<http1::SendRequest<Full<Bytes>>>>;

/// Thread-safe `:7443` HTTPS mTLS client backed by `hyper` 1.x + `tokio-rustls`.
#[derive(Clone)]
pub(crate) struct HttpCtrlClient {
    connector: TlsConnector,
    pool: Arc<Mutex<CtrlPool>>,
}

impl HttpCtrlClient {
    pub(crate) fn new(tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            connector: TlsConnector::from(tls_config),
            pool: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub(crate) fn post_json(
        &self,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpCtrlResponse> {
        self.request(Method::POST, origin, path, body, max_reply_bytes, timeout)
    }

    #[allow(dead_code)]
    pub(crate) fn get(
        &self,
        origin: &str,
        path: &str,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpCtrlResponse> {
        self.request(
            Method::GET,
            origin,
            path,
            Vec::new(),
            max_reply_bytes,
            timeout,
        )
    }

    pub(crate) fn request(
        &self,
        method: Method,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpCtrlResponse> {
        let origin = origin.to_owned();
        let path = path.to_owned();
        let this = self.clone();
        block_on_rpc(async move {
            tokio::time::timeout(
                timeout,
                this.request_async(method, &origin, &path, body, max_reply_bytes),
            )
            .await
            .map_err(|_| {
                Error::OutcomeUnknown(format!("controller request timed out reaching {origin}"))
            })?
        })
    }

    async fn request_async(
        &self,
        method: Method,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
    ) -> Result<HttpCtrlResponse> {
        let (host, port, authority) = parse_https_origin(origin)?;
        let mut sender = self.checkout_or_connect(origin, &host, port).await?;

        let mut builder = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", &authority)
            .header("content-type", "application/json");
        if method == Method::POST {
            builder = builder.header("content-length", body.len().to_string());
        }
        let req = builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Error::InvalidArgument("invalid controller HTTP request"))?;

        let resp = sender.send_request(req).await.map_err(|_| {
            Error::OutcomeUnknown(format!("controller transport error reaching {origin}"))
        })?;

        let status = resp.status().as_u16();
        let leader_hint = resp
            .headers()
            .get("x-gamja-leader")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut incoming = resp.into_body();
        let mut out = Vec::new();
        while let Some(frame) = incoming.frame().await {
            let frame =
                frame.map_err(|_| Error::OutcomeUnknown("controller reply interrupted".into()))?;
            if let Ok(data) = frame.into_data() {
                if out.len().saturating_add(data.len()) > max_reply_bytes {
                    return Err(Error::Corruption("controller reply exceeds limit".into()));
                }
                out.extend_from_slice(&data);
            }
        }

        if sender.ready().await.is_ok() {
            self.checkin(origin, sender);
        }

        Ok(HttpCtrlResponse {
            status,
            leader_hint,
            body: out,
        })
    }

    async fn checkout_or_connect(
        &self,
        origin: &str,
        host: &str,
        port: u16,
    ) -> Result<http1::SendRequest<Full<Bytes>>> {
        while let Some(mut sender) = self.pop_idle(origin) {
            if sender.ready().await.is_ok() {
                return Ok(sender);
            }
        }
        let addr = resolve_first_addr(host, port)?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|_| Error::OutcomeUnknown(format!("controller unreachable at {origin}")))?;
        let _ = tcp.set_nodelay(true);

        let server_name: ServerName<'static> = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.to_owned())
                .map_err(|_| Error::InvalidArgument("invalid controller TLS server name"))?
        };
        let tls_stream = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|_| {
                Error::OutcomeUnknown(format!("controller mTLS handshake failed at {origin}"))
            })?;

        let (mut sender, conn) =
            http1::handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|_| {
                    Error::OutcomeUnknown(format!("controller HTTP handshake failed at {origin}"))
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.ready().await.map_err(|_| {
            Error::OutcomeUnknown(format!("controller connection closed at {origin}"))
        })?;
        Ok(sender)
    }

    fn pop_idle(&self, origin: &str) -> Option<http1::SendRequest<Full<Bytes>>> {
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        guard.get_mut(origin).and_then(Vec::pop)
    }

    fn checkin(&self, origin: &str, sender: http1::SendRequest<Full<Bytes>>) {
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(origin.to_owned()).or_default();
        if entry.len() < MAX_IDLE_PER_ORIGIN {
            entry.push(sender);
        }
    }
}
