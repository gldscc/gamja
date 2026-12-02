//! Per-origin idle HTTP/1.1 connection pool and mTLS/TCP dialer for [`HttpCtrlClient`].

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use model::{Error, MutexExt, Result};
use rustls::pki_types::ServerName;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_IDLE_PER_ORIGIN: usize = 4;

type CtrlPoolMap = BTreeMap<String, Vec<http1::SendRequest<Full<Bytes>>>>;

#[derive(Clone)]
pub(super) struct CtrlConnectionPool {
    connector: TlsConnector,
    idle: Arc<Mutex<CtrlPoolMap>>,
}

impl CtrlConnectionPool {
    pub(super) fn new(tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            connector: TlsConnector::from(tls_config),
            idle: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub(super) async fn checkout_or_connect(
        &self,
        origin: &str,
        host: &str,
        port: u16,
    ) -> Result<(http1::SendRequest<Full<Bytes>>, bool)> {
        while let Some(mut sender) = self.pop_idle(origin) {
            if !sender.is_closed() && sender.ready().await.is_ok() {
                return Ok((sender, true));
            }
        }
        let sender = self.connect_fresh(origin, host, port).await?;
        Ok((sender, false))
    }

    pub(super) async fn connect_fresh(
        &self,
        origin: &str,
        host: &str,
        port: u16,
    ) -> Result<http1::SendRequest<Full<Bytes>>> {
        let tcp = connect_tcp_async(origin, host, port).await?;
        let _ = streaming::net::configure_low_latency_tcp(&tcp);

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
        let mut guard = self.idle.lock_or_recover();
        guard.get_mut(origin).and_then(Vec::pop)
    }

    pub(super) fn checkin(&self, origin: &str, sender: http1::SendRequest<Full<Bytes>>) {
        let mut guard = self.idle.lock_or_recover();
        let entry = guard.entry(origin.to_owned()).or_default();
        if entry.len() < MAX_IDLE_PER_ORIGIN {
            entry.push(sender);
        }
    }
}

async fn connect_tcp_async(origin: &str, host: &str, port: u16) -> Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return TcpStream::connect(SocketAddr::new(ip, port))
            .await
            .map_err(|_| Error::OutcomeUnknown(format!("controller unreachable at {origin}")));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Error::InvalidArgument("cannot resolve target address"))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::InvalidArgument("target address resolved to no IPs"));
    }
    for addr in addrs {
        if let Ok(tcp) = TcpStream::connect(addr).await {
            return Ok(tcp);
        }
    }
    Err(Error::OutcomeUnknown(format!(
        "controller unreachable at {origin}"
    )))
}
