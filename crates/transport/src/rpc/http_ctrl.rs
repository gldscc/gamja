//! Async/Sync `hyper` + `tokio-rustls` HTTP/1.1 mTLS client for `:7443` `gamja-controller`.

use super::block_on_rpc;
use crate::bootstrap::parse_https_origin;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request,
    body::{Body as _, SizeHint},
    client::conn::http1,
    header::CONTENT_LENGTH,
};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use rustls::pki_types::ServerName;
use std::{
    collections::BTreeMap,
    error::Error as StdError,
    net::{IpAddr, SocketAddr},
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
        let body = Bytes::from(body);
        let (mut sender, reused) = self.checkout_or_connect(origin, &host, port).await?;

        let req = build_http_request(&method, path, &authority, body.clone())?;
        let resp = match sender.send_request(req).await {
            Ok(resp) => resp,
            Err(err) if reused && is_stale_connection_error(&err) => {
                drop(sender);
                sender = self.connect_fresh(origin, &host, port).await?;
                let retry_req = build_http_request(&method, path, &authority, body)?;
                sender.send_request(retry_req).await.map_err(|_| {
                    Error::OutcomeUnknown(format!("controller transport error reaching {origin}"))
                })?
            }
            Err(_) => {
                return Err(Error::OutcomeUnknown(format!(
                    "controller transport error reaching {origin}"
                )));
            }
        };

        let status = resp.status().as_u16();
        let leader_hint = resp
            .headers()
            .get("x-gamja-leader")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let content_length = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok());

        let mut incoming = resp.into_body();
        let initial_cap =
            bounded_reply_capacity(content_length, &incoming.size_hint(), max_reply_bytes);
        let mut out = Vec::with_capacity(initial_cap);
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
    ) -> Result<(http1::SendRequest<Full<Bytes>>, bool)> {
        while let Some(mut sender) = self.pop_idle(origin) {
            if !sender.is_closed() && sender.ready().await.is_ok() {
                return Ok((sender, true));
            }
        }
        let sender = self.connect_fresh(origin, host, port).await?;
        Ok((sender, false))
    }

    async fn connect_fresh(
        &self,
        origin: &str,
        host: &str,
        port: u16,
    ) -> Result<http1::SendRequest<Full<Bytes>>> {
        let tcp = connect_tcp_async(origin, host, port).await?;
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

fn build_http_request(
    method: &Method,
    path: &str,
    authority: &str,
    body: Bytes,
) -> Result<Request<Full<Bytes>>> {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", authority)
        .header("content-type", "application/json");
    if *method == Method::POST {
        builder = builder.header(CONTENT_LENGTH, body.len().to_string());
    }
    builder
        .body(Full::new(body))
        .map_err(|_| Error::InvalidArgument("invalid controller HTTP request"))
}

fn is_stale_connection_error(err: &hyper::Error) -> bool {
    err.is_closed() || err.is_incomplete_message() || err.is_canceled() || has_io_error(err)
}

fn has_io_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur = err.source();
    while let Some(source) = cur {
        if source.is::<std::io::Error>() {
            return true;
        }
        cur = source.source();
    }
    false
}

fn bounded_reply_capacity(
    content_length: Option<usize>,
    size_hint: &SizeHint,
    max_reply_bytes: usize,
) -> usize {
    let hinted = content_length
        .or_else(|| size_hint.exact().and_then(|n| usize::try_from(n).ok()))
        .or_else(|| usize::try_from(size_hint.lower()).ok().filter(|&n| n > 0))
        .unwrap_or(0);
    hinted.min(max_reply_bytes)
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

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, unix_now_secs};
    use hyper::{Response, service::service_fn};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_mtls_materials() -> Result<(tokio_rustls::TlsAcceptor, Arc<rustls::ClientConfig>)> {
        let now = unix_now_secs();
        let (ca_mat, ca) = CaAuthority::generate("http-ctrl-test", now)?;
        let srv_kp = generate_keypair_and_pop(|_| Vec::new())?;
        let dns_localhost = vec!["localhost".to_owned()];
        let ip_loopback = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let srv_cert = ca.sign_leaf(&LeafCertSpec {
            serial: 1,
            role: PeerRole::Controller,
            node_id: "ctrl-srv",
            dns_names: &dns_localhost,
            ip_addrs: &ip_loopback,
            pubkey_sec1: &srv_kp.pubkey_sec1,
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;
        let cli_kp = generate_keypair_and_pop(|_| Vec::new())?;
        let cli_cert = ca.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Controller,
            node_id: "ctrl-cli",
            dns_names: &[],
            ip_addrs: &[],
            pubkey_sec1: &cli_kp.pubkey_sec1,
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;

        let acceptor = crate::tls::server_with_client_auth(
            srv_cert.cert_pem.as_bytes(),
            srv_kp.key_pem.as_bytes(),
            ca_mat.cert_pem.as_bytes(),
            true,
        )?;
        let cli_tls = crate::tls::client(
            ca_mat.cert_pem.as_bytes(),
            cli_cert.cert_pem.as_bytes(),
            cli_kp.key_pem.as_bytes(),
        )?;
        Ok((acceptor, cli_tls.http_config))
    }

    fn test_runtime() -> Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| Error::OutcomeUnknown(format!("failed to start test runtime: {e}")))
    }

    async fn read_http_head<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
    ) -> std::io::Result<()> {
        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 256];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof reading request",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
        }
    }

    #[test]
    fn stale_keep_alive_connection_retries_once_on_fresh_connection() -> Result<()> {
        let (acceptor, client_tls) = test_mtls_materials()?;
        let rt = test_runtime()?;
        let accept_count = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept_count = Arc::clone(&accept_count);
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let conn_id = accept_count.fetch_add(1, Ordering::SeqCst) + 1;
                    let acceptor = acceptor.clone();
                    let captured = Arc::clone(&captured);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let conn_req_count = Arc::new(AtomicUsize::new(0));
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let captured = Arc::clone(&captured);
                            let req_idx = conn_req_count.fetch_add(1, Ordering::SeqCst) + 1;
                            async move {
                                if conn_id == 1 && req_idx == 2 {
                                    return Err(std::io::Error::other(
                                        "simulated stale keep-alive close",
                                    ));
                                }
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(std::io::Error::other)?
                                    .to_bytes();
                                captured
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(body_bytes.to_vec());
                                let reply = if conn_id == 1 {
                                    Bytes::from_static(b"pong")
                                } else {
                                    Bytes::from_static(b"pong-fresh")
                                };
                                Response::builder()
                                    .status(200)
                                    .header(CONTENT_LENGTH, reply.len().to_string())
                                    .body(Full::new(reply))
                                    .map_err(std::io::Error::other)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });
            addr
        });

        let origin = format!("https://127.0.0.1:{}", addr.port());
        let client = HttpCtrlClient::new(client_tls);

        let r1 = client.post_json(
            &origin,
            "/v1/ctrl/ping",
            b"req-1".to_vec(),
            4096,
            Duration::from_secs(5),
        )?;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"pong");

        let r2 = client.post_json(
            &origin,
            "/v1/ctrl/ping",
            b"req-2".to_vec(),
            4096,
            Duration::from_secs(5),
        )?;
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, b"pong-fresh");
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
        let bodies = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(bodies, vec![b"req-1".to_vec(), b"req-2".to_vec()]);
        Ok(())
    }

    #[test]
    fn fresh_connection_failure_is_not_retried() -> Result<()> {
        let (acceptor, client_tls) = test_mtls_materials()?;
        let rt = test_runtime()?;
        let accept_count = Arc::new(AtomicUsize::new(0));

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept_count = Arc::clone(&accept_count);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    accept_count.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                            Err::<Response<Full<Bytes>>, _>(std::io::Error::other(
                                "simulated fresh connection abort",
                            ))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });
            addr
        });

        let origin = format!("https://127.0.0.1:{}", addr.port());
        let client = HttpCtrlClient::new(client_tls);

        let err = match client.post_json(
            &origin,
            "/v1/ctrl/ping",
            b"req-fresh".to_vec(),
            4096,
            Duration::from_secs(5),
        ) {
            Ok(_) => panic!("expected fresh connection error"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::OutcomeUnknown(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn streaming_response_error_after_headers_is_not_retried() -> Result<()> {
        let (acceptor, client_tls) = test_mtls_materials()?;
        let rt = test_runtime()?;
        let accept_count = Arc::new(AtomicUsize::new(0));

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let addr = listener.local_addr().expect("listener addr");
            let accept_count = Arc::clone(&accept_count);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    accept_count.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        if read_http_head(&mut tls).await.is_err() {
                            return;
                        }
                        if tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if tls.flush().await.is_err() {
                            return;
                        }
                        if read_http_head(&mut tls).await.is_err() {
                            return;
                        }
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial")
                            .await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            addr
        });

        let origin = format!("https://127.0.0.1:{}", addr.port());
        let client = HttpCtrlClient::new(client_tls);

        let r1 = client.get(&origin, "/v1/ctrl/ping", 4096, Duration::from_secs(5))?;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"ok");

        let err = match client.get(&origin, "/v1/ctrl/ping", 4096, Duration::from_secs(5)) {
            Ok(_) => panic!("expected truncated response stream error"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::OutcomeUnknown(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn async_dns_localhost_and_content_length_bounded_preallocation() -> Result<()> {
        assert_eq!(
            bounded_reply_capacity(Some(1024), &SizeHint::new(), 4096),
            1024
        );
        assert_eq!(
            bounded_reply_capacity(Some(100_000), &SizeHint::new(), 4096),
            4096
        );
        assert_eq!(bounded_reply_capacity(None, &SizeHint::new(), 4096), 0);
        assert_eq!(
            bounded_reply_capacity(None, &SizeHint::with_exact(512), 256),
            256
        );

        let (acceptor, client_tls) = test_mtls_materials()?;
        let rt = test_runtime()?;
        let payload = Bytes::from(vec![b'x'; 1024]);

        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let addr = listener.local_addr().expect("listener addr");
            let payload = payload.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let payload = payload.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let payload = payload.clone();
                            async move {
                                Response::builder()
                                    .status(200)
                                    .header(CONTENT_LENGTH, payload.len().to_string())
                                    .body(Full::new(payload))
                                    .map_err(std::io::Error::other)
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });
            addr
        });

        let origin = format!("https://localhost:{}", addr.port());
        let client = HttpCtrlClient::new(client_tls);

        let reply = client.get(&origin, "/v1/ctrl/snapshot", 4096, Duration::from_secs(5))?;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body.len(), 1024);

        let err = match client.get(&origin, "/v1/ctrl/snapshot", 512, Duration::from_secs(5)) {
            Ok(_) => panic!("expected max_reply_bytes limit error"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
        Ok(())
    }
}
