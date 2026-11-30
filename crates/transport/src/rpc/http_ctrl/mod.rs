//! Async/Sync `hyper` + `tokio-rustls` HTTP/1.1 mTLS client for `:7443` `gamja-controller`.

mod pool;
mod wire;

use super::block_on_rpc;
use crate::bootstrap::parse_https_origin;
use bytes::Bytes;
use hyper::Method;
use model::{Error, Result};
use pool::CtrlConnectionPool;
use std::{sync::Arc, time::Duration};
use wire::{build_http_request, is_stale_connection_error, read_bounded_response};

/// Bounded HTTP/1.1 response from `:7443` `gamja-controller`.
pub(crate) struct HttpCtrlResponse {
    pub status: u16,
    pub leader_hint: Option<String>,
    pub body: Vec<u8>,
}

/// Thread-safe `:7443` HTTPS mTLS client backed by `hyper` 1.x + `tokio-rustls`.
#[derive(Clone)]
pub(crate) struct HttpCtrlClient {
    pool: CtrlConnectionPool,
}

impl HttpCtrlClient {
    pub(crate) fn new(tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            pool: CtrlConnectionPool::new(tls_config),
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
        let (mut sender, reused) = self.pool.checkout_or_connect(origin, &host, port).await?;

        let req = build_http_request(&method, path, &authority, body.clone())?;
        let resp = match sender.send_request(req).await {
            Ok(resp) => resp,
            Err(err) if reused && is_stale_connection_error(&err) => {
                drop(sender);
                sender = self.pool.connect_fresh(origin, &host, port).await?;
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

        let reply = read_bounded_response(resp, max_reply_bytes).await?;

        if sender.ready().await.is_ok() {
            self.pool.checkin(origin, sender);
        }

        Ok(reply)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, unix_now_secs};
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::SizeHint, header::CONTENT_LENGTH, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::MutexExt;
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use wire::bounded_reply_capacity;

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
            .worker_threads(crate::rpc::rpc_io_worker_threads())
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
                                captured.lock_or_recover().push(body_bytes.to_vec());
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
        let bodies = captured.lock_or_recover().clone();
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
