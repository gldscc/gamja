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

    #[cfg(test)]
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
mod tests {
    use super::*;
    use crate::PeerRole;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::SizeHint, header::CONTENT_LENGTH, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::MutexExt;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use wire::bounded_reply_capacity;

    fn test_mtls() -> Result<(tokio_rustls::TlsAcceptor, Arc<rustls::ClientConfig>)> {
        let p =
            crate::tests::mtls_pair("http-ctrl-test", PeerRole::Controller, PeerRole::Controller)?;
        let acc = crate::tls::server_with_client_auth(&p.srv_cert, &p.srv_key, &p.ca_pem, true)?;
        let cli = crate::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
        Ok((acc, cli.http_config))
    }

    fn spawn_tls_http<F, Fut>(
        rt: &tokio::runtime::Runtime,
        acc: tokio_rustls::TlsAcceptor,
        on_conn: F,
    ) -> (u16, Arc<AtomicUsize>)
    where
        F: Fn(usize, tokio_rustls::server::TlsStream<tokio::net::TcpStream>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let accepts = Arc::new(AtomicUsize::new(0));
        let (ac, cb) = (accepts.clone(), Arc::new(on_conn));
        let port = rt.block_on(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (s, _) = streaming::net::accept_resilient(&l).await;
                    let cid = ac.fetch_add(1, Ordering::SeqCst) + 1;
                    let (a, c) = (acc.clone(), cb.clone());
                    tokio::spawn(async move {
                        if let Ok(tls) = a.accept(s).await {
                            c(cid, tls).await;
                        }
                    });
                }
            });
            port
        });
        (port, accepts)
    }

    async fn read_head<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> std::io::Result<()> {
        let (mut buf, mut ch) = (Vec::new(), [0u8; 256]);
        loop {
            let n = r.read(&mut ch).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            buf.extend_from_slice(&ch[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
        }
    }

    #[test]
    fn keep_alive_retry_fresh_abort_truncated_stream_and_reply_bounds() -> Result<()> {
        for (cl, sh, max, exp) in [
            (Some(1024), SizeHint::new(), 4096, 1024),
            (Some(100_000), SizeHint::new(), 4096, 4096),
            (None, SizeHint::new(), 4096, 0),
            (None, SizeHint::with_exact(512), 256, 256),
        ] {
            assert_eq!(bounded_reply_capacity(cl, &sh, max), exp);
        }

        let (acc, cli_tls) = test_mtls()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let cli = HttpCtrlClient::new(cli_tls);
        let t = Duration::from_secs(5);

        // 1. Stale keep-alive retries once on fresh connection.
        let cap = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let cap_c = cap.clone();
        let (p1, ac1) = spawn_tls_http(&rt, acc.clone(), move |cid, tls| {
            let cap = cap_c.clone();
            async move {
                let n = Arc::new(AtomicUsize::new(0));
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (cap, idx) = (cap.clone(), n.fetch_add(1, Ordering::SeqCst) + 1);
                    async move {
                        if cid == 1 && idx == 2 {
                            return Err(std::io::Error::other("stale"));
                        }
                        let b = req
                            .into_body()
                            .collect()
                            .await
                            .map_err(std::io::Error::other)?
                            .to_bytes();
                        cap.lock_or_recover().push(b.to_vec());
                        let r = Bytes::from_static(if cid == 1 { b"pong" } else { b"pong-fresh" });
                        Response::builder()
                            .status(200)
                            .header(CONTENT_LENGTH, r.len().to_string())
                            .body(Full::new(r))
                            .map_err(std::io::Error::other)
                    }
                });
                let _ = crate::http_server::hardened_http1_builder()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            }
        });
        let o1 = format!("https://127.0.0.1:{p1}");
        assert_eq!(
            cli.post_json(&o1, "/v1/ctrl/ping", b"req-1".to_vec(), 4096, t)?
                .body,
            b"pong"
        );
        assert_eq!(
            cli.post_json(&o1, "/v1/ctrl/ping", b"req-2".to_vec(), 4096, t)?
                .body,
            b"pong-fresh"
        );
        assert_eq!(ac1.load(Ordering::SeqCst), 2);
        assert_eq!(
            *cap.lock_or_recover(),
            vec![b"req-1".to_vec(), b"req-2".to_vec()]
        );

        // 2. Fresh connection failure is not retried.
        let (p2, ac2) = spawn_tls_http(&rt, acc.clone(), |_, tls| async move {
            let svc = service_fn(|_| async {
                Err::<Response<Full<Bytes>>, _>(std::io::Error::other("abort"))
            });
            let _ = crate::http_server::hardened_http1_builder()
                .keep_alive(true)
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
        assert!(matches!(
            cli.post_json(
                &format!("https://127.0.0.1:{p2}"),
                "/v1/ctrl/ping",
                b"x".to_vec(),
                4096,
                t
            ),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(ac2.load(Ordering::SeqCst), 1);

        // 3. Truncated streaming response after headers is not retried.
        let (p3, ac3) = spawn_tls_http(&rt, acc.clone(), |_, mut tls| async move {
            if read_head(&mut tls).await.is_err()
                || tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .is_err()
                || tls.flush().await.is_err()
            {
                return;
            }
            if read_head(&mut tls).await.is_err() {
                return;
            }
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npartial")
                .await;
            let _ = (tls.flush().await, tls.shutdown().await);
        });
        let o3 = format!("https://127.0.0.1:{p3}");
        assert_eq!(cli.get(&o3, "/v1/ctrl/ping", 4096, t)?.body, b"ok");
        assert!(matches!(
            cli.get(&o3, "/v1/ctrl/ping", 4096, t),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(ac3.load(Ordering::SeqCst), 1);

        // 4. Async localhost DNS & max_reply_bytes bound.
        let (p4, _) = spawn_tls_http(&rt, acc, |_, tls| async move {
            let svc = service_fn(|_| async {
                Response::builder()
                    .status(200)
                    .header(CONTENT_LENGTH, "1024")
                    .body(Full::new(Bytes::from(vec![b'x'; 1024])))
                    .map_err(std::io::Error::other)
            });
            let _ = crate::http_server::hardened_http1_builder()
                .keep_alive(true)
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
        let o4 = format!("https://localhost:{p4}");
        assert_eq!(cli.get(&o4, "/v1/ctrl/snapshot", 4096, t)?.body.len(), 1024);
        assert!(matches!(
            cli.get(&o4, "/v1/ctrl/snapshot", 512, t),
            Err(Error::Corruption(_))
        ));
        // 5. Invoking HttpCtrlClient from MultiThread and CurrentThread Tokio runtimes does not stall or panic.
        let cli_mt = cli.clone();
        let o4_mt = o4.clone();
        rt.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..4 {
                let (c, o) = (cli_mt.clone(), o4_mt.clone());
                set.spawn(async move { c.get(&o, "/v1/ctrl/snapshot", 4096, t) });
            }
            while let Some(res) = set.join_next().await {
                assert_eq!(res.unwrap().unwrap().body.len(), 1024);
            }
        });
        let rt_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(
            rt_ct
                .block_on(async { cli.get(&o4, "/v1/ctrl/snapshot", 4096, t) })?
                .body
                .len(),
            1024
        );
        Ok(())
    }
}
