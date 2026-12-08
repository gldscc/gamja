#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use gamja_edge::build_proxy_server;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig, UpstreamTarget};
use gamja_edge::probes::{EdgeMetrics, start_probe_server};
use gamja_edge::router::{EdgeRole, RouterConfig};
use gamja_edge::tls::{UpstreamCertStore, install_rustls_ring_provider};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use pingora_core::server::{RunArgs, ShutdownSignal, ShutdownSignalWatch};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

struct NotifyShutdown(Arc<Notify>);

#[async_trait]
impl ShutdownSignalWatch for NotifyShutdown {
    async fn recv(&self) -> ShutdownSignal {
        self.0.notified().await;
        ShutdownSignal::FastShutdown
    }
}

fn free_loopback_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr")
}

async fn wait_for_tcp(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {addr} to accept connections");
}

fn issue_cert(
    ca: &CaAuthority,
    role: PeerRole,
    serial: u64,
    node_id: &str,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
) -> (String, String, [u8; 16]) {
    let now = model::time::now_secs();
    let kp = generate_keypair_and_pop(|_| b"edge-test-pop".to_vec()).expect("keypair");
    let leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names,
            ip_addrs,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .expect("sign leaf");
    (leaf.cert_pem, kp.key_pem.to_string(), leaf.fingerprint)
}

async fn send_h1_request(addr: SocketAddr, req: Request<Empty<Bytes>>) -> Response<Incoming> {
    let stream = TcpStream::connect(addr).await.expect("connect edge");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.expect("send request")
}

struct RunningEdge {
    addr: SocketAddr,
    shutdown: Arc<Notify>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningEdge {
    async fn start(
        cfg: EdgeConfig,
        cert_store: Option<Arc<UpstreamCertStore>>,
        metrics: Arc<EdgeMetrics>,
    ) -> Self {
        let addr = cfg.bind;
        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            let server = build_proxy_server(&cfg, cert_store, metrics).expect("build server");
            server.run(RunArgs {
                shutdown_signal: Box::new(NotifyShutdown(shutdown_clone)),
            });
        });
        wait_for_tcp(addr).await;
        Self {
            addr,
            shutdown,
            thread: Some(thread),
        }
    }

    fn stop(mut self) {
        self.shutdown.notify_one();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_h2_pooling_cert_rotation_host_preservation_and_xff_sanitization() {
    install_rustls_ring_provider();

    // 1. Issue cluster Root CA, gateway server cert, and two PeerRole::Edge client certs.
    let now = model::time::now_secs();
    let (_root_mat, ca) = CaAuthority::generate("edge-itest", now).expect("root ca");
    let (srv_cert, srv_key, _) = issue_cert(
        &ca,
        PeerRole::GatewayS3,
        10,
        "gw-s3-0",
        &["localhost".to_string()],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let (edge_cert_1, edge_key_1, edge_fp_1) =
        issue_cert(&ca, PeerRole::Edge, 100, "edge-0", &[], &[]);
    let (edge_cert_2, edge_key_2, edge_fp_2) =
        issue_cert(&ca, PeerRole::Edge, 101, "edge-0", &[], &[]);
    assert_ne!(edge_fp_1, edge_fp_2);

    // 2. Start an HTTP/2 + mTLS upstream server requiring valid cluster client certs.
    let acceptor = pki::tls::server_http_mtls(
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca.cert_pem().as_bytes(),
    )
    .expect("server_http_mtls");
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let conn_counter = Arc::new(AtomicU64::new(0));
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);
    let conn_counter_clone = Arc::clone(&conn_counter);

    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    let acceptor = acceptor.clone();
                    let conn_id = conn_counter_clone.fetch_add(1, Ordering::AcqRel) + 1;
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else { return; };
                        let client_fp = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|c| {
                                let p = pki::extract_peer_principal(c.as_ref()).expect("principal");
                                assert_eq!(p.role, PeerRole::Edge);
                                model::hex::encode(&p.fingerprint)
                            })
                            .unwrap_or_default();

                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let fp = client_fp.clone();
                            async move {
                                let ver = match req.version() {
                                    Version::HTTP_2 => "HTTP/2.0",
                                    Version::HTTP_11 => "HTTP/1.1",
                                    _ => "OTHER",
                                };
                                let host = req
                                    .headers()
                                    .get(header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
                                    .unwrap_or("")
                                    .to_string();
                                let xff = req
                                    .headers()
                                    .get("x-forwarded-for")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let xfp = req
                                    .headers()
                                    .get("x-forwarded-proto")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let xfh = req
                                    .headers()
                                    .get("x-forwarded-host")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let fwd = req.headers().get("forwarded").is_some();

                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-http-version", ver)
                                    .header("x-conn-id", conn_id.to_string())
                                    .header("x-client-fp", fp)
                                    .header("x-received-host", host)
                                    .header("x-received-xff", xff)
                                    .header("x-received-xfp", xfp)
                                    .header("x-received-xfh", xfh)
                                    .header("x-had-forwarded", fwd.to_string())
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .expect("build resp");
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let _ = AutoHttpBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    // 3. Start real Pingora gamja-edge (--role data, upstream_tls=true).
    let cert_store = Arc::new(
        UpstreamCertStore::from_pem_slices(
            edge_cert_1.as_bytes(),
            edge_key_1.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
        .expect("cert store"),
    );
    let edge_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.bind = edge_addr;
    cfg.metrics_bind = None;
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = true;
    cfg.router = RouterConfig {
        s3_host: Some("s3.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    cfg.upstreams.gw_s3 = UpstreamTarget::new(upstream_addr.to_string(), "localhost");
    let metrics = EdgeMetrics::new(true, cert_store.generation());
    let edge = RunningEdge::start(cfg, Some(Arc::clone(&cert_store)), Arc::clone(&metrics)).await;

    // 4. Request #1 with spoofed X-Forwarded-* headers and virtual-host S3 Host.
    let make_req = || {
        Request::builder()
            .method(Method::GET)
            .uri("/key.txt")
            .header(header::HOST, "my-bucket.s3.gamja.local:8443")
            .header("x-forwarded-for", "1.2.3.4, 5.6.7.8")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "evil.attacker.invalid")
            .header("forwarded", "for=1.2.3.4;proto=https")
            .body(Empty::<Bytes>::new())
            .expect("req")
    };

    let r1 = send_h1_request(edge.addr, make_req()).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get("x-http-version"),
        Some(&HeaderValue::from_static("HTTP/2.0"))
    );
    assert_eq!(
        r1.headers().get("x-received-host"),
        Some(&HeaderValue::from_static("my-bucket.s3.gamja.local:8443"))
    );
    // Untrusted peer (127.0.0.1 not in trusted_outer_cidrs): spoofed headers stripped/overwritten!
    assert_eq!(
        r1.headers().get("x-received-xff"),
        Some(&HeaderValue::from_static("127.0.0.1"))
    );
    assert_eq!(
        r1.headers().get("x-received-xfp"),
        Some(&HeaderValue::from_static("http"))
    );
    assert_eq!(
        r1.headers().get("x-received-xfh"),
        Some(&HeaderValue::from_static("my-bucket.s3.gamja.local:8443"))
    );
    assert_eq!(
        r1.headers().get("x-had-forwarded"),
        Some(&HeaderValue::from_static("false"))
    );
    let conn_1 = r1
        .headers()
        .get("x-conn-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let fp_1 = r1
        .headers()
        .get("x-client-fp")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(fp_1, model::hex::encode(&edge_fp_1));
    let _ = r1.into_body().collect().await;

    // 5. Request #2 reuses the pooled H2+mTLS connection.
    let r2 = send_h1_request(edge.addr, make_req()).await;
    assert_eq!(r2.status(), StatusCode::OK);
    let conn_2 = r2
        .headers()
        .get("x-conn-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let fp_2 = r2
        .headers()
        .get("x-client-fp")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        conn_1, conn_2,
        "H2+mTLS connection should be pooled and reused"
    );
    assert_eq!(fp_1, fp_2);
    let _ = r2.into_body().collect().await;

    // 6. Rotate upstream mTLS client cert -> generation increments -> peer.group_key isolates pool!
    let gen2 = cert_store
        .rotate_from_pem(edge_cert_2.as_bytes(), edge_key_2.as_bytes())
        .expect("rotate cert");
    assert_eq!(gen2, 2);

    let r3 = send_h1_request(edge.addr, make_req()).await;
    assert_eq!(r3.status(), StatusCode::OK);
    let conn_3 = r3
        .headers()
        .get("x-conn-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let fp_3 = r3
        .headers()
        .get("x-client-fp")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(
        conn_3, conn_1,
        "cert rotation group_key must immediately open a fresh H2+mTLS connection"
    );
    assert_eq!(fp_3, model::hex::encode(&edge_fp_2));
    assert_eq!(metrics.cert_generation.load(Ordering::Acquire), 2);
    let _ = r3.into_body().collect().await;

    edge.stop();
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_streams_chunks_immediately_and_control_security_enforced() {
    install_rustls_ring_provider();

    // Upstream SSE controller channels so test deterministically proves zero buffering.
    let release_event = Arc::new(Notify::new());
    let release_close = Arc::new(Notify::new());
    let release_event_srv = Arc::clone(&release_event);
    let release_close_srv = Arc::clone(&release_close);

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sse upstream");
    let upstream_addr = upstream_listener.local_addr().expect("sse addr");
    let upstream_shutdown = Arc::new(Notify::new());
    let upstream_shutdown_rx = Arc::clone(&upstream_shutdown);

    let upstream_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = upstream_shutdown_rx.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&upstream_listener) => {
                    let ev = Arc::clone(&release_event_srv);
                    let cl = Arc::clone(&release_close_srv);
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let ev = Arc::clone(&ev);
                            let cl = Arc::clone(&cl);
                            async move {
                                if req.uri().path() == "/console/api/events/stream" {
                                    let (tx, mut rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(4);
                                    tokio::spawn(async move {
                                        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b": keepalive\n\n")))).await;
                                        ev.notified().await;
                                        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: event-1\n\n")))).await;
                                        cl.notified().await;
                                    });
                                    let stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .body(StreamBody::new(stream).boxed())
                                        .expect("sse resp");
                                    Ok::<_, Infallible>(resp)
                                } else {
                                    let xff = req
                                        .headers()
                                        .get("x-forwarded-for")
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_string();
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("x-received-xff", xff)
                                        .body(Full::new(Bytes::from_static(b"admin-ok")).boxed())
                                        .expect("ok resp");
                                    Ok::<_, Infallible>(resp)
                                }
                            }
                        });
                        let _ = AutoHttpBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    // Start gamja-edge (--role control, trusted_outer_cidrs=127.0.0.0/8, burst=3).
    let edge_addr = free_loopback_addr();
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.bind = edge_addr;
    cfg.metrics_bind = None;
    cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    cfg.upstream_tls = false;
    cfg.control_allowed_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    cfg.trusted_outer_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    cfg.control_rate_limit_rps = 0.01;
    cfg.control_rate_limit_burst = 3.0;
    cfg.upstreams.admin_console = UpstreamTarget::new(upstream_addr.to_string(), "localhost");
    let metrics = EdgeMetrics::new(true, 0);
    let edge = RunningEdge::start(cfg, None, Arc::clone(&metrics)).await;

    // 1. SSE request: verify `: keepalive\n\n` arrives BEFORE upstream sends `event-1`.
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri("/console/api/events/stream")
        .header(header::HOST, "admin.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("sse req");
    let mut sse_resp = send_h1_request(edge.addr, sse_req).await;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp.headers().get("x-accel-buffering"),
        Some(&HeaderValue::from_static("no"))
    );

    let first_frame = tokio::time::timeout(Duration::from_secs(3), sse_resp.body_mut().frame())
        .await
        .expect("keepalive chunk must flush immediately without waiting for stream close")
        .expect("frame")
        .expect("ok frame")
        .into_data()
        .expect("data frame");
    assert_eq!(first_frame.as_ref(), b": keepalive\n\n");

    // Release event-1 and assert immediate delivery BEFORE close.
    release_event.notify_one();
    let second_frame = tokio::time::timeout(Duration::from_secs(3), sse_resp.body_mut().frame())
        .await
        .expect("event-1 chunk must flush immediately")
        .expect("frame")
        .expect("ok frame")
        .into_data()
        .expect("data frame");
    assert_eq!(second_frame.as_ref(), b"data: event-1\n\n");

    release_close.notify_one();
    assert!(sse_resp.body_mut().frame().await.is_none());

    // 2. Trusted outer CIDR preserves X-Forwarded-For chain + appends peer IP.
    let trusted_req = Request::builder()
        .method(Method::GET)
        .uri("/console/api/snapshot")
        .header(header::HOST, "admin.gamja.local")
        .header("x-forwarded-for", "203.0.113.42")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let r_trusted = send_h1_request(edge.addr, trusted_req).await;
    assert_eq!(r_trusted.status(), StatusCode::OK);
    assert_eq!(
        r_trusted.headers().get("x-received-xff"),
        Some(&HeaderValue::from_static("203.0.113.42, 127.0.0.1"))
    );

    // 3. Data-plane path denied fail-closed 404 on --role control.
    let data_req = Request::builder()
        .method(Method::GET)
        .uri("/v2/repo/manifests/latest")
        .header(header::HOST, "admin.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let r_denied = send_h1_request(edge.addr, data_req).await;
    assert_eq!(r_denied.status(), StatusCode::NOT_FOUND);

    // 4. 4th request exceeds burst=3 -> 429 Too Many Requests.
    let rl_req = Request::builder()
        .method(Method::GET)
        .uri("/console/api/snapshot")
        .header(header::HOST, "admin.gamja.local")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let r_rl = send_h1_request(edge.addr, rl_req).await;
    assert_eq!(r_rl.status(), StatusCode::TOO_MANY_REQUESTS);

    edge.stop();
    upstream_shutdown.notify_one();
    let _ = upstream_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_server_livez_readyz_and_metrics() {
    let metrics = EdgeMetrics::new(true, 3);
    metrics.inc_requests();
    metrics.inc_denied();

    let handle = start_probe_server("127.0.0.1:0".parse().expect("addr"), Arc::clone(&metrics))
        .await
        .expect("start probes");
    let addr = handle.addr();

    let livez = send_h1_request(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/livez")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(livez.status(), StatusCode::OK);

    let readyz = send_h1_request(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/readyz")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(readyz.status(), StatusCode::OK);

    let metrics_resp = send_h1_request(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let body = metrics_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("gamja_edge_ready 1"));
    assert!(text.contains("gamja_edge_requests_total 1"));
    assert!(text.contains("gamja_edge_denied_total 1"));
    assert!(text.contains("gamja_edge_upstream_cert_generation 3"));

    // Flip readiness to draining -> /readyz returns 503.
    metrics.set_ready(false);
    let draining = send_h1_request(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/readyz")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .expect("req"),
    )
    .await;
    assert_eq!(draining.status(), StatusCode::SERVICE_UNAVAILABLE);

    handle.shutdown().await;
}
