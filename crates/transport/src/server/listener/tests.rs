use super::*;
use crate::BlobClient;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, OperationDecision, OperationId, PreparedReceipt};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

struct ConcurrentBlob {
    target: usize,
    active: AtomicUsize,
    peak: AtomicUsize,
    arrived: Mutex<usize>,
    cv: Condvar,
}
impl BlobPort for ConcurrentBlob {
    fn prepare(
        &self,
        ds: DatasetId,
        op: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(cur, Ordering::SeqCst);
        let mut g = self.arrived.lock().unwrap();
        *g += 1;
        if *g >= self.target {
            self.cv.notify_all();
        } else {
            let dl = std::time::Instant::now() + Duration::from_secs(5);
            while *g < self.target {
                let rem = dl.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                g = self.cv.wait_timeout(g, rem).unwrap().0;
            }
        }
        drop(g);
        let (mut hash, mut buf, mut len) = (blake3::Hasher::new(), [0u8; 1024], 0u64);
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            len += n as u64;
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(PreparedReceipt {
            dataset_id: ds,
            operation_id: op,
            content_hash: ChunkId(*hash.finalize().as_bytes()),
            logical_bytes: len,
        })
    }
    fn read_range(&self, _: &PreparedReceipt, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
        Ok(())
    }
}

#[test]
fn multithread_server_io_workers_and_concurrent_connections() -> Result<()> {
    let mut cfg = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 7000)));
    assert_eq!(
        resolve_server_io_workers(&cfg),
        crate::gateway::default_io_worker_threads().min(16)
    );
    cfg.io_worker_threads = Some(5);
    assert_eq!(resolve_server_io_workers(&cfg), 5);

    const TOK: &str = "0123456789abcdef0123456789abcdef";
    let mut cfg = ServerConfig::loopback(0, TOK);
    (cfg.max_connections, cfg.max_workers, cfg.request_timeout) = (16, 8, Duration::from_secs(5));
    let be = Arc::new(ConcurrentBlob {
        target: 4,
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        arrived: Mutex::new(0),
        cv: Condvar::new(),
    });
    let srv = start_blob(cfg, be.clone())?;
    let addr = srv.address();
    thread::scope(|s| -> Result<()> {
        let hs: Vec<_> = (0..4)
            .map(|i| {
                s.spawn(move || -> Result<()> {
                    let p = format!("concurrent-blob-{i}");
                    let r = BlobClient::new(addr, TOK)?.prepare(
                        DatasetId(7),
                        OperationId((i + 1) as u128),
                        &mut p.as_bytes(),
                    )?;
                    assert_eq!(
                        (r.logical_bytes, r.content_hash),
                        (
                            p.len() as u64,
                            ChunkId(*blake3::hash(p.as_bytes()).as_bytes())
                        )
                    );
                    Ok(())
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap()?;
        }
        Ok(())
    })?;
    assert_eq!(be.peak.load(Ordering::SeqCst), 4);
    srv.shutdown()
}

#[test]
fn controller_mtls_http1_drains_inflight_request_and_closes_idle_keepalive() -> Result<()> {
    use crate::{
        ControllerHandler, ControllerHttpResponse, PeerRole, rpc::http_ctrl::HttpCtrlClient,
    };

    let p = crate::tests::mtls_pair("http1-drain-ca", PeerRole::Controller, PeerRole::Controller)?;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let release = Arc::new(Notify::new());
    let release_c = release.clone();

    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let entered_tx = entered_tx.clone();
        let release = release_c.clone();
        Box::pin(async move {
            if req.path == "/v1/ctrl/slow" {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                release.notified().await;
            }
            ControllerHttpResponse::json(200, br#"{"drained":true}"#.to_vec())
        })
    });

    let mut cfg = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    cfg.request_timeout = Duration::from_secs(5);
    let srv = start_controller_tls(
        cfg,
        MultiplexServices::default().with_controller_api(handler),
        &p.srv_cert,
        &p.srv_key,
        &p.ca_pem,
    )?;
    let origin = format!("https://127.0.0.1:{}", srv.address().port());
    let cli_tls = crate::tls::client(&p.ca_pem, &p.cli_cert, &p.cli_key)?;
    let cli = HttpCtrlClient::new(cli_tls.http_config);

    // Warm up a keep-alive connection first, then launch an in-flight request that blocks on `release`.
    let warmup = cli.post_json(
        &origin,
        "/v1/ctrl/ping",
        b"{}".to_vec(),
        4096,
        Duration::from_secs(5),
    )?;
    assert_eq!(warmup.status, 200);

    let cli_bg = cli.clone();
    let origin_bg = origin.clone();
    let inflight = thread::spawn(move || {
        cli_bg.post_json(
            &origin_bg,
            "/v1/ctrl/slow",
            b"{}".to_vec(),
            4096,
            Duration::from_secs(5),
        )
    });

    // Wait until the handler is actively executing the in-flight request.
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("handler did not start in-flight request");

    // Initiate graceful server shutdown while the request is still in-flight.
    let shutdown_handle = thread::spawn(move || srv.shutdown());
    // Release the handler so the in-flight response can flush and drain cleanly.
    release.notify_one();

    let reply = inflight.join().unwrap()?;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, br#"{"drained":true}"#);
    shutdown_handle.join().unwrap()?;
    Ok(())
}
