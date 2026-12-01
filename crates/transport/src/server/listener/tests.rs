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
