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

struct ConcurrentBlobPort {
    target_parallel: usize,
    active: AtomicUsize,
    peak: AtomicUsize,
    arrived: Mutex<usize>,
    cv: Condvar,
}

impl ConcurrentBlobPort {
    fn new(target_parallel: usize) -> Self {
        Self {
            target_parallel,
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            arrived: Mutex::new(0),
            cv: Condvar::new(),
        }
    }
}

impl BlobPort for ConcurrentBlobPort {
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(current, Ordering::SeqCst);

        let mut guard = self
            .arrived
            .lock()
            .map_err(|_| Error::ResourceExhausted("test lock poisoned".into()))?;
        *guard += 1;
        if *guard >= self.target_parallel {
            self.cv.notify_all();
        } else {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while *guard < self.target_parallel {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = self
                    .cv
                    .wait_timeout(guard, remaining)
                    .map_err(|_| Error::ResourceExhausted("test condvar poisoned".into()))?;
                guard = next;
            }
        }
        drop(guard);

        let mut hash = blake3::Hasher::new();
        let mut buf = [0u8; 1024];
        let mut len = 0u64;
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
            dataset_id: dataset,
            operation_id: operation,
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
fn resolve_server_io_workers_uses_default_or_override() {
    let mut cfg = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 7000)));
    assert_eq!(
        resolve_server_io_workers(&cfg),
        crate::gateway::default_io_worker_threads().min(16)
    );
    cfg.io_worker_threads = Some(5);
    assert_eq!(resolve_server_io_workers(&cfg), 5);
}

#[test]
fn multithread_server_serves_concurrent_connections_simultaneously() -> Result<()> {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const CONNS: usize = 4;

    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.max_connections = 16;
    cfg.max_workers = 8;
    cfg.request_timeout = Duration::from_secs(5);
    assert!(cfg.io_worker_threads.is_none());

    let backend = Arc::new(ConcurrentBlobPort::new(CONNS));
    let server = start_blob(cfg, backend.clone())?;
    let addr = server.address();

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(CONNS);
        for idx in 0..CONNS {
            handles.push(scope.spawn(move || -> Result<()> {
                let client = BlobClient::new(addr, TOKEN)?;
                let payload = format!("concurrent-blob-{idx}");
                let receipt = client.prepare(
                    DatasetId(7),
                    OperationId((idx + 1) as u128),
                    &mut payload.as_bytes(),
                )?;
                assert_eq!(receipt.logical_bytes, payload.len() as u64);
                assert_eq!(
                    receipt.content_hash,
                    ChunkId(*blake3::hash(payload.as_bytes()).as_bytes())
                );
                Ok(())
            }));
        }
        for handle in handles {
            handle.join().expect("client thread panicked")?;
        }
        Ok::<(), Error>(())
    })?;

    assert_eq!(backend.peak.load(Ordering::SeqCst), CONNS);
    server.shutdown()?;
    Ok(())
}
