use super::*;
use model::Error;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
struct Watching {
    started: mpsc::Sender<()>,
    calls: AtomicUsize,
}
impl BlobPort for Watching {
    fn prepare(
        &self,
        dataset_id: DatasetId,
        operation_id: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.started.send(());
        let mut buffer = [0u8; 1024];
        let mut hash = blake3::Hasher::new();
        let mut length = 0;
        loop {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
            length += count as u64;
        }
        Ok(PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash: ChunkId(*hash.finalize().as_bytes()),
            logical_bytes: length,
        })
    }
    fn read_range(&self, _: &PreparedReceipt, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
        Ok(())
    }
}
fn admission(workers: usize, connections: usize) -> Result<()> {
    let (started, receiver) = mpsc::channel();
    let backend = Arc::new(Watching {
        started,
        calls: AtomicUsize::new(0),
    });
    let mut config = config();
    config.max_workers = workers;
    config.max_connections = connections;
    let server = start_blob(config, backend.clone())?;
    let mut held = TcpStream::connect(server.address())?;
    held.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(1));
    let prefix = e.finish()?;
    write!(
        held,
        "POST /v1/blob/prepare HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        prefix.len() + 1
    )?;
    held.write_all(&prefix)?;
    receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    let client = BlobClient::new(server.address(), TOKEN)?;
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(2), &mut std::io::empty()),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    held.write_all(b"x")?;
    let mut response = Vec::new();
    held.read_to_end(&mut response)?;
    assert!(response.starts_with(b"HTTP/1.1 200"));
    server.shutdown()?;
    Ok(())
}
#[test]
fn active_backend_workers_are_bounded_and_excess_requests_do_not_enter_backend() -> Result<()> {
    admission(1, 4)
}
#[test]
fn active_connections_are_bounded_even_when_more_backend_workers_are_available() -> Result<()> {
    admission(2, 1)
}
