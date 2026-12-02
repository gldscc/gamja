use super::*;
use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, opcode};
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
        let (mut buf, mut hash, mut len) = ([0u8; 1024], blake3::Hasher::new(), 0);
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            len += n as u64;
        }
        Ok(PreparedReceipt {
            dataset_id,
            operation_id,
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

fn admission(workers: usize, connections: usize) -> Result<()> {
    let (started, rx) = mpsc::channel();
    let backend = Arc::new(Watching {
        started,
        calls: AtomicUsize::new(0),
    });
    let mut cfg = config();
    (cfg.max_workers, cfg.max_connections) = (workers, connections);
    let srv = start_blob(cfg, backend.clone())?;
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(1));
    let prefix = e.finish()?;
    let mut held = send_frame(
        srv.address(),
        "/v1/blob/prepare",
        &prefix,
        Some(TOKEN),
        &[],
        Some(prefix.len() as u64 + 1),
        false,
    )?;
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let cli = BlobClient::new(srv.address(), TOKEN)?;
    assert!(matches!(
        cli.prepare(DatasetId(7), OperationId(2), &mut std::io::empty()),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    let fin = FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::BLOB_PREPARE, 1, 1, 1024)?;
    held.write_all(&fin.encode())?;
    held.write_all(b"x")?;
    assert_eq!(read_gjrpc_resp(&mut held)?.0, 200);
    srv.shutdown()
}

#[test]
fn admission_bounds_workers_connections_and_keepalive_request_deadlines() -> Result<()> {
    admission(1, 4)?;
    admission(2, 1)?;

    let (_dir, pool) = mk_pool();
    let objects = pool.user_objects();
    let (ds, key) = (DatasetId(7), "persistent");
    objects.put_object_bytes(ds, key, b"content", model::ObjectCondition::Any, &[])?;

    let mut cfg = config();
    cfg.request_timeout = Duration::from_millis(300);
    let srv = crate::start_objects(cfg, objects, 1)?;
    let mut e = Encoder::request(wire::HEAD);
    e.dataset(ds);
    e.string(key)?;
    let req = e.finish()?;
    let mut stream = send_frame(
        srv.address(),
        "/v1/objects",
        &req,
        Some(TOKEN),
        &[(contracts::headers::OWNER_EPOCH, "1")],
        None,
        true,
    )?;
    assert_eq!(read_gjrpc_resp(&mut stream)?.0, 200);

    std::thread::sleep(Duration::from_millis(180));
    let mut p2 = encode_req_head(
        "/v1/objects",
        Some(TOKEN),
        &[(contracts::headers::OWNER_EPOCH, "1")],
        Some(req.len() as u64),
    )?;
    p2.extend_from_slice(&req);
    let h2 = FrameHeader::new(
        QosTier::P1,
        FLAG_FIN,
        opcode::OBJECTS,
        2,
        p2.len() as u32,
        1024,
    )?;
    stream.write_all(&h2.encode())?;
    stream.write_all(&p2[..1])?;
    std::thread::sleep(Duration::from_millis(180));
    stream.write_all(&p2[1..])?;
    assert_eq!(read_gjrpc_resp(&mut stream)?.0, 200);

    assert_eq!(stream.read(&mut [0; 1])?, 0);
    srv.shutdown()
}
