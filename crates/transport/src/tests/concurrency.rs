use super::*;
use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, opcode};
use model::{
    ChunkId, CommittedObject, Error, ObjectInfo, ObjectPage, OperationId, PreparedReceipt,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};

struct Watching {
    started: mpsc::Sender<()>,
    calls: AtomicUsize,
}

impl ObjectService for Watching {
    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn put_object(
        &self,
        dataset_id: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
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
        let digest = ChunkId(*hash.finalize().as_bytes());
        ObjectInfo::from_blob(
            CommittedObject {
                dataset_id,
                key: key.to_owned(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id,
                    operation_id: OperationId(1),
                    content_hash: digest,
                    logical_bytes: len,
                },
            },
            metadata.to_vec(),
        )
        .map(|info| model::PutOutcome::Committed {
            stored_bytes: info.size,
            info,
        })
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Err(Error::NotFound)
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Ok(ObjectPage {
            objects: vec![],
            next_cursor: None,
        })
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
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
    let srv = start_objects(cfg, backend.clone(), 1)?;
    let mut e = Encoder::request(wire::WRITE_OBJECT);
    e.dataset(DatasetId(7));
    e.string("held")?;
    e.condition(ObjectCondition::Any);
    e.metadata(&[])?;
    let header = e.finish()?;
    let mut prefix = Vec::with_capacity(4 + header.len());
    prefix.extend_from_slice(&(header.len() as u32).to_le_bytes());
    prefix.extend_from_slice(&header);
    let mut held = send_frame(
        srv.address(),
        "/v1/objects/write",
        &prefix,
        Some(TOKEN),
        &[(contracts::headers::OWNER_EPOCH, "1")],
        Some(prefix.len() as u64 + 1),
        false,
    )?;
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let cli = ObjectClient::with_config(ClientConfig::new(srv.address(), TOKEN), 1)?;
    assert!(matches!(
        cli.put_object(
            DatasetId(7),
            "second",
            &mut std::io::empty(),
            ObjectCondition::Any,
            &[]
        ),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    let fin = FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::OBJECTS_WRITE, 1, 1, 1024)?;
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
    let objects = pool.offline_user_objects();
    let (ds, key) = (DatasetId(7), "persistent");
    objects.put_object_bytes(ds, key, b"content", ObjectCondition::Any, &[])?;

    let mut cfg = config();
    cfg.request_timeout = Duration::from_millis(300);
    let srv = start_objects(cfg, objects, 1)?;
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
