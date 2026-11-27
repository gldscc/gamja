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
fn read_gjrpc_status(stream: &mut TcpStream) -> Result<u16> {
    use crate::rpc::frame::{FrameHeader, HEADER_BYTES, ResponseHead};
    loop {
        let mut raw_hdr = [0u8; HEADER_BYTES];
        stream.read_exact(&mut raw_hdr)?;
        let hdr = FrameHeader::decode(&raw_hdr)?;
        let mut payload = vec![0u8; hdr.payload_len as usize];
        if !payload.is_empty() {
            stream.read_exact(&mut payload)?;
        }
        if hdr.is_credit() {
            continue;
        }
        let (resp_head, _) = ResponseHead::decode(&payload)?;
        return Ok(resp_head.status);
    }
}

fn admission(workers: usize, connections: usize) -> Result<()> {
    use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, RequestHead, opcode};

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
    let head = RequestHead {
        path: "/v1/blob/prepare".to_owned(),
        declared_len: Some((prefix.len() + 1) as u64),
        headers: vec![
            (
                "content-type".to_owned(),
                b"application/x-gamja-rpc".to_vec(),
            ),
            (
                "authorization".to_owned(),
                format!("Bearer {TOKEN}").into_bytes(),
            ),
        ],
    }
    .encode()?;
    let mut payload = head;
    payload.extend_from_slice(&prefix);
    let hdr = FrameHeader::new(
        QosTier::P1,
        0,
        opcode::BLOB_PREPARE,
        1,
        payload.len() as u32,
        1024,
    )?;
    held.write_all(&hdr.encode())?;
    held.write_all(&payload)?;
    receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    let client = BlobClient::new(server.address(), TOKEN)?;
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(2), &mut std::io::empty()),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    let fin = FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::BLOB_PREPARE, 1, 1, 1024)?;
    held.write_all(&fin.encode())?;
    held.write_all(b"x")?;
    assert_eq!(read_gjrpc_status(&mut held)?, 200);
    server.shutdown()?;
    Ok(())
}
#[test]
fn admission_bounds_workers_connections_and_keepalive_request_deadlines() -> Result<()> {
    use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, RequestHead, opcode};
    use model::ObjectCondition;

    admission(1, 4)?;
    admission(2, 1)?;

    let parent = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        parent.path().join("pool"),
        64 << 20,
        volume::Limits::default(),
    )?;
    let objects = pool.user_objects();
    let dataset = DatasetId(7);
    let key = "persistent";
    objects.put_object_bytes(dataset, key, b"content", ObjectCondition::Any, &[])?;

    let mut config = config();
    config.request_timeout = Duration::from_millis(300);
    let server = crate::start_objects(config, objects, 1)?;
    let address = server.address();
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = Encoder::request(wire::HEAD);
    request.dataset(dataset);
    request.string(key)?;
    let request = request.finish()?;
    let head = RequestHead {
        path: "/v1/objects".to_owned(),
        declared_len: Some(request.len() as u64),
        headers: vec![
            (
                "content-type".to_owned(),
                b"application/x-gamja-rpc".to_vec(),
            ),
            (
                "authorization".to_owned(),
                format!("Bearer {TOKEN}").into_bytes(),
            ),
            ("x-gamja-owner-epoch".to_owned(), b"1".to_vec()),
        ],
    }
    .encode()?;
    let mut payload = head.clone();
    payload.extend_from_slice(&request);

    let hdr1 = FrameHeader::new(
        QosTier::P1,
        FLAG_FIN,
        opcode::OBJECTS,
        1,
        payload.len() as u32,
        1024,
    )?;
    stream.write_all(&hdr1.encode())?;
    stream.write_all(&payload)?;
    assert_eq!(read_gjrpc_status(&mut stream)?, 200);

    std::thread::sleep(Duration::from_millis(180));
    let mut payload2 = head;
    payload2.extend_from_slice(&request);
    let hdr2 = FrameHeader::new(
        QosTier::P1,
        FLAG_FIN,
        opcode::OBJECTS,
        2,
        payload2.len() as u32,
        1024,
    )?;
    stream.write_all(&hdr2.encode())?;
    stream.write_all(&payload2[..1])?;
    std::thread::sleep(Duration::from_millis(180));
    stream.write_all(&payload2[1..])?;
    assert_eq!(read_gjrpc_status(&mut stream)?, 200);

    // An idle peer still cannot keep its slot after the latest deadline.
    let mut tail = [0; 1];
    assert_eq!(stream.read(&mut tail)?, 0);
    server.shutdown()?;
    Ok(())
}
