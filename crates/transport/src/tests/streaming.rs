use super::*;
use model::Error;

#[test]
fn streaming_and_buffered_uploads_enforce_wire_frames_and_stream_limits() -> Result<()> {
    use crate::rpc::frame::{
        FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, RequestHead, ResponseHead,
        opcode,
    };
    use contracts::ObjectService;
    use model::{ObjectCondition, ObjectInfo};
    use std::net::TcpListener;

    // Wire empty-success prefix, stream terminal/frame bounds, and filled-frame propagation.
    assert_eq!(&Encoder::EMPTY_SUCCESS, b"GAMJAS01\x01\x00\x00");
    wire::Decoder::response(&Encoder::EMPTY_SUCCESS)?.finish()?;
    let mut b = wire::stream::prefix().to_vec();
    b.extend_from_slice(&wire::stream::data(b"data"));
    assert!(matches!(
        wire::stream::decode(&mut &b[..], 4, &mut Vec::new()),
        Err(Error::OutcomeUnknown(_))
    ));
    let mut b = wire::stream::prefix().to_vec();
    b.push(1);
    b.extend_from_slice(&((wire::FRAME_BYTES + 1) as u32).to_le_bytes());
    assert!(matches!(
        wire::stream::decode(&mut &b[..], 4, &mut Vec::new()),
        Err(Error::Corruption(_))
    ));
    let mut b = wire::stream::prefix().to_vec();
    b.extend_from_slice(&wire::stream::data(b"data"));
    b.extend_from_slice(&wire::stream::terminal(Err(Error::Corruption(
        "late failure".into(),
    ))));
    assert!(matches!(
        wire::stream::decode(&mut &b[..], 4, &mut Vec::new()),
        Err(Error::Corruption(_))
    ));
    let frame = wire::stream::fill_frame(4096, |output| {
        output.fill(0xc2);
        Ok(())
    })?;
    assert_eq!(frame.as_slice(), wire::stream::data(&[0xc2; 4096]).as_ref());
    assert!(matches!(
        wire::stream::fill_frame(4096, |output| {
            output[0] = 0xc2;
            Err(Error::Unauthorized)
        }),
        Err(Error::Unauthorized)
    ));

    // Multi-MiB upload and range read stream in bounded chunks without whole-object codec buffers.
    let (_parent, backend, server, client) = blob_server();
    let length = 3 * 1024 * 1024 + 17;
    struct Generated {
        remaining: usize,
    }
    impl Read for Generated {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            assert!(b.len() <= wire::MAX_MESSAGE);
            let n = b.len().min(self.remaining);
            b[..n].fill(7);
            self.remaining -= n;
            Ok(n)
        }
    }
    let receipt = client.prepare(
        DatasetId(7),
        OperationId(1),
        &mut Generated { remaining: length },
    )?;
    assert_eq!(receipt.logical_bytes, length as u64);
    let mut count = 0u64;
    struct Sink<'a>(&'a mut u64);
    impl Write for Sink<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            assert!(b.len() <= wire::FRAME_BYTES);
            assert!(b.iter().all(|b| *b == 7));
            *self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    client.read_range(&receipt, 0, receipt.logical_bytes, &mut Sink(&mut count))?;
    assert_eq!(count, length as u64);
    client.apply_decision(&committed(&receipt))?;
    assert_eq!(backend.stats()?.committed_operations, 1);

    // Client and server stream limits are enforced.
    let mut small_client_cfg = ClientConfig::new(server.address(), TOKEN);
    small_client_cfg.max_stream_bytes = 3;
    let small_client = BlobClient::with_config(small_client_cfg)?;
    assert!(matches!(
        small_client.prepare(DatasetId(7), OperationId(2), &mut &b"too long"[..]),
        Err(Error::ResourceExhausted(_))
    ));
    server.shutdown()?;
    let mut small_srv_cfg = super::config();
    small_srv_cfg.max_stream_bytes = 3;
    let small_server = start_blob(small_srv_cfg, backend)?;
    let client = BlobClient::new(small_server.address(), TOKEN)?;
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(3), &mut &b"too long"[..]),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    small_server.shutdown()?;

    // Buffered object upload checks max_stream_bytes before connecting and sends fixed-length body.
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let bytes = vec![0x63; contracts::MAX_BUFFERED_PUT_BYTES];
    let dataset = DatasetId(7);
    let key = "buffered";
    let epoch = 3;
    let mut config = ClientConfig::new(listener.local_addr()?, TOKEN);
    config.timeout = Duration::from_secs(3);
    config.max_stream_bytes = bytes.len() as u64 - 1;
    let too_small = crate::ObjectClient::with_config(config.clone(), epoch)?;
    assert!(matches!(
        too_small.put_object_bytes(dataset, key, &bytes, ObjectCondition::Missing, b"meta"),
        Err(Error::ResourceExhausted(_))
    ));
    listener.set_nonblocking(true)?;
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    listener.set_nonblocking(false)?;

    config.max_stream_bytes += 1;
    let client = crate::ObjectClient::with_config(config, epoch)?;
    let captured = bytes.clone();
    let mock = std::thread::spawn(move || -> Result<ObjectInfo> {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut req_payload = Vec::new();
        let mut head: Option<RequestHead> = None;
        let stream_id;
        loop {
            let mut raw_hdr = [0u8; HEADER_BYTES];
            socket.read_exact(&mut raw_hdr)?;
            let hdr = FrameHeader::decode(&raw_hdr)?;
            let mut buf = vec![0u8; hdr.payload_len as usize];
            if !buf.is_empty() {
                socket.read_exact(&mut buf)?;
            }
            if hdr.is_credit() {
                continue;
            }
            assert_eq!(hdr.opcode, opcode::OBJECTS_WRITE);
            assert_eq!(hdr.qos, QosTier::P1);
            if head.is_none() {
                let (decoded_head, consumed) = RequestHead::decode(&buf)?;
                assert_eq!(decoded_head.path, "/v1/objects/write");
                head = Some(decoded_head);
                req_payload.extend_from_slice(&buf[consumed..]);
            } else {
                req_payload.extend_from_slice(&buf);
            }
            if hdr.is_fin() {
                stream_id = hdr.stream_id;
                break;
            }
        }
        let head = head.unwrap();
        let headers = head.to_header_map()?;
        assert_eq!(
            headers.get("authorization").and_then(|v| v.to_str().ok()),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        assert_eq!(
            headers
                .get("x-gamja-owner-epoch")
                .and_then(|v| v.to_str().ok()),
            Some(epoch.to_string().as_str())
        );
        let length_bytes = u32::from_le_bytes(req_payload[..4].try_into().unwrap()) as usize;
        assert!(length_bytes <= wire::MAX_OBJECT_WRITE_HEADER);
        assert_eq!(
            head.declared_len,
            Some((4 + length_bytes + captured.len()) as u64)
        );
        assert_eq!(req_payload.len(), 4 + length_bytes + captured.len());
        let (command, mut header) = wire::Decoder::request(&req_payload[4..4 + length_bytes])?;
        assert_eq!(command, wire::WRITE_OBJECT);
        assert_eq!(header.dataset()?, dataset);
        assert_eq!(header.string()?, key);
        assert_eq!(header.condition()?, ObjectCondition::Missing);
        assert_eq!(header.metadata()?, b"meta");
        header.finish()?;
        let body = &req_payload[4 + length_bytes..];
        assert_eq!(body, captured.as_slice());

        let object = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: OperationId(1),
                    content_hash: ChunkId::from_bytes(body),
                    logical_bytes: body.len() as u64,
                },
            },
            b"meta".to_vec(),
        )?;
        let mut reply = Encoder::response();
        reply.publication_result(&object)?;
        let reply = reply.finish()?;
        let resp_head = ResponseHead {
            status: 200,
            headers: Vec::new(),
        }
        .encode()?;
        let mut out = resp_head;
        out.extend_from_slice(&reply);
        let resp_hdr = FrameHeader::new(
            QosTier::P1,
            FLAG_RESPONSE | FLAG_FIN,
            opcode::OBJECTS_WRITE,
            stream_id,
            out.len() as u32,
            1024,
        )?;
        socket.write_all(&resp_hdr.encode())?;
        socket.write_all(&out)?;
        Ok(object)
    });
    let actual =
        client.put_object_bytes(dataset, key, &bytes, ObjectCondition::Missing, b"meta")?;
    assert_eq!(actual, mock.join().unwrap()?);
    Ok(())
}

#[test]
fn interrupted_and_timed_out_uploads_do_not_publish_and_retry_safely() -> Result<()> {
    let parent = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        parent.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let backend = pool.blob();
    let mut cfg = config();
    cfg.request_timeout = Duration::from_millis(300);
    let server = start_blob(cfg, backend.clone())?;
    let client = BlobClient::new(server.address(), TOKEN)?;

    // 1. Lost prepare reply is idempotent on identical retry and conflicts on altered payload.
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(1));
    let mut body = e.finish()?;
    body.extend_from_slice(b"same bytes");
    lost_reply(server.address(), "/v1/blob/prepare", &body)?;
    let receipt = super::retry_prepare(&client, OperationId(1), b"same bytes")?;
    let mut output = Vec::new();
    client.read_range(&receipt, 0, receipt.logical_bytes, &mut output)?;
    assert_eq!(output, b"same bytes");
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(1), &mut &b"different"[..]),
        Err(Error::Conflict(_))
    ));

    // 2. Truncated upload never publishes a receipt and allows retry under the same operation id.
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(71));
    let mut prefix = e.finish()?;
    prefix.extend_from_slice(b"partial");
    {
        use crate::rpc::frame::{FrameHeader, QosTier, RequestHead, opcode};
        let mut stream = TcpStream::connect(server.address())?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let head = RequestHead {
            path: "/v1/blob/prepare".to_owned(),
            declared_len: Some(10000),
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
            0, // no FLAG_FIN -> truncated upload!
            opcode::BLOB_PREPARE,
            1,
            payload.len() as u32,
            1024,
        )?;
        stream.write_all(&hdr.encode())?;
        stream.write_all(&payload)?;
        stream.shutdown(Shutdown::Write)?;
        let mut ignored = Vec::new();
        let _ = stream.read_to_end(&mut ignored);
    }
    let receipt = super::retry_prepare(&client, OperationId(71), b"retry complete")?;
    assert_eq!(receipt.content_hash, ChunkId::from_bytes(b"retry complete"));

    // 3. Stalled slow upload is released by request_timeout without publishing success.
    {
        use crate::rpc::frame::{FrameHeader, QosTier, RequestHead, opcode};
        let mut held = TcpStream::connect(server.address())?;
        held.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut e = Encoder::request(wire::PREPARE);
        e.dataset(DatasetId(7));
        e.operation(OperationId(72));
        let prefix = e.finish()?;
        let head = RequestHead {
            path: "/v1/blob/prepare".to_owned(),
            declared_len: Some(10000),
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
        let mut ignored = Vec::new();
        let _ = held.read_to_end(&mut ignored);
    }
    let receipt = client.prepare(DatasetId(7), OperationId(73), &mut &b"new request"[..])?;
    assert_eq!(receipt.logical_bytes, 11);
    assert_eq!(backend.stats()?.prepared_operations, 3);
    server.shutdown()?;
    Ok(())
}
