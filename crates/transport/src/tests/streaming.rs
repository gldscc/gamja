use super::*;
use model::Error;

#[test]
fn streaming_and_buffered_uploads_enforce_wire_frames_and_stream_limits() -> Result<()> {
    use contracts::ObjectService;
    use model::{ObjectCondition, ObjectInfo};
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
    };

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
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line)?;
        assert_eq!(line, "POST /v1/objects/write HTTP/1.1\r\n");
        let (mut length, mut authenticated, mut fenced) = (None, false, false);
        loop {
            line.clear();
            assert_ne!(socket.read_line(&mut line)?, 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => {
                    assert!(length.replace(value.parse::<usize>().unwrap()).is_none())
                }
                "transfer-encoding" => panic!("buffered upload should send a fixed-length body"),
                "authorization" => authenticated = value == format!("Bearer {TOKEN}"),
                "x-gamja-owner-epoch" => fenced = value == epoch.to_string(),
                _ => {}
            }
        }
        assert!(authenticated && fenced);
        let mut length_bytes = [0; 4];
        socket.read_exact(&mut length_bytes)?;
        let length_bytes = u32::from_le_bytes(length_bytes) as usize;
        assert!(length_bytes <= wire::MAX_OBJECT_WRITE_HEADER);
        assert_eq!(length, Some(4 + length_bytes + captured.len()));
        let mut header = vec![0; length_bytes];
        socket.read_exact(&mut header)?;
        let (command, mut header) = wire::Decoder::request(&header)?;
        assert_eq!(command, wire::WRITE_OBJECT);
        assert_eq!(header.dataset()?, dataset);
        assert_eq!(header.string()?, key);
        assert_eq!(header.condition()?, ObjectCondition::Missing);
        assert_eq!(header.metadata()?, b"meta");
        header.finish()?;
        let mut body = vec![0; captured.len()];
        socket.read_exact(&mut body)?;
        assert_eq!(body, captured);

        let object = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: OperationId(1),
                    content_hash: ChunkId::from_bytes(&body),
                    logical_bytes: body.len() as u64,
                },
            },
            b"meta".to_vec(),
        )?;
        let mut reply = Encoder::response();
        reply.publication_result(&object)?;
        let reply = reply.finish()?;
        let socket = socket.get_mut();
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reply.len()
        )?;
        socket.write_all(&reply)?;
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
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(71));
    let mut prefix = e.finish()?;
    prefix.extend_from_slice(b"partial");
    write!(
        stream,
        "POST /v1/blob/prepare HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n"
    )?;
    stream.write_all(&prefix)?;
    stream.shutdown(Shutdown::Write)?;
    let mut ignored = Vec::new();
    let _ = stream.read_to_end(&mut ignored);
    let receipt = super::retry_prepare(&client, OperationId(71), b"retry complete")?;
    assert_eq!(receipt.content_hash, ChunkId::from_bytes(b"retry complete"));

    // 3. Stalled slow upload is released by request_timeout without publishing success.
    let mut held = TcpStream::connect(server.address())?;
    held.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut e = Encoder::request(wire::PREPARE);
    e.dataset(DatasetId(7));
    e.operation(OperationId(72));
    let prefix = e.finish()?;
    write!(
        held,
        "POST /v1/blob/prepare HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n"
    )?;
    held.write_all(&prefix)?;
    let mut ignored = Vec::new();
    let _ = held.read_to_end(&mut ignored);
    let receipt = client.prepare(DatasetId(7), OperationId(73), &mut &b"new request"[..])?;
    assert_eq!(receipt.logical_bytes, 11);
    assert_eq!(backend.stats()?.prepared_operations, 3);
    server.shutdown()?;
    Ok(())
}
