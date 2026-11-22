use super::*;
use model::Error;

#[test]
fn buffered_object_upload_writes_one_exact_length_envelope_and_payload() -> Result<()> {
    use contracts::ObjectService;
    use model::{ObjectCondition, ObjectInfo};
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
    };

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
    let server = std::thread::spawn(move || -> Result<ObjectInfo> {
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
    assert_eq!(actual, server.join().unwrap()?);
    Ok(())
}

#[test]
fn upload_and_range_bodies_stream_without_whole_object_codec_buffers() -> Result<()> {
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
    assert_eq!(backend.stats()?.committed_manifests, 1);
    server.shutdown()?;
    Ok(())
}

#[test]
fn a_lost_prepare_reply_is_safe_to_retry_with_the_same_input() -> Result<()> {
    let (_parent, _backend, server, client) = blob_server();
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
    server.shutdown()?;
    Ok(())
}

#[test]
fn client_and_server_stream_limits_are_enforced() -> Result<()> {
    let (_parent, backend, server, _client) = blob_server();
    let mut config = ClientConfig::new(server.address(), TOKEN);
    config.max_stream_bytes = 3;
    let client = BlobClient::with_config(config)?;
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(1), &mut &b"too long"[..]),
        Err(Error::ResourceExhausted(_))
    ));
    server.shutdown()?;
    let mut config = super::config();
    config.max_stream_bytes = 3;
    let server = start_blob(config, backend)?;
    let client = BlobClient::new(server.address(), TOKEN)?;
    assert!(matches!(
        client.prepare(DatasetId(7), OperationId(2), &mut &b"too long"[..]),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    server.shutdown()?;
    Ok(())
}

#[test]
fn stream_decoder_requires_terminal_success_and_bounds_frame_lengths() -> Result<()> {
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
    Ok(())
}

#[test]
fn filled_frame_preserves_wire_payload_and_propagates_backend_failure() -> Result<()> {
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
    Ok(())
}

#[test]
fn direct_or_small_wire_output_requires_a_complete_frame_and_typed_terminal() {
    let payload = vec![0x68; wire::FRAME_BYTES];
    for capacity in [wire::FRAME_BYTES, 4096] {
        for test in 0..4 {
            let (mut writer, receiver) = ::streaming::frame_channel(
                ::streaming::Config {
                    buffer_bytes: capacity,
                    buffer_count: 2,
                },
                2 * wire::FRAME_BYTES as u64,
                None,
            )
            .unwrap();
            let mut encoded = wire::stream::prefix().to_vec();
            encoded.extend_from_slice(&wire::stream::data(&payload));
            match test {
                0 => {
                    encoded.extend_from_slice(&wire::stream::data(&payload));
                    encoded.extend_from_slice(&wire::stream::terminal(Ok(())));
                }
                1 => {
                    encoded.extend_from_slice(&wire::stream::data_header(payload.len()));
                    // More than one configured small slice arrives before interruption.
                    encoded.extend_from_slice(&payload[..8192]);
                }
                2 => encoded.extend_from_slice(&wire::stream::data_header(payload.len() + 1)),
                _ => {
                    encoded.extend_from_slice(&wire::stream::data(&payload));
                    encoded.extend_from_slice(&wire::stream::terminal(Err(Error::Corruption(
                        "late owner error".into(),
                    ))));
                }
            }
            let producer = std::thread::spawn(move || {
                let result = wire::stream::decode_frames(
                    &mut encoded.as_slice(),
                    2 * wire::FRAME_BYTES as u64,
                    &mut writer,
                );
                match &result {
                    Ok(()) if test == 0 => {}
                    Err(Error::OutcomeUnknown(_)) if test == 1 => {}
                    Err(Error::Corruption(message))
                        if test == 2 && message == "invalid RPC stream frame" => {}
                    Err(Error::Corruption(message))
                        if test == 3 && message == "late owner error" => {}
                    _ => panic!("unexpected terminal for case {test}: {result:?}"),
                }
                writer.finish(result.map_err(std::io::Error::other));
            });
            let mut output = Vec::new();
            let read = receiver.into_reader().read_to_end(&mut output);
            producer.join().unwrap();
            if test == 0 {
                assert_eq!(read.unwrap(), 2 * payload.len());
                assert_eq!(&output[payload.len()..], &payload);
            } else {
                assert!(read.is_err());
                let published = if test == 3 {
                    2 * payload.len() - capacity
                } else {
                    payload.len()
                };
                assert_eq!(output.len(), published);
                assert!(output.iter().all(|&byte| byte == 0x68));
            }
            assert_eq!(&output[..payload.len()], &payload);
        }
    }
}

#[test]
fn truncated_upload_does_not_publish_a_prepared_receipt_and_can_be_retried() -> Result<()> {
    let (_parent, backend, server, client) = blob_server();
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
    let mut result = None;
    for _ in 0..100 {
        match client.prepare(DatasetId(7), OperationId(71), &mut &b"retry complete"[..]) {
            Ok(receipt) => {
                result = Some(receipt);
                break;
            }
            Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_)) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => return Err(error),
        }
    }
    let receipt = result.expect("retry must complete after interrupted upload");
    assert_eq!(receipt.content_hash, ChunkId::from_bytes(b"retry complete"));
    assert_eq!(backend.stats()?.prepared_manifests, 1);
    server.shutdown()?;
    Ok(())
}

#[test]
fn request_deadline_releases_a_slow_upload_worker_without_publishing_success() -> Result<()> {
    let parent = tempfile::tempdir()?;
    let backend = Arc::new(blob::BlobStore::create(parent.path().join("blob"))?);
    let mut config = config();
    config.request_timeout = Duration::from_millis(300);
    let server = start_blob(config, backend.clone())?;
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
    let client = BlobClient::new(server.address(), TOKEN)?;
    let receipt = client.prepare(DatasetId(7), OperationId(73), &mut &b"new request"[..])?;
    assert_eq!(receipt.logical_bytes, 11);
    assert_eq!(backend.stats()?.prepared_manifests, 1);
    server.shutdown()?;
    Ok(())
}
