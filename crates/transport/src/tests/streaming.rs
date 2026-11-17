use super::*;
use model::Error;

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
