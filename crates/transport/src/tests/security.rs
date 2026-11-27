use super::*;
use model::Error;

#[test]
fn unauthorized_mutations_are_rejected_before_backend_state_changes() -> Result<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(MetadataClient::new(address, "short").is_err());
    assert!(BlobClient::new(address, format!("{TOKEN}\r\nInjected: value")).is_err());

    let (_parent, backend, server, _client) = metadata_server();
    let mut bad_config = config();
    bad_config.max_connections = 0;
    assert!(start_metadata(bad_config, backend.clone()).is_err());

    assert!(matches!(
        MetadataClient::new(server.address(), "ffffffffffffffffffffffffffffffff"),
        Err(Error::Unauthorized)
    ));
    let r = request(OperationId(91), "must-not-exist");
    assert!(matches!(
        backend.decision(DatasetId(7), OperationId(91)),
        Err(Error::NotFound)
    ));
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    let (status, _) = raw(server.address(), "/v1/metadata", &e.finish()?, None)?;
    assert_eq!(status, 401);

    // Auth rejects without waiting for an untrusted 1 GiB body.
    let (status, _) = raw_with_headers(
        server.address(),
        "/v1/metadata",
        &[],
        None,
        &[],
        Some(1_000_000_000),
        false,
    )?;
    assert_eq!(status, 401);

    // Duplicate Authorization headers are rejected.
    let (status, _) = raw_with_headers(
        server.address(),
        "/v1/metadata",
        &[],
        Some(TOKEN),
        &[("authorization", &format!("Bearer {TOKEN}"))],
        Some(0),
        true,
    )?;
    assert_eq!(status, 401);
    assert!(matches!(
        backend.decision(DatasetId(7), OperationId(91)),
        Err(Error::NotFound)
    ));

    server.shutdown()?;
    Ok(())
}

#[test]
fn malformed_wire_versions_trailing_bytes_and_excess_headers_do_not_execute_mutations() -> Result<()>
{
    let (_parent, backend, server, _client) = metadata_server();

    // Trailing bytes on BEGIN do not mutate backend state.
    let r = request(OperationId(92), "file");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    e.u8(255);
    assert_eq!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?.0,
        400
    );
    assert!(matches!(
        backend.decision(DatasetId(7), OperationId(92)),
        Err(Error::NotFound)
    ));

    // Oversized length field on HEAD is rejected.
    let mut e = Encoder::request(wire::HEAD);
    e.dataset(DatasetId(7));
    e.u32(u32::MAX);
    assert_eq!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?.0,
        400
    );

    // Unsupported wire version does not execute mutations.
    let r = request(OperationId(94), "version");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    let mut bytes = e.finish()?;
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        raw(server.address(), "/v1/metadata", &bytes, Some(TOKEN))?.0,
        400
    );
    assert!(matches!(
        backend.decision(r.dataset_id, r.operation_id),
        Err(Error::NotFound)
    ));

    // Excess header count does not execute mutations.
    let r = request(OperationId(95), "headers");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    let bytes = e.finish()?;
    let extra: Vec<(String, String)> = (0..20)
        .map(|i| (format!("x-extra-{i}"), "value".to_owned()))
        .collect();
    let extra_refs: Vec<(&str, &str)> = extra
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    // Sending > HEADER_COUNT headers via raw GJRPC01 RequestHead fails RequestHead::encode,
    // so craft a raw GJRPC01 frame with 20 headers directly to test server rejection.
    {
        use crate::rpc::frame::{FLAG_FIN, FrameHeader, HEADER_BYTES, ResponseHead};
        let mut head_body = Vec::new();
        let path = "/v1/metadata";
        head_body.extend_from_slice(&(path.len() as u16).to_be_bytes());
        head_body.extend_from_slice(path.as_bytes());
        head_body.push(1);
        head_body.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        head_body.push(extra_refs.len() as u8);
        for (k, v) in &extra_refs {
            head_body.extend_from_slice(&(k.len() as u16).to_be_bytes());
            head_body.extend_from_slice(k.as_bytes());
            head_body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            head_body.extend_from_slice(v.as_bytes());
        }
        let mut payload = Vec::with_capacity(4 + head_body.len() + bytes.len());
        payload.extend_from_slice(&(head_body.len() as u32).to_be_bytes());
        payload.extend_from_slice(&head_body);
        payload.extend_from_slice(&bytes);
        let mut stream = TcpStream::connect(server.address())?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let hdr = FrameHeader::new(
            crate::rpc::frame::QosTier::P1,
            FLAG_FIN,
            crate::rpc::frame::opcode::METADATA,
            1,
            payload.len() as u32,
            1024,
        )?;
        stream.write_all(&hdr.encode())?;
        stream.write_all(&payload)?;
        let mut raw_hdr = [0u8; HEADER_BYTES];
        stream.read_exact(&mut raw_hdr)?;
        let resp_hdr = FrameHeader::decode(&raw_hdr)?;
        let mut resp_payload = vec![0u8; resp_hdr.payload_len as usize];
        stream.read_exact(&mut resp_payload)?;
        let (resp_head, _) = ResponseHead::decode(&resp_payload)?;
        assert_eq!(resp_head.status, 400);
    }
    assert!(matches!(
        backend.decision(r.dataset_id, r.operation_id),
        Err(Error::NotFound)
    ));

    server.shutdown()?;
    Ok(())
}

#[test]
fn mtls_is_default_auth_mode_and_plaintext_rejects_mtls_and_non_loopback() -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr};

    assert_eq!(crate::AuthMode::default(), crate::AuthMode::MtlsPrincipal);

    let parent = tempfile::tempdir()?;
    let pool = pool::Pool::create_image(
        parent.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let backend = pool.metadata();

    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    assert!(matches!(
        start_metadata(ServerConfig::mtls(loopback), backend.clone()),
        Err(Error::InvalidArgument(_))
    ));

    let mut non_loopback = ServerConfig::loopback(0, TOKEN);
    non_loopback.bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7000);
    assert!(matches!(
        start_metadata(non_loopback, backend),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        MetadataClient::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7000),
            TOKEN,
        ),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
