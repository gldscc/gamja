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
    let response = raw(server.address(), "/v1/metadata", &e.finish()?, None)?;
    assert!(response.starts_with(b"HTTP/1.1 401"));

    // Auth rejects without waiting for an untrusted 1 GiB body.
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    write!(
        stream,
        "POST /v1/metadata HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: 1000000000\r\nConnection: close\r\n\r\n"
    )?;
    let mut first = [0; 64];
    let count = stream.read(&mut first)?;
    assert!(first[..count].starts_with(b"HTTP/1.1 401"));

    // Duplicate Authorization headers are rejected.
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "POST /v1/metadata HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 0\r\nContent-Type: application/x-gamja-rpc\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    assert!(response.starts_with(b"HTTP/1.1 401"));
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
    assert!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?
            .starts_with(b"HTTP/1.1 400")
    );
    assert!(matches!(
        backend.decision(DatasetId(7), OperationId(92)),
        Err(Error::NotFound)
    ));

    // Oversized length field on HEAD is rejected.
    let mut e = Encoder::request(wire::HEAD);
    e.dataset(DatasetId(7));
    e.u32(u32::MAX);
    assert!(
        raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?
            .starts_with(b"HTTP/1.1 400")
    );

    // Unsupported wire version does not execute mutations.
    let r = request(OperationId(94), "version");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    let mut bytes = e.finish()?;
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert!(
        raw(server.address(), "/v1/metadata", &bytes, Some(TOKEN))?.starts_with(b"HTTP/1.1 400")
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
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "POST /v1/metadata HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {}\r\nContent-Type: application/x-gamja-rpc\r\n",
        bytes.len()
    )?;
    for index in 0..20 {
        write!(stream, "X-Extra-{index}: value\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(&bytes)?;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    assert!(response.starts_with(b"HTTP/1.1 431") || response.starts_with(b"HTTP/1.1 400"));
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
