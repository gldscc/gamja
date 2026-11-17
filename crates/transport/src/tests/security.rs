use super::*;
use model::Error;

#[test]
fn unauthorized_mutations_are_rejected_before_backend_state_changes() -> Result<()> {
    let (_parent, backend, server, _client) = metadata_server();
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
    server.shutdown()?;
    Ok(())
}

#[test]
fn malformed_fields_and_trailing_bytes_do_not_execute_mutations() -> Result<()> {
    let (_parent, backend, server, _client) = metadata_server();
    let r = request(OperationId(92), "file");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    e.u8(255);
    let response = raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?;
    assert!(response.starts_with(b"HTTP/1.1 400"));
    assert!(matches!(
        backend.decision(DatasetId(7), OperationId(92)),
        Err(Error::NotFound)
    ));
    let mut e = Encoder::request(wire::HEAD);
    e.dataset(DatasetId(7));
    e.u32(u32::MAX);
    let response = raw(server.address(), "/v1/metadata", &e.finish()?, Some(TOKEN))?;
    assert!(response.starts_with(b"HTTP/1.1 400"));
    server.shutdown()?;
    Ok(())
}

#[test]
fn token_and_configuration_limits_reject_unsafe_header_values() -> Result<()> {
    let address = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(MetadataClient::new(address, "short").is_err());
    assert!(BlobClient::new(address, format!("{}\r\nInjected: value", TOKEN)).is_err());
    let (_parent, backend, _server, _client) = metadata_server();
    let mut config = config();
    config.max_connections = 0;
    assert!(start_metadata(config, backend).is_err());
    Ok(())
}

#[test]
fn authentication_does_not_wait_for_an_untrusted_request_body() -> Result<()> {
    let (_parent, _backend, server, _client) = metadata_server();
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    write!(
        stream,
        "POST /v1/metadata HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: 1000000000\r\nConnection: close\r\n\r\n"
    )?;
    let mut first = [0; 64];
    let count = stream.read(&mut first)?;
    assert!(first[..count].starts_with(b"HTTP/1.1 401"));
    server.shutdown()?;
    Ok(())
}

#[test]
fn unsupported_wire_versions_do_not_execute_operations() -> Result<()> {
    let (_parent, backend, server, _client) = metadata_server();
    let r = request(OperationId(94), "version");
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(&r)?;
    let mut bytes = e.finish()?;
    bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
    let response = raw(server.address(), "/v1/metadata", &bytes, Some(TOKEN))?;
    assert!(response.starts_with(b"HTTP/1.1 400"));
    assert!(matches!(
        backend.decision(r.dataset_id, r.operation_id),
        Err(Error::NotFound)
    ));
    server.shutdown()?;
    Ok(())
}

#[test]
fn duplicate_authorization_and_excess_header_count_are_rejected() -> Result<()> {
    let (_parent, backend, server, _client) = metadata_server();
    let mut stream = TcpStream::connect(server.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "POST /v1/metadata HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 0\r\nContent-Type: application/x-gamja-rpc\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    assert!(response.starts_with(b"HTTP/1.1 401"));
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
