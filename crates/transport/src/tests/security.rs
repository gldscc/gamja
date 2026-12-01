use super::*;
use model::Error;

fn enc_begin(r: &UploadRequest) -> Result<Vec<u8>> {
    let mut e = Encoder::request(wire::BEGIN);
    e.request_value(r)?;
    e.finish()
}

#[test]
fn unauthorized_mutations_are_rejected_before_backend_state_changes() -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(MetadataClient::new(addr, "short").is_err());
    assert!(BlobClient::new(addr, format!("{TOKEN}\r\nInjected: value")).is_err());

    let (_dir, be, srv, _cli) = metadata_server();
    let mut bad_cfg = config();
    bad_cfg.max_connections = 0;
    assert!(start_metadata(bad_cfg, be.clone()).is_err());
    assert!(matches!(
        MetadataClient::new(srv.address(), "ffffffffffffffffffffffffffffffff"),
        Err(Error::Unauthorized)
    ));

    let r = request(OperationId(91), "must-not-exist");
    assert_eq!(
        raw(srv.address(), "/v1/metadata", &enc_begin(&r)?, None)?.0,
        401
    );
    assert_eq!(
        raw_with_headers(
            srv.address(),
            "/v1/metadata",
            &[],
            None,
            &[],
            Some(1_000_000_000),
            false
        )?
        .0,
        401
    );
    assert_eq!(
        raw_with_headers(
            srv.address(),
            "/v1/metadata",
            &[],
            Some(TOKEN),
            &[("authorization", &format!("Bearer {TOKEN}"))],
            Some(0),
            true
        )?
        .0,
        401
    );
    assert!(matches!(
        be.decision(DatasetId(7), OperationId(91)),
        Err(Error::NotFound)
    ));
    srv.shutdown()
}

#[test]
fn malformed_wire_versions_trailing_bytes_and_excess_headers_do_not_execute_mutations() -> Result<()>
{
    use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, opcode};
    let (_dir, be, srv, _cli) = metadata_server();
    let a = srv.address();

    let (r92, r94, r95) = (
        request(OperationId(92), "file"),
        request(OperationId(94), "version"),
        request(OperationId(95), "headers"),
    );
    let mut b92 = enc_begin(&r92)?;
    b92.push(255);
    let mut e_head = Encoder::request(wire::HEAD);
    e_head.dataset(DatasetId(7));
    e_head.u32(u32::MAX);
    let mut b94 = enc_begin(&r94)?;
    b94[8..10].copy_from_slice(&2u16.to_le_bytes());
    for body in [b92, e_head.finish()?, b94] {
        assert_eq!(raw(a, "/v1/metadata", &body, Some(TOKEN))?.0, 400);
    }

    // Raw GJRPC01 frame with 20 headers (> HEADER_COUNT) is rejected before dispatch.
    let bytes = enc_begin(&r95)?;
    let path = b"/v1/metadata";
    let mut hb = Vec::new();
    hb.extend_from_slice(&(path.len() as u16).to_be_bytes());
    hb.extend_from_slice(path);
    hb.push(1);
    hb.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    hb.push(20);
    for i in 0..20 {
        let k = format!("x-extra-{i}");
        hb.extend_from_slice(&(k.len() as u16).to_be_bytes());
        hb.extend_from_slice(k.as_bytes());
        hb.extend_from_slice(&5u16.to_be_bytes());
        hb.extend_from_slice(b"value");
    }
    let mut payload = (hb.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&hb);
    payload.extend_from_slice(&bytes);
    let mut s = TcpStream::connect(a)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let hdr = FrameHeader::new(
        QosTier::P1,
        FLAG_FIN,
        opcode::METADATA,
        1,
        payload.len() as u32,
        1024,
    )?;
    s.write_all(&hdr.encode())?;
    s.write_all(&payload)?;
    assert_eq!(read_gjrpc_resp(&mut s)?.0, 400);

    for op in [OperationId(92), OperationId(94), OperationId(95)] {
        assert!(matches!(
            be.decision(DatasetId(7), op),
            Err(Error::NotFound)
        ));
    }
    srv.shutdown()
}

#[test]
fn mtls_is_default_auth_mode_and_plaintext_rejects_mtls_and_non_loopback() -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr};
    assert_eq!(crate::AuthMode::default(), crate::AuthMode::MtlsPrincipal);
    let (_dir, pool) = mk_pool();
    let be = pool.metadata();
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let non_lb = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7000);
    assert!(matches!(
        start_metadata(ServerConfig::mtls(loopback), be.clone()),
        Err(Error::InvalidArgument(_))
    ));
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.bind = non_lb;
    assert!(matches!(
        start_metadata(cfg, be),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        MetadataClient::new(non_lb, TOKEN),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
