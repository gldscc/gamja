use super::*;
use model::Error;

const EPOCH_HDR: &[(&str, &str)] = &[(contracts::headers::OWNER_EPOCH, "1")];

fn enc_delete(key: &str) -> Result<Vec<u8>> {
    let mut e = Encoder::request(wire::DELETE);
    e.dataset(DatasetId(7));
    e.string(key)?;
    e.condition(ObjectCondition::Any);
    e.finish()
}

#[test]
fn unauthorized_mutations_are_rejected_before_backend_state_changes() -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 1));
    assert!(ObjectClient::with_config(ClientConfig::new(addr, "short"), 1).is_err());
    assert!(
        ObjectClient::with_config(
            ClientConfig::new(addr, format!("{TOKEN}\r\nInjected: value")),
            1
        )
        .is_err()
    );

    let (_dir, be, srv, _cli) = object_server();
    be.put_object_bytes(
        DatasetId(7),
        "protected",
        b"keep",
        ObjectCondition::Any,
        &[],
    )?
    .into_info();

    let mut bad_cfg = config();
    bad_cfg.max_connections = 0;
    assert!(start_objects(bad_cfg, be.clone(), 1).is_err());
    let wrong_cli = ObjectClient::with_config(
        ClientConfig::new(srv.address(), "ffffffffffffffffffffffffffffffff"),
        1,
    )?;
    assert!(matches!(
        wrong_cli.delete_object(DatasetId(7), "protected", ObjectCondition::Any),
        Err(Error::Unauthorized)
    ));

    assert_eq!(
        raw(
            srv.address(),
            "/v1/objects",
            &enc_delete("protected")?,
            None,
            EPOCH_HDR
        )?
        .0,
        401
    );
    assert_eq!(
        raw_with_headers(
            srv.address(),
            "/v1/objects",
            &[],
            None,
            EPOCH_HDR,
            Some(1_000_000_000),
            false
        )?
        .0,
        401
    );
    assert_eq!(
        raw_with_headers(
            srv.address(),
            "/v1/objects",
            &[],
            Some(TOKEN),
            &[
                (contracts::headers::OWNER_EPOCH, "1"),
                ("authorization", &format!("Bearer {TOKEN}")),
            ],
            Some(0),
            true
        )?
        .0,
        401
    );
    assert!(be.head_object(DatasetId(7), "protected").is_ok());
    srv.shutdown()
}

#[test]
fn malformed_wire_versions_trailing_bytes_and_excess_headers_do_not_execute_mutations() -> Result<()>
{
    use crate::rpc::frame::{FLAG_FIN, FrameHeader, QosTier, opcode};
    let (_dir, be, srv, _cli) = object_server();
    let a = srv.address();
    for key in ["k92", "k94", "k95"] {
        be.put_object_bytes(DatasetId(7), key, b"stay", ObjectCondition::Any, &[])?;
    }

    let mut b92 = enc_delete("k92")?;
    b92.push(255);
    let mut e_head = Encoder::request(wire::HEAD);
    e_head.dataset(DatasetId(7));
    e_head.u32(u32::MAX);
    let mut b94 = enc_delete("k94")?;
    b94[8..10].copy_from_slice(&2u16.to_le_bytes());
    for body in [b92, e_head.finish()?, b94] {
        assert_eq!(raw(a, "/v1/objects", &body, Some(TOKEN), EPOCH_HDR)?.0, 400);
    }

    // Raw GJRPC01 frame with 20 headers (> HEADER_COUNT) is rejected before dispatch.
    let bytes = enc_delete("k95")?;
    let path = b"/v1/objects";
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
        opcode::OBJECTS,
        1,
        payload.len() as u32,
        1024,
    )?;
    s.write_all(&hdr.encode())?;
    s.write_all(&payload)?;
    assert_eq!(read_gjrpc_resp(&mut s)?.0, 400);

    for key in ["k92", "k94", "k95"] {
        assert!(be.head_object(DatasetId(7), key).is_ok());
    }
    srv.shutdown()
}

#[test]
fn mtls_is_default_auth_mode_and_plaintext_rejects_mtls_and_non_loopback() -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr};
    assert_eq!(crate::AuthMode::default(), crate::AuthMode::MtlsPrincipal);
    let (_dir, pool) = mk_pool();
    let be = pool.offline_user_objects();
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let non_lb = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7000);
    assert!(matches!(
        start_objects(ServerConfig::mtls(loopback), be.clone(), 1),
        Err(Error::InvalidArgument(_))
    ));
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.bind = non_lb;
    assert!(matches!(
        start_objects(cfg, be, 1),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ObjectClient::with_config(ClientConfig::new(non_lb, TOKEN), 1),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
