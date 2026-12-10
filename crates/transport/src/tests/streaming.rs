use super::*;
use model::{ChunkId, Error};

const EPOCH_HDR: &[(&str, &str)] = &[(contracts::headers::OWNER_EPOCH, "1")];

#[test]
fn streaming_uploads_enforce_wire_frames_limits_and_safe_retries() -> Result<()> {
    assert_eq!(&Encoder::EMPTY_SUCCESS, b"GJRPCRSP\x01\x00\x00");
    wire::Decoder::response(&Encoder::EMPTY_SUCCESS)?.finish()?;
    let mut b1 = wire::stream::prefix().to_vec();
    b1.extend_from_slice(&wire::stream::data(b"data"));
    assert!(matches!(
        wire::stream::decode(&mut &b1[..], 4, &mut vec![]),
        Err(Error::OutcomeUnknown(_))
    ));
    b1.extend_from_slice(&wire::stream::terminal(Err(Error::Corruption(
        "late".into(),
    ))));
    assert!(matches!(
        wire::stream::decode(&mut &b1[..], 4, &mut vec![]),
        Err(Error::Corruption(_))
    ));
    let mut b2 = wire::stream::prefix().to_vec();
    b2.push(1);
    b2.extend_from_slice(&((wire::FRAME_BYTES + 1) as u32).to_le_bytes());
    assert!(matches!(
        wire::stream::decode(&mut &b2[..], 4, &mut vec![]),
        Err(Error::Corruption(_))
    ));
    assert_eq!(
        wire::stream::fill_frame(4096, |o| {
            o.fill(0xc2);
            Ok(())
        })?
        .as_slice(),
        wire::stream::data(&[0xc2; 4096]).as_ref()
    );
    assert!(matches!(
        wire::stream::fill_frame(4096, |o| {
            o[0] = 0xc2;
            Err(Error::Unauthorized)
        }),
        Err(Error::Unauthorized)
    ));

    // Streaming 3MiB roundtrip + client/server max_stream_bytes limits.
    let (_dir, be, srv, cli) = object_server();
    let len = 3 * 1024 * 1024 + 17;
    struct Gen(usize);
    impl Read for Gen {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            assert!(b.len() <= wire::MAX_MESSAGE);
            let n = b.len().min(self.0);
            b[..n].fill(7);
            self.0 -= n;
            Ok(n)
        }
    }
    let obj = cli
        .put_object(
            DatasetId(7),
            "stream-3m",
            &mut Gen(len),
            ObjectCondition::Any,
            &[],
        )?
        .into_info();
    assert_eq!(obj.size, len as u64);
    let mut count = 0u64;
    struct Sink<'a>(&'a mut u64);
    impl Write for Sink<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            assert!(b.len() <= wire::FRAME_BYTES && b.iter().all(|x| *x == 7));
            *self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    cli.get_range(&obj, 0, obj.size, &mut Sink(&mut count))?;
    assert_eq!(count, len as u64);

    let mut scfg = ClientConfig::new(srv.address(), TOKEN);
    scfg.max_stream_bytes = 3;
    assert!(matches!(
        ObjectClient::with_config(scfg, 1)?.put_object(
            DatasetId(7),
            "too-long-client",
            &mut &b"too long"[..],
            ObjectCondition::Any,
            &[]
        ),
        Err(Error::ResourceExhausted(_))
    ));
    srv.shutdown()?;
    let mut ssrv_cfg = super::config();
    ssrv_cfg.max_stream_bytes = 3;
    let ssrv = start_objects(ssrv_cfg, be, 1)?;
    assert!(matches!(
        ObjectClient::with_config(ClientConfig::new(ssrv.address(), TOKEN), 1)?.put_object(
            DatasetId(7),
            "too-long-server",
            &mut &b"too long"[..],
            ObjectCondition::Any,
            &[]
        ),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    ssrv.shutdown()?;

    // Lost reply, truncated upload, and stalled upload release slots cleanly.
    let (_d2, pool) = mk_pool();
    let be2 = pool.offline_user_objects();
    let mut cfg = config();
    cfg.request_timeout = Duration::from_millis(300);
    let srv2 = start_objects(cfg, be2, 1)?;
    let cli2 = ObjectClient::with_config(ClientConfig::new(srv2.address(), TOKEN), 1)?;
    let mk_put = |key: &str, tail: &[u8]| -> Result<Vec<u8>> {
        let mut e = Encoder::request(wire::WRITE_OBJECT);
        e.dataset(DatasetId(7));
        e.string(key)?;
        e.condition(ObjectCondition::Any);
        e.metadata(&[])?;
        let mut b = e.finish()?;
        b.extend_from_slice(tail);
        Ok(b)
    };
    lost_reply(
        srv2.address(),
        "/v1/objects/write",
        &mk_put("lost", b"same bytes")?,
        EPOCH_HDR,
    )?;
    let obj = super::retry_put(&cli2, "lost", b"same bytes")?;
    let mut out = vec![];
    cli2.get_range(&obj, 0, obj.size, &mut out)?;
    assert_eq!(out, b"same bytes");
    for (key, tail, half_close) in [("k71", &b"partial"[..], true), ("k72", &b""[..], false)] {
        let mut s = send_frame(
            srv2.address(),
            "/v1/objects/write",
            &mk_put(key, tail)?,
            Some(TOKEN),
            EPOCH_HDR,
            Some(10000),
            false,
        )?;
        if half_close {
            s.shutdown(Shutdown::Write)?;
        }
        let _ = s.read_to_end(&mut vec![]);
    }
    assert_eq!(
        super::retry_put(&cli2, "k71", b"retry complete")?.content_hash,
        Some(ChunkId::from_bytes(b"retry complete"))
    );
    assert_eq!(super::retry_put(&cli2, "k73", b"new request")?.size, 11);
    srv2.shutdown()
}
