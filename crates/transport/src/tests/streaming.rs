use super::*;
use model::Error;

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
    let (_dir, be, srv, cli) = blob_server();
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
    let receipt = cli.prepare(DatasetId(7), OperationId(1), &mut Gen(len))?;
    assert_eq!(receipt.logical_bytes, len as u64);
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
    cli.read_range(&receipt, 0, receipt.logical_bytes, &mut Sink(&mut count))?;
    assert_eq!(count, len as u64);
    cli.apply_decision(&committed(&receipt))?;
    assert_eq!(be.stats()?.committed_operations, 1);

    let mut scfg = ClientConfig::new(srv.address(), TOKEN);
    scfg.max_stream_bytes = 3;
    assert!(matches!(
        BlobClient::with_config(scfg)?.prepare(DatasetId(7), OperationId(2), &mut &b"too long"[..]),
        Err(Error::ResourceExhausted(_))
    ));
    srv.shutdown()?;
    let mut ssrv_cfg = super::config();
    ssrv_cfg.max_stream_bytes = 3;
    let ssrv = start_blob(ssrv_cfg, be)?;
    assert!(matches!(
        BlobClient::new(ssrv.address(), TOKEN)?.prepare(
            DatasetId(7),
            OperationId(3),
            &mut &b"too long"[..]
        ),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    ssrv.shutdown()?;

    // Lost reply, truncated upload, and stalled upload never publish and release slots cleanly.
    let (_d2, pool) = mk_pool();
    let be2 = pool.blob();
    let mut cfg = config();
    cfg.request_timeout = Duration::from_millis(300);
    let srv2 = start_blob(cfg, be2.clone())?;
    let cli2 = BlobClient::new(srv2.address(), TOKEN)?;
    let mk_prep = |op: u128, tail: &[u8]| -> Result<Vec<u8>> {
        let mut e = Encoder::request(wire::PREPARE);
        e.dataset(DatasetId(7));
        e.operation(OperationId(op));
        let mut b = e.finish()?;
        b.extend_from_slice(tail);
        Ok(b)
    };
    lost_reply(
        srv2.address(),
        "/v1/blob/prepare",
        &mk_prep(1, b"same bytes")?,
    )?;
    let r = super::retry_prepare(&cli2, OperationId(1), b"same bytes")?;
    let mut out = vec![];
    cli2.read_range(&r, 0, r.logical_bytes, &mut out)?;
    assert_eq!(out, b"same bytes");
    assert!(matches!(
        cli2.prepare(DatasetId(7), OperationId(1), &mut &b"different"[..]),
        Err(Error::Conflict(_))
    ));
    for (op, tail, half_close) in [(71u128, &b"partial"[..], true), (72, &b""[..], false)] {
        let mut s = send_frame(
            srv2.address(),
            "/v1/blob/prepare",
            &mk_prep(op, tail)?,
            Some(TOKEN),
            &[],
            Some(10000),
            false,
        )?;
        if half_close {
            s.shutdown(Shutdown::Write)?;
        }
        let _ = s.read_to_end(&mut vec![]);
    }
    assert_eq!(
        super::retry_prepare(&cli2, OperationId(71), b"retry complete")?.content_hash,
        ChunkId::from_bytes(b"retry complete")
    );
    assert_eq!(
        super::retry_prepare(&cli2, OperationId(73), b"new request")?.logical_bytes,
        11
    );
    assert_eq!(be2.stats()?.prepared_operations, 3);
    srv2.shutdown()
}
