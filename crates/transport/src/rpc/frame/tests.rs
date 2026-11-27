use super::*;
use hyper::HeaderMap;

#[test]
fn gjrpc01_header_roundtrip_and_tamper_rejection() {
    for qos in [QosTier::P0, QosTier::P1, QosTier::P2] {
        let hdr = FrameHeader::new(
            qos,
            FLAG_RESPONSE | FLAG_ERROR | FLAG_FIN,
            opcode::QUORUM_FENCE,
            42,
            1024,
            512,
        )
        .unwrap();
        let raw = hdr.encode();
        assert_eq!(&raw[0..4], b"GJR1");
        assert_eq!(FrameHeader::decode(&raw).unwrap(), hdr);
    }

    let credit = FrameHeader::credit(256);
    let raw_credit = credit.encode();
    assert_eq!(FrameHeader::decode(&raw_credit).unwrap(), credit);

    // Tampered magic
    let mut bad = raw_credit;
    bad[0] = b'X';
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));

    // Invalid QoS = 3
    let mut bad = FrameHeader::new(QosTier::P0, FLAG_FIN, opcode::BLOCK, 1, 16, 0)
        .unwrap()
        .encode();
    bad[4] |= 0b11;
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));

    // Reserved flag bits set
    let mut bad = FrameHeader::new(QosTier::P1, 0, opcode::TABLE_OP, 7, 10, 0)
        .unwrap()
        .encode();
    bad[4] |= 0x80;
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));

    // Oversized payload_len > MAX_FRAME_BODY
    let mut bad = FrameHeader::new(QosTier::P2, 0, opcode::SHARD_PUT, 9, 10, 0)
        .unwrap()
        .encode();
    bad[10..14].copy_from_slice(&((MAX_FRAME_BODY as u32) + 1).to_be_bytes());
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));

    // Non-credit frame with stream_id == 0
    let mut bad = FrameHeader::new(QosTier::P1, 0, opcode::STATE, 1, 10, 0)
        .unwrap()
        .encode();
    bad[6..10].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));

    // Credit frame with non-zero payload
    let mut bad = raw_credit;
    bad[10..14].copy_from_slice(&4u32.to_be_bytes());
    assert!(matches!(
        FrameHeader::decode(&bad),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn request_and_response_head_roundtrip_and_bounds() {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", "Bearer secret".parse().unwrap());
    headers.insert("x-gamja-owner-epoch", "7".parse().unwrap());
    let req = RequestHead::from_parts("/v1/objects/write", Some(12345), &headers).unwrap();
    let encoded = req.encode().unwrap();
    let (decoded, consumed) = RequestHead::decode(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded, req);

    // Tamper with path query string
    let mut bad_req = req.clone();
    bad_req.path = "/v1/objects?bad=1".to_owned();
    assert!(bad_req.encode().is_err());

    // Response head roundtrip
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("x-gamja-trace-id", "99".parse().unwrap());
    let resp = ResponseHead::from_parts(200, &resp_hdrs).unwrap();
    let enc_resp = resp.encode().unwrap();
    let (dec_resp, consumed) = ResponseHead::decode(&enc_resp).unwrap();
    assert_eq!(consumed, enc_resp.len());
    assert_eq!(dec_resp, resp);
}
