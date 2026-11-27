//! `GJRPC01` 16-byte fixed binary frame header and stream head envelopes.

use crate::server::limits;
use bytes::{BufMut, Bytes, BytesMut};
use hyper::HeaderMap;
use model::{Error, Result, binary::ByteCursor};

/// Fixed 16-byte binary header size for every `GJRPC01` wire frame.
pub const HEADER_BYTES: usize = 16;

/// 4-byte magic prefix (`GJR1` = Gamja RPC v1 wire frame).
pub const MAGIC: [u8; 4] = *b"GJR1";

/// Maximum body payload per single `GJRPC01` frame (16 MiB).
pub const MAX_FRAME_BODY: usize = 16 * 1024 * 1024;

/// Default chunk size when streaming large payloads across `GJRPC01` frames (64 KiB).
pub const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Credit window unit size in bytes (4 KiB per credit permit).
pub const CREDIT_UNIT_BYTES: usize = 4096;

/// Default per-connection initial credit window (16 MiB = 4096 * 4 KiB units).
pub const DEFAULT_WINDOW_BYTES: usize = 16 * 1024 * 1024;

/// TLS ALPN protocol identifier for `:7000` `GJRPC01` (QUIC & TCP mux).
pub const ALPN_GJRPC01: &[u8] = b"gamja-gjrpc01";

pub const QOS_MASK: u8 = 0b0000_0011;
pub const FLAG_RESPONSE: u8 = 1 << 2;
pub const FLAG_ERROR: u8 = 1 << 3;
pub const FLAG_FIN: u8 = 1 << 4;
pub const FLAG_CREDIT: u8 = 1 << 5;
const RESERVED_FLAGS_MASK: u8 = 0b1100_0000;

/// 3-tier deterministic QoS priority class encoded in `GJRPC01` header bits `0..2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum QosTier {
    /// Quorum consensus, fencing, heartbeats, failover/promote, tree/liveness.
    P0 = 0,
    /// Foreground data/table/vector/filesystem/objects/block/blob/state/catalog/metadata.
    P1 = 1,
    /// Background replication shards, erasure scrub, GC, telemetry, compaction.
    P2 = 2,
}

impl TryFrom<u8> for QosTier {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value & QOS_MASK {
            0 => Ok(Self::P0),
            1 => Ok(Self::P1),
            2 => Ok(Self::P2),
            _ => Err(Error::Corruption("invalid GJRPC01 QoS tier".into())),
        }
    }
}

/// Deterministic `:7000` `GJRPC01` opcodes (`[5]` in 16-byte frame header).
pub mod opcode {
    pub const CREDIT: u8 = 0x00;

    // P0: Consensus / fencing / liveness / admin-promote / tree / control
    pub const QUORUM_REPLICATE: u8 = 0x10;
    pub const QUORUM_FENCE: u8 = 0x11;
    pub const QUORUM_FETCH: u8 = 0x12;
    pub const AGENT_STATUS: u8 = 0x13;
    pub const AGENT_ADMIN: u8 = 0x14;
    pub const CONTROL: u8 = 0x15;

    // P1: Foreground data & metadata planes
    pub const BLOCK: u8 = 0x20;
    pub const BLOCK_READ: u8 = 0x21;
    pub const BLOCK_ADMIN: u8 = 0x22;
    pub const OBJECTS: u8 = 0x23;
    pub const OBJECTS_READ: u8 = 0x24;
    pub const OBJECTS_WRITE: u8 = 0x25;
    pub const OBJECTS_ACTIVATION: u8 = 0x26;
    pub const OBJECTS_CLONE: u8 = 0x27;
    pub const FILES: u8 = 0x28;
    pub const FILES_READ: u8 = 0x29;
    pub const FILES_WRITE: u8 = 0x2A;
    pub const STATE: u8 = 0x2B;
    pub const CATALOG: u8 = 0x2C;
    pub const METADATA: u8 = 0x2D;
    pub const BLOB_PREPARE: u8 = 0x2E;
    pub const BLOB_READ: u8 = 0x2F;
    pub const BLOB_APPLY: u8 = 0x30;
    pub const TABLE_OP: u8 = 0x31;
    pub const TABLE_SPLIT: u8 = 0x32;

    // P2: Background EC shards / scrub / GC / telemetry / vector compaction
    pub const SHARD_PUT: u8 = 0x40;
    pub const SHARD_GET: u8 = 0x41;
    pub const SHARD_GET_RANGE: u8 = 0x42;
    pub const SHARD_HEAD: u8 = 0x43;
    pub const SHARD_DELETE: u8 = 0x44;
    pub const AGENT_TELEMETRY: u8 = 0x45;
    pub const TABLE_ADMIN: u8 = 0x46;

    pub const CUSTOM_PATH: u8 = 0xFF;
}

/// Fixed 16-byte `GJRPC01` binary frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub qos: QosTier,
    pub flags: u8,
    pub opcode: u8,
    pub stream_id: u32,
    pub payload_len: u32,
    pub credit_window: u16,
}

impl FrameHeader {
    pub fn new(
        qos: QosTier,
        flags: u8,
        opcode: u8,
        stream_id: u32,
        payload_len: u32,
        credit_window: u16,
    ) -> Result<Self> {
        if (flags & (QOS_MASK | RESERVED_FLAGS_MASK)) != 0 {
            return Err(Error::InvalidArgument("invalid GJRPC01 frame flags"));
        }
        if payload_len as usize > MAX_FRAME_BODY {
            return Err(Error::ResourceExhausted(
                "GJRPC01 frame payload exceeds MAX_FRAME_BODY".into(),
            ));
        }
        if (flags & FLAG_CREDIT) != 0 {
            if payload_len != 0 {
                return Err(Error::InvalidArgument(
                    "GJRPC01 credit frame must have empty payload",
                ));
            }
        } else if stream_id == 0 {
            return Err(Error::InvalidArgument(
                "GJRPC01 data frame requires non-zero stream_id",
            ));
        }
        Ok(Self {
            qos,
            flags,
            opcode,
            stream_id,
            payload_len,
            credit_window,
        })
    }

    pub fn credit(credit_window: u16) -> Self {
        Self {
            qos: QosTier::P0,
            flags: FLAG_CREDIT,
            opcode: opcode::CREDIT,
            stream_id: 0,
            payload_len: 0,
            credit_window,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_BYTES] {
        let mut buf = [0u8; HEADER_BYTES];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = (self.qos as u8) | (self.flags & !(QOS_MASK | RESERVED_FLAGS_MASK));
        buf[5] = self.opcode;
        buf[6..10].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[10..14].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[14..16].copy_from_slice(&self.credit_window.to_be_bytes());
        buf
    }

    pub fn decode(raw: &[u8; HEADER_BYTES]) -> Result<Self> {
        if raw[0..4] != MAGIC {
            return Err(Error::Corruption("invalid GJRPC01 frame magic".into()));
        }
        let flags_qos = raw[4];
        if (flags_qos & RESERVED_FLAGS_MASK) != 0 {
            return Err(Error::Corruption(
                "non-zero reserved flags in GJRPC01 header".into(),
            ));
        }
        let qos = QosTier::try_from(flags_qos)?;
        let flags = flags_qos & !QOS_MASK;
        let opcode = raw[5];
        let stream_id = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
        let payload_len = u32::from_be_bytes([raw[10], raw[11], raw[12], raw[13]]);
        let credit_window = u16::from_be_bytes([raw[14], raw[15]]);

        if payload_len as usize > MAX_FRAME_BODY {
            return Err(Error::Corruption(
                "GJRPC01 frame payload exceeds MAX_FRAME_BODY".into(),
            ));
        }
        if (flags & FLAG_CREDIT) != 0 {
            if payload_len != 0 {
                return Err(Error::Corruption(
                    "GJRPC01 credit frame carried non-zero payload".into(),
                ));
            }
        } else if stream_id == 0 {
            return Err(Error::Corruption(
                "GJRPC01 RPC frame missing stream_id".into(),
            ));
        }

        Ok(Self {
            qos,
            flags,
            opcode,
            stream_id,
            payload_len,
            credit_window,
        })
    }

    pub fn is_response(&self) -> bool {
        (self.flags & FLAG_RESPONSE) != 0
    }

    #[allow(dead_code)]
    pub fn is_error(&self) -> bool {
        (self.flags & FLAG_ERROR) != 0
    }

    pub fn is_fin(&self) -> bool {
        (self.flags & FLAG_FIN) != 0
    }

    pub fn is_credit(&self) -> bool {
        (self.flags & FLAG_CREDIT) != 0
    }
}

/// Request routing & header envelope carried at the start of a `GJRPC01` request stream.
///
/// Binary layout inside the stream's opening payload prefix:
/// `[head_len: u32 BE][path_len: u16 BE][path_utf8][has_len: u8][declared_len: u64 BE if 1]`
/// `[hdr_count: u8][(name_len: u16 BE, name, val_len: u16 BE, val)...]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead {
    pub path: String,
    pub declared_len: Option<u64>,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl RequestHead {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_parts(path: &str, declared_len: Option<u64>, headers: &HeaderMap) -> Result<Self> {
        validate_path(path)?;
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument("too many RPC request headers"));
        }
        let mut out = Vec::with_capacity(headers.len());
        for (name, val) in headers {
            out.push((name.as_str().to_owned(), val.as_bytes().to_vec()));
        }
        Ok(Self {
            path: path.to_owned(),
            declared_len,
            headers: out,
        })
    }

    /// Encode a request head directly from borrowed parts into a single `Bytes` allocation
    /// without materializing intermediate `String`/`Vec<u8>` header pairs.
    pub fn encode_parts(
        path: &str,
        declared_len: Option<u64>,
        headers: &HeaderMap,
    ) -> Result<Bytes> {
        validate_path(path)?;
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument("too many RPC request headers"));
        }
        encode_request_head_iter(
            path,
            declared_len,
            headers.len(),
            headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_path(&self.path)?;
        if self.headers.len() > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument("too many RPC request headers"));
        }
        let encoded = encode_request_head_iter(
            &self.path,
            self.declared_len,
            self.headers.len(),
            self.headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_slice())),
        )?;
        Ok(encoded.to_vec())
    }

    /// Decode `[head_len: u32 BE][head_bytes]` from `bytes`, returning `(head, total_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 4 {
            return Err(Error::InvalidArgument(
                "truncated GJRPC01 request head length",
            ));
        }
        let head_len = model::binary::read_u32_be(&bytes[..4])? as usize;
        if head_len == 0 || head_len > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument("GJRPC01 request head exceeds limit"));
        }
        let total = 4usize
            .checked_add(head_len)
            .ok_or(Error::InvalidArgument("GJRPC01 head overflow"))?;
        if bytes.len() < total {
            return Err(Error::InvalidArgument("truncated GJRPC01 request head"));
        }
        let mut cur = ByteCursor::new(&bytes[4..total]);
        let path_len = cur.read_u16_be()? as usize;
        if path_len == 0 || path_len > 64 || cur.len() < path_len {
            return Err(Error::InvalidArgument("invalid GJRPC01 request path"));
        }
        let path = cur
            .read_str(path_len)
            .map_err(|_| Error::InvalidArgument("non-UTF8 GJRPC01 request path"))?
            .to_owned();
        validate_path(&path)?;

        let has_len = cur.read_u8()?;
        let declared_len = match has_len {
            0 => None,
            1 => Some(cur.read_u64_be()?),
            _ => {
                return Err(Error::InvalidArgument(
                    "invalid GJRPC01 declared length flag",
                ));
            }
        };

        let hdr_count = usize::from(cur.read_u8()?);
        if hdr_count > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument("too many GJRPC01 headers"));
        }
        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let nlen = cur.read_u16_be()? as usize;
            if nlen == 0 || nlen > 256 || cur.len() < nlen {
                return Err(Error::InvalidArgument("invalid GJRPC01 header name"));
            }
            let name = cur
                .read_str(nlen)
                .map_err(|_| Error::InvalidArgument("non-UTF8 GJRPC01 header name"))?
                .to_owned();
            let vlen = cur.read_u16_be()? as usize;
            if cur.len() < vlen {
                return Err(Error::InvalidArgument("invalid GJRPC01 header value"));
            }
            let val = cur.read_slice(vlen)?.to_vec();
            headers.push((name, val));
        }
        cur.finish()
            .map_err(|_| Error::InvalidArgument("trailing bytes in GJRPC01 request head"))?;
        Ok((
            Self {
                path,
                declared_len,
                headers,
            },
            total,
        ))
    }

    pub fn to_header_map(&self) -> Result<HeaderMap> {
        let mut map = HeaderMap::with_capacity(self.headers.len());
        for (name, val) in &self.headers {
            let hname = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error::InvalidArgument("invalid RPC header name"))?;
            let hval = hyper::header::HeaderValue::from_bytes(val)
                .map_err(|_| Error::InvalidArgument("invalid RPC header value"))?;
            map.append(hname, hval);
        }
        Ok(map)
    }
}

/// Response status & header envelope carried at the start of a `GJRPC01` response stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl ResponseHead {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_parts(status: u16, headers: &HeaderMap) -> Result<Self> {
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::Corruption("too many RPC response headers".into()));
        }
        let mut out = Vec::with_capacity(headers.len());
        for (name, val) in headers {
            if name.as_str().eq_ignore_ascii_case("content-type") {
                continue;
            }
            out.push((name.as_str().to_owned(), val.as_bytes().to_vec()));
        }
        Ok(Self {
            status,
            headers: out,
        })
    }

    /// Encode a response head directly from borrowed parts into a single `Bytes` allocation
    /// without materializing intermediate `String`/`Vec<u8>` header pairs.
    pub fn encode_parts(status: u16, headers: &HeaderMap) -> Result<Bytes> {
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::Corruption("too many RPC response headers".into()));
        }
        let filtered_count = headers
            .iter()
            .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
            .count();
        encode_response_head_iter(
            status,
            filtered_count,
            headers
                .iter()
                .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.headers.len() > limits::HEADER_COUNT {
            return Err(Error::Corruption("too many RPC response headers".into()));
        }
        let encoded = encode_response_head_iter(
            self.status,
            self.headers.len(),
            self.headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_slice())),
        )?;
        Ok(encoded.to_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 2 {
            return Err(Error::Corruption(
                "truncated GJRPC01 response head length".into(),
            ));
        }
        let head_len = model::binary::read_u16_be(&bytes[..2])? as usize;
        if !(3..=limits::HEADER_BYTES).contains(&head_len) {
            return Err(Error::Corruption(
                "invalid GJRPC01 response head length".into(),
            ));
        }
        let total = 2 + head_len;
        if bytes.len() < total {
            return Err(Error::Corruption("truncated GJRPC01 response head".into()));
        }
        let mut cur = ByteCursor::new(&bytes[2..total]);
        let status = cur.read_u16_be()?;
        let hdr_count = usize::from(cur.read_u8()?);
        if hdr_count > limits::HEADER_COUNT {
            return Err(Error::Corruption(
                "too many GJRPC01 response headers".into(),
            ));
        }
        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let nlen = cur.read_u16_be()? as usize;
            if nlen == 0 || nlen > 256 || cur.len() < nlen {
                return Err(Error::Corruption(
                    "invalid GJRPC01 response header name".into(),
                ));
            }
            let name = cur
                .read_str(nlen)
                .map_err(|_| Error::Corruption("non-UTF8 GJRPC01 response header name".into()))?
                .to_owned();
            let vlen = cur.read_u16_be()? as usize;
            if cur.len() < vlen {
                return Err(Error::Corruption(
                    "invalid GJRPC01 response header value".into(),
                ));
            }
            let val = cur.read_slice(vlen)?.to_vec();
            headers.push((name, val));
        }
        cur.finish()?;
        Ok((Self { status, headers }, total))
    }

    pub fn to_header_map(&self) -> Result<HeaderMap> {
        let mut map = HeaderMap::with_capacity(self.headers.len());
        for (name, val) in &self.headers {
            let hname = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error::Corruption("invalid RPC response header name".into()))?;
            let hval = hyper::header::HeaderValue::from_bytes(val)
                .map_err(|_| Error::Corruption("invalid RPC response header value".into()))?;
            map.append(hname, hval);
        }
        Ok(map)
    }
}

fn encode_request_head_iter<'a>(
    path: &str,
    declared_len: Option<u64>,
    header_count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(68 + path.len());
    out.put_u32(0);
    out.put_u16(path.len() as u16);
    out.extend_from_slice(path.as_bytes());
    match declared_len {
        Some(len) => {
            out.put_u8(1);
            out.put_u64(len);
        }
        None => out.put_u8(0),
    }
    out.put_u8(header_count as u8);
    for (name, val) in headers {
        if name.is_empty() || name.len() > 256 || val.len() > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument("RPC header exceeds bounds"));
        }
        out.put_u16(name.len() as u16);
        out.extend_from_slice(name.as_bytes());
        out.put_u16(val.len() as u16);
        out.extend_from_slice(val);
        if out.len() - 4 > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument("RPC request head exceeds limit"));
        }
    }
    let body_len = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&body_len.to_be_bytes());
    Ok(out.freeze())
}

fn encode_response_head_iter<'a>(
    status: u16,
    header_count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(18 + header_count * 24);
    out.put_u16(0);
    out.put_u16(status);
    out.put_u8(header_count as u8);
    for (name, val) in headers {
        if name.is_empty() || name.len() > 256 || val.len() > limits::HEADER_BYTES {
            return Err(Error::Corruption(
                "RPC response header exceeds bounds".into(),
            ));
        }
        out.put_u16(name.len() as u16);
        out.extend_from_slice(name.as_bytes());
        out.put_u16(val.len() as u16);
        out.extend_from_slice(val);
        if out.len() - 2 > limits::HEADER_BYTES {
            return Err(Error::Corruption("RPC response head exceeds limit".into()));
        }
    }
    let body_len = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&body_len.to_be_bytes());
    Ok(out.freeze())
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 64 || !path.starts_with('/') || path.contains('?') {
        return Err(Error::InvalidArgument("invalid RPC path"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
