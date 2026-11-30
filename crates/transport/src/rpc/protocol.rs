//! Shared `GJRPC01` frame/QoS/credit protocol helpers for QUIC and TCP Mux transports.

use super::{
    RpcResponse, RpcResponseBody,
    frame::{
        FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader, MAX_FRAME_BODY, QosTier, RequestHead,
        ResponseHead, STREAM_CHUNK_BYTES,
    },
    qos::{CreditGate, tier_for_opcode},
};
use crate::server::ResponseBody;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{HeaderMap, Response};
use model::{Error, Result};
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};

use super::frame::HEADER_BYTES;

/// Maximum `BytesMut` capacity retained per connection/stream reader between frames (512 KiB).
pub(crate) const RETAINED_READ_BUF_CAP: usize = 512 * 1024;

/// Transport-specific timeout/EOF error messages for [`read_frame_with_buf`].
pub(crate) struct FrameReadErrorMessages {
    pub(crate) header_timeout: &'static str,
    pub(crate) header_eof: &'static str,
    pub(crate) body_timeout: &'static str,
    pub(crate) body_eof: &'static str,
}

/// Read a single `GJRPC01` wire frame using a caller-owned reusable `BytesMut` buffer,
/// avoiding per-frame `BytesMut::zeroed` initialization and heap reallocations.
pub(crate) async fn read_frame_with_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
    msgs: &FrameReadErrorMessages,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    tokio::time::timeout(timeout, reader.read_exact(&mut raw_hdr))
        .await
        .map_err(|_| Error::OutcomeUnknown(msgs.header_timeout.into()))?
        .map_err(|_| Error::OutcomeUnknown(msgs.header_eof.into()))?;
    let hdr = FrameHeader::decode(&raw_hdr)?;
    let payload_len = hdr.payload_len as usize;
    if payload_len == 0 {
        return Ok((hdr, Bytes::new()));
    }
    buf.clear();
    buf.reserve(payload_len);
    if buf.capacity() > RETAINED_READ_BUF_CAP && payload_len <= RETAINED_READ_BUF_CAP {
        *buf = BytesMut::with_capacity(payload_len);
    }
    tokio::time::timeout(timeout, async {
        while buf.len() < payload_len {
            let remaining = (payload_len - buf.len()) as u64;
            // Cap read_buf to `remaining` so pipelined bytes from subsequent frames stay in `reader`.
            let n = (&mut *reader).take(remaining).read_buf(buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading GJRPC01 frame body",
                ));
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown(msgs.body_timeout.into()))?
    .map_err(|_| Error::OutcomeUnknown(msgs.body_eof.into()))?;

    let payload = buf.split_to(payload_len).freeze();
    if payload_len > RETAINED_READ_BUF_CAP || buf.capacity() > RETAINED_READ_BUF_CAP {
        *buf = BytesMut::new();
    }
    Ok((hdr, payload))
}

/// Async sink for emitting zero-copy `GJRPC01` [`FrameParts`] across QUIC or TCP Mux.
pub(crate) trait FrameEmit {
    async fn emit(&mut self, parts: FrameParts) -> Result<()>;
}

/// Zero-copy frame payload composed of up to two `Bytes` segments (e.g. head + body)
/// written via vectored I/O without intermediate buffer concatenation.
#[derive(Clone, Debug)]
pub(crate) struct FrameParts {
    pub(crate) header: FrameHeader,
    pub(crate) head: Bytes,
    pub(crate) body: Bytes,
}

impl FrameParts {
    pub(crate) fn new(header: FrameHeader, head: Bytes, body: Bytes) -> Self {
        Self { header, head, body }
    }

    pub(crate) fn empty(header: FrameHeader) -> Self {
        Self {
            header,
            head: Bytes::new(),
            body: Bytes::new(),
        }
    }

    pub(crate) fn single(header: FrameHeader, data: Bytes) -> Self {
        Self {
            header,
            head: data,
            body: Bytes::new(),
        }
    }

    pub(crate) fn total_payload_len(&self) -> usize {
        self.head.len() + self.body.len()
    }
}

/// Allocate the next non-zero `GJRPC01` stream identifier.
pub(crate) fn alloc_stream_id(counter: &AtomicU32) -> u32 {
    loop {
        let id = counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Decode and validate the opening [`RequestHead`] and HTTP headers of a request stream.
pub(crate) fn decode_inbound_request(payload: &Bytes) -> Result<(RequestHead, HeaderMap, Bytes)> {
    let (req_head, head_consumed) = RequestHead::decode(payload)
        .map_err(|_| Error::InvalidArgument("invalid GJRPC01 request head"))?;
    let headers = req_head
        .to_header_map()
        .map_err(|_| Error::InvalidArgument("invalid GJRPC01 headers"))?;
    let first_body = payload.slice(head_consumed..);
    Ok((req_head, headers, first_body))
}

/// Drain a server [`Response<ResponseBody>`] into zero-copy `GJRPC01` [`FrameParts`]
/// without concatenating response head + body into intermediate `Vec` buffers.
pub(crate) async fn stream_response_frames<S: FrameEmit>(
    sink: &mut S,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
    credit_gate: &CreditGate,
) -> Result<()> {
    let status = response.status().as_u16();
    let base_flags = FLAG_RESPONSE
        | if (200..300).contains(&status) {
            0
        } else {
            FLAG_ERROR
        };
    let qos = tier_for_opcode(req_hdr.opcode);
    let head_bytes = ResponseHead::encode_parts(status, response.headers())?;

    let mut body = response.into_body();
    let mut head_pending: Option<Bytes> = Some(head_bytes);
    let mut pending: Option<(Bytes, Bytes)> = None;
    let target = ResponseStreamTarget {
        qos,
        base_flags,
        opcode: req_hdr.opcode,
        stream_id: req_hdr.stream_id,
        credit_gate,
    };

    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some((prev_head, prev_body)) = pending.take() {
            emit_response_pair(sink, &target, prev_head, prev_body, false).await?;
        }
        let prefix = head_pending.take().unwrap_or_default();
        pending = Some((prefix, data));
    }

    let (final_head, final_body) = pending
        .or_else(|| head_pending.map(|h| (h, Bytes::new())))
        .unwrap_or_default();
    emit_response_pair(sink, &target, final_head, final_body, true).await
}

struct ResponseStreamTarget<'a> {
    qos: QosTier,
    base_flags: u8,
    opcode: u8,
    stream_id: u32,
    credit_gate: &'a CreditGate,
}

async fn emit_response_pair<S: FrameEmit>(
    sink: &mut S,
    target: &ResponseStreamTarget<'_>,
    head: Bytes,
    body: Bytes,
    is_final: bool,
) -> Result<()> {
    let ResponseStreamTarget {
        qos,
        base_flags,
        opcode,
        stream_id,
        credit_gate,
    } = *target;
    let total_len = head.len() + body.len();
    if total_len <= MAX_FRAME_BODY {
        let flags = base_flags | if is_final { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(
            qos,
            flags,
            opcode,
            stream_id,
            total_len as u32,
            credit_gate.window_units(),
        )?;
        return sink.emit(FrameParts::new(hdr, head, body)).await;
    }

    if !head.is_empty() {
        let hdr = FrameHeader::new(
            qos,
            base_flags,
            opcode,
            stream_id,
            head.len() as u32,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::single(hdr, head)).await?;
    }

    let step = if is_final {
        STREAM_CHUNK_BYTES
    } else {
        MAX_FRAME_BODY
    };
    let mut offset = 0usize;
    let total = body.len();
    if total == 0 && is_final {
        let hdr = FrameHeader::new(
            qos,
            base_flags | FLAG_FIN,
            opcode,
            stream_id,
            0,
            credit_gate.window_units(),
        )?;
        return sink.emit(FrameParts::empty(hdr)).await;
    }
    while offset < total {
        let end = (offset + step).min(total);
        let fin = if is_final && end == total {
            FLAG_FIN
        } else {
            0
        };
        let hdr = FrameHeader::new(
            qos,
            base_flags | fin,
            opcode,
            stream_id,
            (end - offset) as u32,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::single(hdr, body.slice(offset..end)))
            .await?;
        offset = end;
    }
    Ok(())
}

/// Build the opening upload frame (`head_bytes` + optional first chunk) without copying.
/// Returns `(first_frame, deferred_overflow_chunk, eof)`.
pub(crate) async fn next_upload_first_frame(
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    window: u16,
    head_bytes: Bytes,
    rx: &mut mpsc::Receiver<Result<Bytes>>,
) -> Result<(FrameParts, Option<Bytes>, bool)> {
    let mut first_body = Bytes::new();
    let mut eof = false;
    match rx.recv().await {
        Some(Ok(chunk)) => first_body = chunk,
        Some(Err(err)) => return Err(err),
        None => eof = true,
    }
    let total = head_bytes.len() + first_body.len();
    if total <= MAX_FRAME_BODY {
        let flags = if eof { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(qos, flags, opcode, stream_id, total as u32, window)?;
        Ok((FrameParts::new(hdr, head_bytes, first_body), None, eof))
    } else {
        let hdr = FrameHeader::new(qos, 0, opcode, stream_id, head_bytes.len() as u32, window)?;
        Ok((FrameParts::single(hdr, head_bytes), Some(first_body), false))
    }
}

/// Parameters for emitting an inline `GJRPC01` request across one or more zero-copy frames.
pub(crate) struct InlineRequest {
    pub(crate) qos: QosTier,
    pub(crate) opcode: u8,
    pub(crate) stream_id: u32,
    pub(crate) head_bytes: Bytes,
    pub(crate) body: Bytes,
}

/// Emit an inline request (`head_bytes` + `body`) as zero-copy [`FrameParts`].
pub(crate) async fn emit_inline_request<S: FrameEmit>(
    sink: &mut S,
    req: InlineRequest,
    window: impl Fn() -> u16,
) -> Result<()> {
    let InlineRequest {
        qos,
        opcode,
        stream_id,
        head_bytes,
        body,
    } = req;
    let total = head_bytes.len() + body.len();
    if total <= MAX_FRAME_BODY {
        let hdr = FrameHeader::new(qos, FLAG_FIN, opcode, stream_id, total as u32, window())?;
        return sink.emit(FrameParts::new(hdr, head_bytes, body)).await;
    }

    let first_hdr = FrameHeader::new(qos, 0, opcode, stream_id, head_bytes.len() as u32, window())?;
    sink.emit(FrameParts::single(first_hdr, head_bytes)).await?;

    let mut offset = 0usize;
    let body_len = body.len();
    while offset < body_len {
        let end = (offset + STREAM_CHUNK_BYTES).min(body_len);
        let fin = if end == body_len { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(qos, fin, opcode, stream_id, (end - offset) as u32, window())?;
        sink.emit(FrameParts::single(hdr, body.slice(offset..end)))
            .await?;
        offset = end;
    }
    Ok(())
}

/// State returned when opening a `GJRPC01` response stream from its first frame.
pub(crate) enum ResponseOpen {
    Buffered(RpcResponse),
    Streaming {
        tx: mpsc::Sender<Result<Bytes>>,
        response: RpcResponse,
    },
}

/// Validate the first response frame, decode [`ResponseHead`], and open a buffered or streaming [`RpcResponse`].
pub(crate) fn open_response_stream(
    hdr: FrameHeader,
    payload: Bytes,
    expected_stream: u32,
) -> Result<ResponseOpen> {
    if !hdr.is_response() || hdr.stream_id != expected_stream {
        return Err(Error::Corruption("invalid GJRPC01 response frame".into()));
    }
    let (resp_head, consumed) = ResponseHead::decode(&payload)?;
    let headers = resp_head.to_header_map()?;
    let first_body = payload.slice(consumed..);

    if hdr.is_fin() {
        return Ok(ResponseOpen::Buffered(RpcResponse::buffered(
            resp_head.status,
            headers,
            first_body,
        )));
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes>>(4);
    if !first_body.is_empty() && tx.try_send(Ok(first_body)).is_err() {
        return Err(Error::OutcomeUnknown("RPC response receiver closed".into()));
    }
    Ok(ResponseOpen::Streaming {
        tx,
        response: RpcResponse {
            status: resp_head.status,
            headers,
            body: RpcResponseBody::stream(rx),
        },
    })
}

/// Forward a subsequent response frame to the streaming [`RpcResponseBody`] channel.
/// Returns `true` when the stream has terminated (either cleanly on FIN or due to error/close).
pub(crate) async fn forward_response_frame(
    tx: &mpsc::Sender<Result<Bytes>>,
    frame_hdr: &FrameHeader,
    data: Bytes,
    expected_stream: u32,
    mismatch_msg: &'static str,
) -> bool {
    if !frame_hdr.is_response() || frame_hdr.stream_id != expected_stream {
        let _ = tx.send(Err(Error::Corruption(mismatch_msg.into()))).await;
        return true;
    }
    if !data.is_empty() && tx.send(Ok(data)).await.is_err() {
        return true;
    }
    frame_hdr.is_fin()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::frame::opcode;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn read_frame_with_buf_reuses_and_shrinks_without_corrupting_pipelined_frames() {
        let (mut client_w, mut server_r) = tokio::io::duplex(2 * 1024 * 1024);
        let small_a = Bytes::from(vec![0x11u8; 128]);
        let large = Bytes::from(
            (0..(RETAINED_READ_BUF_CAP + 4096))
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let small_b = Bytes::from(vec![0x33u8; 256]);

        let frames = [
            (
                FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::CONTROL, 1, 0, 64).unwrap(),
                Bytes::new(),
            ),
            (
                FrameHeader::new(
                    QosTier::P1,
                    FLAG_FIN,
                    opcode::OBJECTS_READ,
                    2,
                    small_a.len() as u32,
                    64,
                )
                .unwrap(),
                small_a.clone(),
            ),
            (
                FrameHeader::new(
                    QosTier::P1,
                    FLAG_FIN,
                    opcode::OBJECTS_WRITE,
                    3,
                    large.len() as u32,
                    64,
                )
                .unwrap(),
                large.clone(),
            ),
            (
                FrameHeader::new(
                    QosTier::P0,
                    FLAG_FIN,
                    opcode::AGENT_STATUS,
                    4,
                    small_b.len() as u32,
                    64,
                )
                .unwrap(),
                small_b.clone(),
            ),
        ];

        let writer = tokio::spawn(async move {
            for (hdr, body) in &frames {
                client_w.write_all(&hdr.encode()).await.unwrap();
                if !body.is_empty() {
                    client_w.write_all(body).await.unwrap();
                }
            }
            client_w.flush().await.unwrap();
        });

        let msgs = FrameReadErrorMessages {
            header_timeout: "hdr timeout",
            header_eof: "hdr eof",
            body_timeout: "body timeout",
            body_eof: "body eof",
        };
        let mut buf = BytesMut::new();
        let timeout = Duration::from_secs(5);

        let (h0, p0) = read_frame_with_buf(&mut server_r, &mut buf, timeout, &msgs)
            .await
            .unwrap();
        assert_eq!(h0.stream_id, 1);
        assert!(p0.is_empty());

        let (h1, p1) = read_frame_with_buf(&mut server_r, &mut buf, timeout, &msgs)
            .await
            .unwrap();
        assert_eq!(h1.stream_id, 2);
        assert_eq!(p1, small_a);

        let (h2, p2) = read_frame_with_buf(&mut server_r, &mut buf, timeout, &msgs)
            .await
            .unwrap();
        assert_eq!(h2.stream_id, 3);
        assert_eq!(p2, large);
        assert!(
            buf.capacity() <= RETAINED_READ_BUF_CAP,
            "oversized read buffer must shrink below RETAINED_READ_BUF_CAP"
        );

        let (h3, p3) = read_frame_with_buf(&mut server_r, &mut buf, timeout, &msgs)
            .await
            .unwrap();
        assert_eq!(h3.stream_id, 4);
        assert_eq!(p3, small_b);
        assert!(buf.capacity() <= RETAINED_READ_BUF_CAP);

        writer.await.unwrap();
    }

    struct VecSink(Vec<FrameParts>);

    impl FrameEmit for VecSink {
        async fn emit(&mut self, parts: FrameParts) -> Result<()> {
            self.0.push(parts);
            Ok(())
        }
    }

    #[tokio::test]
    async fn emit_inline_request_handles_empty_single_and_multi_frame() {
        // 0-byte inline body
        let mut sink = VecSink(Vec::new());
        emit_inline_request(
            &mut sink,
            InlineRequest {
                qos: QosTier::P1,
                opcode: opcode::CONTROL,
                stream_id: 10,
                head_bytes: Bytes::from_static(b"head"),
                body: Bytes::new(),
            },
            || 64,
        )
        .await
        .unwrap();
        assert_eq!(sink.0.len(), 1);
        assert!(sink.0[0].header.is_fin());
        assert_eq!(sink.0[0].head, Bytes::from_static(b"head"));
        assert!(sink.0[0].body.is_empty());

        // Single-frame inline body
        let mut sink = VecSink(Vec::new());
        let body = Bytes::from(vec![0x5Au8; 1024]);
        emit_inline_request(
            &mut sink,
            InlineRequest {
                qos: QosTier::P1,
                opcode: opcode::OBJECTS_WRITE,
                stream_id: 11,
                head_bytes: Bytes::from_static(b"head"),
                body: body.clone(),
            },
            || 64,
        )
        .await
        .unwrap();
        assert_eq!(sink.0.len(), 1);
        assert!(sink.0[0].header.is_fin());
        assert_eq!(sink.0[0].body, body);

        // Multi-frame overflow (> MAX_FRAME_BODY)
        let mut sink = VecSink(Vec::new());
        let big = Bytes::from(vec![0x7Cu8; MAX_FRAME_BODY + 128]);
        emit_inline_request(
            &mut sink,
            InlineRequest {
                qos: QosTier::P1,
                opcode: opcode::OBJECTS_WRITE,
                stream_id: 12,
                head_bytes: Bytes::from_static(b"head"),
                body: big.clone(),
            },
            || 64,
        )
        .await
        .unwrap();
        assert!(sink.0.len() > 2);
        assert!(!sink.0[0].header.is_fin());
        assert!(sink.0.last().unwrap().header.is_fin());
        let mut reassembled = Vec::new();
        for part in &sink.0[1..] {
            reassembled.extend_from_slice(&part.head);
            reassembled.extend_from_slice(&part.body);
        }
        assert_eq!(reassembled, big.as_ref());
    }
}
