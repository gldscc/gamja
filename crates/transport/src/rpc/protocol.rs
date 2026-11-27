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
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Response};
use model::{Error, Result};
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::sync::mpsc;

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

    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some((prev_head, prev_body)) = pending.take() {
            emit_response_pair(
                sink,
                qos,
                base_flags,
                req_hdr.opcode,
                req_hdr.stream_id,
                credit_gate,
                prev_head,
                prev_body,
                false,
            )
            .await?;
        }
        let prefix = head_pending.take().unwrap_or_default();
        pending = Some((prefix, data));
    }

    let (final_head, final_body) = pending
        .or_else(|| head_pending.map(|h| (h, Bytes::new())))
        .unwrap_or_default();
    emit_response_pair(
        sink,
        qos,
        base_flags,
        req_hdr.opcode,
        req_hdr.stream_id,
        credit_gate,
        final_head,
        final_body,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn emit_response_pair<S: FrameEmit>(
    sink: &mut S,
    qos: QosTier,
    base_flags: u8,
    opcode: u8,
    stream_id: u32,
    credit_gate: &CreditGate,
    head: Bytes,
    body: Bytes,
    is_final: bool,
) -> Result<()> {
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

/// Emit an inline request (`head_bytes` + `body`) as zero-copy [`FrameParts`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_inline_request<S: FrameEmit>(
    sink: &mut S,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    window: impl Fn() -> u16,
    head_bytes: Bytes,
    body: Bytes,
) -> Result<()> {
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
        tx: std::sync::mpsc::SyncSender<Result<Bytes>>,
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

    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
    if !first_body.is_empty() && tx.send(Ok(first_body)).is_err() {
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
pub(crate) fn forward_response_frame(
    tx: &std::sync::mpsc::SyncSender<Result<Bytes>>,
    frame_hdr: &FrameHeader,
    data: Bytes,
    expected_stream: u32,
    mismatch_msg: &'static str,
) -> bool {
    if !frame_hdr.is_response() || frame_hdr.stream_id != expected_stream {
        let _ = tx.send(Err(Error::Corruption(mismatch_msg.into())));
        return true;
    }
    if !data.is_empty() && tx.send(Ok(data)).is_err() {
        return true;
    }
    frame_hdr.is_fin()
}
