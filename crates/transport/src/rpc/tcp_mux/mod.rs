//! Multiplexed full-duplex TCP mTLS fallback (and loopback plaintext) transport for `GJRPC01`.
//!
//! Uses a single persistent TCP connection per peer with a 3-tier [`QosScheduler`] writer task
//! (`P0 > P1 > P2`) so critical quorum/fencing/heartbeat frames preempt queued `P2` frames on
//! the wire, vectored I/O (`write_vectored`) to avoid payload concatenation, plus [`CreditGate`]
//! backpressure integrating [`crate::server::MemoryReserve`].

pub mod client;

pub(crate) use client::TcpMuxClient;

use super::{
    frame::{DEFAULT_WINDOW_BYTES, FrameHeader, HEADER_BYTES, QosTier},
    protocol::{
        FrameEmit, FrameParts, FrameReadErrorMessages, decode_inbound_request, read_frame_with_buf,
        stream_response_frames,
    },
    qos::{CreditGate, QosScheduler},
};
use crate::server::{PeerConnection, ServerState, dispatch, limits::InboundBody};
use bytes::{Bytes, BytesMut};
use hyper::Response;
use model::{Error, Result};
use std::{collections::HashMap, io::IoSlice, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

const MAX_COALESCED_FRAMES: usize = 16;
const MAX_BATCH_FRAMES: usize = MAX_COALESCED_FRAMES + 1;
const MAX_BATCH_IOVECS: usize = MAX_BATCH_FRAMES * 3;
pub(crate) const MAX_CONCURRENT_STREAMS: usize = 1024;
pub(crate) const MAX_DISCARDING_STREAMS: usize = 2048;
pub(crate) const READER_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(50);
/// Per-stream server ingress buffer capacity (`128 * 64 KiB = 8 MiB`, matching `MAX_WRITE_GROUP_BYTES`),
/// large enough to absorb disk `fsync` bursts on active uploads without hitting `READER_BACKPRESSURE_TIMEOUT`
/// while still bounding per-stream memory and isolating genuinely stalled consumers.
const SERVER_STREAM_CHANNEL_CAPACITY: usize = 128;

const TCP_FRAME_ERRORS: FrameReadErrorMessages = FrameReadErrorMessages {
    header_timeout: "GJRPC01 TCP frame header timed out",
    header_eof: "GJRPC01 TCP connection closed",
    body_timeout: "GJRPC01 TCP frame body timed out",
    body_eof: "GJRPC01 TCP body interrupted",
};

pub(super) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    read_frame_with_buf(reader, buf, timeout, &TCP_FRAME_ERRORS).await
}

async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bufs: &mut [IoSlice<'_>],
) -> std::io::Result<()> {
    let mut slice_window = bufs;
    IoSlice::advance_slices(&mut slice_window, 0);
    while !slice_window.is_empty() {
        let written = writer.write_vectored(slice_window).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write vectored GJRPC01 frame batch",
            ));
        }
        IoSlice::advance_slices(&mut slice_window, written);
    }
    Ok(())
}

async fn write_frame_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &[FrameParts],
) -> std::io::Result<()> {
    for chunk in batch.chunks(MAX_BATCH_FRAMES) {
        let mut raw_headers = [[0u8; HEADER_BYTES]; MAX_BATCH_FRAMES];
        let mut iovecs: [IoSlice<'_>; MAX_BATCH_IOVECS] =
            std::array::from_fn(|_| IoSlice::new(&[]));
        let mut iovec_len = 0usize;
        for (idx, frame) in chunk.iter().enumerate() {
            raw_headers[idx] = frame.header.encode();
        }
        for (idx, frame) in chunk.iter().enumerate() {
            iovecs[iovec_len] = IoSlice::new(&raw_headers[idx]);
            iovec_len += 1;
            if !frame.head.is_empty() {
                iovecs[iovec_len] = IoSlice::new(&frame.head);
                iovec_len += 1;
            }
            if !frame.body.is_empty() {
                iovecs[iovec_len] = IoSlice::new(&frame.body);
                iovec_len += 1;
            }
        }
        write_all_vectored(writer, &mut iovecs[..iovec_len]).await?;
    }
    Ok(())
}

pub(super) async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    timeout: Duration,
) {
    let mut batch: Vec<FrameParts> = Vec::with_capacity(MAX_COALESCED_FRAMES + 1);
    'outer: while let Some(mut first) = sched.pop_async().await {
        batch.clear();
        if !try_consume_frame_credit_nonblocking(&first, &credit_gate) {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let credit_notified = credit_gate.send_credit_notified();
                tokio::pin!(credit_notified);
                credit_notified.as_mut().enable();

                let p0_notified = sched.p0_notified();
                tokio::pin!(p0_notified);
                p0_notified.as_mut().enable();

                if let Some(p0) = sched.try_pop_p0() {
                    let first_tier = first.header.qos;
                    sched.push_front(first_tier, first);
                    first = p0;
                    break;
                }
                if try_consume_frame_credit_nonblocking(&first, &credit_gate) {
                    break;
                }
                if sched.is_closed() {
                    break 'outer;
                }
                tokio::select! {
                    _ = &mut credit_notified => {}
                    _ = &mut p0_notified => {}
                    _ = tokio::time::sleep_until(deadline) => {
                        break 'outer;
                    }
                }
            }
        }
        batch.push(first);

        while batch.len() <= MAX_COALESCED_FRAMES {
            let Some(next) = sched.try_pop() else {
                break;
            };
            if !try_consume_frame_credit_nonblocking(&next, &credit_gate) {
                let next_tier = next.header.qos;
                sched.push_front(next_tier, next);
                break;
            }
            batch.push(next);
        }

        if write_frame_batch(&mut writer, &batch).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
    sched.close();
}

fn try_consume_frame_credit_nonblocking(frame: &FrameParts, credit_gate: &CreditGate) -> bool {
    let payload_len = frame.total_payload_len();
    frame.header.is_credit()
        || frame.header.qos == QosTier::P0
        || payload_len == 0
        || credit_gate.try_consume_send_credit(payload_len)
}

/// Server-side `GJRPC01` multiplexed TCP connection loop.
pub(crate) async fn serve_connection<S>(
    stream: S,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let timeout = state.config.request_timeout;
    let (reader, writer) = tokio::io::split(stream);
    let sched = Arc::new(QosScheduler::<FrameParts>::new());
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));

    let writer_sched = sched.clone();
    let writer_gate = credit_gate.clone();
    let writer_task = tokio::spawn(async move {
        run_writer(writer, writer_sched, writer_gate, timeout).await;
    });

    serve_connection_inner(
        reader,
        writer_task,
        sched,
        credit_gate,
        state,
        peer,
        timeout,
    )
    .await;
}

#[derive(Clone)]
enum StreamSink {
    Open {
        tx: mpsc::Sender<Result<Bytes>>,
        abort: tokio::task::AbortHandle,
    },
    Discarding,
}

struct ServerStreams {
    entries: HashMap<u32, StreamSink>,
    open_count: usize,
    discarding_count: usize,
}

impl ServerStreams {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            open_count: 0,
            discarding_count: 0,
        }
    }

    fn open_len(&self) -> usize {
        self.open_count
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn discarding_len(&self) -> usize {
        self.discarding_count
    }

    fn get(&self, stream_id: u32) -> Option<StreamSink> {
        self.entries.get(&stream_id).cloned()
    }

    fn insert_open(
        &mut self,
        stream_id: u32,
        tx: mpsc::Sender<Result<Bytes>>,
        abort: tokio::task::AbortHandle,
    ) {
        if let Some(prev) = self
            .entries
            .insert(stream_id, StreamSink::Open { tx, abort })
        {
            if matches!(prev, StreamSink::Discarding) {
                self.discarding_count -= 1;
                self.open_count += 1;
            }
        } else {
            self.open_count += 1;
        }
    }

    fn mark_discarding(&mut self, stream_id: u32) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(StreamSink::Discarding) => true,
            Some(slot @ StreamSink::Open { .. }) => {
                if self.discarding_count >= MAX_DISCARDING_STREAMS {
                    self.entries.remove(&stream_id);
                    self.open_count -= 1;
                    return false;
                }
                *slot = StreamSink::Discarding;
                self.open_count -= 1;
                self.discarding_count += 1;
                true
            }
            None => {
                if self.discarding_count >= MAX_DISCARDING_STREAMS {
                    return false;
                }
                self.entries.insert(stream_id, StreamSink::Discarding);
                self.discarding_count += 1;
                true
            }
        }
    }

    fn remove(&mut self, stream_id: u32) {
        if let Some(prev) = self.entries.remove(&stream_id) {
            match prev {
                StreamSink::Open { .. } => self.open_count -= 1,
                StreamSink::Discarding => self.discarding_count -= 1,
            }
        }
    }

    fn reap_closed_open(&mut self) -> bool {
        let closed_ids: Vec<u32> = self
            .entries
            .iter()
            .filter_map(|(&id, sink)| match sink {
                StreamSink::Open { tx, .. } if tx.is_closed() => Some(id),
                _ => None,
            })
            .collect();
        for id in closed_ids {
            if !self.mark_discarding(id) {
                return false;
            }
        }
        true
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.open_count = 0;
        self.discarding_count = 0;
    }
}

async fn deliver_server_stream_frame(
    tx: &mpsc::Sender<Result<Bytes>>,
    payload: Bytes,
) -> std::result::Result<(), bool> {
    match tx.try_send(Ok(payload)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(false),
        Err(mpsc::error::TrySendError::Full(item)) => {
            match tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, tx.send(item)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(false),
                Err(_) => Err(true),
            }
        }
    }
}

async fn serve_connection_inner<R: AsyncRead + Unpin>(
    mut reader: R,
    writer_task: tokio::task::JoinHandle<()>,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    timeout: Duration,
) {
    let peer = peer.map(Arc::new);
    let mut active_streams = ServerStreams::new();
    let mut request_tasks = tokio::task::JoinSet::new();
    let mut read_buf = BytesMut::new();

    loop {
        let mut reaped = false;
        while request_tasks.try_join_next().is_some() {
            reaped = true;
        }
        if reaped && active_streams.open_len() > 0 && !active_streams.reap_closed_open() {
            break;
        }
        if sched.is_closed() {
            break;
        }
        let frame = tokio::select! {
            _ = sched.closed() => break,
            res = read_frame(&mut reader, &mut read_buf, timeout) => match res {
                Ok(frame) => frame,
                Err(_) => break,
            }
        };
        let (hdr, payload) = frame;
        if hdr.credit_window > 0 {
            credit_gate.grant_send_credit(hdr.credit_window);
        }
        if hdr.is_credit() {
            continue;
        }
        if hdr.is_response() {
            break;
        }

        let lease = match credit_gate.try_reserve(payload.len()) {
            Ok(lease) => Some(lease),
            Err(_) => {
                match active_streams.get(hdr.stream_id) {
                    None => {
                        if !hdr.is_fin() && !active_streams.mark_discarding(hdr.stream_id) {
                            break;
                        }
                        let resp = crate::server::reply_error(Error::ResourceExhausted(
                            "GJRPC01 receive window exhausted".into(),
                        ));
                        push_response_frames(&sched, &credit_gate, &hdr, resp).await;
                    }
                    Some(StreamSink::Open { abort, .. }) => {
                        abort.abort();
                        if hdr.is_fin() {
                            active_streams.remove(hdr.stream_id);
                        } else if !active_streams.mark_discarding(hdr.stream_id) {
                            break;
                        }
                        let resp = crate::server::reply_error(Error::ResourceExhausted(
                            "GJRPC01 receive window exhausted".into(),
                        ));
                        push_response_frames(&sched, &credit_gate, &hdr, resp).await;
                    }
                    Some(StreamSink::Discarding) => {
                        if hdr.is_fin() {
                            active_streams.remove(hdr.stream_id);
                        }
                    }
                }
                continue;
            }
        };

        if let Some(sink) = active_streams.get(hdr.stream_id) {
            match sink {
                StreamSink::Discarding => {
                    drop(lease);
                    if hdr.is_fin() {
                        active_streams.remove(hdr.stream_id);
                    }
                }
                StreamSink::Open { tx, abort } => {
                    if hdr.is_error() {
                        drop(lease);
                        abort.abort();
                        if hdr.is_fin() {
                            active_streams.remove(hdr.stream_id);
                        } else if !active_streams.mark_discarding(hdr.stream_id) {
                            break;
                        }
                    } else if !payload.is_empty() {
                        let delivered = deliver_server_stream_frame(&tx, payload).await;
                        drop(lease);
                        match delivered {
                            Ok(()) => {
                                if hdr.is_fin() {
                                    active_streams.remove(hdr.stream_id);
                                }
                            }
                            Err(timed_out) => {
                                if timed_out {
                                    abort.abort();
                                }
                                if hdr.is_fin() {
                                    active_streams.remove(hdr.stream_id);
                                } else if !active_streams.mark_discarding(hdr.stream_id) {
                                    break;
                                }
                                if timed_out {
                                    push_response_frames(
                                        &sched,
                                        &credit_gate,
                                        &hdr,
                                        crate::server::reply_error(Error::ResourceExhausted(
                                            "GJRPC01 stream consumer backpressure timed out".into(),
                                        )),
                                    )
                                    .await;
                                }
                            }
                        }
                    } else {
                        drop(lease);
                        if hdr.is_fin() {
                            active_streams.remove(hdr.stream_id);
                        }
                    }
                }
            }
            continue;
        }

        if request_tasks.len() >= MAX_CONCURRENT_STREAMS
            || active_streams.open_len() >= MAX_CONCURRENT_STREAMS
        {
            drop(lease);
            if !hdr.is_fin() && !active_streams.mark_discarding(hdr.stream_id) {
                break;
            }
            push_response_frames(
                &sched,
                &credit_gate,
                &hdr,
                crate::server::reply_error(Error::ResourceExhausted(
                    "GJRPC01 concurrent stream limit exceeded".into(),
                )),
            )
            .await;
            continue;
        }

        let (req_head, headers, first_body) = match decode_inbound_request(&payload) {
            Ok(parts) => parts,
            Err(err) => {
                drop(lease);
                if !hdr.is_fin() && !active_streams.mark_discarding(hdr.stream_id) {
                    break;
                }
                push_response_frames(&sched, &credit_gate, &hdr, crate::server::reply_error(err))
                    .await;
                continue;
            }
        };

        let first_body_empty = first_body.is_empty();
        if hdr.is_fin()
            && req_head
                .declared_len
                .is_none_or(|n| n == first_body.len() as u64)
        {
            drop(lease);
            let body = InboundBody::Inline((!first_body_empty).then_some(first_body));
            let state_c = state.clone();
            let peer_c = peer.clone();
            let sched_c = sched.clone();
            let gate_c = credit_gate.clone();
            request_tasks.spawn(async move {
                let rpc_req = dispatch::RpcRequest {
                    path: req_head.path,
                    headers,
                    peer: peer_c,
                    body,
                };
                let response = dispatch::handle_rpc(rpc_req, state_c).await;
                push_response_frames(&sched_c, &gate_c, &hdr, response).await;
            });
            continue;
        }

        let (tx, rx) = mpsc::channel(SERVER_STREAM_CHANNEL_CAPACITY);
        if !first_body_empty {
            let _ = tx.try_send(Ok(first_body));
        }
        drop(lease);

        let eof = hdr.is_fin() && first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
        let state_c = state.clone();
        let peer_c = peer.clone();
        let sched_c = sched.clone();
        let gate_c = credit_gate.clone();
        let abort = request_tasks.spawn(async move {
            let rpc_req = dispatch::RpcRequest {
                path: req_head.path,
                headers,
                peer: peer_c,
                body: InboundBody::Mux {
                    declared_len: req_head.declared_len,
                    rx,
                    eof,
                },
            };
            let response = dispatch::handle_rpc(rpc_req, state_c).await;
            push_response_frames(&sched_c, &gate_c, &hdr, response).await;
        });
        if !hdr.is_fin() {
            active_streams.insert_open(hdr.stream_id, tx, abort);
        } else {
            drop(tx);
        }
    }

    active_streams.clear();
    request_tasks.abort_all();
    while request_tasks.join_next().await.is_some() {}
    sched.close();
    let _ = writer_task.await;
}

impl FrameEmit for &QosScheduler<FrameParts> {
    async fn emit(&mut self, parts: FrameParts) -> Result<()> {
        let qos = parts.header.qos;
        self.push(qos, parts)
    }
}

async fn push_response_frames(
    mut sched: &QosScheduler<FrameParts>,
    credit_gate: &CreditGate,
    req_hdr: &FrameHeader,
    response: Response<crate::server::ResponseBody>,
) {
    let _ = stream_response_frames(&mut sched, req_hdr, response, credit_gate).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::frame::{FLAG_FIN, opcode};

    #[tokio::test]
    async fn run_writer_preempts_credit_starved_p1_p2_with_p0_under_100ms() {
        let (mut wire_r, wire_w) = tokio::io::duplex(64 * 1024);
        let sched = Arc::new(QosScheduler::<FrameParts>::new());
        let gate = Arc::new(CreditGate::new(8192, None));
        assert!(gate.try_consume_send_credit(8192));
        assert_eq!(gate.send_window_bytes(), 0);

        let p2_hdr =
            FrameHeader::new(QosTier::P2, FLAG_FIN, opcode::SHARD_PUT, 1, 4096, 64).unwrap();
        let p1_hdr =
            FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::TABLE_OP, 2, 4096, 64).unwrap();
        sched
            .push(
                QosTier::P2,
                FrameParts::single(p2_hdr, Bytes::from(vec![0x22; 4096])),
            )
            .unwrap();
        sched
            .push(
                QosTier::P1,
                FrameParts::single(p1_hdr, Bytes::from(vec![0x11; 4096])),
            )
            .unwrap();

        let writer_handle = tokio::spawn(run_writer(
            wire_w,
            sched.clone(),
            gate.clone(),
            Duration::from_secs(30),
        ));

        // Let run_writer pop P1 and enter credit-wait select!.
        tokio::time::sleep(Duration::from_millis(15)).await;

        let started = tokio::time::Instant::now();
        let credit_hdr = FrameHeader::credit(32);
        let fence_hdr =
            FrameHeader::new(QosTier::P0, FLAG_FIN, opcode::QUORUM_FENCE, 99, 16, 64).unwrap();
        sched
            .push(QosTier::P0, FrameParts::empty(credit_hdr))
            .unwrap();
        sched
            .push(
                QosTier::P0,
                FrameParts::single(fence_hdr, Bytes::from(vec![0x00; 16])),
            )
            .unwrap();

        let mut read_buf = BytesMut::new();
        let (hdr1, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(100))
            .await
            .expect("FLAG_CREDIT must preempt stalled P1/P2 within 100ms");
        assert!(hdr1.is_credit());

        let (hdr2, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(100))
            .await
            .expect("QUORUM_FENCE must preempt stalled P1/P2 within 100ms");
        assert_eq!(hdr2.opcode, opcode::QUORUM_FENCE);
        assert_eq!(hdr2.stream_id, 99);
        assert!(started.elapsed() < Duration::from_millis(100));

        // Replenishing send credit unblocks the deferred P1 then P2 frames in strict QoS order.
        gate.grant_send_credit(2);
        let (hdr3, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(200))
            .await
            .unwrap();
        let (hdr4, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!((hdr3.qos, hdr3.stream_id), (QosTier::P1, 2));
        assert_eq!((hdr4.qos, hdr4.stream_id), (QosTier::P2, 1));

        sched.close();
        writer_handle.await.unwrap();
    }

    #[tokio::test]
    async fn run_writer_coalescing_flushes_p0_without_blocking_on_p1_credit() {
        let (mut wire_r, wire_w) = tokio::io::duplex(64 * 1024);
        let sched = Arc::new(QosScheduler::<FrameParts>::new());
        let gate = Arc::new(CreditGate::new(8192, None));
        assert!(gate.try_consume_send_credit(8192));

        let fence_hdr =
            FrameHeader::new(QosTier::P0, FLAG_FIN, opcode::QUORUM_FENCE, 7, 16, 64).unwrap();
        let p1_hdr =
            FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::TABLE_OP, 8, 4096, 64).unwrap();
        sched
            .push(
                QosTier::P0,
                FrameParts::single(fence_hdr, Bytes::from(vec![0xAA; 16])),
            )
            .unwrap();
        sched
            .push(
                QosTier::P1,
                FrameParts::single(p1_hdr, Bytes::from(vec![0xBB; 4096])),
            )
            .unwrap();

        let writer_handle = tokio::spawn(run_writer(
            wire_w,
            sched.clone(),
            gate.clone(),
            Duration::from_secs(30),
        ));

        let mut read_buf = BytesMut::new();
        let (hdr1, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(100))
            .await
            .expect("P0 in batch[0] must flush immediately instead of blocking on P1 credit");
        assert_eq!(hdr1.stream_id, 7);

        gate.grant_send_credit(1);
        let (hdr2, _) = read_frame(&mut wire_r, &mut read_buf, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(hdr2.stream_id, 8);

        sched.close();
        writer_handle.await.unwrap();
    }

    #[test]
    fn server_streams_bounds_open_and_discarding_entries() {
        let mut streams = ServerStreams::new();
        for id in 1..=MAX_DISCARDING_STREAMS as u32 {
            assert!(streams.mark_discarding(id));
        }
        assert_eq!(streams.discarding_len(), MAX_DISCARDING_STREAMS);
        assert!(!streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));
        streams.remove(1);
        assert_eq!(streams.discarding_len(), MAX_DISCARDING_STREAMS - 1);
        assert!(streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));
    }

    #[tokio::test]
    async fn deliver_server_stream_frame_isolates_full_channel_without_blocking() {
        let (tx, _rx) = mpsc::channel(4);
        for i in 0..4u8 {
            assert!(
                deliver_server_stream_frame(&tx, Bytes::from(vec![i; 16]))
                    .await
                    .is_ok()
            );
        }
        let started = tokio::time::Instant::now();
        let res = deliver_server_stream_frame(&tx, Bytes::from(vec![9u8; 16])).await;
        assert_eq!(res, Err(true));
        assert!(started.elapsed() < Duration::from_millis(250));
    }

    struct ChunkedVectoredWriter {
        max_write: usize,
        buf: Vec<u8>,
        vectored_calls: usize,
    }

    impl AsyncWrite for ChunkedVectoredWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.max_write);
            self.buf.extend_from_slice(&buf[..n]);
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.vectored_calls += 1;
            let mut remaining = self.max_write;
            let mut written = 0usize;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                let take = slice.len().min(remaining);
                self.buf.extend_from_slice(&slice[..take]);
                written += take;
                remaining -= take;
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_frame_batch_handles_partial_vectored_writes_across_max_batch_and_chunks() {
        let total_frames = MAX_BATCH_FRAMES + 3;
        let mut batch = Vec::with_capacity(total_frames);
        let mut expected = Vec::new();
        for idx in 0..total_frames {
            let head = if idx % 3 == 0 {
                Bytes::new()
            } else {
                Bytes::from(vec![0xA0 + (idx as u8); (idx % 5) + 1])
            };
            let body = if idx % 2 == 0 {
                Bytes::new()
            } else {
                Bytes::from(vec![0x50 + (idx as u8); (idx % 7) + 3])
            };
            let payload_len = (head.len() + body.len()) as u32;
            let hdr = FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::TABLE_OP,
                idx as u32 + 1,
                payload_len,
                0,
            )
            .unwrap();
            expected.extend_from_slice(&hdr.encode());
            expected.extend_from_slice(&head);
            expected.extend_from_slice(&body);
            batch.push(FrameParts {
                header: hdr,
                head,
                body,
            });
        }

        let mut writer = ChunkedVectoredWriter {
            max_write: 5,
            buf: Vec::new(),
            vectored_calls: 0,
        };
        write_frame_batch(&mut writer, &batch).await.unwrap();
        assert_eq!(writer.buf, expected);
        assert!(writer.vectored_calls > total_frames);
    }

    #[test]
    fn tcp_mux_single_frame_fin_inline_rpc_roundtrip() -> Result<()> {
        use crate::{
            ServerConfig,
            control::Request as ControlRequest,
            rpc::{RpcClient, RpcRequestBody},
            server::{MultiplexServices, ObjectServices},
            start_multiplex, wire,
        };
        use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
        use std::num::NonZeroU64;

        let token = "0123456789abcdef0123456789abcdef";
        let digest = [0x3Cu8; 32];
        let mut cfg = ServerConfig::loopback(0, token);
        cfg.object_activation_digest = Some(digest);
        let server = start_multiplex(
            cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::default().with_epoch(NonZeroU64::new(7).unwrap()))
                .with_control(Arc::new(|req| {
                    assert!(matches!(req, ControlRequest::Probe));
                    Ok(())
                })),
        )?;

        let rpc = RpcClient::new(
            server.address(),
            "127.0.0.1".to_owned(),
            None,
            Duration::from_secs(5),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-gamja-rpc"),
        );
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers.insert(
            wire::OBJECT_OWNER_EPOCH_HEADER,
            HeaderValue::from_static("7"),
        );
        headers.insert(wire::OBJECT_SCOPE_HEADER, HeaderValue::from_static("user"));

        // 1. Empty single-frame FIN RPC (`InboundBody::Inline(None)`) -> activation returns 200.
        let empty_resp = rpc.send(
            wire::OBJECT_ACTIVATION_PATH,
            &headers,
            RpcRequestBody::Bytes(&[]),
            Some(0),
        )?;
        assert_eq!(empty_resp.status, 200);
        assert!(rpc.is_tcp_mux_active());

        // 2. Non-empty single-frame FIN RPC (`InboundBody::Inline(Some(bytes))`) on activation -> 400.
        let non_empty_activation = rpc.send(
            wire::OBJECT_ACTIVATION_PATH,
            &headers,
            RpcRequestBody::Bytes(b"unexpected"),
            Some(10),
        )?;
        assert_eq!(non_empty_activation.status, 400);

        // 3. Non-empty single-frame FIN RPC (`InboundBody::Inline(Some(bytes))`) on `/v1/control` -> 200.
        let probe_json = serde_json::to_vec(&ControlRequest::Probe).unwrap();
        let mut enc = wire::Encoder::request(1);
        enc.metadata(&probe_json)?;
        let req_bytes = enc.finish()?;
        let ctrl_resp = rpc.send(
            crate::control::PATH,
            &headers,
            RpcRequestBody::Owned(Bytes::from(req_bytes.clone())),
            Some(req_bytes.len() as u64),
        )?;
        assert_eq!(ctrl_resp.status, 200);

        // 4. Single-frame FIN RPC without declared_len (`declared_len: None`) -> also hits Inline cleanly.
        let no_len_resp = rpc.send(
            crate::control::PATH,
            &headers,
            RpcRequestBody::Owned(Bytes::from(req_bytes)),
            None,
        )?;
        assert_eq!(no_len_resp.status, 200);

        server.shutdown()?;
        Ok(())
    }
}
