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
    protocol::{FrameEmit, FrameParts, decode_inbound_request, stream_response_frames},
    qos::{CreditGate, QosScheduler},
};
use crate::server::{PeerConnection, ServerState, dispatch, limits::InboundBody};
use bytes::{Bytes, BytesMut};
use hyper::Response;
use model::{Error, Result};
use std::{collections::HashMap, io::IoSlice, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

const MAX_COALESCED_FRAMES: usize = 16;

pub(super) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    tokio::time::timeout(timeout, reader.read_exact(&mut raw_hdr))
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame header timed out".into()))?
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP connection closed".into()))?;
    let hdr = FrameHeader::decode(&raw_hdr)?;
    if hdr.payload_len == 0 {
        return Ok((hdr, Bytes::new()));
    }
    let mut buf = BytesMut::zeroed(hdr.payload_len as usize);
    tokio::time::timeout(timeout, reader.read_exact(&mut buf))
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame body timed out".into()))?
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP body interrupted".into()))?;
    Ok((hdr, buf.freeze()))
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
    let mut raw_headers = [[0u8; HEADER_BYTES]; MAX_COALESCED_FRAMES + 1];
    let mut iovecs: Vec<IoSlice<'_>> = Vec::with_capacity(batch.len() * 3);
    for (idx, frame) in batch.iter().enumerate() {
        raw_headers[idx] = frame.header.encode();
    }
    for (idx, frame) in batch.iter().enumerate() {
        iovecs.push(IoSlice::new(&raw_headers[idx]));
        if !frame.head.is_empty() {
            iovecs.push(IoSlice::new(&frame.head));
        }
        if !frame.body.is_empty() {
            iovecs.push(IoSlice::new(&frame.body));
        }
    }
    write_all_vectored(writer, &mut iovecs).await
}

pub(super) async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    timeout: Duration,
) {
    let mut batch: Vec<FrameParts> = Vec::with_capacity(MAX_COALESCED_FRAMES + 1);
    while let Some(first) = sched.pop_async().await {
        batch.clear();
        if !consume_frame_credit(&first, &credit_gate, timeout).await {
            break;
        }
        batch.push(first);

        while batch.len() <= MAX_COALESCED_FRAMES {
            let Some(next) = sched.try_pop() else {
                break;
            };
            if !consume_frame_credit(&next, &credit_gate, timeout).await {
                sched.close();
                return;
            }
            batch.push(next);
        }

        if write_frame_batch(&mut writer, &batch).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
    sched.close();
}

async fn consume_frame_credit(
    frame: &FrameParts,
    credit_gate: &CreditGate,
    timeout: Duration,
) -> bool {
    let payload_len = frame.total_payload_len();
    if frame.header.is_credit() || frame.header.qos == QosTier::P0 || payload_len == 0 {
        return true;
    }
    credit_gate
        .consume_send_credit(payload_len, timeout)
        .await
        .is_ok()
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
    #[derive(Clone)]
    enum StreamSink {
        Open(mpsc::Sender<Result<Bytes>>),
        Discarding,
    }
    let mut active_streams: HashMap<u32, StreamSink> = HashMap::new();
    let mut request_tasks = tokio::task::JoinSet::new();

    loop {
        while request_tasks.try_join_next().is_some() {}
        if sched.is_closed() {
            break;
        }
        let Ok((hdr, payload)) = read_frame(&mut reader, timeout).await else {
            break;
        };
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
                match active_streams.entry(hdr.stream_id) {
                    std::collections::hash_map::Entry::Vacant(e) => {
                        if !hdr.is_fin() {
                            e.insert(StreamSink::Discarding);
                        }
                        let resp = crate::server::reply_error(Error::ResourceExhausted(
                            "GJRPC01 receive window exhausted".into(),
                        ));
                        push_response_frames(&sched, &credit_gate, &hdr, resp).await;
                    }
                    std::collections::hash_map::Entry::Occupied(e) => {
                        if hdr.is_fin() {
                            e.remove();
                        }
                    }
                }
                continue;
            }
        };

        if let Some(sink) = active_streams.get(&hdr.stream_id).cloned() {
            let keep_discarding = match sink {
                StreamSink::Open(tx) => !payload.is_empty() && tx.send(Ok(payload)).await.is_err(),
                StreamSink::Discarding => true,
            };
            drop(lease);
            if hdr.is_fin() {
                active_streams.remove(&hdr.stream_id);
            } else if keep_discarding {
                active_streams.insert(hdr.stream_id, StreamSink::Discarding);
            }
            continue;
        }

        let (req_head, headers, first_body) = match decode_inbound_request(&payload) {
            Ok(parts) => parts,
            Err(err) => {
                drop(lease);
                if !hdr.is_fin() {
                    active_streams.insert(hdr.stream_id, StreamSink::Discarding);
                }
                push_response_frames(&sched, &credit_gate, &hdr, crate::server::reply_error(err))
                    .await;
                continue;
            }
        };

        let (tx, rx) = mpsc::channel(4);
        let first_body_empty = first_body.is_empty();
        if !first_body_empty {
            let _ = tx.send(Ok(first_body)).await;
        }
        drop(lease);
        if !hdr.is_fin() {
            active_streams.insert(hdr.stream_id, StreamSink::Open(tx));
        } else {
            drop(tx);
        }

        let eof = hdr.is_fin() && first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
        let state_c = state.clone();
        let peer_c = peer.clone();
        let sched_c = sched.clone();
        let gate_c = credit_gate.clone();
        request_tasks.spawn(async move {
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
