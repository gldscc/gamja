//! Multiplexed full-duplex TCP mTLS fallback (and loopback plaintext) transport for `GJRPC01`.
//!
//! Uses a single persistent TCP connection per peer with a 3-tier [`QosScheduler`] writer task
//! (`P0 > P1 > P2`) so critical quorum/fencing/heartbeat frames preempt queued `P2` frames on
//! the wire, plus [`CreditGate`] backpressure integrating [`crate::server::MemoryReserve`].

use super::{
    RpcResponse, RpcResponseBody,
    frame::{
        DEFAULT_WINDOW_BYTES, FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES,
        MAX_FRAME_BODY, QosTier, RequestHead, ResponseHead, STREAM_CHUNK_BYTES,
    },
    qos::{CreditGate, QosScheduler, tier_for_opcode},
};
use crate::server::{PeerConnection, ResponseBody, ServerState, dispatch, limits::InboundBody};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::Response;
use model::{Error, Result};
use rustls::pki_types::ServerName;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsConnector;

struct OutboundFrame {
    header: FrameHeader,
    payload: Bytes,
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    tokio::time::timeout(timeout, reader.read_exact(&mut raw_hdr))
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame header timed out".into()))?
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP connection closed".into()))?;
    let hdr = FrameHeader::decode(&raw_hdr)?;
    let mut buf = vec![0u8; hdr.payload_len as usize];
    if !buf.is_empty() {
        tokio::time::timeout(timeout, reader.read_exact(&mut buf))
            .await
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame body timed out".into()))?
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP body interrupted".into()))?;
    }
    Ok((hdr, Bytes::from(buf)))
}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    sched: Arc<QosScheduler<OutboundFrame>>,
    credit_gate: Arc<CreditGate>,
    timeout: Duration,
) {
    while let Some(frame) = sched.pop_async().await {
        if !frame.header.is_credit()
            && frame.header.qos != QosTier::P0
            && !frame.payload.is_empty()
            && credit_gate
                .consume_send_credit(frame.payload.len(), timeout)
                .await
                .is_err()
        {
            break;
        }
        let raw_hdr = frame.header.encode();
        if writer.write_all(&raw_hdr).await.is_err() {
            break;
        }
        if !frame.payload.is_empty() && writer.write_all(&frame.payload).await.is_err() {
            break;
        }
        // Coalesce flush across already-queued priority frames.
        if sched
            .try_pop_peek_empty_flush(&mut writer, &credit_gate, timeout)
            .await
            .is_err()
        {
            break;
        }
    }
    sched.close();
}

trait WriterBatchExt {
    async fn try_pop_peek_empty_flush<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        credit_gate: &CreditGate,
        timeout: Duration,
    ) -> std::io::Result<()>;
}

impl WriterBatchExt for QosScheduler<OutboundFrame> {
    async fn try_pop_peek_empty_flush<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        credit_gate: &CreditGate,
        timeout: Duration,
    ) -> std::io::Result<()> {
        let mut count = 0usize;
        while count < 16 {
            let Some(frame) = self.try_pop() else {
                break;
            };
            if !frame.header.is_credit()
                && frame.header.qos != QosTier::P0
                && !frame.payload.is_empty()
                && credit_gate
                    .consume_send_credit(frame.payload.len(), timeout)
                    .await
                    .is_err()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "send credit exhausted",
                ));
            }
            writer.write_all(&frame.header.encode()).await?;
            if !frame.payload.is_empty() {
                writer.write_all(&frame.payload).await?;
            }
            count += 1;
        }
        writer.flush().await
    }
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
    let (mut reader, writer) = tokio::io::split(stream);
    let sched = Arc::new(QosScheduler::<OutboundFrame>::new());
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));

    let writer_sched = sched.clone();
    let writer_gate = credit_gate.clone();
    let writer_task = tokio::spawn(async move {
        run_writer(writer, writer_sched, writer_gate, timeout).await;
    });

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

        if let Some(sink) = active_streams.get(&hdr.stream_id).cloned() {
            let keep_discarding = match sink {
                StreamSink::Open(tx) => !payload.is_empty() && tx.send(Ok(payload)).await.is_err(),
                StreamSink::Discarding => true,
            };
            if hdr.is_fin() {
                active_streams.remove(&hdr.stream_id);
            } else if keep_discarding {
                active_streams.insert(hdr.stream_id, StreamSink::Discarding);
            }
            continue;
        }

        let Ok((req_head, head_consumed)) = RequestHead::decode(&payload) else {
            if !hdr.is_fin() {
                active_streams.insert(hdr.stream_id, StreamSink::Discarding);
            }
            let resp =
                crate::server::reply_error(Error::InvalidArgument("invalid GJRPC01 request head"));
            push_response_frames(&sched, &credit_gate, &hdr, resp).await;
            continue;
        };
        let Ok(headers) = req_head.to_header_map() else {
            if !hdr.is_fin() {
                active_streams.insert(hdr.stream_id, StreamSink::Discarding);
            }
            let resp =
                crate::server::reply_error(Error::InvalidArgument("invalid GJRPC01 headers"));
            push_response_frames(&sched, &credit_gate, &hdr, resp).await;
            continue;
        };

        let (tx, rx) = mpsc::channel(4);
        let first_body = payload.slice(head_consumed..);
        let first_body_empty = first_body.is_empty();
        if !first_body_empty {
            let _ = tx.send(Ok(first_body)).await;
        }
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

async fn push_response_frames(
    sched: &QosScheduler<OutboundFrame>,
    credit_gate: &CreditGate,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
) {
    let status = response.status().as_u16();
    let base_flags = FLAG_RESPONSE
        | if (200..300).contains(&status) {
            0
        } else {
            FLAG_ERROR
        };
    let qos = tier_for_opcode(req_hdr.opcode);
    let Ok(head_bytes) =
        ResponseHead::from_parts(status, response.headers()).and_then(|h| h.encode())
    else {
        return;
    };

    let mut body = response.into_body();
    let mut pending: Option<Bytes> = None;
    let mut head_pending = Some(Bytes::from(head_bytes));

    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some(prev) = pending.take() {
            for chunk in prev.chunks(MAX_FRAME_BODY) {
                let Ok(hdr) = FrameHeader::new(
                    qos,
                    base_flags,
                    req_hdr.opcode,
                    req_hdr.stream_id,
                    chunk.len() as u32,
                    credit_gate.window_units(),
                ) else {
                    return;
                };
                if sched
                    .push(
                        qos,
                        OutboundFrame {
                            header: hdr,
                            payload: Bytes::copy_from_slice(chunk),
                        },
                    )
                    .is_err()
                {
                    return;
                }
            }
        }
        if let Some(head) = head_pending.take() {
            let mut combined = Vec::with_capacity(head.len() + data.len());
            combined.extend_from_slice(&head);
            combined.extend_from_slice(&data);
            pending = Some(Bytes::from(combined));
        } else {
            pending = Some(data);
        }
    }

    let final_bytes = pending.or(head_pending).unwrap_or_default();
    if final_bytes.len() <= MAX_FRAME_BODY {
        if let Ok(hdr) = FrameHeader::new(
            qos,
            base_flags | FLAG_FIN,
            req_hdr.opcode,
            req_hdr.stream_id,
            final_bytes.len() as u32,
            credit_gate.window_units(),
        ) {
            let _ = sched.push(
                qos,
                OutboundFrame {
                    header: hdr,
                    payload: final_bytes,
                },
            );
        }
    } else {
        let total = final_bytes.len();
        let mut offset = 0usize;
        while offset < total {
            let end = (offset + STREAM_CHUNK_BYTES).min(total);
            let fin = if end == total { FLAG_FIN } else { 0 };
            if let Ok(hdr) = FrameHeader::new(
                qos,
                base_flags | fin,
                req_hdr.opcode,
                req_hdr.stream_id,
                (end - offset) as u32,
                credit_gate.window_units(),
            ) {
                let _ = sched.push(
                    qos,
                    OutboundFrame {
                        header: hdr,
                        payload: final_bytes.slice(offset..end),
                    },
                );
            }
            offset = end;
        }
    }
}

type InFlightMap = Mutex<HashMap<u32, mpsc::Sender<Result<(FrameHeader, Bytes)>>>>;

/// Client-side persistent multiplexed `GJRPC01` TCP (or TCP mTLS) connection.
pub(crate) struct TcpMuxClient {
    next_stream_id: AtomicU32,
    sched: Arc<QosScheduler<OutboundFrame>>,
    credit_gate: Arc<CreditGate>,
    in_flight: Arc<InFlightMap>,
    closed: Arc<AtomicBool>,
}

impl TcpMuxClient {
    pub(crate) async fn connect(
        addr: SocketAddr,
        server_name: &str,
        tls: Option<Arc<rustls::ClientConfig>>,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| Error::OutcomeUnknown("RPC TCP connect timed out".into()))?
            .map_err(|_| Error::OutcomeUnknown("RPC TCP connect failed".into()))?;
        let _ = tcp.set_nodelay(true);

        if let Some(tls_cfg) = tls {
            let server_name: ServerName<'static> =
                if let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
                    ServerName::IpAddress(ip.into())
                } else {
                    ServerName::try_from(server_name.to_owned())
                        .map_err(|_| Error::InvalidArgument("invalid RPC TLS server name"))?
                };
            let connector = TlsConnector::from(tls_cfg);
            let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| Error::OutcomeUnknown("RPC TCP mTLS handshake timed out".into()))?
                .map_err(|err| {
                    if err.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
                        Error::Unauthorized
                    } else {
                        Error::OutcomeUnknown("RPC TCP mTLS handshake failed".into())
                    }
                })?;
            Ok(Self::spawn_parts(tls_stream, timeout))
        } else {
            Ok(Self::spawn_parts(tcp, timeout))
        }
    }

    fn spawn_parts<S>(stream: S, timeout: Duration) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, writer) = tokio::io::split(stream);
        let sched = Arc::new(QosScheduler::<OutboundFrame>::new());
        let credit_gate = Arc::new(CreditGate::new(DEFAULT_WINDOW_BYTES, None));
        let in_flight: Arc<InFlightMap> = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let w_sched = sched.clone();
        let w_gate = credit_gate.clone();
        let w_closed = closed.clone();
        tokio::spawn(async move {
            run_writer(
                writer,
                w_sched,
                w_gate,
                timeout.max(Duration::from_secs(30)),
            )
            .await;
            w_closed.store(true, Ordering::Release);
        });

        let r_flight = in_flight.clone();
        let r_gate = credit_gate.clone();
        let r_sched = sched.clone();
        let r_closed = closed.clone();
        let idle_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(async move {
            loop {
                match read_frame(&mut reader, idle_timeout).await {
                    Ok((hdr, payload)) => {
                        if hdr.credit_window > 0 {
                            r_gate.grant_send_credit(hdr.credit_window);
                        }
                        if hdr.is_credit() {
                            continue;
                        }
                        let sender = {
                            let mut map = r_flight.lock().unwrap_or_else(|e| e.into_inner());
                            if hdr.is_fin() {
                                map.remove(&hdr.stream_id)
                            } else {
                                map.get(&hdr.stream_id).cloned()
                            }
                        };
                        if let Some(tx) = sender {
                            let _ = tx.send(Ok((hdr, payload))).await;
                        }
                    }
                    Err(err) => {
                        r_closed.store(true, Ordering::Release);
                        r_sched.close();
                        let mut map = r_flight.lock().unwrap_or_else(|e| e.into_inner());
                        for (_, tx) in map.drain() {
                            let _ = tx.try_send(Err(Error::OutcomeUnknown(err.to_string())));
                        }
                        break;
                    }
                }
            }
        });

        Arc::new(Self {
            next_stream_id: AtomicU32::new(1),
            sched,
            credit_gate,
            in_flight,
            closed,
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.sched.is_closed()
    }

    fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub(crate) async fn execute(
        self: &Arc<Self>,
        opcode: u8,
        qos: QosTier,
        head_bytes: Vec<u8>,
        upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
        inline_body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<RpcResponse> {
        if self.is_closed() {
            return Err(Error::OutcomeUnknown(
                "RPC TCP mux connection closed".into(),
            ));
        }
        let stream_id = self.alloc_stream_id();
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        {
            let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(stream_id, resp_tx);
        }

        let send_res = self
            .send_request(stream_id, opcode, qos, head_bytes, upload_rx, inline_body)
            .await;
        if let Err(err) = send_res {
            self.in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            return Err(err);
        }

        let first = tokio::time::timeout(timeout, resp_rx.recv())
            .await
            .map_err(|_| {
                self.in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                Error::OutcomeUnknown("GJRPC01 response timed out".into())
            })?
            .ok_or_else(|| Error::OutcomeUnknown("GJRPC01 stream closed before reply".into()))??;

        let (hdr, payload) = first;
        if !hdr.is_response() || hdr.stream_id != stream_id {
            return Err(Error::Corruption("invalid GJRPC01 response frame".into()));
        }
        let (resp_head, consumed) = ResponseHead::decode(&payload)?;
        let headers = resp_head.to_header_map()?;
        let first_body = payload.slice(consumed..);

        if hdr.is_fin() {
            return Ok(RpcResponse::buffered(resp_head.status, headers, first_body));
        }

        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
        if !first_body.is_empty() && tx.send(Ok(first_body)).is_err() {
            return Err(Error::OutcomeUnknown("RPC response receiver closed".into()));
        }
        let in_flight = self.in_flight.clone();
        let sched = self.sched.clone();
        let gate = self.credit_gate.clone();
        tokio::spawn(async move {
            loop {
                match tokio::time::timeout(timeout, resp_rx.recv()).await {
                    Ok(Some(Ok((frame_hdr, data)))) => {
                        if !frame_hdr.is_response() || frame_hdr.stream_id != stream_id {
                            let _ = tx.send(Err(Error::Corruption(
                                "mismatched GJRPC01 TCP response frame".into(),
                            )));
                            break;
                        }
                        if !data.is_empty() && tx.send(Ok(data)).is_err() {
                            break;
                        }
                        let _ = sched.push(
                            QosTier::P0,
                            OutboundFrame {
                                header: FrameHeader::credit(gate.window_units()),
                                payload: Bytes::new(),
                            },
                        );
                        if frame_hdr.is_fin() {
                            return;
                        }
                    }
                    Ok(Some(Err(err))) => {
                        let _ = tx.send(Err(err));
                        break;
                    }
                    Ok(None) => {
                        let _ = tx.send(Err(Error::OutcomeUnknown(
                            "GJRPC01 TCP stream ended without FIN".into(),
                        )));
                        break;
                    }
                    Err(_) => {
                        let _ = tx.send(Err(Error::OutcomeUnknown(
                            "GJRPC01 TCP response stream timed out".into(),
                        )));
                        break;
                    }
                }
            }
            in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
        });

        Ok(RpcResponse {
            status: resp_head.status,
            headers,
            body: RpcResponseBody::stream(rx),
        })
    }

    async fn send_request(
        &self,
        stream_id: u32,
        opcode: u8,
        qos: QosTier,
        head_bytes: Vec<u8>,
        upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
        inline_body: Option<Bytes>,
    ) -> Result<()> {
        if let Some(mut rx) = upload_rx {
            let mut first = head_bytes;
            let mut eof = false;
            match rx.recv().await {
                Some(Ok(chunk)) => first.extend_from_slice(&chunk),
                Some(Err(err)) => return Err(err),
                None => eof = true,
            }
            let first_flags = if eof { FLAG_FIN } else { 0 };
            let hdr = FrameHeader::new(
                qos,
                first_flags,
                opcode,
                stream_id,
                first.len() as u32,
                self.credit_gate.window_units(),
            )?;
            self.sched.push(
                qos,
                OutboundFrame {
                    header: hdr,
                    payload: Bytes::from(first),
                },
            )?;
            if !eof {
                let sched = self.sched.clone();
                let gate = self.credit_gate.clone();
                tokio::spawn(async move {
                    while let Some(item) = rx.recv().await {
                        let Ok(chunk) = item else {
                            return;
                        };
                        if chunk.is_empty() {
                            continue;
                        }
                        let Ok(hdr) = FrameHeader::new(
                            qos,
                            0,
                            opcode,
                            stream_id,
                            chunk.len() as u32,
                            gate.window_units(),
                        ) else {
                            return;
                        };
                        if sched
                            .push(
                                qos,
                                OutboundFrame {
                                    header: hdr,
                                    payload: chunk,
                                },
                            )
                            .is_err()
                        {
                            return;
                        }
                    }
                    if let Ok(fin) =
                        FrameHeader::new(qos, FLAG_FIN, opcode, stream_id, 0, gate.window_units())
                    {
                        let _ = sched.push(
                            qos,
                            OutboundFrame {
                                header: fin,
                                payload: Bytes::new(),
                            },
                        );
                    }
                });
            }
            return Ok(());
        }

        let body = inline_body.unwrap_or_default();
        if head_bytes.len() + body.len() <= MAX_FRAME_BODY {
            let mut combined = Vec::with_capacity(head_bytes.len() + body.len());
            combined.extend_from_slice(&head_bytes);
            combined.extend_from_slice(&body);
            let hdr = FrameHeader::new(
                qos,
                FLAG_FIN,
                opcode,
                stream_id,
                combined.len() as u32,
                self.credit_gate.window_units(),
            )?;
            self.sched.push(
                qos,
                OutboundFrame {
                    header: hdr,
                    payload: Bytes::from(combined),
                },
            )?;
        } else {
            let first_hdr = FrameHeader::new(
                qos,
                0,
                opcode,
                stream_id,
                head_bytes.len() as u32,
                self.credit_gate.window_units(),
            )?;
            self.sched.push(
                qos,
                OutboundFrame {
                    header: first_hdr,
                    payload: Bytes::from(head_bytes),
                },
            )?;
            let total = body.len();
            let mut offset = 0usize;
            while offset < total {
                let end = (offset + STREAM_CHUNK_BYTES).min(total);
                let fin = if end == total { FLAG_FIN } else { 0 };
                let hdr = FrameHeader::new(
                    qos,
                    fin,
                    opcode,
                    stream_id,
                    (end - offset) as u32,
                    self.credit_gate.window_units(),
                )?;
                self.sched.push(
                    qos,
                    OutboundFrame {
                        header: hdr,
                        payload: body.slice(offset..end),
                    },
                )?;
                offset = end;
            }
        }
        Ok(())
    }
}
