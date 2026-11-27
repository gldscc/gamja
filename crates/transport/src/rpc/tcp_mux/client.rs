//! Client-side persistent multiplexed `GJRPC01` TCP / TCP mTLS connection.

use super::{read_frame, run_writer};
use crate::rpc::{
    RpcResponse,
    frame::{DEFAULT_WINDOW_BYTES, FLAG_FIN, FrameHeader, QosTier, STREAM_CHUNK_BYTES},
    protocol::{
        FrameParts, ResponseOpen, alloc_stream_id, emit_inline_request, forward_response_frame,
        next_upload_first_frame, open_response_stream,
    },
    qos::{CreditGate, QosScheduler},
};
use bytes::Bytes;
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
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsConnector;

type InFlightMap = Mutex<HashMap<u32, mpsc::Sender<Result<(FrameHeader, Bytes)>>>>;

struct TcpMuxInner {
    next_stream_id: AtomicU32,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    in_flight: InFlightMap,
    closed: AtomicBool,
}

/// Client-side persistent multiplexed `GJRPC01` TCP (or TCP mTLS) connection.
pub(crate) struct TcpMuxClient {
    inner: Arc<TcpMuxInner>,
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
        let sched = Arc::new(QosScheduler::<FrameParts>::new());
        let credit_gate = Arc::new(CreditGate::new(DEFAULT_WINDOW_BYTES, None));
        let inner = Arc::new(TcpMuxInner {
            next_stream_id: AtomicU32::new(1),
            sched: sched.clone(),
            credit_gate: credit_gate.clone(),
            in_flight: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });

        let w_inner = inner.clone();
        let writer_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(async move {
            run_writer(writer, sched, credit_gate, writer_timeout).await;
            w_inner.closed.store(true, Ordering::Release);
        });

        let r_inner = inner.clone();
        let idle_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(async move {
            loop {
                match read_frame(&mut reader, idle_timeout).await {
                    Ok((hdr, payload)) => {
                        if hdr.credit_window > 0 {
                            r_inner.credit_gate.grant_send_credit(hdr.credit_window);
                        }
                        if hdr.is_credit() {
                            continue;
                        }
                        let sender = {
                            let mut map =
                                r_inner.in_flight.lock().unwrap_or_else(|e| e.into_inner());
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
                        r_inner.closed.store(true, Ordering::Release);
                        r_inner.sched.close();
                        let mut map = r_inner.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                        for (_, tx) in map.drain() {
                            let _ = tx.try_send(Err(Error::OutcomeUnknown(err.to_string())));
                        }
                        break;
                    }
                }
            }
        });

        Arc::new(Self { inner })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire) || self.inner.sched.is_closed()
    }

    pub(crate) async fn execute(
        self: &Arc<Self>,
        opcode: u8,
        qos: QosTier,
        head_bytes: Bytes,
        upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
        inline_body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<RpcResponse> {
        if self.is_closed() {
            return Err(Error::OutcomeUnknown(
                "RPC TCP mux connection closed".into(),
            ));
        }
        let stream_id = alloc_stream_id(&self.inner.next_stream_id);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        {
            let mut map = self
                .inner
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(stream_id, resp_tx);
        }

        if let Err(err) = self
            .send_request(stream_id, opcode, qos, head_bytes, upload_rx, inline_body)
            .await
        {
            self.inner
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            return Err(err);
        }

        let first = tokio::time::timeout(timeout, resp_rx.recv())
            .await
            .map_err(|_| {
                self.inner
                    .in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                Error::OutcomeUnknown("GJRPC01 response timed out".into())
            })?
            .ok_or_else(|| Error::OutcomeUnknown("GJRPC01 stream closed before reply".into()))??;

        let (hdr, payload) = first;
        match open_response_stream(hdr, payload, stream_id)? {
            ResponseOpen::Buffered(resp) => Ok(resp),
            ResponseOpen::Streaming { tx, response } => {
                let inner = self.inner.clone();
                tokio::spawn(async move {
                    loop {
                        match tokio::time::timeout(timeout, resp_rx.recv()).await {
                            Ok(Some(Ok((frame_hdr, data)))) => {
                                let done = forward_response_frame(
                                    &tx,
                                    &frame_hdr,
                                    data,
                                    stream_id,
                                    "mismatched GJRPC01 TCP response frame",
                                );
                                let _ = inner.sched.push(
                                    QosTier::P0,
                                    FrameParts::empty(FrameHeader::credit(
                                        inner.credit_gate.window_units(),
                                    )),
                                );
                                if done {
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
                    inner
                        .in_flight
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&stream_id);
                });
                Ok(response)
            }
        }
    }

    async fn send_request(
        &self,
        stream_id: u32,
        opcode: u8,
        qos: QosTier,
        head_bytes: Bytes,
        upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
        inline_body: Option<Bytes>,
    ) -> Result<()> {
        if let Some(mut rx) = upload_rx {
            let (first_parts, overflow, eof) = next_upload_first_frame(
                qos,
                opcode,
                stream_id,
                self.inner.credit_gate.window_units(),
                head_bytes,
                &mut rx,
            )
            .await?;
            self.inner.sched.push(qos, first_parts)?;
            if !eof {
                let inner = self.inner.clone();
                tokio::spawn(async move {
                    if let Some(chunk) = overflow
                        && !push_upload_chunk(&inner, qos, opcode, stream_id, chunk)
                    {
                        return;
                    }
                    while let Some(item) = rx.recv().await {
                        let Ok(chunk) = item else {
                            return;
                        };
                        if !push_upload_chunk(&inner, qos, opcode, stream_id, chunk) {
                            return;
                        }
                    }
                    if let Ok(fin) = FrameHeader::new(
                        qos,
                        FLAG_FIN,
                        opcode,
                        stream_id,
                        0,
                        inner.credit_gate.window_units(),
                    ) {
                        let _ = inner.sched.push(qos, FrameParts::empty(fin));
                    }
                });
            }
            return Ok(());
        }

        let body = inline_body.unwrap_or_default();
        let mut sched = &*self.inner.sched;
        emit_inline_request(
            &mut sched,
            qos,
            opcode,
            stream_id,
            || self.inner.credit_gate.window_units(),
            head_bytes,
            body,
        )
        .await
    }
}

fn push_upload_chunk(
    inner: &TcpMuxInner,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    chunk: Bytes,
) -> bool {
    let mut offset = 0usize;
    let total = chunk.len();
    while offset < total {
        let end = (offset + STREAM_CHUNK_BYTES).min(total);
        let Ok(hdr) = FrameHeader::new(
            qos,
            0,
            opcode,
            stream_id,
            (end - offset) as u32,
            inner.credit_gate.window_units(),
        ) else {
            return false;
        };
        if inner
            .sched
            .push(qos, FrameParts::single(hdr, chunk.slice(offset..end)))
            .is_err()
        {
            return false;
        }
        offset = end;
    }
    true
}
