//! Client-side persistent multiplexed `GJRPC01` TCP / TCP mTLS connection.

use super::{READER_BACKPRESSURE_TIMEOUT, read_frame, run_writer};
use crate::rpc::{
    RpcResponse,
    frame::{DEFAULT_WINDOW_BYTES, FLAG_ERROR, FLAG_FIN, FrameHeader, QosTier, STREAM_CHUNK_BYTES},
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
        atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsConnector;

const ISOLATED_NONE: u8 = 0;
const ISOLATED_BACKPRESSURE: u8 = 1;
const ISOLATED_WRITER_CLOSED: u8 = 2;

#[derive(Clone)]
struct InFlightEntry {
    tx: mpsc::Sender<Result<(FrameHeader, Bytes)>>,
    isolated: Arc<AtomicU8>,
}

type InFlightMap = Mutex<HashMap<u32, InFlightEntry>>;

struct TcpMuxInner {
    next_stream_id: AtomicU32,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    in_flight: InFlightMap,
    closed: AtomicBool,
}

/// RAII guard removing `stream_id` from `in_flight` across normal returns, early drops, and panics.
struct InFlightGuard {
    stream_id: u32,
    inner: Arc<TcpMuxInner>,
}

impl InFlightGuard {
    fn new(stream_id: u32, inner: Arc<TcpMuxInner>) -> Self {
        Self { stream_id, inner }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
    }
}

/// RAII wrapper aborting a spawned `tokio::task::JoinHandle` on drop.
struct AbortOnDropHandle<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn fail_all_in_flight(inner: &TcpMuxInner, reason: &str) {
    inner.closed.store(true, Ordering::Release);
    inner.sched.close();
    let drained: Vec<_> = {
        let mut map = inner.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, entry)| entry).collect()
    };
    for entry in drained {
        entry
            .isolated
            .store(ISOLATED_WRITER_CLOSED, Ordering::Release);
        let _ = entry
            .tx
            .try_send(Err(Error::OutcomeUnknown(reason.to_owned())));
    }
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
            fail_all_in_flight(&w_inner, "GJRPC01 TCP mux writer terminated");
        });

        let r_inner = inner.clone();
        let idle_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(async move {
            loop {
                if r_inner.closed.load(Ordering::Acquire) {
                    break;
                }
                let frame = tokio::select! {
                    _ = r_inner.sched.closed() => break,
                    res = read_frame(&mut reader, idle_timeout) => res,
                };
                match frame {
                    Ok((hdr, payload)) => {
                        if hdr.credit_window > 0 {
                            r_inner.credit_gate.grant_send_credit(hdr.credit_window);
                        }
                        if hdr.is_credit() {
                            continue;
                        }
                        let is_fin = hdr.is_fin();
                        let stream_id = hdr.stream_id;
                        let entry = {
                            let mut map =
                                r_inner.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                            if is_fin {
                                map.remove(&stream_id)
                            } else {
                                map.get(&stream_id).cloned()
                            }
                        };
                        if let Some(entry) = entry {
                            deliver_client_frame(&r_inner, stream_id, is_fin, entry, hdr, payload)
                                .await;
                        }
                    }
                    Err(err) => {
                        fail_all_in_flight(&r_inner, &err.to_string());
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

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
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
        let stream_id = alloc_stream_id(&self.inner.next_stream_id);
        let (resp_tx, mut resp_rx) = mpsc::channel(8);
        let isolated = Arc::new(AtomicU8::new(ISOLATED_NONE));
        {
            let mut map = self
                .inner
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.is_closed() {
                return Err(Error::OutcomeUnknown(
                    "RPC TCP mux connection closed".into(),
                ));
            }
            map.insert(
                stream_id,
                InFlightEntry {
                    tx: resp_tx,
                    isolated: isolated.clone(),
                },
            );
        }
        let guard = InFlightGuard::new(stream_id, self.inner.clone());

        let upload_guard = self
            .send_request(stream_id, opcode, qos, head_bytes, upload_rx, inline_body)
            .await?;

        let first = tokio::time::timeout(timeout, resp_rx.recv())
            .await
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 response timed out".into()))?
            .ok_or_else(|| {
                if isolated.load(Ordering::Acquire) == ISOLATED_BACKPRESSURE {
                    Error::ResourceExhausted("GJRPC01 stream consumer backpressure exceeded".into())
                } else {
                    Error::OutcomeUnknown("GJRPC01 stream closed before reply".into())
                }
            })??;

        let (hdr, payload) = first;
        match open_response_stream(hdr, payload, stream_id)? {
            ResponseOpen::Buffered(resp) => Ok(resp),
            ResponseOpen::Streaming { tx, response } => {
                let inner = self.inner.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    let _upload_guard = upload_guard;
                    loop {
                        let next = tokio::select! {
                            _ = tx.closed() => return,
                            res = tokio::time::timeout(timeout, resp_rx.recv()) => res,
                        };
                        match next {
                            Ok(Some(Ok((frame_hdr, data)))) => {
                                let done = forward_response_frame(
                                    &tx,
                                    &frame_hdr,
                                    data,
                                    stream_id,
                                    "mismatched GJRPC01 TCP response frame",
                                )
                                .await;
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
                                send_terminal_error(&tx, err, timeout).await;
                                return;
                            }
                            Ok(None) => {
                                let err = match isolated.load(Ordering::Acquire) {
                                    ISOLATED_BACKPRESSURE => Error::ResourceExhausted(
                                        "GJRPC01 stream consumer backpressure exceeded".into(),
                                    ),
                                    ISOLATED_WRITER_CLOSED => Error::OutcomeUnknown(
                                        "GJRPC01 TCP mux writer terminated".into(),
                                    ),
                                    _ => Error::OutcomeUnknown(
                                        "GJRPC01 TCP stream ended without FIN".into(),
                                    ),
                                };
                                send_terminal_error(&tx, err, timeout).await;
                                return;
                            }
                            Err(_) => {
                                send_terminal_error(
                                    &tx,
                                    Error::OutcomeUnknown(
                                        "GJRPC01 TCP response stream timed out".into(),
                                    ),
                                    timeout,
                                )
                                .await;
                                return;
                            }
                        }
                    }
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
    ) -> Result<Option<AbortOnDropHandle<()>>> {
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
                let handle = tokio::spawn(async move {
                    if let Some(chunk) = overflow
                        && !push_upload_chunk(&inner, qos, opcode, stream_id, chunk)
                    {
                        return;
                    }
                    while let Some(item) = rx.recv().await {
                        let Ok(chunk) = item else {
                            if let Ok(fin_err) = FrameHeader::new(
                                qos,
                                FLAG_FIN | FLAG_ERROR,
                                opcode,
                                stream_id,
                                0,
                                inner.credit_gate.window_units(),
                            ) {
                                let _ = inner.sched.push(qos, FrameParts::empty(fin_err));
                            }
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
                return Ok(Some(AbortOnDropHandle(handle)));
            }
            return Ok(None);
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
        .await?;
        Ok(None)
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

async fn deliver_client_frame(
    inner: &TcpMuxInner,
    stream_id: u32,
    is_fin: bool,
    entry: InFlightEntry,
    hdr: FrameHeader,
    payload: Bytes,
) {
    match entry.tx.try_send(Ok((hdr, payload))) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Closed(_)) => {
            if !is_fin {
                inner
                    .in_flight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
            }
        }
        Err(mpsc::error::TrySendError::Full(item)) => {
            let sent = tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, entry.tx.send(item)).await;
            match sent {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    if !is_fin {
                        inner
                            .in_flight
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&stream_id);
                    }
                }
                Err(_) => {
                    entry
                        .isolated
                        .store(ISOLATED_BACKPRESSURE, Ordering::Release);
                    if !is_fin {
                        inner
                            .in_flight
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&stream_id);
                    }
                }
            }
        }
    }
}

async fn send_terminal_error(tx: &mpsc::Sender<Result<Bytes>>, err: Error, timeout: Duration) {
    let _ = tokio::select! {
        _ = tx.closed() => Ok(()),
        res = tokio::time::timeout(timeout, tx.send(Err(err))) => res.unwrap_or(Ok(())),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::frame::{FLAG_RESPONSE, RequestHead, ResponseHead, opcode};
    use tokio::io::AsyncWriteExt;

    async fn write_wire_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        hdr: FrameHeader,
        payload: &[u8],
    ) {
        writer.write_all(&hdr.encode()).await.unwrap();
        if !payload.is_empty() {
            writer.write_all(payload).await.unwrap();
        }
        writer.flush().await.unwrap();
    }

    #[tokio::test]
    async fn early_drop_and_open_stream_error_clear_in_flight() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (mut srv_r, mut srv_w) = tokio::io::split(server_io);
        let client = TcpMuxClient::spawn_parts(client_io, Duration::from_secs(5));

        let head = RequestHead {
            path: "/v1/objects/read".to_owned(),
            declared_len: Some(0),
            headers: Vec::new(),
        }
        .encode()
        .unwrap();

        // 1. Streaming response dropped early -> InFlightGuard cleans up in_flight immediately.
        let srv_task = tokio::spawn(async move {
            let (req_hdr, _) = read_frame(&mut srv_r, Duration::from_secs(2))
                .await
                .unwrap();
            let resp_head = ResponseHead {
                status: 200,
                headers: Vec::new(),
            }
            .encode()
            .unwrap();
            let mut first = resp_head;
            first.extend_from_slice(b"chunk-0");
            let hdr = FrameHeader::new(
                QosTier::P1,
                FLAG_RESPONSE, // non-FIN streaming
                req_hdr.opcode,
                req_hdr.stream_id,
                first.len() as u32,
                64,
            )
            .unwrap();
            write_wire_frame(&mut srv_w, hdr, &first).await;

            // 2. Second request returns corrupt non-FIN ResponseHead -> open_response_stream fails.
            let (req_hdr2, _) = read_frame(&mut srv_r, Duration::from_secs(2))
                .await
                .unwrap();
            let bad_payload = b"bad";
            let hdr2 = FrameHeader::new(
                QosTier::P1,
                FLAG_RESPONSE, // non-FIN!
                req_hdr2.opcode,
                req_hdr2.stream_id,
                bad_payload.len() as u32,
                64,
            )
            .unwrap();
            write_wire_frame(&mut srv_w, hdr2, bad_payload).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let resp = client
            .execute(
                opcode::OBJECTS_READ,
                QosTier::P1,
                Bytes::from(head.clone()),
                None,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        drop(resp);
        tokio::time::timeout(Duration::from_millis(200), async {
            while client.in_flight_len() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("early stream drop must clear in_flight via InFlightGuard");

        let err_res = client
            .execute(
                opcode::OBJECTS_READ,
                QosTier::P1,
                Bytes::from(head),
                None,
                None,
                Duration::from_secs(2),
            )
            .await;
        assert!(err_res.is_err());
        assert_eq!(client.in_flight_len(), 0);
        srv_task.await.unwrap();
    }

    struct FailingWriteStream {
        inner: tokio::io::DuplexStream,
        fail_write: bool,
    }

    impl AsyncRead for FailingWriteStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for FailingWriteStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.fail_write {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected writer failure",
                )));
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.fail_write {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected writer failure",
                )));
            }
            std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn writer_termination_immediately_wakes_in_flight_with_outcome_unknown() {
        let (client_io, _keep_server_read_open) = tokio::io::duplex(4096);
        let stream = FailingWriteStream {
            inner: client_io,
            fail_write: true,
        };
        let client = TcpMuxClient::spawn_parts(stream, Duration::from_secs(10));

        let head = RequestHead {
            path: "/v1/agent/status".to_owned(),
            declared_len: Some(0),
            headers: Vec::new(),
        }
        .encode()
        .unwrap();

        let started = tokio::time::Instant::now();
        let res = client
            .execute(
                opcode::AGENT_STATUS,
                QosTier::P0,
                Bytes::from(head),
                None,
                None,
                Duration::from_secs(10),
            )
            .await;
        assert!(matches!(res, Err(Error::OutcomeUnknown(_))));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "writer termination must wake callers immediately instead of waiting 10s"
        );
        assert_eq!(client.in_flight_len(), 0);
    }

    #[tokio::test]
    async fn early_server_error_aborts_streaming_upload_task() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (mut srv_r, mut srv_w) = tokio::io::split(server_io);
        let client = TcpMuxClient::spawn_parts(client_io, Duration::from_secs(5));

        let head = RequestHead {
            path: "/v1/objects/write".to_owned(),
            declared_len: Some(1024 * 1024),
            headers: Vec::new(),
        }
        .encode()
        .unwrap();

        let (up_tx, up_rx) = mpsc::channel::<Result<Bytes>>(1);
        up_tx.send(Ok(Bytes::from(vec![1u8; 64]))).await.unwrap();

        let srv_task = tokio::spawn(async move {
            let (req_hdr, _) = read_frame(&mut srv_r, Duration::from_secs(2))
                .await
                .unwrap();
            let resp_head = ResponseHead {
                status: 401,
                headers: Vec::new(),
            }
            .encode()
            .unwrap();
            let hdr = FrameHeader::new(
                QosTier::P1,
                FLAG_RESPONSE | FLAG_ERROR | FLAG_FIN,
                req_hdr.opcode,
                req_hdr.stream_id,
                resp_head.len() as u32,
                64,
            )
            .unwrap();
            write_wire_frame(&mut srv_w, hdr, &resp_head).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let resp = client
            .execute(
                opcode::OBJECTS_WRITE,
                QosTier::P1,
                Bytes::from(head),
                Some(up_rx),
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 401);
        tokio::time::timeout(Duration::from_millis(200), up_tx.closed())
            .await
            .expect("upload task must be aborted on early 401 response");
        assert_eq!(client.in_flight_len(), 0);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn slow_client_stream_does_not_hol_block_p0_or_credit_frames() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (mut srv_r, mut srv_w) = tokio::io::split(server_io);
        let client = TcpMuxClient::spawn_parts(client_io, Duration::from_secs(5));

        let stream_head = RequestHead {
            path: "/v1/objects/read".to_owned(),
            declared_len: Some(0),
            headers: Vec::new(),
        }
        .encode()
        .unwrap();
        let p0_head = RequestHead {
            path: "/v1/agent/status".to_owned(),
            declared_len: Some(0),
            headers: Vec::new(),
        }
        .encode()
        .unwrap();

        let srv_task = tokio::spawn(async move {
            // Read 4 streaming requests and flood each beyond (4 + 8) frames without FIN.
            let mut slow_streams = Vec::new();
            for _ in 0..4 {
                let (req_hdr, _) = read_frame(&mut srv_r, Duration::from_secs(2))
                    .await
                    .unwrap();
                let resp_head = ResponseHead {
                    status: 200,
                    headers: Vec::new(),
                }
                .encode()
                .unwrap();
                let mut first = resp_head;
                first.extend_from_slice(b"init");
                let hdr = FrameHeader::new(
                    QosTier::P1,
                    FLAG_RESPONSE,
                    req_hdr.opcode,
                    req_hdr.stream_id,
                    first.len() as u32,
                    64,
                )
                .unwrap();
                write_wire_frame(&mut srv_w, hdr, &first).await;
                slow_streams.push(req_hdr);
            }

            // Flood all 4 stalled streams past channel capacity.
            for chunk_idx in 0..16 {
                for req_hdr in &slow_streams {
                    let data = vec![chunk_idx as u8; 64];
                    let hdr = FrameHeader::new(
                        QosTier::P1,
                        FLAG_RESPONSE,
                        req_hdr.opcode,
                        req_hdr.stream_id,
                        data.len() as u32,
                        64,
                    )
                    .unwrap();
                    write_wire_frame(&mut srv_w, hdr, &data).await;
                }
            }

            // Handle subsequent P0 request on the same multiplexed connection.
            let p0_req = loop {
                let (hdr, _) = read_frame(&mut srv_r, Duration::from_secs(2))
                    .await
                    .unwrap();
                if hdr.is_credit() {
                    continue;
                }
                if hdr.qos == QosTier::P0 {
                    break hdr;
                }
            };
            let p0_resp = ResponseHead {
                status: 200,
                headers: Vec::new(),
            }
            .encode()
            .unwrap();
            let p0_hdr = FrameHeader::new(
                QosTier::P0,
                FLAG_RESPONSE | FLAG_FIN,
                p0_req.opcode,
                p0_req.stream_id,
                p0_resp.len() as u32,
                64,
            )
            .unwrap();
            write_wire_frame(&mut srv_w, p0_hdr, &p0_resp).await;
        });

        // Open 4 slow streaming consumers and intentionally do NOT read their bodies.
        let mut held_responses = Vec::new();
        for _ in 0..4 {
            let resp = client
                .execute(
                    opcode::OBJECTS_READ,
                    QosTier::P1,
                    Bytes::from(stream_head.clone()),
                    None,
                    None,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            held_responses.push(resp);
        }

        // Wait past READER_BACKPRESSURE_TIMEOUT so all 4 slow streams hit backpressure isolation.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let started = tokio::time::Instant::now();
        let p0_resp = client
            .execute(
                opcode::AGENT_STATUS,
                QosTier::P0,
                Bytes::from(p0_head),
                None,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(p0_resp.status, 200);
        assert!(started.elapsed() < Duration::from_millis(500));

        drop(held_responses);
        srv_task.await.unwrap();
    }
}
