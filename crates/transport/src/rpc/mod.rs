//! `GJRPC01` 16-byte binary multiplexed mTLS over QUIC TLS 1.3 + TCP Mux fallback,
//! plus `hyper` + `tokio-rustls` HTTP/1.1 client for `:7443` `gamja-controller`.

pub mod frame;
pub mod http_ctrl;
pub mod protocol;
pub mod qos;
pub mod quic;
pub mod tcp_mux;

use self::{
    frame::{QosTier, RequestHead, STREAM_CHUNK_BYTES},
    protocol::alloc_stream_id,
    qos::{opcode_for_route, tier_for_request},
    quic::QuicConnectFailure,
    tcp_mux::TcpMuxClient,
};
use crate::tls::ClientTlsConfig;
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use hyper::HeaderMap;
use model::{Error, MutexExt, Result};
use std::{
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

static RPC_RUNTIME: OnceLock<std::result::Result<tokio::runtime::Runtime, String>> =
    OnceLock::new();

pub(crate) fn rpc_io_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 8)
}

pub(crate) fn rpc_runtime() -> Result<&'static tokio::runtime::Runtime> {
    let entry = RPC_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(rpc_io_worker_threads())
            .thread_name("gamja-rpc-client")
            .enable_all()
            .build()
            .map_err(|err| format!("failed to initialize GJRPC01 client Tokio runtime: {err}"))
    });
    entry
        .as_ref()
        .map_err(|msg| Error::OutcomeUnknown(msg.clone()))
}

/// Execute an async RPC future safely from either a sync thread or inside an existing Tokio runtime.
pub(crate) fn block_on_rpc<F, T>(fut: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let rt = rpc_runtime()?;
    if tokio::runtime::Handle::try_current().is_ok() {
        // Sync-to-async bridge onto dedicated RPC_RUNTIME when invoked from sync traits.
        #[allow(clippy::disallowed_methods)]
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        rx.recv()
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 runtime task dropped".into()))?
    } else {
        rt.block_on(fut)
    }
}

pub(crate) enum RpcRequestBody<'a> {
    Bytes(&'a [u8]),
    #[cfg_attr(not(test), allow(dead_code))]
    Owned(Bytes),
    Reader(&'a mut dyn Read),
}

pub(crate) struct RpcResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: RpcResponseBody,
}

impl RpcResponse {
    pub(crate) fn buffered(status: u16, headers: HeaderMap, bytes: Bytes) -> Self {
        Self {
            status,
            headers,
            body: RpcResponseBody::Buffered { bytes, pos: 0 },
        }
    }

    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn into_reader(self) -> RpcResponseBody {
        self.body
    }
}

pub(crate) enum RpcResponseBody {
    Buffered {
        bytes: Bytes,
        pos: usize,
    },
    Stream {
        rx: tokio::sync::mpsc::Receiver<Result<Bytes>>,
        current: Bytes,
        pos: usize,
        ended: bool,
    },
}

impl RpcResponseBody {
    pub(crate) fn stream(rx: tokio::sync::mpsc::Receiver<Result<Bytes>>) -> Self {
        Self::Stream {
            rx,
            current: Bytes::new(),
            pos: 0,
            ended: false,
        }
    }
}

fn recv_stream_chunk(
    rx: &mut tokio::sync::mpsc::Receiver<Result<Bytes>>,
) -> io::Result<Option<Result<Bytes>>> {
    match tokio::runtime::Handle::try_current() {
        Err(_) => Ok(rx.blocking_recv()),
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| rx.blocking_recv()))
        }
        Ok(_) => {
            // `blocking_recv` and `block_in_place` panic inside a `CurrentThread` runtime.
            // Poll briefly when the producer runs on `RPC_RUNTIME`, otherwise return a clean I/O error.
            for _ in 0..100 {
                match rx.try_recv() {
                    Ok(item) => return Ok(Some(item)),
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return Ok(None),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                        // Brief OS-thread poll when CurrentThread runtime cannot block_in_place.
                        #[allow(clippy::disallowed_methods)]
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "cannot block on streaming RPC response from a current-thread Tokio runtime",
            ))
        }
    }
}

impl Read for RpcResponseBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Buffered { bytes, pos } => {
                if *pos >= bytes.len() {
                    return Ok(0);
                }
                let n = buf.len().min(bytes.len() - *pos);
                buf[..n].copy_from_slice(&bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            Self::Stream {
                rx,
                current,
                pos,
                ended,
            } => {
                while *pos >= current.len() && !*ended {
                    match recv_stream_chunk(rx)? {
                        Some(Ok(next)) => {
                            *current = next;
                            *pos = 0;
                        }
                        Some(Err(err)) => {
                            *ended = true;
                            return Err(io::Error::other(err.to_string()));
                        }
                        None => {
                            *ended = true;
                            return Ok(0);
                        }
                    }
                }
                if *pos >= current.len() {
                    return Ok(0);
                }
                let n = buf.len().min(current.len() - *pos);
                buf[..n].copy_from_slice(&current[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
        }
    }
}

enum ActiveSession {
    Quic {
        #[allow(dead_code)]
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
        next_stream_id: Arc<AtomicU32>,
    },
    TcpMux(Arc<TcpMuxClient>),
}

impl ActiveSession {
    fn is_closed(&self) -> bool {
        match self {
            Self::Quic { conn, .. } => conn.close_reason().is_some(),
            Self::TcpMux(client) => client.is_closed(),
        }
    }
}

struct RpcLane {
    session: ArcSwapOption<ActiveSession>,
    connect_lock: Mutex<()>,
}

impl RpcLane {
    fn new() -> Self {
        Self {
            session: ArcSwapOption::empty(),
            connect_lock: Mutex::new(()),
        }
    }
}

fn default_rpc_lanes(has_tls: bool) -> usize {
    if !has_tls {
        // Plaintext loopback preserves single-socket multiplexing for single-accept servers/tests.
        return 1;
    }
    std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 4)
}

struct RpcClientInner {
    target: SocketAddr,
    server_name: String,
    tls: Option<ClientTlsConfig>,
    timeout: Duration,
    prefer_quic: bool,
    lanes: Box<[RpcLane]>,
    next_lane: AtomicUsize,
}

/// Persistent `:7000` `GJRPC01` client transport: wait-free N-lane striped session pool
/// with QUIC TLS 1.3 mTLS primary and automatic multiplexed TCP mTLS fallback
/// (plus loopback plaintext TCP mux when `tls = None`).
#[derive(Clone)]
pub(crate) struct RpcClient {
    inner: Arc<RpcClientInner>,
}

impl RpcClient {
    pub(crate) fn new(
        target: SocketAddr,
        server_name: String,
        tls: Option<ClientTlsConfig>,
        timeout: Duration,
    ) -> Self {
        let lane_count = default_rpc_lanes(tls.is_some());
        Self::with_lanes(target, server_name, tls, timeout, lane_count)
    }

    pub(crate) fn with_lanes(
        target: SocketAddr,
        server_name: String,
        tls: Option<ClientTlsConfig>,
        timeout: Duration,
        lane_count: usize,
    ) -> Self {
        let count = lane_count.clamp(1, 16);
        let lanes = (0..count)
            .map(|_| RpcLane::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            inner: Arc::new(RpcClientInner {
                target,
                server_name,
                tls,
                timeout,
                prefer_quic: true,
                lanes,
                next_lane: AtomicUsize::new(0),
            }),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_quic_active(&self) -> bool {
        self.inner.lanes.iter().any(|lane| {
            matches!(
                lane.session.load().as_deref(),
                Some(ActiveSession::Quic { .. })
            )
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_tcp_mux_active(&self) -> bool {
        self.inner.lanes.iter().any(|lane| {
            matches!(
                lane.session.load().as_deref(),
                Some(ActiveSession::TcpMux(_))
            )
        })
    }

    fn select_lane(&self) -> usize {
        let count = self.inner.lanes.len();
        if count <= 1 {
            0
        } else {
            self.inner.next_lane.fetch_add(1, Ordering::Relaxed) % count
        }
    }

    fn connect_session(&self) -> Result<ActiveSession> {
        let target = self.inner.target;
        let server_name = self.inner.server_name.clone();
        let tls = self.inner.tls.clone();
        let timeout = self.inner.timeout;
        let prefer_quic = self.inner.prefer_quic;

        block_on_rpc(async move {
            if let Some(tls_cfg) = tls {
                if prefer_quic {
                    match quic::connect_client(
                        target,
                        &server_name,
                        tls_cfg.rpc_config.clone(),
                        timeout,
                    )
                    .await
                    {
                        Ok((endpoint, conn)) => {
                            return Ok(ActiveSession::Quic {
                                endpoint,
                                conn,
                                next_stream_id: Arc::new(AtomicU32::new(1)),
                            });
                        }
                        Err(QuicConnectFailure::Unauthorized) => {
                            return Err(Error::Unauthorized);
                        }
                        Err(QuicConnectFailure::Unreachable) => {
                            // Automatic TCP mTLS fallback when QUIC UDP is blocked/unreachable.
                        }
                    }
                }
                let mux =
                    TcpMuxClient::connect(target, &server_name, Some(tls_cfg.rpc_config), timeout)
                        .await?;
                Ok(ActiveSession::TcpMux(mux))
            } else {
                let mux = TcpMuxClient::connect(target, &server_name, None, timeout).await?;
                Ok(ActiveSession::TcpMux(mux))
            }
        })
    }

    fn get_or_connect(&self, lane_idx: usize) -> Result<Arc<ActiveSession>> {
        let lane = &self.inner.lanes[lane_idx];
        if let Some(session) = lane.session.load_full()
            && !session.is_closed()
        {
            return Ok(session);
        }

        let _guard = lane.connect_lock.lock_or_recover();
        if let Some(session) = lane.session.load_full() {
            if !session.is_closed() {
                return Ok(session);
            }
            lane.session.store(None);
        }

        let connected = Arc::new(self.connect_session()?);
        lane.session.store(Some(Arc::clone(&connected)));
        Ok(connected)
    }

    pub(crate) fn send(
        &self,
        path: &str,
        headers: &HeaderMap,
        body: RpcRequestBody<'_>,
        declared_len: Option<u64>,
    ) -> Result<RpcResponse> {
        let lane_idx = self.select_lane();
        let session = self.get_or_connect(lane_idx)?;
        let head_bytes = RequestHead::encode_parts(path, declared_len, headers)?;
        let opcode = opcode_for_route(path);

        match body {
            RpcRequestBody::Bytes(slice) => {
                let qos = tier_for_request(path, slice);
                let inline = Bytes::copy_from_slice(slice);
                self.send_inline(lane_idx, session, opcode, qos, head_bytes, inline)
            }
            RpcRequestBody::Owned(inline) => {
                let qos = tier_for_request(path, &inline);
                self.send_inline(lane_idx, session, opcode, qos, head_bytes, inline)
            }
            RpcRequestBody::Reader(reader) => {
                let qos = qos::tier_for_route(path);
                self.send_reader(lane_idx, session, opcode, qos, head_bytes, reader)
            }
        }
    }

    fn send_inline(
        &self,
        lane_idx: usize,
        session: Arc<ActiveSession>,
        opcode: u8,
        qos: QosTier,
        head_bytes: Bytes,
        inline: Bytes,
    ) -> Result<RpcResponse> {
        let timeout = self.inner.timeout;
        let session_call = Arc::clone(&session);
        let res = block_on_rpc(async move {
            match &*session_call {
                ActiveSession::Quic {
                    conn,
                    next_stream_id,
                    ..
                } => {
                    let sid = alloc_stream_id(next_stream_id);
                    quic::execute_unary_or_stream(
                        conn.clone(),
                        quic::QuicCallSpec {
                            stream_id: sid,
                            opcode,
                            qos,
                            head_bytes,
                            timeout,
                        },
                        None,
                        Some(inline),
                    )
                    .await
                }
                ActiveSession::TcpMux(mux) => {
                    mux.execute(opcode, qos, head_bytes, None, Some(inline), timeout)
                        .await
                }
            }
        });
        if let Err(Error::OutcomeUnknown(_)) = &res {
            self.clear_if_closed(lane_idx, &session);
        }
        res
    }

    fn send_reader(
        &self,
        lane_idx: usize,
        session: Arc<ActiveSession>,
        opcode: u8,
        qos: QosTier,
        head_bytes: Bytes,
        reader: &mut dyn Read,
    ) -> Result<RpcResponse> {
        let rt = rpc_runtime()?;
        let timeout = self.inner.timeout;
        let (tokio_tx, tokio_rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(4);

        // Sync completion rendez-vous with RPC_RUNTIME task.
        #[allow(clippy::disallowed_methods)]
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Result<RpcResponse>>(1);
        let session_call = Arc::clone(&session);
        rt.spawn(async move {
            let res = match &*session_call {
                ActiveSession::Quic {
                    conn,
                    next_stream_id,
                    ..
                } => {
                    let sid = alloc_stream_id(next_stream_id);
                    quic::execute_unary_or_stream(
                        conn.clone(),
                        quic::QuicCallSpec {
                            stream_id: sid,
                            opcode,
                            qos,
                            head_bytes,
                            timeout,
                        },
                        Some(tokio_rx),
                        None,
                    )
                    .await
                }
                ActiveSession::TcpMux(mux) => {
                    mux.execute(opcode, qos, head_bytes, Some(tokio_rx), None, timeout)
                        .await
                }
            };
            let _ = done_tx.send(res);
        });

        // Outside Tokio we can pump directly via blocking_send without spawning a bridge task.
        if tokio::runtime::Handle::try_current().is_err() {
            pump_reader_chunks(reader, |item| tokio_tx.blocking_send(item).is_ok());
            drop(tokio_tx);
        } else {
            // Sync `&mut dyn Read` caller-thread bridge into RPC_RUNTIME when inside Tokio.
            #[allow(clippy::disallowed_methods)]
            let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
            rt.spawn_blocking(move || {
                while let Ok(item) = std_rx.recv() {
                    if tokio_tx.blocking_send(item).is_err() {
                        return;
                    }
                }
            });
            pump_reader_chunks(reader, |item| std_tx.send(item).is_ok());
            drop(std_tx);
        }

        let res = done_rx.recv().map_err(|_| {
            Error::OutcomeUnknown("GJRPC01 upload task terminated unexpectedly".into())
        })?;
        if let Err(Error::OutcomeUnknown(_)) = &res {
            self.clear_if_closed(lane_idx, &session);
        }
        res
    }

    fn clear_if_closed(&self, lane_idx: usize, failed: &Arc<ActiveSession>) {
        if failed.is_closed() {
            let lane = &self.inner.lanes[lane_idx];
            lane.session
                .compare_and_swap(failed, None::<Arc<ActiveSession>>);
        }
    }
}

fn pump_reader_chunks(reader: &mut dyn Read, mut send_chunk: impl FnMut(Result<Bytes>) -> bool) {
    // Feed 64 KiB chunks synchronously without buffering the whole upload in memory.
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !send_chunk(Ok(Bytes::copy_from_slice(&buf[..n]))) {
                    break;
                }
            }
            Err(err) => {
                let _ = send_chunk(Err(Error::Io(err)));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_runtime_scales_io_workers_within_bounds() -> Result<()> {
        let expected = std::thread::available_parallelism()
            .map_or(2, |n| n.get())
            .clamp(2, 8);
        assert_eq!(rpc_io_worker_threads(), expected);
        assert!((2..=8).contains(&expected));

        let rt = rpc_runtime()?;
        assert_eq!(rt.metrics().num_workers(), expected);
        let value = block_on_rpc(async { Ok(42usize) })?;
        assert_eq!(value, 42);
        Ok(())
    }

    struct ChunkedReader {
        data: Vec<u8>,
        pos: usize,
        step: usize,
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(self.step).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn spawn_echo_tcp_mux_server() -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use self::frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, ResponseHead,
        };
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::atomic::Ordering;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = stop.clone();

        let handle = std::thread::spawn(move || {
            let mut conn = loop {
                if stop_c.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        break stream;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        #[allow(clippy::disallowed_methods)]
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            };

            let mut pending: std::collections::HashMap<u32, Vec<u8>> =
                std::collections::HashMap::new();
            while !stop_c.load(Ordering::Acquire) {
                let mut raw_hdr = [0u8; HEADER_BYTES];
                match conn.read_exact(&mut raw_hdr) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
                let hdr = FrameHeader::decode(&raw_hdr).unwrap();
                let mut payload = vec![0u8; hdr.payload_len as usize];
                if !payload.is_empty() && conn.read_exact(&mut payload).is_err() {
                    break;
                }
                if hdr.is_credit() {
                    continue;
                }
                if let Some(acc) = pending.get_mut(&hdr.stream_id) {
                    acc.extend_from_slice(&payload);
                } else {
                    let (_, consumed) = RequestHead::decode(&payload).unwrap();
                    pending.insert(hdr.stream_id, payload.split_off(consumed));
                }
                if hdr.is_fin() {
                    let body = pending.remove(&hdr.stream_id).unwrap_or_default();
                    let resp_head = ResponseHead {
                        status: 200,
                        headers: Vec::new(),
                    }
                    .encode()
                    .unwrap();
                    // Reply in two frames when body is large to exercise streaming responses too.
                    if body.len() > STREAM_CHUNK_BYTES {
                        let split = body.len() / 2;
                        let mut first = resp_head;
                        first.extend_from_slice(&body[..split]);
                        let first_hdr = FrameHeader::new(
                            QosTier::P1,
                            FLAG_RESPONSE,
                            hdr.opcode,
                            hdr.stream_id,
                            first.len() as u32,
                            1024,
                        )
                        .unwrap();
                        if conn.write_all(&first_hdr.encode()).is_err()
                            || conn.write_all(&first).is_err()
                        {
                            break;
                        }
                        let rest = &body[split..];
                        let rest_hdr = FrameHeader::new(
                            QosTier::P1,
                            FLAG_RESPONSE | FLAG_FIN,
                            hdr.opcode,
                            hdr.stream_id,
                            rest.len() as u32,
                            1024,
                        )
                        .unwrap();
                        if conn.write_all(&rest_hdr.encode()).is_err()
                            || conn.write_all(rest).is_err()
                            || conn.flush().is_err()
                        {
                            break;
                        }
                    } else {
                        let mut out = resp_head;
                        out.extend_from_slice(&body);
                        let resp_hdr = FrameHeader::new(
                            QosTier::P1,
                            FLAG_RESPONSE | FLAG_FIN,
                            hdr.opcode,
                            hdr.stream_id,
                            out.len() as u32,
                            1024,
                        )
                        .unwrap();
                        if conn.write_all(&resp_hdr.encode()).is_err()
                            || conn.write_all(&out).is_err()
                            || conn.flush().is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        (addr, stop, handle)
    }

    fn read_response_all(resp: RpcResponse) -> Vec<u8> {
        let mut out = Vec::new();
        let mut body = resp.into_reader();
        body.read_to_end(&mut out).unwrap();
        out
    }

    fn test_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
        );
        headers
    }

    #[test]
    fn rpc_owned_and_reader_roundtrip_across_sync_and_async_contexts() -> Result<()> {
        use std::sync::atomic::Ordering;

        let (addr, stop, srv_handle) = spawn_echo_tcp_mux_server();
        let rpc = RpcClient::new(addr, "localhost".to_owned(), None, Duration::from_secs(5));
        let headers = test_headers();

        let sizes = [
            0usize,
            1024,
            STREAM_CHUNK_BYTES,
            STREAM_CHUNK_BYTES * 3 + 17,
        ];
        for &len in &sizes {
            let expected: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

            // 1. Owned(Bytes) path
            let owned_resp = rpc.send(
                "/v1/objects/write",
                &headers,
                RpcRequestBody::Owned(Bytes::from(expected.clone())),
                Some(len as u64),
            )?;
            assert_eq!(owned_resp.status, 200);
            assert_eq!(read_response_all(owned_resp), expected);

            // 2. Sync caller context (outside Tokio -> direct blocking_send path)
            assert!(tokio::runtime::Handle::try_current().is_err());
            let mut sync_reader = ChunkedReader {
                data: expected.clone(),
                pos: 0,
                step: 7777,
            };
            let sync_resp = rpc.send(
                "/v1/objects/write",
                &headers,
                RpcRequestBody::Reader(&mut sync_reader),
                Some(len as u64),
            )?;
            assert_eq!(sync_resp.status, 200);
            assert_eq!(read_response_all(sync_resp), expected);
        }

        // 3. Multi-thread Tokio caller context (inside Tokio -> safe bridge fallback)
        let mt_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        mt_rt.block_on(async {
            for len in [0usize, STREAM_CHUNK_BYTES, STREAM_CHUNK_BYTES * 2 + 19] {
                let expected: Vec<u8> = (0..len).map(|i| ((i * 7) % 251) as u8).collect();
                let mut reader = ChunkedReader {
                    data: expected.clone(),
                    pos: 0,
                    step: 4099,
                };
                let resp = rpc
                    .send(
                        "/v1/objects/write",
                        &headers,
                        RpcRequestBody::Reader(&mut reader),
                        Some(len as u64),
                    )
                    .unwrap();
                assert_eq!(resp.status, 200);
                assert_eq!(read_response_all(resp), expected);
            }
        });

        // 4. Current-thread Tokio caller context (inside Tokio -> safe bridge fallback)
        let ct_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        ct_rt.block_on(async {
            for len in [0usize, STREAM_CHUNK_BYTES + 13] {
                let expected: Vec<u8> = (0..len).map(|i| ((i * 11) % 251) as u8).collect();
                let mut reader = ChunkedReader {
                    data: expected.clone(),
                    pos: 0,
                    step: 5003,
                };
                let resp = rpc
                    .send(
                        "/v1/objects/write",
                        &headers,
                        RpcRequestBody::Reader(&mut reader),
                        Some(len as u64),
                    )
                    .unwrap();
                assert_eq!(resp.status, 200);
                assert_eq!(read_response_all(resp), expected);
            }
        });

        stop.store(true, Ordering::Release);
        drop(rpc);
        let _ = srv_handle.join();
        Ok(())
    }

    fn spawn_multi_echo_tcp_mux_server(
        drop_first_conn_after_one_req: bool,
    ) -> (
        SocketAddr,
        Arc<AtomicUsize>,
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use self::frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, ResponseHead,
        };
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let conn_idx = accepts_c.fetch_add(1, Ordering::AcqRel);
                        let _ = conn.set_nonblocking(false);
                        let _ = conn.set_nodelay(true);
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(50)));
                        let stop_conn = Arc::clone(&stop_c);
                        conns.push(std::thread::spawn(move || {
                            let mut handled = 0usize;
                            while !stop_conn.load(Ordering::Acquire) {
                                let mut raw_hdr = [0u8; HEADER_BYTES];
                                match conn.read_exact(&mut raw_hdr) {
                                    Ok(()) => {}
                                    Err(err)
                                        if matches!(
                                            err.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let hdr = FrameHeader::decode(&raw_hdr).unwrap();
                                let mut payload = vec![0u8; hdr.payload_len as usize];
                                if !payload.is_empty() && conn.read_exact(&mut payload).is_err() {
                                    break;
                                }
                                if hdr.is_credit() {
                                    continue;
                                }
                                let (_, consumed) = RequestHead::decode(&payload).unwrap();
                                let body = &payload[consumed..];
                                let resp_head = ResponseHead {
                                    status: 200,
                                    headers: Vec::new(),
                                }
                                .encode()
                                .unwrap();
                                let mut out = resp_head;
                                out.extend_from_slice(body);
                                let resp_hdr = FrameHeader::new(
                                    QosTier::P1,
                                    FLAG_RESPONSE | FLAG_FIN,
                                    hdr.opcode,
                                    hdr.stream_id,
                                    out.len() as u32,
                                    1024,
                                )
                                .unwrap();
                                if conn.write_all(&resp_hdr.encode()).is_err()
                                    || conn.write_all(&out).is_err()
                                    || conn.flush().is_err()
                                {
                                    break;
                                }
                                handled += 1;
                                if drop_first_conn_after_one_req && conn_idx == 0 && handled == 1 {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        #[allow(clippy::disallowed_methods)]
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });
        (addr, accepts, stop, handle)
    }

    #[test]
    fn rpc_striped_lanes_round_robin_and_reconnect_independently() -> Result<()> {
        assert_eq!(default_rpc_lanes(false), 1);
        assert!((2..=4).contains(&default_rpc_lanes(true)));

        let (addr, accepts, stop, srv_handle) = spawn_multi_echo_tcp_mux_server(true);
        let rpc = RpcClient::with_lanes(
            addr,
            "localhost".to_owned(),
            None,
            Duration::from_secs(3),
            4,
        );
        let headers = test_headers();

        // First 4 calls warm up all 4 lanes via wait-free round-robin.
        for i in 0..4u8 {
            let payload = vec![i; 32];
            let resp = rpc.send(
                "/v1/objects/write",
                &headers,
                RpcRequestBody::Bytes(&payload),
                Some(payload.len() as u64),
            )?;
            assert_eq!(resp.status, 200);
            assert_eq!(read_response_all(resp), payload);
        }
        assert_eq!(accepts.load(Ordering::Acquire), 4);
        assert!(rpc.is_tcp_mux_active());

        // Give lane 0's dropped connection a brief moment to propagate EOF to TcpMuxClient.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(40));

        // Next 4 calls hit lanes 0..=3: lane 0 detects closed and reconnects (+1 accept),
        // while lanes 1..=3 reuse their existing active sessions (0 extra accepts).
        for i in 4..8u8 {
            let payload = vec![i; 32];
            let resp = rpc.send(
                "/v1/objects/write",
                &headers,
                RpcRequestBody::Bytes(&payload),
                Some(payload.len() as u64),
            )?;
            assert_eq!(resp.status, 200);
            assert_eq!(read_response_all(resp), payload);
        }
        assert_eq!(accepts.load(Ordering::Acquire), 5);

        // Subsequent round reuses all 4 lanes with zero new accepts.
        for i in 8..12u8 {
            let payload = vec![i; 32];
            let resp = rpc.send(
                "/v1/objects/write",
                &headers,
                RpcRequestBody::Bytes(&payload),
                Some(payload.len() as u64),
            )?;
            assert_eq!(resp.status, 200);
            assert_eq!(read_response_all(resp), payload);
        }
        assert_eq!(accepts.load(Ordering::Acquire), 5);

        stop.store(true, Ordering::Release);
        drop(rpc);
        let _ = srv_handle.join();
        Ok(())
    }
}
