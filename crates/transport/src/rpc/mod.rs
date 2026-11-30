//! `GJRPC01` 16-byte binary multiplexed mTLS over QUIC TLS 1.3 + TCP Mux fallback,
//! plus `hyper` + `tokio-rustls` HTTP/1.1 client for `:7443` `gamja-controller`.

pub mod frame;
pub mod http_ctrl;
pub mod protocol;
pub mod qos;
pub mod quic;
pub mod tcp_mux;

use self::{
    frame::{RequestHead, STREAM_CHUNK_BYTES},
    protocol::alloc_stream_id,
    qos::{opcode_for_route, tier_for_request},
    quic::QuicConnectFailure,
    tcp_mux::TcpMuxClient,
};
use crate::tls::ClientTlsConfig;
use bytes::Bytes;
use hyper::HeaderMap;
use model::{Error, MutexExt, Result};
use std::{
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock, atomic::AtomicU32},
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

#[derive(Clone)]
enum ActiveSession {
    Quic {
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

struct RpcClientInner {
    target: SocketAddr,
    server_name: String,
    tls: Option<ClientTlsConfig>,
    timeout: Duration,
    prefer_quic: bool,
    session: Mutex<Option<ActiveSession>>,
}

/// Persistent `:7000` `GJRPC01` client transport: QUIC TLS 1.3 mTLS primary with automatic
/// multiplexed TCP mTLS fallback (and loopback plaintext TCP mux when `tls = None`).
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
        Self {
            inner: Arc::new(RpcClientInner {
                target,
                server_name,
                tls,
                timeout,
                prefer_quic: true,
                session: Mutex::new(None),
            }),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_quic_active(&self) -> bool {
        matches!(
            self.inner.session.lock_or_recover().as_ref(),
            Some(ActiveSession::Quic { .. })
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_tcp_mux_active(&self) -> bool {
        matches!(
            self.inner.session.lock_or_recover().as_ref(),
            Some(ActiveSession::TcpMux(_))
        )
    }

    fn get_or_connect(&self) -> Result<ActiveSession> {
        {
            let mut guard = self.inner.session.lock_or_recover();
            if let Some(session) = guard.as_ref() {
                if !session.is_closed() {
                    return Ok(session.clone());
                }
                *guard = None;
            }
        }

        let target = self.inner.target;
        let server_name = self.inner.server_name.clone();
        let tls = self.inner.tls.clone();
        let timeout = self.inner.timeout;
        let prefer_quic = self.inner.prefer_quic;

        let connected = block_on_rpc(async move {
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
        })?;

        let mut guard = self.inner.session.lock_or_recover();
        if let Some(existing) = guard.as_ref()
            && !existing.is_closed()
        {
            if let ActiveSession::Quic { endpoint, .. } = connected {
                endpoint.close(0u32.into(), b"duplicate");
            }
            return Ok(existing.clone());
        }
        *guard = Some(connected.clone());
        Ok(connected)
    }

    pub(crate) fn send(
        &self,
        path: &str,
        headers: &HeaderMap,
        body: RpcRequestBody<'_>,
        declared_len: Option<u64>,
    ) -> Result<RpcResponse> {
        let session = self.get_or_connect()?;
        let head_bytes = RequestHead::encode_parts(path, declared_len, headers)?;
        let opcode = opcode_for_route(path);
        let timeout = self.inner.timeout;

        match body {
            RpcRequestBody::Bytes(slice) => {
                let qos = tier_for_request(path, slice);
                let inline = Bytes::copy_from_slice(slice);
                let res = block_on_rpc(async move {
                    match session {
                        ActiveSession::Quic {
                            conn,
                            next_stream_id,
                            ..
                        } => {
                            let sid = alloc_stream_id(&next_stream_id);
                            quic::execute_unary_or_stream(
                                conn,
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
                    self.clear_if_closed();
                }
                res
            }
            RpcRequestBody::Reader(reader) => {
                let rt = rpc_runtime()?;
                // Sync `&mut dyn Read` caller-thread bridge into RPC_RUNTIME.
                #[allow(clippy::disallowed_methods)]
                let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
                let (tokio_tx, tokio_rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(4);
                let qos = qos::tier_for_route(path);

                // Bridge synchronous `&mut dyn Read` from caller thread into `rpc_runtime`.
                rt.spawn_blocking(move || {
                    while let Ok(item) = std_rx.recv() {
                        if tokio_tx.blocking_send(item).is_err() {
                            return;
                        }
                    }
                });

                // Sync completion rendez-vous with RPC_RUNTIME task.
                #[allow(clippy::disallowed_methods)]
                let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Result<RpcResponse>>(1);
                rt.spawn(async move {
                    let res = match session {
                        ActiveSession::Quic {
                            conn,
                            next_stream_id,
                            ..
                        } => {
                            let sid = alloc_stream_id(&next_stream_id);
                            quic::execute_unary_or_stream(
                                conn,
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

                // Feed 64 KiB chunks synchronously without buffering the whole upload in memory.
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if std_tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = std_tx.send(Err(Error::Io(err)));
                            break;
                        }
                    }
                }
                drop(std_tx);

                let res = done_rx.recv().map_err(|_| {
                    Error::OutcomeUnknown("GJRPC01 upload task terminated unexpectedly".into())
                })?;
                if let Err(Error::OutcomeUnknown(_)) = &res {
                    self.clear_if_closed();
                }
                res
            }
        }
    }

    fn clear_if_closed(&self) {
        let mut guard = self.inner.session.lock_or_recover();
        if guard.as_ref().is_some_and(ActiveSession::is_closed) {
            *guard = None;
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
}
