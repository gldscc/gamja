//! Client-side persistent multiplexed `GJRPC01` TCP / TCP mTLS connection.

mod io;
mod stream;

use super::run_writer;
use crate::rpc::{
    RpcResponse,
    frame::{DEFAULT_WINDOW_BYTES, FrameHeader, QosTier},
    protocol::FrameParts,
    qos::{CreditGate, QosScheduler},
};
use bytes::Bytes;
use model::{MutexExt, Result};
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
    sync::mpsc,
};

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
        let tcp = io::connect_tcp(addr, timeout).await?;
        if let Some(tls_cfg) = tls {
            let tls_stream = io::connect_tls(tcp, server_name, tls_cfg, timeout).await?;
            Ok(Self::spawn_parts(tls_stream, timeout))
        } else {
            Ok(Self::spawn_parts(tcp, timeout))
        }
    }

    fn spawn_parts<S>(stream: S, timeout: Duration) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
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
            io::fail_all_in_flight(&w_inner, "GJRPC01 TCP mux writer terminated");
        });

        let r_inner = inner.clone();
        let idle_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(io::run_reader(reader, r_inner, idle_timeout));

        Arc::new(Self { inner })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire) || self.inner.sched.is_closed()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.inner.in_flight.lock_or_recover().len()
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
        stream::execute(
            &self.inner,
            opcode,
            qos,
            head_bytes,
            upload_rx,
            inline_body,
            timeout,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{
        frame::{FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, RequestHead, ResponseHead, opcode},
        tcp_mux::read_frame,
    };
    use bytes::BytesMut;
    use model::Error;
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
            let mut read_buf = BytesMut::new();
            let (req_hdr, _) = read_frame(&mut srv_r, &mut read_buf, Duration::from_secs(2))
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
            let (req_hdr2, _) = read_frame(&mut srv_r, &mut read_buf, Duration::from_secs(2))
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
            let mut read_buf = BytesMut::new();
            let (req_hdr, _) = read_frame(&mut srv_r, &mut read_buf, Duration::from_secs(2))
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
            let mut read_buf = BytesMut::new();
            // Read 4 streaming requests and flood each beyond (4 + 8) frames without FIN.
            let mut slow_streams = Vec::new();
            for _ in 0..4 {
                let (req_hdr, _) = read_frame(&mut srv_r, &mut read_buf, Duration::from_secs(2))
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
                let (hdr, _) = read_frame(&mut srv_r, &mut read_buf, Duration::from_secs(2))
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
