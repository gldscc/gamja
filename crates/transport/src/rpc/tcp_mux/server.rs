//! Server-side `GJRPC01` multiplexed TCP connection handler and stream table.

use super::{
    MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS, READER_BACKPRESSURE_TIMEOUT, read_frame,
    run_writer,
};
use crate::{
    rpc::{
        frame::{DEFAULT_WINDOW_BYTES, FLAG_RESPONSE, FrameHeader, MAX_FRAME_BODY, QosTier},
        protocol::{FrameEmit, FrameParts, decode_inbound_request, stream_response_frames},
        qos::{CreditGate, QosScheduler},
    },
    server::{PeerConnection, ServerState, dispatch, limits::InboundBody},
};
use bytes::{Bytes, BytesMut};
use contracts::upload::UploadControl;
use hyper::Response;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, watch},
};

/// Per-stream server ingress buffer capacity (`128 * 64 KiB = 8 MiB`, matching `MAX_WRITE_GROUP_BYTES`),
/// large enough to absorb disk `fsync` bursts while bounding per-stream buffering.
/// A full queue uses the admitted upload's progress deadline, not a fixed send timeout.
const SERVER_STREAM_CHANNEL_CAPACITY: usize = 128;

/// Normal queued response payload per P1/P2 tier, sized for two maximum-size frames.
const RESPONSE_QUEUE_BYTES_PER_TIER: usize = 2 * MAX_FRAME_BODY;

fn response_scheduler() -> QosScheduler<FrameParts> {
    QosScheduler::with_payload_budget(RESPONSE_QUEUE_BYTES_PER_TIER, FrameParts::total_payload_len)
}

/// Server-side `GJRPC01` multiplexed TCP connection loop with graceful shutdown drain.
pub(crate) async fn serve_connection<S>(
    stream: S,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    mut stopping: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let (reader, writer) = tokio::io::split(stream);
    let sched = Arc::new(response_scheduler());
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));

    let writer_sched = sched.clone();
    let writer_gate = credit_gate.clone();
    let writer_task = tokio::spawn(async move {
        run_writer(writer, writer_sched, writer_gate, timeout).await;
    });

    let mut conn = ServerMuxConn {
        sched,
        credit_gate,
        state,
        peer: peer.map(Arc::new),
        active_streams: ServerStreams::new(),
        response_aborts: Arc::new(Mutex::new(HashMap::new())),
        request_tasks: tokio::task::JoinSet::new(),
    };
    let graceful = conn.run_reader_loop(reader, timeout, &mut stopping).await;
    if graceful {
        conn.drain_and_shutdown(writer_task, timeout).await;
    } else {
        conn.shutdown(writer_task).await;
    }
}

#[derive(Clone)]
enum StreamSink {
    Open {
        tx: mpsc::Sender<Result<Bytes>>,
        upload: watch::Receiver<Option<UploadControl>>,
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

    #[cfg(test)]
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
        upload: watch::Receiver<Option<UploadControl>>,
        abort: tokio::task::AbortHandle,
    ) {
        if let Some(prev) = self
            .entries
            .insert(stream_id, StreamSink::Open { tx, upload, abort })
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
    mut upload: watch::Receiver<Option<UploadControl>>,
) -> std::result::Result<(), bool> {
    match tx.try_send(Ok(payload)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(false),
        Err(mpsc::error::TrySendError::Full(item)) => {
            let send = tx.send(item);
            tokio::pin!(send);
            // Ordinary buffered reads retain their short isolation bound.
            // If streaming admission starts while the queue is already full,
            // switch the same pending send to the shared upload lifetime.
            let control = tokio::select! {
                biased;
                activated = upload.wait_for(Option::is_some) => {
                    match activated.ok().and_then(|value| value.clone()) {
                        Some(control) => control,
                        None => return Err(false),
                    }
                }
                result = tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, &mut send) => {
                    return match result {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(_)) => Err(false),
                        Err(_) => Err(true),
                    };
                }
            };
            match control.run(send).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(false),
                Err(err) => Err(err.kind() == std::io::ErrorKind::TimedOut),
            }
        }
    }
}

struct ServerMuxConn {
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    state: Arc<ServerState>,
    peer: Option<Arc<PeerConnection>>,
    active_streams: ServerStreams,
    response_aborts: Arc<Mutex<HashMap<u32, tokio::task::AbortHandle>>>,
    request_tasks: tokio::task::JoinSet<()>,
}

impl ServerMuxConn {
    fn abort_open_streams(&mut self) {
        for sink in self.active_streams.entries.values() {
            if let StreamSink::Open { abort, .. } = sink {
                abort.abort();
            }
        }
    }

    async fn run_reader_loop<R: AsyncRead + Unpin>(
        &mut self,
        mut reader: R,
        timeout: Duration,
        stopping: &mut watch::Receiver<bool>,
    ) -> bool {
        let mut read_buf = BytesMut::new();
        let sched = self.sched.clone();
        loop {
            if !self.reap_finished_tasks() || self.sched.is_closed() {
                return false;
            }
            let frame = tokio::select! {
                biased;
                _ = crate::http_server::wait_for_shutdown_signal(stopping) => return true,
                _ = self.sched.closed() => return false,
                res = read_frame(&mut reader, &mut read_buf, timeout) => match res {
                    Ok(frame) => frame,
                    Err(_) => return false,
                }
            };
            let (hdr, payload) = frame;
            self.credit_gate.grant_send_credit(hdr.credit_window);
            if hdr.is_credit() {
                continue;
            }
            if hdr.is_response() {
                return false;
            }
            let Ok(lease) = self.credit_gate.try_reserve(payload.len()) else {
                if !self.handle_window_exhausted(&hdr).await {
                    return false;
                }
                continue;
            };
            // A saturated paced queue may wait longer than a socket read.
            // Shutdown and writer failure must still interrupt that wait.
            let keep_open = tokio::select! {
                biased;
                _ = crate::http_server::wait_for_shutdown_signal(stopping) => return true,
                _ = sched.closed() => return false,
                keep_open = async {
                    if let Some(sink) = self.active_streams.get(hdr.stream_id) {
                        self.handle_existing_stream_frame(sink, &hdr, payload, lease).await
                    } else if hdr.is_error() {
                        drop(lease);
                        if let Some(abort) = self.response_aborts.lock().remove(&hdr.stream_id) {
                            abort.abort();
                        }
                        hdr.is_fin() || self.active_streams.mark_discarding(hdr.stream_id)
                    } else {
                        self.handle_new_stream_frame(hdr, payload, lease).await
                    }
                } => keep_open,
            };
            if !keep_open {
                return false;
            }
        }
    }

    fn reap_finished_tasks(&mut self) -> bool {
        let mut reaped = false;
        while self.request_tasks.try_join_next().is_some() {
            reaped = true;
        }
        if reaped && self.active_streams.open_len() > 0 {
            return self.active_streams.reap_closed_open();
        }
        true
    }

    async fn handle_window_exhausted(&mut self, hdr: &FrameHeader) -> bool {
        match self.active_streams.get(hdr.stream_id) {
            None => {
                if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                let resp = crate::server::reply_error(Error::ResourceExhausted(
                    "GJRPC01 receive window exhausted".into(),
                ));
                push_response_frames(&self.sched, &self.credit_gate, hdr, resp).await;
            }
            Some(StreamSink::Open { abort, .. }) => {
                abort.abort();
                if hdr.is_fin() {
                    self.active_streams.remove(hdr.stream_id);
                } else if !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                let resp = crate::server::reply_error(Error::ResourceExhausted(
                    "GJRPC01 receive window exhausted".into(),
                ));
                push_response_frames(&self.sched, &self.credit_gate, hdr, resp).await;
            }
            Some(StreamSink::Discarding) => {
                if hdr.is_fin() {
                    self.active_streams.remove(hdr.stream_id);
                }
            }
        }
        true
    }

    async fn handle_existing_stream_frame<L>(
        &mut self,
        sink: StreamSink,
        hdr: &FrameHeader,
        payload: Bytes,
        lease: L,
    ) -> bool {
        match sink {
            StreamSink::Discarding => {
                drop(lease);
                if hdr.is_fin() {
                    self.active_streams.remove(hdr.stream_id);
                }
            }
            StreamSink::Open { tx, upload, abort } => {
                if hdr.is_error() {
                    drop(lease);
                    abort.abort();
                    if hdr.is_fin() {
                        self.active_streams.remove(hdr.stream_id);
                    } else if !self.active_streams.mark_discarding(hdr.stream_id) {
                        return false;
                    }
                } else if !payload.is_empty() {
                    let delivered = deliver_server_stream_frame(&tx, payload, upload).await;
                    drop(lease);
                    match delivered {
                        Ok(()) => {
                            if hdr.is_fin() {
                                self.active_streams.remove(hdr.stream_id);
                            } else {
                                let _ = self.sched.push(
                                    QosTier::P0,
                                    FrameParts::empty(FrameHeader::credit(
                                        self.credit_gate.window_units(),
                                    )),
                                );
                            }
                        }
                        Err(timed_out) => {
                            if timed_out {
                                abort.abort();
                            }
                            if hdr.is_fin() {
                                self.active_streams.remove(hdr.stream_id);
                            } else if !self.active_streams.mark_discarding(hdr.stream_id) {
                                return false;
                            }
                            if timed_out {
                                push_response_frames(
                                    &self.sched,
                                    &self.credit_gate,
                                    hdr,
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
                        self.active_streams.remove(hdr.stream_id);
                    }
                }
            }
        }
        true
    }

    async fn handle_new_stream_frame<L>(
        &mut self,
        hdr: FrameHeader,
        payload: Bytes,
        lease: L,
    ) -> bool {
        if self.request_tasks.len() >= MAX_CONCURRENT_STREAMS
            || self.active_streams.open_len() >= MAX_CONCURRENT_STREAMS
        {
            drop(lease);
            if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                return false;
            }
            push_response_frames(
                &self.sched,
                &self.credit_gate,
                &hdr,
                crate::server::reply_error(Error::ResourceExhausted(
                    "GJRPC01 concurrent stream limit exceeded".into(),
                )),
            )
            .await;
            return true;
        }

        let (req_head, headers, first_body) = match decode_inbound_request(&payload) {
            Ok(parts) => parts,
            Err(err) => {
                drop(lease);
                if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                push_response_frames(
                    &self.sched,
                    &self.credit_gate,
                    &hdr,
                    crate::server::reply_error(err),
                )
                .await;
                return true;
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
            self.spawn_rpc_task(hdr, req_head.path, headers, body);
            return true;
        }

        let (tx, rx) = mpsc::channel(SERVER_STREAM_CHANNEL_CAPACITY);
        if !first_body_empty {
            let _ = tx.try_send(Ok(first_body));
        }
        drop(lease);

        let eof = hdr.is_fin() && first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
        let (body, upload) = InboundBody::mux(req_head.declared_len, rx, eof);
        let abort = self.spawn_rpc_task(hdr, req_head.path, headers, body);
        if !hdr.is_fin() {
            self.active_streams
                .insert_open(hdr.stream_id, tx, upload, abort);
        } else {
            drop(tx);
        }
        true
    }

    fn spawn_rpc_task(
        &mut self,
        hdr: FrameHeader,
        path: String,
        headers: hyper::HeaderMap,
        body: InboundBody,
    ) -> tokio::task::AbortHandle {
        let state_c = self.state.clone();
        let peer_c = self.peer.clone();
        let sched_c = self.sched.clone();
        let gate_c = self.credit_gate.clone();
        let aborts_c = self.response_aborts.clone();
        let stream_id = hdr.stream_id;
        let abort = self.request_tasks.spawn(async move {
            struct AbortMapCleanup {
                stream_id: u32,
                aborts: Arc<Mutex<HashMap<u32, tokio::task::AbortHandle>>>,
            }
            impl Drop for AbortMapCleanup {
                fn drop(&mut self) {
                    self.aborts.lock().remove(&self.stream_id);
                }
            }
            let _cleanup = AbortMapCleanup {
                stream_id,
                aborts: aborts_c,
            };
            let rpc_req = dispatch::RpcRequest {
                path,
                headers,
                peer: peer_c,
                remote_addr: None,
                body,
            };
            let response = dispatch::handle_rpc(rpc_req, state_c).await;
            push_response_frames(&sched_c, &gate_c, &hdr, response).await;
        });
        self.response_aborts.lock().insert(stream_id, abort.clone());
        abort
    }

    async fn drain_and_shutdown(
        mut self,
        writer_task: tokio::task::JoinHandle<()>,
        timeout: Duration,
    ) {
        // Abort incomplete streaming uploads first so they cannot observe a spurious clean EOF
        // once senders are dropped, while allowing complete in-flight RPCs to flush responses.
        self.abort_open_streams();
        if !self.request_tasks.is_empty()
            && tokio::time::timeout(timeout, async {
                while self.request_tasks.join_next().await.is_some() {}
            })
            .await
            .is_err()
        {
            self.request_tasks.abort_all();
            while self.request_tasks.join_next().await.is_some() {}
        }
        self.active_streams.clear();
        self.sched.close();
        let _ = writer_task.await;
    }

    async fn shutdown(mut self, writer_task: tokio::task::JoinHandle<()>) {
        // Abort and join in-flight request tasks before dropping active stream senders so
        // truncated/timed-out uploads cannot observe a spurious clean EOF (`rx.recv() == None`).
        self.request_tasks.abort_all();
        while self.request_tasks.join_next().await.is_some() {}
        self.active_streams.clear();
        self.sched.close();
        let _ = writer_task.await;
    }
}

impl FrameEmit for &QosScheduler<FrameParts> {
    async fn emit(&mut self, parts: FrameParts) -> Result<()> {
        let qos = parts.header.qos;
        self.push(qos, parts)
    }

    async fn emit_stream_reset(&mut self, parts: FrameParts) -> Result<()> {
        let header = parts.header;
        let replace = |f: &FrameParts| f.header.stream_id == header.stream_id;
        let result = self.push_reset_replacing(header.qos, parts, replace);
        let result = match result {
            Err(Error::ResourceExhausted(_)) if header.payload_len != 0 => {
                // The existing FIN|ERROR abort needs a slot but no payload budget.
                let abort = FrameParts::empty(FrameHeader {
                    flags: header.flags & !FLAG_RESPONSE,
                    payload_len: 0,
                    ..header
                });
                self.push_reset_replacing(header.qos, abort, replace)
            }
            result => result,
        };
        if matches!(&result, Err(Error::ResourceExhausted(_))) {
            // With no reset slot left, closing the connection terminates the caller's wait.
            self.close();
        }
        result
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

    #[tokio::test]
    async fn server_streams_bounds_and_backpressure_isolation() {
        let mut streams = ServerStreams::new();
        for id in 1..=MAX_DISCARDING_STREAMS as u32 {
            assert!(streams.mark_discarding(id));
        }
        assert_eq!(streams.discarding_len(), MAX_DISCARDING_STREAMS);
        assert!(!streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));
        streams.remove(1);
        assert!(streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));

        let (tx, rx) = mpsc::channel(4);
        let (_body, upload) = InboundBody::mux(None, rx, false);
        for i in 0..4u8 {
            assert!(
                deliver_server_stream_frame(&tx, Bytes::from(vec![i; 16]), upload.clone())
                    .await
                    .is_ok()
            );
        }
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            deliver_server_stream_frame(&tx, Bytes::from(vec![9u8; 16]), upload).await,
            Err(true)
        );
        assert!(t0.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn full_ingress_queue_observes_upload_activation_progress_and_expiry() {
        let (tx, rx) = mpsc::channel(1);
        let (mut body, upload) = InboundBody::mux(None, rx, false);
        tx.try_send(Ok(Bytes::from_static(b"first"))).unwrap();
        let pending = tokio::spawn({
            let tx = tx.clone();
            let upload = upload.clone();
            async move { deliver_server_stream_frame(&tx, Bytes::from_static(b"second"), upload).await }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(READER_BACKPRESSURE_TIMEOUT / 2).await;
        let timeout = Duration::from_millis(200);
        let control = body.upload_control(timeout);
        // The queue cannot drain a complete frame yet, but the storage
        // consumer receives successive bandwidth grants.
        for _ in 0..4 {
            tokio::time::advance(timeout / 2).await;
            control.progress().unwrap();
            assert!(!pending.is_finished());
        }
        assert_eq!(body.next_chunk().await.unwrap().unwrap(), b"first"[..]);
        assert_eq!(pending.await.unwrap(), Ok(()));
        let pending = tokio::spawn(async move {
            deliver_server_stream_frame(&tx, Bytes::from_static(b"third"), upload).await
        });
        tokio::task::yield_now().await;
        // No more grants: the one full queue expires and the reader can
        // discard this stream without discarding any other stream.
        tokio::time::advance(timeout + Duration::from_millis(1)).await;
        assert_eq!(pending.await.unwrap(), Err(true));
        assert_eq!(body.next_chunk().await.unwrap().unwrap(), b"second"[..]);
    }

    #[test]
    fn tcp_mux_single_frame_fin_inline_rpc_roundtrip() -> Result<()> {
        use crate::{
            ServerConfig,
            control::Request as Ctrl,
            rpc::{RpcClient, RpcRequestBody},
            server::{MultiplexServices, ObjectServices},
            start_multiplex, wire,
        };
        use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
        use std::num::NonZeroU64;

        let tok = "0123456789abcdef0123456789abcdef";
        let mut cfg = ServerConfig::loopback(0, tok);
        cfg.object_activation_digest = Some([0x3Cu8; 32]);
        let srv = start_multiplex(
            cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::default().with_epoch(NonZeroU64::new(7).unwrap()))
                .with_control(Arc::new(|r| {
                    assert!(matches!(r, Ctrl::Probe));
                    Ok(())
                })),
        )?;
        let rpc = RpcClient::new(
            srv.address(),
            "127.0.0.1".into(),
            None,
            Duration::from_secs(5),
        );
        let mut hdrs = HeaderMap::new();
        for (k, v) in [
            (CONTENT_TYPE.as_str(), "application/x-gamja-rpc"),
            (AUTHORIZATION.as_str(), &format!("Bearer {tok}")),
            (contracts::headers::OWNER_EPOCH, "7"),
            (contracts::headers::OBJECT_SCOPE, "user"),
        ] {
            hdrs.insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &hdrs,
                RpcRequestBody::Bytes(&[]),
                Some(0)
            )?
            .status,
            200
        );
        assert!(rpc.is_tcp_mux_active());
        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &hdrs,
                RpcRequestBody::Bytes(b"x"),
                Some(1)
            )?
            .status,
            400
        );
        let mut enc = wire::Encoder::request(1);
        enc.metadata(&serde_json::to_vec(&Ctrl::Probe).unwrap())?;
        let req = Bytes::from(enc.finish()?);
        for decl in [Some(req.len() as u64), None] {
            assert_eq!(
                rpc.send(
                    crate::control::PATH,
                    &hdrs,
                    RpcRequestBody::Owned(req.clone()),
                    decl
                )?
                .status,
                200
            );
        }
        srv.shutdown()
    }

    #[tokio::test]
    async fn a55_server_outbound_queue_full_emits_fin_error_reset() {
        use crate::rpc::{
            frame::{FLAG_ERROR, FLAG_FIN, QosTier, opcode},
            protocol::forward_response_frame,
            qos::MAX_QOS_DATA_QUEUE_LEN,
        };

        let gate = CreditGate::new(DEFAULT_WINDOW_BYTES, None);
        for (count, payload) in [
            (MAX_QOS_DATA_QUEUE_LEN, Bytes::new()),
            (
                RESPONSE_QUEUE_BYTES_PER_TIER / MAX_FRAME_BODY,
                Bytes::from(vec![0; MAX_FRAME_BODY]),
            ),
        ] {
            let sched = response_scheduler();
            for i in 0..count {
                let header = FrameHeader::new(
                    QosTier::P1,
                    FLAG_FIN,
                    opcode::TABLE_OP,
                    10_000 + i as u32,
                    payload.len() as u32,
                    64,
                )
                .unwrap();
                sched
                    .push(QosTier::P1, FrameParts::single(header, payload.clone()))
                    .unwrap();
            }
            let req_hdr =
                FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::TABLE_OP, 42, 0, 64).unwrap();
            let resp = crate::server::reply_error(Error::InvalidArgument("x".into()));
            push_response_frames(&sched, &gate, &req_hdr, resp).await;

            let reset = std::iter::from_fn(|| sched.try_pop())
                .find(|frame| frame.header.stream_id == 42)
                .expect("server must emit a reset when the outbound queue is full");
            assert!(reset.header.is_response() && reset.header.is_fin() && reset.header.is_error());
            assert_eq!(
                crate::rpc::frame::ResponseHead::decode(&reset.head)
                    .unwrap()
                    .0
                    .status,
                503
            );
        }

        // Mid-stream abort frame (FLAG_FIN | FLAG_ERROR without FLAG_RESPONSE) fails response stream cleanly.
        let (tx, mut rx) = mpsc::channel(4);
        let reset_hdr = FrameHeader::new(
            QosTier::P1,
            FLAG_FIN | FLAG_ERROR,
            opcode::TABLE_OP,
            42,
            0,
            64,
        )
        .unwrap();
        assert!(forward_response_frame(&tx, &reset_hdr, Bytes::new(), 42, "mismatch").await);
        assert!(matches!(
            rx.recv().await,
            Some(Err(Error::ResourceExhausted(_)))
        ));
    }

    #[tokio::test]
    async fn server_response_aborts_when_reset_byte_headroom_is_exhausted() {
        use crate::rpc::{
            frame::{FLAG_ERROR, FLAG_FIN, ResponseHead, opcode},
            protocol::open_response_stream,
            qos::RESET_PAYLOAD_HEADROOM,
        };

        let data = Bytes::from_static(b"queued response");
        let sched = QosScheduler::with_payload_budget(data.len(), FrameParts::total_payload_len);
        let gate = CreditGate::new(DEFAULT_WINDOW_BYTES, None);
        let tier = QosTier::P1;
        let data_hdr = FrameHeader::new(
            tier,
            FLAG_RESPONSE | FLAG_FIN,
            opcode::TABLE_OP,
            1,
            data.len() as u32,
            64,
        )
        .unwrap();
        sched
            .push(tier, FrameParts::single(data_hdr, data.clone()))
            .unwrap();

        // Fill the reset headroom with real header-only 503s through the response path.
        let reset_size = ResponseHead::encode_parts(503, &hyper::HeaderMap::new())
            .unwrap()
            .len();
        let reset_count = (RESET_PAYLOAD_HEADROOM / reset_size) as u32;
        let overflow_id = reset_count + 2;
        for id in 2..=overflow_id {
            let req = FrameHeader::new(tier, FLAG_FIN, opcode::TABLE_OP, id, 0, 64).unwrap();
            let response = crate::server::reply_error(Error::InvalidArgument("x".into()));
            push_response_frames(&sched, &gate, &req, response).await;
        }
        assert!(!sched.is_closed());
        sched
            .push(QosTier::P0, FrameParts::empty(FrameHeader::credit(64)))
            .unwrap();
        assert!(sched.try_pop().unwrap().header.is_credit());
        assert_eq!(sched.try_pop().unwrap().head, data);
        for id in 2..overflow_id {
            let reset = sched.try_pop().unwrap();
            assert_eq!(reset.header.stream_id, id);
            assert_eq!(ResponseHead::decode(&reset.head).unwrap().0.status, 503);
        }
        let abort = sched
            .try_pop()
            .expect("overloaded response must have a terminal reset");
        assert_eq!(abort.header.qos, tier);
        assert_eq!(abort.header.flags, FLAG_FIN | FLAG_ERROR);
        assert_eq!(abort.header.payload_len, 0);
        assert_eq!(abort.total_payload_len(), 0);
        assert!(matches!(
            open_response_stream(abort.header, abort.head, overflow_id),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(sched.try_pop().is_none());
    }
}
