//! Per-connection RESP2/RESP3 state machine: lease-accounted pre-auth buffers with an
//! end-to-end auth deadline, immutable tenant binding, ordered and output-bounded
//! pipelining, and multiplexed Pub/Sub delivery with deadline-bounded socket writes.

use super::{
    RespServer,
    pipeline::{PipelineEntry, run_step},
    preauth::{PREAUTH_MAX_FRAME_NODES, PreAuthBuffers, PreAuthDenied},
};
use bytes::BytesMut;
use kvstore::{RespDecoder, RespValue, SessionState, SubscriberHandle, encode_frame, encoded_len};
use std::{collections::VecDeque, net::IpAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, sleep_until},
};

const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_PUSH_DRAIN_BATCH: usize = 64;

pub(super) enum SessionAction {
    Continue,
    Close,
}

enum Wake {
    Stop,
    Timeout,
    Push(Option<RespValue>),
    Read(std::io::Result<usize>),
}

pub(super) struct ConnState {
    pub(super) server: Arc<RespServer>,
    pub(super) session: SessionState,
    pub(super) peer_ip: Option<IpAddr>,
    pub(super) is_tls: bool,
    preauth: Option<PreAuthBuffers>,
    preauth_deadline: Instant,
    preauth_denied: Option<PreAuthDenied>,
    pub(super) sub_handle: Option<SubscriberHandle>,
    pub(super) sub_count: usize,
    pub(super) pending: VecDeque<PipelineEntry>,
    pub(super) write_buf: BytesMut,
    read_buf: BytesMut,
    decoder: RespDecoder,
}

impl ConnState {
    fn new(
        server: Arc<RespServer>,
        client_id: u64,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> Result<Self, PreAuthDenied> {
        let (preauth, read_buf, write_buf) = PreAuthBuffers::open(server.preauth_budget())?;
        let preauth_deadline = Instant::now() + server.limits.handshake_timeout;
        let session = SessionState::new(client_id, "", server.cluster.clone(), true);
        let mut decoder = RespDecoder::new();
        decoder.set_max_frame_nodes(PREAUTH_MAX_FRAME_NODES);
        Ok(Self {
            server,
            session,
            peer_ip,
            is_tls,
            preauth: Some(preauth),
            preauth_deadline,
            preauth_denied: None,
            sub_handle: None,
            sub_count: 0,
            pending: VecDeque::new(),
            write_buf,
            read_buf,
            decoder,
        })
    }

    /// Auth deadline that bounds every read, dispatch, and write until authentication.
    pub(super) fn preauth_deadline(&self) -> Option<Instant> {
        self.preauth.as_ref().map(|_| self.preauth_deadline)
    }

    /// Release every pre-auth charge once the connection is bound to a tenant.
    pub(super) fn end_preauth(&mut self) {
        self.preauth = None;
        self.decoder.set_max_frame_nodes(usize::MAX);
    }

    /// Encode a reply/push frame; pre-auth growth is charged to the lease before allocating.
    pub(super) fn push_frame(&mut self, value: &RespValue) {
        if self.preauth_denied.is_some() {
            return;
        }
        let version = self.session.resp_version;
        if let Some(pre) = self.preauth.as_mut()
            && let Err(denied) = pre.reserve_write(&mut self.write_buf, encoded_len(value, version))
        {
            self.preauth_denied = Some(denied);
            return;
        }
        encode_frame(value, version, &mut self.write_buf);
    }

    /// Move already-queued Pub/Sub frames into the outbound buffer, stopping at
    /// `max_frames` or the outbound high-water mark.
    pub(super) fn drain_pushes(&mut self, max_frames: usize) {
        let high_water = self.server.limits.max_output_buffer_bytes;
        for _ in 0..max_frames {
            if self.write_buf.len() >= high_water {
                return;
            }
            let Some(Ok(frame)) = self.sub_handle.as_mut().map(SubscriberHandle::try_recv) else {
                return;
            };
            self.push_frame(&frame);
        }
    }

    /// Move every queued Pub/Sub frame into the outbound buffer (bounded by the broker's
    /// per-subscriber queue byte cap) so they precede subsequent acknowledgements.
    pub(super) fn drain_all_pushes(&mut self) {
        while let Some(Ok(frame)) = self.sub_handle.as_mut().map(SubscriberHandle::try_recv) {
            self.push_frame(&frame);
        }
    }

    /// Drop the subscriber registration once the last subscription is gone.
    pub(super) async fn release_idle_subscriber(&mut self) {
        if self.sub_count == 0
            && let Some(sub) = self.sub_handle.take()
        {
            self.server.pubsub.disconnect(sub.id()).await;
        }
    }

    fn write_deadline(&self) -> Instant {
        self.preauth_deadline()
            .unwrap_or_else(|| Instant::now() + self.server.limits.idle_timeout)
    }

    fn output_full(&self) -> bool {
        self.preauth.is_some() || self.write_buf.len() >= self.server.limits.max_output_buffer_bytes
    }

    /// Write buffered output under a deadline that applies whether or not the connection
    /// is subscribed; eviction of a subscribed slow consumer aborts the write early.
    async fn flush_out<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        stopping: &mut watch::Receiver<bool>,
    ) -> bool {
        if self.write_buf.is_empty() {
            return true;
        }
        let deadline = self.write_deadline();
        let Self {
            write_buf,
            sub_handle,
            ..
        } = self;
        let evicted = async {
            match sub_handle.as_mut() {
                Some(sub) => sub.wait_disconnected().await,
                None => std::future::pending().await,
            }
        };
        let ok = tokio::select! {
            biased;
            _ = stopping.changed() => false,
            () = evicted => false,
            () = sleep_until(deadline) => false,
            res = async {
                stream.write_all(&write_buf[..]).await?;
                stream.flush().await
            } => res.is_ok(),
        };
        self.write_buf.clear();
        if self.preauth.is_none()
            && self.write_buf.capacity() > self.server.limits.max_output_buffer_bytes * 2
        {
            self.write_buf = BytesMut::with_capacity(READ_CHUNK_BYTES);
        }
        ok
    }

    /// Decode buffered request bytes into ordered entries (one frame at a time pre-auth).
    fn fill_pending(&mut self) {
        let max_entries = if self.preauth.is_some() {
            1
        } else {
            self.server.limits.max_pipeline_commands
        };
        while self.pending.len() < max_entries && !self.read_buf.is_empty() {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(frame)) => self.pending.push_back(match frame.into_command_args() {
                    Some(args) => PipelineEntry::Command(args),
                    None => PipelineEntry::Invalid,
                }),
                Ok(None) => return,
                Err(err) => {
                    self.pending
                        .push_back(PipelineEntry::Fatal(RespValue::error(format!(
                            "ERR protocol error: {err}"
                        ))));
                    return;
                }
            }
        }
    }

    /// Provision read capacity: exact lease-charged growth pre-auth, bounded by the
    /// pipeline byte cap afterwards. Returns the maximum bytes the next read may append.
    fn prepare_read(&mut self) -> Result<usize, &'static [u8]> {
        if let Some(pre) = self.preauth.as_mut() {
            pre.prepare_read(&mut self.read_buf)
                .map_err(PreAuthDenied::wire_error)?;
            return Ok(self.read_buf.capacity() - self.read_buf.len());
        }
        let room = self
            .server
            .limits
            .max_pipeline_bytes
            .saturating_sub(self.read_buf.len());
        if room == 0 {
            return Err(b"-ERR pipeline byte limit exceeded\r\n");
        }
        let want = room.min(READ_CHUNK_BYTES);
        self.read_buf.reserve(want);
        Ok(want)
    }

    async fn wait_input<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        want: usize,
        stopping: &mut watch::Receiver<bool>,
    ) -> SessionAction {
        let idle_deadline = self.write_deadline();
        let read_timeout = self.preauth.is_some() || self.sub_count == 0;
        let Self {
            sub_handle,
            read_buf,
            ..
        } = self;
        let pushed = async {
            match sub_handle.as_mut() {
                Some(sub) => sub.recv_or_disconnected().await,
                None => std::future::pending().await,
            }
        };
        let mut limited = (&mut *stream).take(want as u64);
        let wake = tokio::select! {
            biased;
            _ = stopping.changed() => Wake::Stop,
            frame = pushed => Wake::Push(frame),
            () = sleep_until(idle_deadline), if read_timeout => Wake::Timeout,
            res = limited.read_buf(read_buf) => Wake::Read(res),
        };
        match wake {
            Wake::Stop | Wake::Timeout | Wake::Push(None) | Wake::Read(Err(_) | Ok(0)) => {
                SessionAction::Close
            }
            Wake::Push(Some(frame)) => {
                self.push_frame(&frame);
                self.drain_pushes(MAX_PUSH_DRAIN_BATCH - 1);
                SessionAction::Continue
            }
            Wake::Read(Ok(_)) => SessionAction::Continue,
        }
    }

    async fn write_static<S: AsyncWrite + Unpin>(&mut self, stream: &mut S, wire: &[u8]) {
        let deadline = self.write_deadline();
        let _ = tokio::time::timeout_at(deadline, async {
            stream.write_all(wire).await?;
            stream.flush().await
        })
        .await;
    }

    async fn cleanup(&mut self) {
        self.preauth = None;
        self.pending.clear();
        if let Some(sub) = self.sub_handle.take() {
            self.server.pubsub.disconnect(sub.id()).await;
        }
    }
}

pub(super) async fn run_session<S>(
    mut stream: S,
    server: Arc<RespServer>,
    client_id: u64,
    peer_ip: Option<IpAddr>,
    is_tls: bool,
    mut stopping: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let handshake_timeout = server.limits.handshake_timeout;
    let mut conn = match ConnState::new(server, client_id, peer_ip, is_tls) {
        Ok(conn) => conn,
        Err(denied) => {
            let _ = tokio::time::timeout(handshake_timeout, async {
                stream.write_all(denied.wire_error()).await?;
                stream.flush().await
            })
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mut fatal_wire: Option<&'static [u8]> = None;
    loop {
        if *stopping.borrow() || conn.session.quit_requested {
            break;
        }
        if conn.pending.is_empty() {
            conn.fill_pending();
        }
        if !conn.pending.is_empty() {
            let action = run_step(&mut conn).await;
            if let Some(denied) = conn.preauth_denied {
                fatal_wire = Some(denied.wire_error());
                break;
            }
            if matches!(action, SessionAction::Close) {
                break;
            }
            conn.drain_pushes(MAX_PUSH_DRAIN_BATCH);
            if conn.output_full() && !conn.flush_out(&mut stream, &mut stopping).await {
                break;
            }
            continue;
        }
        if !conn.flush_out(&mut stream, &mut stopping).await {
            break;
        }
        let want = match conn.prepare_read() {
            Ok(want) => want,
            Err(wire) => {
                fatal_wire = Some(wire);
                break;
            }
        };
        if matches!(
            conn.wait_input(&mut stream, want, &mut stopping).await,
            SessionAction::Close
        ) {
            break;
        }
        if let Some(denied) = conn.preauth_denied {
            fatal_wire = Some(denied.wire_error());
            break;
        }
    }

    if !*stopping.borrow()
        && conn.flush_out(&mut stream, &mut stopping).await
        && let Some(wire) = fatal_wire
    {
        conn.write_static(&mut stream, wire).await;
    }
    conn.cleanup().await;
    let _ = stream.shutdown().await;
}
