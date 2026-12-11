//! Per-connection RESP2/RESP3 state machine: pre-auth gate, immutable tenant binding,
//! bounded pipelining, and multiplexed Pub/Sub delivery with slow-consumer disconnect.

use super::{
    PreAuthLease, RespServer,
    commands::{handle_auth, handle_hello, handle_publish, handle_subscribe, handle_unsubscribe},
};
use bytes::{Bytes, BytesMut};
use kvstore::{
    RespDecoder, RespValue, SessionState, SubscriberHandle, encode_frame, engine::ERR_NOAUTH,
};
use std::{net::IpAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, sleep_until},
};

const READ_CHUNK_BYTES: usize = 8 * 1024;
const MAX_PUSH_DRAIN_BATCH: usize = 64;

enum SessionAction {
    Continue,
    Close,
}

enum CommandKind {
    Auth,
    Hello,
    Ping,
    Quit,
    Publish,
    Subscribe,
    Unsubscribe,
    Psubscribe,
    Punsubscribe,
    Engine,
}

fn classify_command(cmd: &[Bytes]) -> Option<CommandKind> {
    let raw = cmd.first()?;
    let name = std::str::from_utf8(raw).ok()?;
    Some(match name.to_ascii_uppercase().as_str() {
        "AUTH" => CommandKind::Auth,
        "HELLO" => CommandKind::Hello,
        "PING" => CommandKind::Ping,
        "QUIT" => CommandKind::Quit,
        "PUBLISH" => CommandKind::Publish,
        "SUBSCRIBE" => CommandKind::Subscribe,
        "UNSUBSCRIBE" => CommandKind::Unsubscribe,
        "PSUBSCRIBE" => CommandKind::Psubscribe,
        "PUNSUBSCRIBE" => CommandKind::Punsubscribe,
        _ => CommandKind::Engine,
    })
}

pub(super) struct ConnState {
    pub(super) server: Arc<RespServer>,
    pub(super) session: SessionState,
    pub(super) peer_ip: Option<IpAddr>,
    pub(super) is_tls: bool,
    pub(super) preauth_lease: PreAuthLease,
    preauth_deadline: Instant,
    pub(super) sub_handle: Option<SubscriberHandle>,
    pub(super) sub_count: usize,
    read_buf: BytesMut,
    write_buf: BytesMut,
    decoder: RespDecoder,
}

impl ConnState {
    fn new(server: Arc<RespServer>, client_id: u64, peer_ip: Option<IpAddr>, is_tls: bool) -> Self {
        let preauth_lease = server.limits.preauth_memory_budget.lease();
        let preauth_deadline = Instant::now() + server.limits.handshake_timeout;
        let session = SessionState::new(client_id, "", server.cluster.clone(), true);
        Self {
            server,
            session,
            peer_ip,
            is_tls,
            preauth_lease,
            preauth_deadline,
            sub_handle: None,
            sub_count: 0,
            read_buf: BytesMut::with_capacity(READ_CHUNK_BYTES),
            write_buf: BytesMut::with_capacity(READ_CHUNK_BYTES),
            decoder: RespDecoder::new(),
        }
    }

    fn read_deadline(&self) -> Instant {
        if !self.session.authenticated {
            self.preauth_deadline
        } else {
            Instant::now() + self.server.limits.idle_timeout
        }
    }

    pub(super) fn push_frame(&mut self, value: &RespValue) {
        encode_frame(value, self.session.resp_version, &mut self.write_buf);
    }

    async fn flush_out<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        deadline: Instant,
        stopping: &mut watch::Receiver<bool>,
    ) -> bool {
        if self.write_buf.is_empty() {
            return true;
        }
        let buf = &self.write_buf;
        let ok = if let Some(sub) = self.sub_handle.as_mut() {
            tokio::select! {
                biased;
                res = stopping.changed() => {
                    let _ = res;
                    false
                }
                _ = sub.wait_disconnected() => false,
                write_res = async {
                    stream.write_all(buf).await?;
                    stream.flush().await
                } => write_res.is_ok(),
            }
        } else {
            tokio::select! {
                biased;
                res = stopping.changed() => {
                    let _ = res;
                    false
                }
                _ = sleep_until(deadline) => false,
                write_res = async {
                    stream.write_all(buf).await?;
                    stream.flush().await
                } => write_res.is_ok(),
            }
        };
        self.write_buf.clear();
        ok
    }

    async fn cleanup(&mut self) {
        self.preauth_lease.release_all();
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
    let mut conn = ConnState::new(server, client_id, peer_ip, is_tls);
    let mut scratch = vec![0u8; READ_CHUNK_BYTES];

    loop {
        if *stopping.borrow() || conn.session.quit_requested {
            break;
        }
        let deadline = conn.read_deadline();
        let action = if conn.sub_handle.is_some() {
            step_with_pubsub(
                &mut stream,
                &mut conn,
                &mut scratch,
                deadline,
                &mut stopping,
            )
            .await
        } else {
            step_without_pubsub(
                &mut stream,
                &mut conn,
                &mut scratch,
                deadline,
                &mut stopping,
            )
            .await
        };
        if !conn.flush_out(&mut stream, deadline, &mut stopping).await
            || matches!(action, SessionAction::Close)
        {
            break;
        }
    }

    conn.cleanup().await;
    let _ = stream.shutdown().await;
}

async fn step_without_pubsub<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    conn: &mut ConnState,
    scratch: &mut [u8],
    deadline: Instant,
    stopping: &mut watch::Receiver<bool>,
) -> SessionAction {
    tokio::select! {
        biased;
        res = stopping.changed() => {
            let _ = res;
            SessionAction::Close
        }
        _ = sleep_until(deadline) => SessionAction::Close,
        read_res = stream.read(scratch) => {
            handle_read(conn, read_res, scratch).await
        }
    }
}

async fn step_with_pubsub<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    conn: &mut ConnState,
    scratch: &mut [u8],
    deadline: Instant,
    stopping: &mut watch::Receiver<bool>,
) -> SessionAction {
    let Some(sub) = conn.sub_handle.as_mut() else {
        return SessionAction::Close;
    };
    tokio::select! {
        biased;
        res = stopping.changed() => {
            let _ = res;
            SessionAction::Close
        }
        pushed = sub.recv_or_disconnected() => {
            let Some(first) = pushed else {
                return SessionAction::Close;
            };
            let mut batch = Vec::with_capacity(MAX_PUSH_DRAIN_BATCH);
            batch.push(first);
            for _ in 1..MAX_PUSH_DRAIN_BATCH {
                match sub.try_recv() {
                    Ok(frame) => batch.push(frame),
                    Err(_) => break,
                }
            }
            for frame in &batch {
                conn.push_frame(frame);
            }
            SessionAction::Continue
        }
        _ = sleep_until(deadline), if conn.sub_count == 0 => SessionAction::Close,
        read_res = stream.read(scratch) => {
            handle_read(conn, read_res, scratch).await
        }
    }
}

async fn handle_read(
    conn: &mut ConnState,
    read_res: std::io::Result<usize>,
    scratch: &[u8],
) -> SessionAction {
    let Ok(n) = read_res else {
        return SessionAction::Close;
    };
    if n == 0 {
        return SessionAction::Close;
    }

    if !conn.session.authenticated && !conn.preauth_lease.try_reserve(n) {
        conn.push_frame(&RespValue::error("ERR pre-auth memory budget exceeded"));
        return SessionAction::Close;
    }
    if conn.read_buf.len().saturating_add(n) > conn.server.limits.max_pipeline_bytes {
        conn.push_frame(&RespValue::error("ERR pipeline byte limit exceeded"));
        return SessionAction::Close;
    }
    conn.read_buf.extend_from_slice(&scratch[..n]);

    decode_and_dispatch(conn).await
}

async fn decode_and_dispatch(conn: &mut ConnState) -> SessionAction {
    let max_cmds = conn.server.limits.max_pipeline_commands;
    let mut commands: Vec<Vec<Bytes>> = Vec::new();
    let mut bytes_processed = 0usize;

    while !conn.read_buf.is_empty() {
        let before = conn.read_buf.len();
        match conn.decoder.decode(&mut conn.read_buf) {
            Ok(Some(frame)) => {
                let consumed = before.saturating_sub(conn.read_buf.len());
                bytes_processed = bytes_processed.saturating_add(consumed);
                if !conn.session.authenticated {
                    conn.preauth_lease.release(consumed);
                }
                if commands.len() >= max_cmds {
                    conn.push_frame(&RespValue::error("ERR pipeline command limit exceeded"));
                    return SessionAction::Close;
                }
                if bytes_processed > conn.server.limits.max_pipeline_bytes {
                    conn.push_frame(&RespValue::error("ERR pipeline byte limit exceeded"));
                    return SessionAction::Close;
                }
                let Some(args) = frame.into_command_args() else {
                    conn.push_frame(&RespValue::error("ERR invalid command frame"));
                    continue;
                };
                commands.push(args);
            }
            Ok(None) => break,
            Err(err) => {
                conn.push_frame(&RespValue::error(format!("ERR protocol error: {err}")));
                return SessionAction::Close;
            }
        }
    }

    let mut sync_batch: Vec<Vec<Bytes>> = Vec::new();
    for cmd in commands {
        let kind = classify_command(&cmd);
        let is_sync_engine = matches!(kind, Some(CommandKind::Engine))
            && conn.session.authenticated
            && conn.sub_count == 0;
        if is_sync_engine {
            sync_batch.push(cmd);
            continue;
        }
        if !sync_batch.is_empty() && !run_sync_batch(conn, std::mem::take(&mut sync_batch)).await {
            return SessionAction::Close;
        }
        if matches!(
            dispatch_async_cmd(conn, kind, &cmd).await,
            SessionAction::Close
        ) {
            return SessionAction::Close;
        }
    }

    if !sync_batch.is_empty() && !run_sync_batch(conn, sync_batch).await {
        return SessionAction::Close;
    }
    if conn.session.quit_requested {
        SessionAction::Close
    } else {
        SessionAction::Continue
    }
}

async fn run_sync_batch(conn: &mut ConnState, batch: Vec<Vec<Bytes>>) -> bool {
    let engine = Arc::clone(&conn.server.engine);
    let mut session_copy = conn.session.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut replies = Vec::with_capacity(batch.len());
        for cmd in &batch {
            replies.push(engine.execute(&mut session_copy, cmd));
        }
        (session_copy, replies)
    })
    .await;

    match res {
        Ok((updated_session, replies)) => {
            conn.session = updated_session;
            for reply in &replies {
                conn.push_frame(reply);
            }
            true
        }
        Err(_) => {
            conn.push_frame(&RespValue::error("ERR command worker failed"));
            false
        }
    }
}

async fn dispatch_async_cmd(
    conn: &mut ConnState,
    kind: Option<CommandKind>,
    cmd: &[Bytes],
) -> SessionAction {
    let args = cmd.get(1..).unwrap_or(&[]);
    match kind {
        None => {
            conn.push_frame(&RespValue::error("ERR empty or invalid command"));
            SessionAction::Continue
        }
        Some(CommandKind::Quit) => {
            if !args.is_empty() {
                conn.push_frame(&RespValue::error(
                    "ERR wrong number of arguments for 'QUIT' command",
                ));
                return SessionAction::Continue;
            }
            conn.session.quit_requested = true;
            conn.push_frame(&RespValue::ok());
            SessionAction::Close
        }
        Some(CommandKind::Ping) => {
            let reply = match args.len() {
                0 => RespValue::pong(),
                1 => RespValue::BulkString(args[0].clone()),
                _ => RespValue::error("ERR wrong number of arguments for 'PING' command"),
            };
            conn.push_frame(&reply);
            SessionAction::Continue
        }
        Some(CommandKind::Auth) => {
            handle_auth(conn, args).await;
            SessionAction::Continue
        }
        Some(CommandKind::Hello) => {
            handle_hello(conn, args).await;
            SessionAction::Continue
        }
        _ if !conn.session.authenticated => {
            conn.push_frame(&RespValue::error(ERR_NOAUTH));
            SessionAction::Continue
        }
        Some(CommandKind::Subscribe) => {
            handle_subscribe(conn, args, false).await;
            SessionAction::Continue
        }
        Some(CommandKind::Psubscribe) => {
            handle_subscribe(conn, args, true).await;
            SessionAction::Continue
        }
        Some(CommandKind::Unsubscribe) => {
            handle_unsubscribe(conn, args, false).await;
            SessionAction::Continue
        }
        Some(CommandKind::Punsubscribe) => {
            handle_unsubscribe(conn, args, true).await;
            SessionAction::Continue
        }
        _ if conn.sub_count > 0 => {
            conn.push_frame(&RespValue::error(
                "ERR only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT allowed in this context",
            ));
            SessionAction::Continue
        }
        Some(CommandKind::Publish) => {
            handle_publish(conn, args).await;
            SessionAction::Continue
        }
        Some(CommandKind::Engine) => {
            conn.push_frame(&RespValue::error("ERR unexpected engine command state"));
            SessionAction::Continue
        }
    }
}
