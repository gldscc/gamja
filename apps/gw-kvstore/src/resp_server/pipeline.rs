//! Ordered RESP pipeline execution: every decoded frame (valid command, invalid command
//! frame, or protocol error) becomes one [`PipelineEntry`] and replies are produced strictly
//! in entry order. Consecutive engine commands run as one blocking chunk that stops once its
//! encoded replies reach the remaining outbound budget, so buffered output stays bounded.

use super::{
    commands::{handle_auth, handle_hello, handle_publish, handle_subscribe, handle_unsubscribe},
    session::{ConnState, SessionAction},
};
use bytes::Bytes;
use kvstore::{RespValue, RespVersion, encoded_len, engine::ERR_NOAUTH};
use std::sync::Arc;
use tokio::time::timeout_at;

const ERR_SUBSCRIBED_CONTEXT: &str =
    "ERR only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT allowed in this context";

/// One decoded pipeline frame awaiting its in-order reply.
pub(super) enum PipelineEntry {
    Command(Vec<Bytes>),
    Invalid,
    Fatal(RespValue),
}

#[derive(Clone, Copy, PartialEq, Eq)]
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

/// RESP2 subscribed connections are restricted to the Pub/Sub command subset; RESP3
/// connections multiplex pushes with ordinary replies and keep the full command set.
fn resp2_subscribed(conn: &ConnState) -> bool {
    conn.sub_count > 0 && conn.session.resp_version == RespVersion::Resp2
}

fn runs_on_engine(conn: &ConnState, entry: &PipelineEntry) -> bool {
    matches!(entry, PipelineEntry::Command(args)
        if classify_command(args) == Some(CommandKind::Engine))
        && conn.session.authenticated
        && !resp2_subscribed(conn)
}

/// Execute the next pipeline step: one maximal engine chunk or one non-engine entry.
pub(super) async fn run_step(conn: &mut ConnState) -> SessionAction {
    let Some(front) = conn.pending.front() else {
        return SessionAction::Continue;
    };
    if runs_on_engine(conn, front) {
        return run_engine_chunk(conn).await;
    }
    let Some(entry) = conn.pending.pop_front() else {
        return SessionAction::Continue;
    };
    match conn.preauth_deadline() {
        Some(deadline) => timeout_at(deadline, dispatch_entry(conn, entry))
            .await
            .unwrap_or(SessionAction::Close),
        None => dispatch_entry(conn, entry).await,
    }
}

async fn run_engine_chunk(conn: &mut ConnState) -> SessionAction {
    let mut batch: Vec<Vec<Bytes>> = Vec::new();
    while let Some(front) = conn.pending.front() {
        if !runs_on_engine(conn, front) {
            break;
        }
        if let Some(PipelineEntry::Command(args)) = conn.pending.pop_front() {
            batch.push(args);
        }
    }
    let budget = conn
        .server
        .limits
        .max_output_buffer_bytes
        .saturating_sub(conn.write_buf.len())
        .max(1);
    let version = conn.session.resp_version;
    let engine = Arc::clone(&conn.server.engine);
    let mut session = conn.session.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut replies = Vec::new();
        let mut reply_bytes = 0usize;
        let mut cmds = batch.into_iter();
        for cmd in cmds.by_ref() {
            let reply = engine.execute(&mut session, &cmd);
            reply_bytes = reply_bytes.saturating_add(encoded_len(&reply, version));
            replies.push(reply);
            if reply_bytes >= budget {
                break;
            }
        }
        (session, replies, cmds.collect::<Vec<_>>())
    })
    .await;

    let Ok((session, replies, rest)) = res else {
        conn.push_frame(&RespValue::error("ERR command worker failed"));
        return SessionAction::Close;
    };
    conn.session = session;
    for args in rest.into_iter().rev() {
        conn.pending.push_front(PipelineEntry::Command(args));
    }
    for reply in &replies {
        conn.push_frame(reply);
    }
    SessionAction::Continue
}

async fn dispatch_entry(conn: &mut ConnState, entry: PipelineEntry) -> SessionAction {
    match entry {
        PipelineEntry::Invalid => {
            conn.push_frame(&RespValue::error("ERR invalid command frame"));
            SessionAction::Continue
        }
        PipelineEntry::Fatal(err) => {
            conn.push_frame(&err);
            SessionAction::Close
        }
        PipelineEntry::Command(cmd) => dispatch_command(conn, &cmd).await,
    }
}

fn ping_reply(conn: &ConnState, args: &[Bytes]) -> RespValue {
    if args.len() > 1 {
        return RespValue::error("ERR wrong number of arguments for 'PING' command");
    }
    if resp2_subscribed(conn) {
        let echo = args.first().cloned().unwrap_or_default();
        return RespValue::Array(vec![RespValue::bulk("pong"), RespValue::BulkString(echo)]);
    }
    match args.first() {
        Some(echo) => RespValue::BulkString(echo.clone()),
        None => RespValue::pong(),
    }
}

async fn dispatch_command(conn: &mut ConnState, cmd: &[Bytes]) -> SessionAction {
    let args = cmd.get(1..).unwrap_or(&[]);
    match classify_command(cmd) {
        None => conn.push_frame(&RespValue::error("ERR empty or invalid command")),
        Some(CommandKind::Quit) => {
            if !args.is_empty() {
                conn.push_frame(&RespValue::error(
                    "ERR wrong number of arguments for 'QUIT' command",
                ));
                return SessionAction::Continue;
            }
            conn.session.quit_requested = true;
            conn.push_frame(&RespValue::ok());
            return SessionAction::Close;
        }
        Some(CommandKind::Ping) => {
            let reply = ping_reply(conn, args);
            conn.push_frame(&reply);
        }
        Some(CommandKind::Auth) => handle_auth(conn, args).await,
        Some(CommandKind::Hello) => handle_hello(conn, args).await,
        Some(_) if !conn.session.authenticated => {
            conn.push_frame(&RespValue::error(ERR_NOAUTH));
        }
        Some(CommandKind::Subscribe) => handle_subscribe(conn, args, false).await,
        Some(CommandKind::Psubscribe) => handle_subscribe(conn, args, true).await,
        Some(CommandKind::Unsubscribe) => handle_unsubscribe(conn, args, false).await,
        Some(CommandKind::Punsubscribe) => handle_unsubscribe(conn, args, true).await,
        Some(_) if resp2_subscribed(conn) => {
            conn.push_frame(&RespValue::error(ERR_SUBSCRIBED_CONTEXT));
        }
        Some(CommandKind::Publish) => handle_publish(conn, args).await,
        Some(CommandKind::Engine) => {
            conn.push_frame(&RespValue::error("ERR unexpected engine command state"));
        }
    }
    SessionAction::Continue
}
