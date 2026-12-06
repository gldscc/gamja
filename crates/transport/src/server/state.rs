//! Server handlers for `/v1/state` (`contracts::StateStore`, commands `50..=55`).

use super::{
    ResponseBody, ServerState,
    dispatch::{RpcRequest, reject_pre_body},
    limits,
    limits::InboundBody,
    reply_error, work,
};
use crate::wire::{self, Encoder, state as state_wire};
use bytes::Bytes;
use contracts::{
    StateStore,
    state::{MAX_STATE_BYTES, MAX_STATE_KEY_BYTES},
};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::sync::Arc;
use streaming::http::BodyReadError;

pub(super) async fn handle(
    request: RpcRequest,
    store: Arc<dyn StateStore>,
    read_only: bool,
    state: &ServerState,
) -> Response<ResponseBody> {
    // Peek at least the 11-byte request header BEFORE reserving large bodies or
    // executing read-only RBAC denials (e.g., Console on `registry(RO)`).
    let mut body = request.into_body();
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    let mut prefix = Vec::with_capacity(64);
    while prefix.len() < state_wire::REQUEST_HEADER_BYTES {
        match tokio::time::timeout_at(deadline, body.next_chunk()).await {
            Err(_) => {
                return reply_error(BodyReadError::TimedOut.into());
            }
            Ok(None) => {
                return reply_error(Error::InvalidArgument("truncated state RPC header".into()));
            }
            Ok(Some(Err(err))) => {
                return reply_error(err);
            }
            Ok(Some(Ok(data))) => {
                if prefix.len() + data.len() > state_wire::MAX_APPLY_BODY_BYTES {
                    return reject_pre_body(body, reply_error(BodyReadError::TooLarge.into()))
                        .await;
                }
                prefix.extend_from_slice(&data);
            }
        }
    }

    let header: [u8; state_wire::REQUEST_HEADER_BYTES] =
        match model::binary::read_bytes(&prefix[..state_wire::REQUEST_HEADER_BYTES]) {
            Ok(header) => header,
            Err(error) => return reject_pre_body(body, reply_error(error)).await,
        };
    let cmd = match state_wire::parse_request_header(&header) {
        Ok(cmd) => cmd,
        Err(error) => return reject_pre_body(body, reply_error(error)).await,
    };

    if read_only
        && matches!(
            cmd,
            state_wire::CMD_SAVE | state_wire::CMD_REMOVE | state_wire::CMD_APPLY
        )
    {
        return reject_pre_body(body, reply_error(Error::Unauthorized)).await;
    }

    match cmd {
        state_wire::CMD_LOAD => handle_load(prefix, body, store, state).await,
        state_wire::CMD_SAVE => handle_save(Bytes::from(prefix), body, store, state).await,
        state_wire::CMD_REMOVE => handle_remove(prefix, body, store, state).await,
        state_wire::CMD_LIST => handle_list(prefix, body, store, state).await,
        state_wire::CMD_APPLY => handle_apply(prefix, body, store, state).await,
        state_wire::CMD_READ_INLINE => handle_read_inline(prefix, body, store, state).await,
        _ => {
            reject_pre_body(
                body,
                reply_error(Error::InvalidArgument("unknown state RPC command".into())),
            )
            .await
        }
    }
}

async fn finish_body(
    mut prefix: Vec<u8>,
    body: InboundBody,
    limit: usize,
    state: &ServerState,
) -> Result<Vec<u8>> {
    if prefix.len() > limit {
        return Err(BodyReadError::TooLarge.into());
    }
    let rest = limits::body(body, limit - prefix.len(), state.config.request_timeout).await?;
    prefix.extend_from_slice(&rest);
    Ok(prefix)
}

async fn handle_load(
    prefix: Vec<u8>,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Control, 4 * wire::FRAME_BYTES).await {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match finish_body(prefix, body, MAX_STATE_KEY_BYTES + 32, state).await {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    let key = match (|| {
        let mut pos = state_wire::REQUEST_HEADER_BYTES;
        let key = state_wire::decode_state_key(&bytes, &mut pos, false)?;
        state_wire::ensure_eof(&bytes, pos)?;
        Ok(key)
    })() {
        Ok(k) => k,
        Err(e) => return reply_error(e),
    };
    let max_stream = state.config.max_stream_bytes;
    work::stream_bounded(permit, state_wire::MAX_LOAD_STREAM_BYTES, move |output| {
        match store.load(&key)? {
            None => {
                output.write_all(&[0u8])?;
            }
            Some(val) => {
                if val.len() as u64 > max_stream || val.len() > MAX_STATE_BYTES {
                    return Err(Error::ResourceExhausted(
                        "state record exceeds RPC server stream limit".into(),
                    ));
                }
                output.write_all(&[1u8])?;
                output.write_all(&(val.len() as u64).to_le_bytes())?;
                output.write_all(&val)?;
            }
        }
        Ok(())
    })
}

async fn handle_save(
    prefix: Bytes,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let max_stream = state.config.max_stream_bytes.min(MAX_STATE_BYTES as u64);
    let max_body = (state_wire::MAX_SAVE_HEADER_BYTES as u64).saturating_add(max_stream);
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_prefixed_class(
        prefix,
        body,
        state,
        Class::Control,
        state_wire::MAX_SAVE_HEADER_BYTES,
        max_body,
        move |input| {
            let mut hdr = [0u8; state_wire::REQUEST_HEADER_BYTES];
            input.read_exact(&mut hdr)?;
            let cmd = state_wire::parse_request_header(&hdr)?;
            if cmd != state_wire::CMD_SAVE {
                return Err(Error::InvalidArgument("invalid STATE_SAVE command".into()));
            }
            let mut key_len_buf = [0u8; 4];
            input.read_exact(&mut key_len_buf)?;
            let key_len = u32::from_le_bytes(key_len_buf) as usize;
            if key_len == 0 || key_len > MAX_STATE_KEY_BYTES {
                return Err(Error::InvalidArgument("invalid state record key".into()));
            }
            let mut key_bytes = vec![0u8; key_len];
            input.read_exact(&mut key_bytes)?;
            let key = String::from_utf8(key_bytes)
                .map_err(|_| Error::InvalidArgument("state key is not UTF-8".into()))?;
            let mut val_len_buf = [0u8; 8];
            input.read_exact(&mut val_len_buf)?;
            let val_len = u64::from_le_bytes(val_len_buf);
            if val_len > MAX_STATE_BYTES as u64 || val_len > max_stream {
                return Err(Error::ResourceExhausted(
                    "state save exceeds RPC server stream limit".into(),
                ));
            }
            let val_len_usize = val_len as usize;
            let _lease = if val_len_usize > 0 {
                memory_reserve
                    .as_ref()
                    .map(|reserve| reserve(val_len_usize))
                    .transpose()?
            } else {
                None
            };
            let mut value = vec![0u8; val_len_usize];
            if val_len_usize > 0 {
                input.read_exact(&mut value)?;
            }
            let mut trailing = [0u8; 1];
            if input.read(&mut trailing)? != 0 {
                return Err(Error::InvalidArgument(
                    "trailing bytes in STATE_SAVE".into(),
                ));
            }
            store.save(&key, &value)?;
            Ok(Encoder::EMPTY_SUCCESS.to_vec())
        },
    )
    .await
}

async fn handle_remove(
    prefix: Vec<u8>,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Control, MAX_STATE_KEY_BYTES + 32).await {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match finish_body(prefix, body, MAX_STATE_KEY_BYTES + 32, state).await {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    work::run_message(work::PreparedMessage::new(permit), move || {
        let mut pos = state_wire::REQUEST_HEADER_BYTES;
        let key = state_wire::decode_state_key(&bytes, &mut pos, false)?;
        state_wire::ensure_eof(&bytes, pos)?;
        store.remove(&key)?;
        Ok(Encoder::EMPTY_SUCCESS.to_vec())
    })
    .await
}

async fn handle_list(
    prefix: Vec<u8>,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Control, 2 * MAX_STATE_KEY_BYTES + 64).await
    {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match finish_body(prefix, body, 2 * MAX_STATE_KEY_BYTES + 64, state).await {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    work::run_message(work::PreparedMessage::new(permit), move || {
        let (pfx, after, limit) = state_wire::decode_list_request(&bytes)?;
        let page = store.list(&pfx, after.as_deref(), limit)?;
        state_wire::encode_list_response(&page)
    })
    .await
}

async fn handle_apply(
    prefix: Vec<u8>,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let mut permit = match work::admit_class(state, Class::Control, prefix.len().max(4096)).await {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match finish_body(prefix, body, state_wire::MAX_APPLY_BODY_BYTES, state).await {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    if let Err(e) = permit.extend(state, bytes.len()) {
        return reply_error(e);
    }
    work::run_message(work::PreparedMessage::new(permit), move || {
        let changes = state_wire::decode_apply_request(&bytes)?;
        store.apply(&changes)?;
        Ok(Encoder::EMPTY_SUCCESS.to_vec())
    })
    .await
}

async fn handle_read_inline(
    prefix: Vec<u8>,
    body: InboundBody,
    store: Arc<dyn StateStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Control, 4 * wire::FRAME_BYTES).await {
        Ok(p) => p,
        Err(e) => return reply_error(e),
    };
    let bytes = match finish_body(prefix, body, wire::MAX_MESSAGE, state).await {
        Ok(b) => b,
        Err(e) => return reply_error(e),
    };
    let keys = match state_wire::decode_read_inline_request(&bytes) {
        Ok(keys) => keys,
        Err(e) => return reply_error(e),
    };
    work::stream_bounded(
        permit,
        state_wire::MAX_READ_INLINE_STREAM_BYTES,
        move |output| {
            let mut results: Vec<Option<contracts::StateValue>> = Vec::with_capacity(keys.len());
            store.read_inline(&mut |lookup| {
                for key in &keys {
                    results.push(lookup(key)?);
                }
                Ok(())
            })?;
            let result_count =
                model::binary::checked_u32_len(results.len(), "state read_inline result count")?;
            output.write_all(&result_count.to_le_bytes())?;
            for value in results {
                match value {
                    None => output.write_all(&[0u8])?,
                    Some(val) => {
                        if val.len() > contracts::state::MAX_ATOMIC_STATE_BYTES {
                            return Err(Error::Corruption(
                                "oversized inline protocol record".into(),
                            ));
                        }
                        let val_len =
                            model::binary::checked_u32_len(val.len(), "inline protocol record")?;
                        output.write_all(&[1u8])?;
                        output.write_all(&val_len.to_le_bytes())?;
                        output.write_all(&val)?;
                    }
                }
            }
            Ok(())
        },
    )
}
