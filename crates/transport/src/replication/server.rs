//! Multiplexed Hyper server handlers for `/v1/repl/quorum/*` and `/v1/repl/shard/*`.

use super::wire as repl_wire;
use crate::{
    server::{
        ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error,
        routes::ReplicationRoute, work,
    },
    wire::{self, Decoder, Encoder},
};
use contracts::replication::{QuorumReplica, ShardStore};
use hyper::Response;
use model::{ChunkId, Error, Result, io::Class};
use std::{
    io::{self, Read},
    sync::Arc,
};

fn require_quorum(state: &ServerState) -> Result<Arc<dyn QuorumReplica>> {
    state.services.replication.quorum.clone().ok_or_else(|| {
        Error::InvalidArgument("replication listener does not serve Tier 1 quorum".into())
    })
}

fn require_shards(state: &ServerState) -> Result<Arc<dyn ShardStore>> {
    state.services.replication.shards.clone().ok_or_else(|| {
        Error::InvalidArgument("replication listener does not serve Tier 2 shards".into())
    })
}

pub(crate) async fn handle(
    route: ReplicationRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    match route {
        ReplicationRoute::QuorumReplicate => match require_quorum(state) {
            Ok(quorum) => replicate_batch(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::QuorumFence => match require_quorum(state) {
            Ok(quorum) => read_fence(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::QuorumFetch => match require_quorum(state) {
            Ok(quorum) => fetch_log(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::QuorumVote => match require_quorum(state) {
            Ok(quorum) => request_vote(request, quorum, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::ShardPut => match require_shards(state) {
            Ok(shards) => put_shard(request, shards, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::ShardGet => match require_shards(state) {
            Ok(shards) => get_shard(request, shards, state, false).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::ShardGetRange => match require_shards(state) {
            Ok(shards) => get_shard(request, shards, state, true).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::ShardHead => match require_shards(state) {
            Ok(shards) => head_shard(request, shards, state).await,
            Err(err) => reply_error(err),
        },
        ReplicationRoute::ShardDelete => match require_shards(state) {
            Ok(shards) => delete_shard(request, shards, state).await,
            Err(err) => reply_error(err),
        },
    }
}

async fn replicate_batch(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let max_stream_bytes = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        state,
        Class::Control,
        repl_wire::REPLICATE_ENVELOPE_OVERHEAD,
        move |input| {
            let mut header = [0u8; repl_wire::REQUEST_HEADER_BYTES];
            input.read_exact(&mut header)?;
            repl_wire::verify_request_header(&header, repl_wire::CMD_REPLICATE_BATCH)?;
            let mut leases = Vec::new();
            let batch = repl_wire::read_batch_body(
                input,
                max_stream_bytes,
                memory_reserve.as_ref(),
                &mut leases,
            )?;
            let mut trailing = [0u8; 1];
            if input.read(&mut trailing)? != 0 {
                return Err(Error::InvalidArgument(
                    "trailing bytes in ReplicateBatch".into(),
                ));
            }
            let reply = quorum.replicate_batch(&batch)?;
            drop(batch);
            drop(leases);
            repl_wire::encode_replicate_reply(reply)
        },
    )
    .await
}

async fn read_fence(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_READ_FENCE {
            return Err(Error::InvalidArgument("invalid ReadFence command".into()));
        }
        let req = repl_wire::decode_read_fence_request(&mut d)?;
        d.finish()?;
        let reply = quorum.read_fence(req)?;
        repl_wire::encode_read_fence_reply(reply)
    })
    .await
}

async fn request_vote(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        if cmd != repl_wire::CMD_REQUEST_VOTE {
            return Err(Error::InvalidArgument("invalid RequestVote command".into()));
        }
        let req = repl_wire::decode_vote_request(&mut d)?;
        d.finish()?;
        let reply = quorum.request_vote(req)?;
        repl_wire::encode_vote_reply(reply)
    })
    .await
}

async fn fetch_log(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let mut permit = match work::admit_class(state, Class::Control, 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(error) => return reply_error(error),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => return reply_error(error),
    };
    let req = match (|| {
        let (cmd, mut d) = Decoder::request(&bytes)?;
        if cmd != repl_wire::CMD_FETCH_LOG {
            return Err(Error::InvalidArgument("invalid FetchLog command".into()));
        }
        let req = repl_wire::decode_fetch_log_request(&mut d)?;
        d.finish()?;
        Ok(req)
    })() {
        Ok(req) => req,
        Err(error) => return reply_error(error),
    };
    let max_stream_bytes = state.config.max_stream_bytes;
    let reply = match tokio::task::spawn_blocking(move || quorum.fetch_log(req)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => return reply_error(error),
        Err(_) => {
            return reply_error(Error::backend_message("FetchLog RPC worker failed"));
        }
    };
    let (wire_len, payload_bytes) = match repl_wire::fetch_log_reply_wire_len(&reply) {
        Ok(sizes) => sizes,
        Err(error) => return reply_error(error),
    };
    if payload_bytes > max_stream_bytes {
        return reply_error(Error::ResourceExhausted(
            "FetchLog reply exceeds RPC server stream limit".into(),
        ));
    }
    let charge = (wire_len as usize).min(repl_wire::MAX_FETCH_LOG_WIRE_BYTES as usize);
    if let Err(error) = permit.extend(state, charge) {
        return reply_error(error);
    }
    work::stream(permit, wire_len, move |output| {
        repl_wire::write_fetch_log_reply(&reply, output)
    })
}

struct VerifyingShardReader<'a> {
    inner: &'a mut dyn Read,
    remaining: u64,
    read_total: u64,
    hasher: blake3::Hasher,
}

impl<'a> VerifyingShardReader<'a> {
    fn new(inner: &'a mut dyn Read, expected_len: u64) -> Self {
        Self {
            inner,
            remaining: expected_len,
            read_total: 0,
            hasher: blake3::Hasher::new(),
        }
    }

    /// Ensure the complete declared length is drained and hashed (preserving HTTP/1 keep-alive
    /// framing even if an idempotent `ShardStore::put_shard` short-circuited early), then verify
    /// zero trailing bytes and exact BLAKE3 match.
    fn finish(mut self, expected_len: u64, expected_digest: ChunkId) -> Result<()> {
        let mut scratch = [0u8; 8192];
        while self.remaining > 0 {
            let n = self.read(&mut scratch)?;
            if n == 0 {
                return Err(Error::InvalidArgument(
                    "PutShard upload ended before declared length".into(),
                ));
            }
        }
        if self.read_total != expected_len {
            return Err(Error::InvalidArgument(
                "PutShard upload length disagrees with ShardMeta".into(),
            ));
        }
        let mut trailing = [0u8; 1];
        if self.inner.read(&mut trailing)? != 0 {
            return Err(Error::InvalidArgument(
                "PutShard upload exceeded declared length".into(),
            ));
        }
        let actual = ChunkId(*self.hasher.finalize().as_bytes());
        if actual != expected_digest {
            return Err(Error::Corruption(
                "PutShard payload failed BLAKE3 integrity verification".into(),
            ));
        }
        Ok(())
    }
}

impl Read for VerifyingShardReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let limit = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..limit])?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.remaining -= n as u64;
            self.read_total += n as u64;
        }
        Ok(n)
    }
}

async fn put_shard(
    request: RpcRequest,
    shards: Arc<dyn ShardStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let max_stream_bytes = state.config.max_stream_bytes;
    work::upload_class(
        request.into_body(),
        state,
        Class::Background,
        repl_wire::PUT_SHARD_PREFIX_BYTES,
        move |input| {
            let mut prefix = [0u8; repl_wire::PUT_SHARD_PREFIX_BYTES];
            input.read_exact(&mut prefix)?;
            let meta = repl_wire::decode_put_shard_prefix(&prefix)?;
            if meta.len > max_stream_bytes {
                return Err(Error::ResourceExhausted(
                    "PutShard payload exceeds RPC server stream limit".into(),
                ));
            }
            let mut reader = VerifyingShardReader::new(input, meta.len);
            shards.put_shard(meta, &mut reader)?;
            reader.finish(meta.len, meta.digest.as_chunk_id())?;
            Ok(Encoder::EMPTY_SUCCESS.to_vec())
        },
    )
    .await
}

async fn get_shard(
    request: RpcRequest,
    shards: Arc<dyn ShardStore>,
    state: &ServerState,
    is_range: bool,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Background, 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(error) => return reply_error(error),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => return reply_error(error),
    };
    let parsed = (|| {
        let (cmd, mut d) = Decoder::request(&bytes)?;
        let expected_cmd = if is_range {
            repl_wire::CMD_GET_SHARD_RANGE
        } else {
            repl_wire::CMD_GET_SHARD
        };
        if cmd != expected_cmd {
            return Err(Error::InvalidArgument("invalid GetShard command".into()));
        }
        let key = repl_wire::decode_shard_key(&mut d)?;
        let range = if is_range {
            let offset = d.u64()?;
            let length = d.u64()?;
            Some((offset, length))
        } else {
            None
        };
        d.finish()?;
        Ok((key, range))
    })();
    let (key, range) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => return reply_error(error),
    };

    let probe_shards = shards.clone();
    let meta = match tokio::task::spawn_blocking(move || probe_shards.head_shard(key, false)).await
    {
        Ok(Ok(meta)) => meta,
        Ok(Err(error)) => return reply_error(error),
        Err(_) => {
            return reply_error(Error::backend_message("GetShard probe worker failed"));
        }
    };
    if let Err(error) = meta.validate() {
        return reply_error(error);
    }
    let read_len = match range {
        None => meta.len,
        Some((offset, length)) => {
            if offset.checked_add(length).is_none_or(|end| end > meta.len) {
                return reply_error(Error::InvalidArgument(
                    "shard range exceeds shard length".into(),
                ));
            }
            length
        }
    };
    if read_len > state.config.max_stream_bytes {
        return reply_error(Error::ResourceExhausted(
            "shard read exceeds RPC server stream limit".into(),
        ));
    }
    let meta_bytes = match repl_wire::encode_shard_meta_bytes(meta) {
        Ok(bytes) => bytes,
        Err(error) => return reply_error(error),
    };
    let total_stream_bytes = repl_wire::SHARD_META_BYTES as u64 + read_len;

    work::stream(permit, total_stream_bytes, move |output| {
        output.write_all(&meta_bytes)?;
        let returned = match range {
            None => shards.get_shard(key, output)?,
            Some((offset, length)) => shards.get_shard_range(key, offset, length, output)?,
        };
        if returned != meta {
            return Err(Error::Corruption(
                "shard metadata changed during streaming read".into(),
            ));
        }
        Ok(())
    })
}

async fn head_shard(
    request: RpcRequest,
    shards: Arc<dyn ShardStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(
        request.into_body(),
        state,
        Class::Background,
        move |bytes| {
            let (cmd, mut d) = Decoder::request(bytes)?;
            if cmd != repl_wire::CMD_HEAD_SHARD {
                return Err(Error::InvalidArgument("invalid HeadShard command".into()));
            }
            let key = repl_wire::decode_shard_key(&mut d)?;
            let verify_checksum = match d.u8()? {
                0 => false,
                1 => true,
                _ => {
                    return Err(Error::InvalidArgument(
                        "invalid HeadShard verify flag".into(),
                    ));
                }
            };
            d.finish()?;
            let meta = shards.head_shard(key, verify_checksum)?;
            let mut e = Encoder::response();
            repl_wire::encode_shard_meta(&mut e, meta)?;
            e.finish()
        },
    )
    .await
}

async fn delete_shard(
    request: RpcRequest,
    shards: Arc<dyn ShardStore>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(
        request.into_body(),
        state,
        Class::Background,
        move |bytes| {
            let (cmd, mut d) = Decoder::request(bytes)?;
            if cmd != repl_wire::CMD_DELETE_SHARD {
                return Err(Error::InvalidArgument("invalid DeleteShard command".into()));
            }
            let key = repl_wire::decode_shard_key(&mut d)?;
            d.finish()?;
            shards.delete_shard(key)?;
            Ok(Encoder::EMPTY_SUCCESS.to_vec())
        },
    )
    .await
}
