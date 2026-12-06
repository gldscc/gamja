//! Binary wire framing for Tier 1 Quorum and Tier 2 ShardStore replication RPCs.

mod batch;
mod stream;

pub(crate) use batch::{BatchRequestReader, read_batch_body};
pub(crate) use stream::read_fetch_log_reply_stream;

use crate::wire::{Decoder, Encoder, REQUEST_MAGIC, VERSION};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES,
    MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, ReadFenceReply, ReadFenceRequest, ReplicaGroupId,
    ReplicaId, ReplicateReply, SegmentId, ShardDigest, ShardKey, ShardMeta,
};
use model::{
    ChunkId, Error, Result,
    binary::{ByteCursor, read_bytes, read_u16_le},
};
use std::io::Write;

pub(crate) const PATH_QUORUM_REPLICATE: &str = "/v1/repl/quorum/replicate";
pub(crate) const PATH_QUORUM_FENCE: &str = "/v1/repl/quorum/fence";
pub(crate) const PATH_QUORUM_FETCH: &str = "/v1/repl/quorum/fetch";
pub(crate) const PATH_QUORUM_VOTE: &str = "/v1/repl/quorum/vote";
pub(crate) const PATH_SHARD_PUT: &str = "/v1/repl/shard/put";
pub(crate) const PATH_SHARD_GET: &str = "/v1/repl/shard/get";
pub(crate) const PATH_SHARD_GET_RANGE: &str = "/v1/repl/shard/get_range";
pub(crate) const PATH_SHARD_HEAD: &str = "/v1/repl/shard/head";
pub(crate) const PATH_SHARD_DELETE: &str = "/v1/repl/shard/delete";

pub(crate) const CMD_REPLICATE_BATCH: u8 = 40;
pub(crate) const CMD_READ_FENCE: u8 = 41;
pub(crate) const CMD_FETCH_LOG: u8 = 42;
pub(crate) const CMD_PUT_SHARD: u8 = 43;
pub(crate) const CMD_GET_SHARD: u8 = 44;
pub(crate) const CMD_GET_SHARD_RANGE: u8 = 45;
pub(crate) const CMD_HEAD_SHARD: u8 = 46;
pub(crate) const CMD_DELETE_SHARD: u8 = 47;
pub(crate) const CMD_REQUEST_VOTE: u8 = 48;

pub(crate) const REQUEST_HEADER_BYTES: usize = 11;
pub(crate) const BATCH_BODY_HEADER_BYTES: usize = 74;
pub(crate) const REPLICATE_PREFIX_BYTES: usize = REQUEST_HEADER_BYTES + BATCH_BODY_HEADER_BYTES;
pub(crate) const ENTRY_META_HEADER_BYTES: usize = 44;
pub(crate) const ENTRY_PAYLOAD_HEADER_BYTES: usize = 40;
pub(crate) const REPLICATE_ENVELOPE_OVERHEAD: usize = REPLICATE_PREFIX_BYTES
    + MAX_BATCH_ENTRIES * (ENTRY_META_HEADER_BYTES + MAX_ENTRY_BYTES + ENTRY_PAYLOAD_HEADER_BYTES);

pub(crate) const SHARD_META_BYTES: usize = 65;
pub(crate) const PUT_SHARD_PREFIX_BYTES: usize = REQUEST_HEADER_BYTES + SHARD_META_BYTES;
pub(crate) const FETCH_LOG_REPLY_HEADER_BYTES: usize = 29;
pub(crate) const MAX_FETCH_LOG_WIRE_BYTES: u64 = FETCH_LOG_REPLY_HEADER_BYTES as u64
    + (MAX_FETCH_LOG_ENTRIES as u64)
        * (BATCH_BODY_HEADER_BYTES as u64
            + (MAX_BATCH_ENTRIES as u64)
                * ((ENTRY_META_HEADER_BYTES + MAX_ENTRY_BYTES + ENTRY_PAYLOAD_HEADER_BYTES)
                    as u64))
    + MAX_FETCH_LOG_BYTES as u64;

pub(crate) fn encode_request_header(cmd: u8) -> [u8; REQUEST_HEADER_BYTES] {
    let mut header = [0u8; REQUEST_HEADER_BYTES];
    header[..8].copy_from_slice(REQUEST_MAGIC);
    header[8..10].copy_from_slice(&VERSION.to_le_bytes());
    header[10] = cmd;
    header
}

pub(crate) fn verify_request_header(
    header: &[u8; REQUEST_HEADER_BYTES],
    expected_cmd: u8,
) -> Result<()> {
    if &header[..8] != REQUEST_MAGIC || read_u16_le(&header[8..10])? != VERSION {
        return Err(Error::InvalidArgument(
            "unsupported RPC request version".into(),
        ));
    }
    if header[10] != expected_cmd {
        return Err(Error::InvalidArgument(
            "unexpected replication RPC command".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ShardKey / ShardMeta codecs
// ---------------------------------------------------------------------------

pub(crate) fn encode_shard_key(encoder: &mut Encoder, key: ShardKey) -> Result<()> {
    key.validate()?;
    encoder.fixed(&key.segment.0);
    encoder.u8(key.shard_index);
    Ok(())
}

pub(crate) fn decode_shard_key(decoder: &mut Decoder<'_>) -> Result<ShardKey> {
    let segment = SegmentId(read_bytes(decoder.take(16)?)?);
    let shard_index = decoder.u8()?;
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate()?;
    Ok(key)
}

pub(crate) fn encode_shard_meta_bytes(meta: ShardMeta) -> Result<[u8; SHARD_META_BYTES]> {
    meta.validate()?;
    let mut out = [0u8; SHARD_META_BYTES];
    out[..16].copy_from_slice(&meta.key.segment.0);
    out[16] = meta.key.shard_index;
    out[17..25].copy_from_slice(&meta.len.to_le_bytes());
    out[25..57].copy_from_slice(meta.digest.as_bytes());
    out[57..65].copy_from_slice(&meta.manifest_epoch.to_le_bytes());
    Ok(out)
}

pub(crate) fn decode_shard_meta_bytes(bytes: &[u8; SHARD_META_BYTES]) -> Result<ShardMeta> {
    let mut cur = ByteCursor::new(bytes);
    let segment = SegmentId(cur.read_bytes()?);
    let shard_index = cur.read_u8()?;
    let len = cur.read_u64_le()?;
    let digest = ShardDigest(ChunkId(cur.read_bytes()?));
    let manifest_epoch = cur.read_u64_le()?;
    let meta = ShardMeta {
        key: ShardKey {
            segment,
            shard_index,
        },
        len,
        digest,
        manifest_epoch,
    };
    meta.validate()?;
    Ok(meta)
}

pub(crate) fn encode_shard_meta(encoder: &mut Encoder, meta: ShardMeta) -> Result<()> {
    let bytes = encode_shard_meta_bytes(meta)?;
    encoder.fixed(&bytes);
    Ok(())
}

pub(crate) fn decode_shard_meta(decoder: &mut Decoder<'_>) -> Result<ShardMeta> {
    let bytes: [u8; SHARD_META_BYTES] = read_bytes(decoder.take(SHARD_META_BYTES)?)?;
    decode_shard_meta_bytes(&bytes)
}

pub(crate) fn encode_put_shard_prefix(meta: ShardMeta) -> Result<Vec<u8>> {
    let mut prefix = Vec::with_capacity(PUT_SHARD_PREFIX_BYTES);
    prefix.extend_from_slice(&encode_request_header(CMD_PUT_SHARD));
    prefix.extend_from_slice(&encode_shard_meta_bytes(meta)?);
    Ok(prefix)
}

pub(crate) fn decode_put_shard_prefix(bytes: &[u8; PUT_SHARD_PREFIX_BYTES]) -> Result<ShardMeta> {
    let mut cur = ByteCursor::new(bytes);
    let hdr: [u8; REQUEST_HEADER_BYTES] = cur.read_bytes()?;
    verify_request_header(&hdr, CMD_PUT_SHARD)?;
    let meta: [u8; SHARD_META_BYTES] = cur.read_bytes()?;
    decode_shard_meta_bytes(&meta)
}

// ---------------------------------------------------------------------------
// Tier 1 ReplicateReply / ReadFence / FetchLog codecs
// ---------------------------------------------------------------------------

pub(crate) fn encode_replicate_reply(reply: ReplicateReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        ReplicateReply::Accepted {
            term,
            durable_order,
        } => {
            e.u8(0);
            e.u64(term.0);
            e.u64(durable_order);
        }
        ReplicateReply::StaleTerm { current_term } => {
            e.u8(1);
            e.u64(current_term.0);
        }
        ReplicateReply::LogGap {
            term,
            last_durable_order,
            last_durable_term,
        } => {
            e.u8(2);
            e.u64(term.0);
            e.u64(last_durable_order);
            e.u64(last_durable_term.0);
        }
    }
    e.finish()
}

pub(crate) fn decode_replicate_reply(d: &mut Decoder<'_>) -> Result<ReplicateReply> {
    match d.u8()? {
        0 => Ok(ReplicateReply::Accepted {
            term: AuthorityTerm(d.u64()?),
            durable_order: d.u64()?,
        }),
        1 => Ok(ReplicateReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        2 => Ok(ReplicateReply::LogGap {
            term: AuthorityTerm(d.u64()?),
            last_durable_order: d.u64()?,
            last_durable_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption("invalid ReplicateReply tag".into())),
    }
}

pub(crate) fn encode_read_fence_request(req: ReadFenceRequest) -> Result<Encoder> {
    req.validate()?;
    let mut e = Encoder::request(CMD_READ_FENCE);
    e.fixed(&req.group.0);
    e.u64(req.term.0);
    e.fixed(&req.leader.0);
    e.u64(req.read_order);
    Ok(e)
}

pub(crate) fn decode_read_fence_request(d: &mut Decoder<'_>) -> Result<ReadFenceRequest> {
    let req = ReadFenceRequest {
        group: ReplicaGroupId(read_bytes(d.take(16)?)?),
        term: AuthorityTerm(d.u64()?),
        leader: ReplicaId(read_bytes(d.take(16)?)?),
        read_order: d.u64()?,
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn encode_read_fence_reply(reply: ReadFenceReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        ReadFenceReply::Confirmed {
            term,
            durable_order,
            durable_term,
        } => {
            e.u8(0);
            e.u64(term.0);
            e.u64(durable_order);
            e.u64(durable_term.0);
        }
        ReadFenceReply::StaleTerm { current_term } => {
            e.u8(1);
            e.u64(current_term.0);
        }
    }
    e.finish()
}

pub(crate) fn decode_read_fence_reply(d: &mut Decoder<'_>) -> Result<ReadFenceReply> {
    match d.u8()? {
        0 => Ok(ReadFenceReply::Confirmed {
            term: AuthorityTerm(d.u64()?),
            durable_order: d.u64()?,
            durable_term: AuthorityTerm(d.u64()?),
        }),
        1 => Ok(ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption("invalid ReadFenceReply tag".into())),
    }
}

pub(crate) fn encode_vote_request(req: VoteRequest) -> Result<Encoder> {
    req.validate()?;
    let mut e = Encoder::request(CMD_REQUEST_VOTE);
    e.fixed(&req.group.0);
    e.u64(req.term.0);
    e.fixed(&req.candidate.0);
    e.u64(req.last_order);
    e.u64(req.last_term.0);
    Ok(e)
}

pub(crate) fn decode_vote_request(d: &mut Decoder<'_>) -> Result<VoteRequest> {
    let req = VoteRequest {
        group: ReplicaGroupId(read_bytes(d.take(16)?)?),
        term: AuthorityTerm(d.u64()?),
        candidate: ReplicaId(read_bytes(d.take(16)?)?),
        last_order: d.u64()?,
        last_term: AuthorityTerm(d.u64()?),
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn encode_vote_reply(reply: VoteReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    e.u64(reply.term.0);
    e.u8(u8::from(reply.granted));
    e.finish()
}

pub(crate) fn decode_vote_reply(d: &mut Decoder<'_>) -> Result<VoteReply> {
    let term = AuthorityTerm(d.u64()?);
    let granted = match d.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Corruption("invalid VoteReply granted flag".into())),
    };
    Ok(VoteReply { term, granted })
}

pub(crate) fn encode_fetch_log_request(req: FetchLogRequest) -> Result<Encoder> {
    req.validate()?;
    let mut e = Encoder::request(CMD_FETCH_LOG);
    e.fixed(&req.group.0);
    e.fixed(&req.requester.0);
    e.u64(req.min_term.0);
    e.u64(req.after_order);
    e.u32(req.max_entries);
    e.u32(req.max_bytes);
    Ok(e)
}

pub(crate) fn decode_fetch_log_request(d: &mut Decoder<'_>) -> Result<FetchLogRequest> {
    let req = FetchLogRequest {
        group: ReplicaGroupId(read_bytes(d.take(16)?)?),
        requester: ReplicaId(read_bytes(d.take(16)?)?),
        min_term: AuthorityTerm(d.u64()?),
        after_order: d.u64()?,
        max_entries: d.u32()?,
        max_bytes: d.u32()?,
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn fetch_log_reply_wire_len(reply: &FetchLogReply) -> Result<(u64, u64)> {
    if reply.batches.len() > MAX_FETCH_LOG_ENTRIES {
        return Err(Error::Corruption(
            "FetchLog reply exceeds MAX_FETCH_LOG_ENTRIES".into(),
        ));
    }
    let mut wire_len = FETCH_LOG_REPLY_HEADER_BYTES as u64;
    let mut payload_bytes = 0u64;
    for batch in &reply.batches {
        batch.validate()?;
        wire_len = wire_len
            .checked_add(batch::batch_body_wire_len(batch)?)
            .ok_or_else(|| Error::Corruption("FetchLog reply wire length overflow".into()))?;
        payload_bytes = payload_bytes
            .checked_add(batch.total_payload_bytes() as u64)
            .ok_or_else(|| Error::Corruption("FetchLog reply payload length overflow".into()))?;
    }
    if payload_bytes > MAX_FETCH_LOG_BYTES as u64 || wire_len > MAX_FETCH_LOG_WIRE_BYTES {
        return Err(Error::Corruption(
            "FetchLog reply exceeds MAX_FETCH_LOG_BYTES".into(),
        ));
    }
    Ok((wire_len, payload_bytes))
}

pub(crate) fn write_fetch_log_reply(reply: &FetchLogReply, output: &mut dyn Write) -> Result<()> {
    let mut header = [0u8; FETCH_LOG_REPLY_HEADER_BYTES];
    header[..8].copy_from_slice(&reply.term.0.to_le_bytes());
    header[8..16].copy_from_slice(&reply.leader_commit.to_le_bytes());
    header[16..24].copy_from_slice(&reply.earliest_retained_order.to_le_bytes());
    header[24] = u8::from(reply.has_more);
    let batch_count = model::binary::checked_u32_len(reply.batches.len(), "fetch log batch count")?;
    header[25..29].copy_from_slice(&batch_count.to_le_bytes());
    output.write_all(&header)?;
    for batch in &reply.batches {
        batch::write_batch_body(batch, output)?;
    }
    Ok(())
}
