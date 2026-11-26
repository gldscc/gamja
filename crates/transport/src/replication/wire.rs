//! Binary wire framing for Tier 1 Quorum and Tier 2 ShardStore replication RPCs.

use crate::{
    server::MemoryReserve,
    wire::{Decoder, Encoder, REQUEST_MAGIC, VERSION},
};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
    MAX_REPLICATED_BATCH_ENTRIES, MAX_REPLICATED_BATCH_PAYLOAD_BYTES,
    MAX_REPLICATED_ENTRY_MUTATION_BYTES, ReadFenceReply, ReadFenceRequest, ReplicaGroupId,
    ReplicaId, ReplicateReply, ReplicatedBatch, ReplicatedEntry, SegmentId, ShardDigest, ShardKey,
    ShardMeta,
};
use model::{ChunkId, Error, Result};
use std::{
    io::{self, BufReader, Read, Write},
    sync::Arc,
};

pub(crate) const PATH_QUORUM_REPLICATE: &str = "/v1/repl/quorum/replicate";
pub(crate) const PATH_QUORUM_FENCE: &str = "/v1/repl/quorum/fence";
pub(crate) const PATH_QUORUM_FETCH: &str = "/v1/repl/quorum/fetch";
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

pub(crate) const REQUEST_HEADER_BYTES: usize = 11;
pub(crate) const BATCH_BODY_HEADER_BYTES: usize = 66;
pub(crate) const REPLICATE_PREFIX_BYTES: usize = REQUEST_HEADER_BYTES + BATCH_BODY_HEADER_BYTES;
pub(crate) const ENTRY_META_HEADER_BYTES: usize = 44;
pub(crate) const ENTRY_PAYLOAD_HEADER_BYTES: usize = 40;
pub(crate) const REPLICATE_ENVELOPE_OVERHEAD: usize = REPLICATE_PREFIX_BYTES
    + MAX_REPLICATED_BATCH_ENTRIES
        * (ENTRY_META_HEADER_BYTES
            + MAX_REPLICATED_ENTRY_MUTATION_BYTES
            + ENTRY_PAYLOAD_HEADER_BYTES);

pub(crate) const SHARD_META_BYTES: usize = 65;
pub(crate) const PUT_SHARD_PREFIX_BYTES: usize = REQUEST_HEADER_BYTES + SHARD_META_BYTES;
pub(crate) const FETCH_LOG_REPLY_HEADER_BYTES: usize = 29;
pub(crate) const MAX_FETCH_LOG_WIRE_BYTES: u64 = FETCH_LOG_REPLY_HEADER_BYTES as u64
    + (MAX_FETCH_LOG_ENTRIES as u64)
        * (BATCH_BODY_HEADER_BYTES as u64
            + (MAX_REPLICATED_BATCH_ENTRIES as u64)
                * ((ENTRY_META_HEADER_BYTES
                    + MAX_REPLICATED_ENTRY_MUTATION_BYTES
                    + ENTRY_PAYLOAD_HEADER_BYTES) as u64))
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
    if &header[..8] != REQUEST_MAGIC
        || u16::from_le_bytes(header[8..10].try_into().unwrap()) != VERSION
    {
        return Err(Error::InvalidArgument("unsupported RPC request version"));
    }
    if header[10] != expected_cmd {
        return Err(Error::InvalidArgument("unexpected replication RPC command"));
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
    let segment = SegmentId(decoder.take(16)?.try_into().unwrap());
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
    let meta = ShardMeta {
        key: ShardKey {
            segment: SegmentId(bytes[..16].try_into().unwrap()),
            shard_index: bytes[16],
        },
        len: u64::from_le_bytes(bytes[17..25].try_into().unwrap()),
        digest: ShardDigest(ChunkId(bytes[25..57].try_into().unwrap())),
        manifest_epoch: u64::from_le_bytes(bytes[57..65].try_into().unwrap()),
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
    let bytes: [u8; SHARD_META_BYTES] = decoder.take(SHARD_META_BYTES)?.try_into().unwrap();
    decode_shard_meta_bytes(&bytes)
}

pub(crate) fn encode_put_shard_prefix(meta: ShardMeta) -> Result<Vec<u8>> {
    let mut prefix = Vec::with_capacity(PUT_SHARD_PREFIX_BYTES);
    prefix.extend_from_slice(&encode_request_header(CMD_PUT_SHARD));
    prefix.extend_from_slice(&encode_shard_meta_bytes(meta)?);
    Ok(prefix)
}

pub(crate) fn decode_put_shard_prefix(bytes: &[u8; PUT_SHARD_PREFIX_BYTES]) -> Result<ShardMeta> {
    verify_request_header(
        bytes[..REQUEST_HEADER_BYTES].try_into().unwrap(),
        CMD_PUT_SHARD,
    )?;
    decode_shard_meta_bytes(bytes[REQUEST_HEADER_BYTES..].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Tier 1 ReplicatedBatch codecs (streaming, zero-copy client upload)
// ---------------------------------------------------------------------------

pub(crate) fn encode_batch_body_header(batch: &ReplicatedBatch) -> [u8; BATCH_BODY_HEADER_BYTES] {
    let mut buf = [0u8; BATCH_BODY_HEADER_BYTES];
    buf[..16].copy_from_slice(&batch.group.0);
    buf[16..24].copy_from_slice(&batch.term.0.to_le_bytes());
    buf[24..40].copy_from_slice(&batch.leader.0);
    buf[40..48].copy_from_slice(&batch.prev_order.to_le_bytes());
    buf[48..56].copy_from_slice(&batch.prev_term.0.to_le_bytes());
    buf[56..64].copy_from_slice(&batch.leader_commit.to_le_bytes());
    buf[64..66].copy_from_slice(&(batch.entries.len() as u16).to_le_bytes());
    buf
}

fn encode_entry_meta_header(entry: &ReplicatedEntry) -> [u8; ENTRY_META_HEADER_BYTES] {
    let mut buf = [0u8; ENTRY_META_HEADER_BYTES];
    buf[..8].copy_from_slice(&entry.order.to_le_bytes());
    buf[8..16].copy_from_slice(&entry.epoch.to_le_bytes());
    buf[16..32].copy_from_slice(&entry.origin_incarnation);
    buf[32..40].copy_from_slice(&entry.origin_sequence.to_le_bytes());
    buf[40..44].copy_from_slice(&(entry.mutation.len() as u32).to_le_bytes());
    buf
}

fn encode_entry_payload_header(entry: &ReplicatedEntry) -> [u8; ENTRY_PAYLOAD_HEADER_BYTES] {
    let mut buf = [0u8; ENTRY_PAYLOAD_HEADER_BYTES];
    buf[..8].copy_from_slice(&(entry.payload.len() as u64).to_le_bytes());
    buf[8..40].copy_from_slice(&entry.payload_hash.0);
    buf
}

pub(crate) fn batch_body_wire_len(batch: &ReplicatedBatch) -> Result<u64> {
    let mut len = BATCH_BODY_HEADER_BYTES as u64;
    for entry in &batch.entries {
        let entry_len = (ENTRY_META_HEADER_BYTES + ENTRY_PAYLOAD_HEADER_BYTES) as u64;
        len = len
            .checked_add(entry_len)
            .and_then(|n| n.checked_add(entry.mutation.len() as u64))
            .and_then(|n| n.checked_add(entry.payload.len() as u64))
            .ok_or(Error::InvalidArgument(
                "replicated batch wire length overflow",
            ))?;
    }
    Ok(len)
}

pub(crate) fn write_batch_body(batch: &ReplicatedBatch, output: &mut dyn Write) -> Result<()> {
    output.write_all(&encode_batch_body_header(batch))?;
    for entry in &batch.entries {
        output.write_all(&encode_entry_meta_header(entry))?;
        output.write_all(&entry.mutation)?;
        output.write_all(&encode_entry_payload_header(entry))?;
        output.write_all(&entry.payload)?;
    }
    Ok(())
}

/// Zero-copy streaming `Read` adapter for `ReplicateBatch` HTTP uploads.
pub(crate) struct BatchRequestReader<'a> {
    batch: &'a ReplicatedBatch,
    prefix: [u8; REPLICATE_PREFIX_BYTES],
    stage: BatchReadStage,
    offset: usize,
    scratch_meta: [u8; ENTRY_META_HEADER_BYTES],
    scratch_payload: [u8; ENTRY_PAYLOAD_HEADER_BYTES],
}

#[derive(Clone, Copy)]
enum BatchReadStage {
    Prefix,
    EntryMeta(usize),
    EntryMutation(usize),
    EntryPayloadHeader(usize),
    EntryPayload(usize),
    Done,
}

impl<'a> BatchRequestReader<'a> {
    pub(crate) fn new(batch: &'a ReplicatedBatch) -> Result<(Self, usize)> {
        batch.validate()?;
        let body_len = batch_body_wire_len(batch)?;
        let total = usize::try_from(REQUEST_HEADER_BYTES as u64 + body_len)
            .map_err(|_| Error::InvalidArgument("replicated batch exceeds address space"))?;
        let mut prefix = [0u8; REPLICATE_PREFIX_BYTES];
        prefix[..REQUEST_HEADER_BYTES].copy_from_slice(&encode_request_header(CMD_REPLICATE_BATCH));
        prefix[REQUEST_HEADER_BYTES..].copy_from_slice(&encode_batch_body_header(batch));
        Ok((
            Self {
                batch,
                prefix,
                stage: BatchReadStage::Prefix,
                offset: 0,
                scratch_meta: [0u8; ENTRY_META_HEADER_BYTES],
                scratch_payload: [0u8; ENTRY_PAYLOAD_HEADER_BYTES],
            },
            total,
        ))
    }

    fn current_slice(&self) -> &[u8] {
        match self.stage {
            BatchReadStage::Prefix => &self.prefix[self.offset..],
            BatchReadStage::EntryMeta(_) => &self.scratch_meta[self.offset..],
            BatchReadStage::EntryMutation(i) => &self.batch.entries[i].mutation[self.offset..],
            BatchReadStage::EntryPayloadHeader(_) => &self.scratch_payload[self.offset..],
            BatchReadStage::EntryPayload(i) => &self.batch.entries[i].payload[self.offset..],
            BatchReadStage::Done => &[],
        }
    }

    fn advance_stage(&mut self) {
        self.offset = 0;
        self.stage = match self.stage {
            BatchReadStage::Prefix => {
                if self.batch.entries.is_empty() {
                    BatchReadStage::Done
                } else {
                    self.scratch_meta = encode_entry_meta_header(&self.batch.entries[0]);
                    BatchReadStage::EntryMeta(0)
                }
            }
            BatchReadStage::EntryMeta(i) => BatchReadStage::EntryMutation(i),
            BatchReadStage::EntryMutation(i) => {
                self.scratch_payload = encode_entry_payload_header(&self.batch.entries[i]);
                BatchReadStage::EntryPayloadHeader(i)
            }
            BatchReadStage::EntryPayloadHeader(i) => BatchReadStage::EntryPayload(i),
            BatchReadStage::EntryPayload(i) => {
                let next = i + 1;
                if next < self.batch.entries.len() {
                    self.scratch_meta = encode_entry_meta_header(&self.batch.entries[next]);
                    BatchReadStage::EntryMeta(next)
                } else {
                    BatchReadStage::Done
                }
            }
            BatchReadStage::Done => BatchReadStage::Done,
        };
    }
}

impl Read for BatchRequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < buf.len() {
            let slice = self.current_slice();
            if slice.is_empty() {
                if matches!(self.stage, BatchReadStage::Done) {
                    break;
                }
                self.advance_stage();
                continue;
            }
            let n = slice.len().min(buf.len() - written);
            buf[written..written + n].copy_from_slice(&slice[..n]);
            self.offset += n;
            written += n;
            if self.current_slice().is_empty() {
                self.advance_stage();
            }
        }
        Ok(written)
    }
}

/// Stream-decode one `ReplicatedBatch` body while enforcing `max_payload_bytes`,
/// reserving memory via `memory_reserve` BEFORE every allocation, and verifying
/// every entry's BLAKE3 digest and full batch invariants.
pub(crate) fn read_batch_body(
    input: &mut dyn Read,
    max_payload_bytes: u64,
    memory_reserve: Option<&Arc<MemoryReserve>>,
    leases: &mut Vec<Box<dyn Send + Sync>>,
) -> Result<ReplicatedBatch> {
    let mut header = [0u8; BATCH_BODY_HEADER_BYTES];
    input.read_exact(&mut header)?;
    let group = ReplicaGroupId(header[..16].try_into().unwrap());
    let term = AuthorityTerm(u64::from_le_bytes(header[16..24].try_into().unwrap()));
    let leader = ReplicaId(header[24..40].try_into().unwrap());
    let prev_order = u64::from_le_bytes(header[40..48].try_into().unwrap());
    let prev_term = AuthorityTerm(u64::from_le_bytes(header[48..56].try_into().unwrap()));
    let leader_commit = u64::from_le_bytes(header[56..64].try_into().unwrap());
    let entry_count = u16::from_le_bytes(header[64..66].try_into().unwrap()) as usize;

    group.validate()?;
    term.validate()?;
    leader.validate()?;
    if entry_count == 0 || entry_count > MAX_REPLICATED_BATCH_ENTRIES {
        return Err(Error::InvalidArgument(
            "replicated batch entry count outside bound",
        ));
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut total_payload = 0u64;
    for _ in 0..entry_count {
        let mut meta_buf = [0u8; ENTRY_META_HEADER_BYTES];
        input.read_exact(&mut meta_buf)?;
        let order = u64::from_le_bytes(meta_buf[..8].try_into().unwrap());
        let epoch = u64::from_le_bytes(meta_buf[8..16].try_into().unwrap());
        let origin_incarnation: [u8; 16] = meta_buf[16..32].try_into().unwrap();
        let origin_sequence = u64::from_le_bytes(meta_buf[32..40].try_into().unwrap());
        let mut_len = u32::from_le_bytes(meta_buf[40..44].try_into().unwrap()) as usize;
        if mut_len == 0 || mut_len > MAX_REPLICATED_ENTRY_MUTATION_BYTES {
            return Err(Error::InvalidArgument(
                "replicated entry mutation length outside bound",
            ));
        }
        if let Some(reserve) = memory_reserve {
            leases.push(reserve(mut_len)?);
        }
        let mut mutation = vec![0u8; mut_len];
        input.read_exact(&mut mutation)?;

        let mut pay_buf = [0u8; ENTRY_PAYLOAD_HEADER_BYTES];
        input.read_exact(&mut pay_buf)?;
        let payload_len = u64::from_le_bytes(pay_buf[..8].try_into().unwrap());
        let payload_hash = ChunkId(pay_buf[8..40].try_into().unwrap());

        if payload_len > MAX_REPLICATED_BATCH_PAYLOAD_BYTES as u64 {
            return Err(Error::ResourceExhausted(
                "replicated entry payload exceeds contract limit".into(),
            ));
        }
        let next_total = total_payload
            .checked_add(payload_len)
            .ok_or(Error::InvalidArgument("replicated batch payload overflow"))?;
        if next_total > MAX_REPLICATED_BATCH_PAYLOAD_BYTES as u64 {
            return Err(Error::ResourceExhausted(
                "replicated batch payload exceeds 8 MiB limit".into(),
            ));
        }
        if next_total > max_payload_bytes {
            return Err(Error::ResourceExhausted(
                "replicated batch exceeds RPC server stream limit".into(),
            ));
        }
        total_payload = next_total;

        let payload_len_usize = payload_len as usize;
        if payload_len_usize > 0
            && let Some(reserve) = memory_reserve
        {
            leases.push(reserve(payload_len_usize)?);
        }
        let mut payload = vec![0u8; payload_len_usize];
        if payload_len_usize > 0 {
            input.read_exact(&mut payload)?;
        }

        entries.push(ReplicatedEntry {
            order,
            epoch,
            origin_incarnation,
            origin_sequence,
            mutation,
            payload: Bytes::from(payload),
            payload_hash,
        });
    }

    let batch = ReplicatedBatch {
        group,
        term,
        leader,
        prev_order,
        prev_term,
        leader_commit,
        entries,
    };
    batch.validate()?;
    Ok(batch)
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
        group: ReplicaGroupId(d.take(16)?.try_into().unwrap()),
        term: AuthorityTerm(d.u64()?),
        leader: ReplicaId(d.take(16)?.try_into().unwrap()),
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
        } => {
            e.u8(0);
            e.u64(term.0);
            e.u64(durable_order);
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
        }),
        1 => Ok(ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption("invalid ReadFenceReply tag".into())),
    }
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
        group: ReplicaGroupId(d.take(16)?.try_into().unwrap()),
        requester: ReplicaId(d.take(16)?.try_into().unwrap()),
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
            .checked_add(batch_body_wire_len(batch)?)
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
    header[25..29].copy_from_slice(&(reply.batches.len() as u32).to_le_bytes());
    output.write_all(&header)?;
    for batch in &reply.batches {
        write_batch_body(batch, output)?;
    }
    Ok(())
}

/// Stream-decode one `GAMJAB01`-framed `FetchLogReply` directly from `reader` in one pass,
/// enforcing per-frame (`1..=FRAME_BYTES`) and total wire/payload ceilings without buffering
/// the entire response in an intermediate `Vec<u8>`.
pub(crate) fn read_fetch_log_reply_stream<R: Read>(
    reader: R,
    max_wire_bytes: u64,
) -> Result<FetchLogReply> {
    let mut stream = BoundedStreamReader::new(reader, max_wire_bytes);
    match read_fetch_log_reply_from_reader(&mut stream) {
        Ok(reply) => {
            stream.finish()?;
            Ok(reply)
        }
        Err(err) => {
            if let Some(stream_err) = stream.error.take() {
                return Err(stream_err);
            }
            if matches!(
                err,
                Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof
            ) {
                return Err(Error::Corruption("truncated FetchLog reply".into()));
            }
            Err(err)
        }
    }
}

fn read_fetch_log_reply_from_reader(reader: &mut dyn Read) -> Result<FetchLogReply> {
    let mut header = [0u8; FETCH_LOG_REPLY_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .map_err(|_| Error::Corruption("truncated FetchLog reply header".into()))?;
    let term = AuthorityTerm(u64::from_le_bytes(header[..8].try_into().unwrap()));
    let leader_commit = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let earliest_retained_order = u64::from_le_bytes(header[16..24].try_into().unwrap());
    let has_more = match header[24] {
        0 => false,
        1 => true,
        _ => {
            return Err(Error::Corruption(
                "invalid FetchLog reply has_more flag".into(),
            ));
        }
    };
    let batch_count = u32::from_le_bytes(header[25..29].try_into().unwrap()) as usize;
    if batch_count > MAX_FETCH_LOG_ENTRIES {
        return Err(Error::Corruption(
            "FetchLog reply batch count exceeds bound".into(),
        ));
    }
    let mut batches = Vec::with_capacity(batch_count);
    let mut total_payload = 0u64;
    let mut unused_leases = Vec::new();
    for _ in 0..batch_count {
        let remaining = (MAX_FETCH_LOG_BYTES as u64).saturating_sub(total_payload);
        let batch = read_batch_body(reader, remaining, None, &mut unused_leases)?;
        total_payload += batch.total_payload_bytes() as u64;
        batches.push(batch);
    }
    Ok(FetchLogReply {
        term,
        leader_commit,
        earliest_retained_order,
        batches,
        has_more,
    })
}

struct BoundedStreamReader<R> {
    inner: BufReader<R>,
    max_wire_bytes: u64,
    received: u64,
    frame_remaining: usize,
    header_verified: bool,
    eof: bool,
    error: Option<Error>,
}

impl<R: Read> BoundedStreamReader<R> {
    fn new(reader: R, max_wire_bytes: u64) -> Self {
        Self {
            inner: BufReader::new(reader),
            max_wire_bytes,
            received: 0,
            frame_remaining: 0,
            header_verified: false,
            eof: false,
            error: None,
        }
    }

    fn verify_header(&mut self) -> Result<()> {
        let mut header = [0u8; 10];
        self.inner.read_exact(&mut header).map_err(|err| {
            Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()))
        })?;
        if &header[..8] != crate::wire::STREAM_MAGIC
            || u16::from_le_bytes(header[8..10].try_into().unwrap()) != VERSION
        {
            return Err(Error::Corruption("unsupported RPC stream version".into()));
        }
        Ok(())
    }

    fn next_frame(&mut self) -> Result<bool> {
        let mut frame = [0u8; 5];
        self.inner.read_exact(&mut frame).map_err(|err| {
            Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()))
        })?;
        let length = u32::from_le_bytes(frame[1..].try_into().unwrap()) as usize;
        match frame[0] {
            0 if length == 0 => {
                let mut extra = [0u8; 1];
                let extra_bytes = self.inner.read(&mut extra).map_err(|err| {
                    Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()))
                })?;
                if extra_bytes != 0 {
                    return Err(Error::Corruption("trailing RPC stream bytes".into()));
                }
                self.eof = true;
                Ok(false)
            }
            1 if length > 0 && length <= crate::wire::FRAME_BYTES => {
                let next = self
                    .received
                    .checked_add(length as u64)
                    .ok_or_else(|| Error::Corruption("RPC stream length overflow".into()))?;
                if next > self.max_wire_bytes {
                    return Err(Error::Corruption(
                        "RPC stream exceeds allowed byte bound".into(),
                    ));
                }
                self.received = next;
                self.frame_remaining = length;
                Ok(true)
            }
            2 if length <= crate::wire::MAX_ERROR + 8 => {
                let mut err_buf = [0u8; crate::wire::MAX_ERROR + 8];
                self.inner
                    .read_exact(&mut err_buf[..length])
                    .map_err(|err| {
                        Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()))
                    })?;
                let mut d = Decoder::raw(&err_buf[..length])?;
                let remote_err = d.remote_error()?;
                d.finish()?;
                Err(remote_err)
            }
            _ => Err(Error::Corruption("invalid RPC stream frame".into())),
        }
    }

    fn finish(mut self) -> Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        if !self.header_verified {
            self.verify_header()?;
            self.header_verified = true;
        }
        if self.frame_remaining > 0 {
            return Err(Error::Corruption("trailing bytes in FetchLog reply".into()));
        }
        if !self.eof && self.next_frame()? {
            return Err(Error::Corruption("trailing bytes in FetchLog reply".into()));
        }
        Ok(())
    }
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if let Some(err) = self.error.as_ref() {
            return Err(io::Error::other(err.to_string()));
        }
        if !self.header_verified {
            if let Err(err) = self.verify_header() {
                self.error = Some(err);
                return Err(io::Error::other("RPC stream header failed"));
            }
            self.header_verified = true;
        }
        if self.frame_remaining == 0 {
            match self.next_frame() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(err) => {
                    self.error = Some(err);
                    return Err(io::Error::other("RPC stream frame failed"));
                }
            }
        }
        let to_read = buf.len().min(self.frame_remaining);
        match self.inner.read(&mut buf[..to_read]) {
            Ok(0) => {
                self.error = Some(Error::OutcomeUnknown(
                    "RPC stream incomplete: UnexpectedEof".into(),
                ));
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated RPC stream frame payload",
                ))
            }
            Ok(n) => {
                self.frame_remaining -= n;
                Ok(n)
            }
            Err(err) => {
                self.error = Some(Error::OutcomeUnknown(format!(
                    "RPC stream incomplete: {}",
                    err.kind()
                )));
                Err(err)
            }
        }
    }
}
