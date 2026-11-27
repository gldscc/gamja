use super::{FRAME_HEADER_BYTES, FRAME_MAGIC, MAX_FRAME_BODY_BYTES};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, MAX_REPLICATED_BATCH_ENTRIES, MAX_REPLICATED_BATCH_PAYLOAD_BYTES,
    MAX_REPLICATED_ENTRY_MUTATION_BYTES, ReplicaGroupId, ReplicaId, ReplicatedBatch,
    ReplicatedEntry,
};
use model::{ChunkId, Error, Result, binary::ByteCursor};

pub(super) fn encode_frame_header(
    first_order: u64,
    last_order: u64,
    term: AuthorityTerm,
    digest: ChunkId,
    body: &[u8],
) -> [u8; FRAME_HEADER_BYTES] {
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    hdr[..8].copy_from_slice(FRAME_MAGIC);
    hdr[8..16].copy_from_slice(&first_order.to_be_bytes());
    hdr[16..24].copy_from_slice(&last_order.to_be_bytes());
    hdr[24..32].copy_from_slice(&term.get().to_be_bytes());
    hdr[32..64].copy_from_slice(&digest.0);
    hdr[64..68].copy_from_slice(&(body.len() as u32).to_be_bytes());
    let hash = frame_checksum(&hdr[..68], body);
    hdr[68..100].copy_from_slice(&hash);
    hdr
}

#[allow(clippy::type_complexity)]
pub(super) fn parse_frame_header(
    hdr: &[u8; FRAME_HEADER_BYTES],
) -> Result<(u64, u64, AuthorityTerm, ChunkId, u32, [u8; 32])> {
    let mut cursor = ByteCursor::new(hdr);
    if cursor.read_bytes::<8>()? != *FRAME_MAGIC {
        return Err(Error::Corruption("invalid catchup frame magic".into()));
    }
    let first_order = cursor.read_u64_be()?;
    let last_order = cursor.read_u64_be()?;
    let term = AuthorityTerm(cursor.read_u64_be()?);
    let digest = ChunkId(cursor.read_bytes::<32>()?);
    let body_len = cursor.read_u32_be()?;
    let checksum = cursor.read_bytes::<32>()?;
    cursor.finish()?;
    if first_order == 0
        || last_order < first_order
        || term.validate().is_err()
        || body_len == 0
        || body_len as usize > MAX_FRAME_BODY_BYTES
    {
        return Err(Error::Corruption(
            "invalid catchup frame header fields".into(),
        ));
    }
    Ok((first_order, last_order, term, digest, body_len, checksum))
}

pub(super) fn frame_checksum(header_prefix: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(header_prefix);
    h.update(body);
    *h.finalize().as_bytes()
}

pub(super) fn encode_batch(batch: &ReplicatedBatch) -> Result<Vec<u8>> {
    let mut total = 68usize;
    for entry in &batch.entries {
        total = total
            .checked_add(40 + 4 + entry.mutation.len() + 4 + 32 + entry.payload.len())
            .ok_or(Error::InvalidArgument("catchup batch encoding overflow"))?;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&batch.group.0);
    out.extend_from_slice(&batch.term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader.0);
    out.extend_from_slice(&batch.prev_order.to_be_bytes());
    out.extend_from_slice(&batch.prev_term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader_commit.to_be_bytes());
    out.extend_from_slice(&(batch.entries.len() as u32).to_be_bytes());
    for entry in &batch.entries {
        out.extend_from_slice(&entry.order.to_be_bytes());
        out.extend_from_slice(&entry.epoch.to_be_bytes());
        out.extend_from_slice(&entry.origin_incarnation);
        out.extend_from_slice(&entry.origin_sequence.to_be_bytes());
        out.extend_from_slice(&(entry.mutation.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.mutation);
        out.extend_from_slice(&(entry.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.payload_hash.0);
        out.extend_from_slice(&entry.payload);
    }
    Ok(out)
}

pub(super) fn decode_batch(bytes: &[u8]) -> Result<ReplicatedBatch> {
    let mut cursor = ByteCursor::new(bytes);
    let group = ReplicaGroupId(cursor.read_bytes::<16>()?);
    let term = AuthorityTerm(cursor.read_u64_be()?);
    let leader = ReplicaId(cursor.read_bytes::<16>()?);
    let prev_order = cursor.read_u64_be()?;
    let prev_term = AuthorityTerm(cursor.read_u64_be()?);
    let leader_commit = cursor.read_u64_be()?;
    let count = cursor.read_u32_be()? as usize;
    if count == 0 || count > MAX_REPLICATED_BATCH_ENTRIES {
        return Err(Error::Corruption(
            "catchup batch entry count invalid".into(),
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let order = cursor.read_u64_be()?;
        let epoch = cursor.read_u64_be()?;
        let origin_incarnation = cursor.read_bytes::<16>()?;
        let origin_sequence = cursor.read_u64_be()?;
        let mut_len = cursor.read_u32_be()? as usize;
        if mut_len == 0 || mut_len > MAX_REPLICATED_ENTRY_MUTATION_BYTES {
            return Err(Error::Corruption(
                "catchup entry mutation length invalid".into(),
            ));
        }
        let mutation = cursor.read_slice(mut_len)?.to_vec();
        let payload_len = cursor.read_u32_be()? as usize;
        if payload_len > MAX_REPLICATED_BATCH_PAYLOAD_BYTES {
            return Err(Error::Corruption(
                "catchup entry payload length invalid".into(),
            ));
        }
        let payload_hash = ChunkId(cursor.read_bytes::<32>()?);
        let payload = Bytes::copy_from_slice(cursor.read_slice(payload_len)?);
        entries.push(ReplicatedEntry {
            order,
            epoch,
            origin_incarnation,
            origin_sequence,
            mutation,
            payload,
            payload_hash,
        });
    }
    cursor.finish()?;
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
