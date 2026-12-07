//! Canonical deterministic binary codec for [`ReplicatedBatch`] frames.

use super::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, ReplicatedEntry,
};
use bytes::Bytes;
use model::{
    ChunkId, Error, Result,
    binary::{ByteCursor, checked_u32_len},
};

/// Encode one validated [`ReplicatedBatch`] into its deterministic big-endian binary representation.
pub fn encode_batch(batch: &ReplicatedBatch) -> Result<Vec<u8>> {
    batch.validate()?;
    let entry_count = checked_u32_len(batch.entries.len(), "replicated_batch_entries")?;
    let mut total = 76usize;
    for entry in &batch.entries {
        total = total
            .checked_add(44 + 4 + entry.mutation.len() + 4 + 32 + entry.payload.len())
            .ok_or(Error::InvalidArgument(
                "replicated batch encoding overflow".into(),
            ))?;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&batch.group.0);
    out.extend_from_slice(&batch.term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader.0);
    out.extend_from_slice(&batch.prev_order.to_be_bytes());
    out.extend_from_slice(&batch.prev_term.0.to_be_bytes());
    out.extend_from_slice(&batch.entry_term.0.to_be_bytes());
    out.extend_from_slice(&batch.leader_commit.to_be_bytes());
    out.extend_from_slice(&entry_count.to_be_bytes());
    for entry in &batch.entries {
        let mut_len = checked_u32_len(entry.mutation.len(), "replicated_entry_mutation")?;
        let payload_len = checked_u32_len(entry.payload.len(), "replicated_entry_payload")?;
        out.extend_from_slice(&entry.shard_id.to_be_bytes());
        out.extend_from_slice(&entry.order.to_be_bytes());
        out.extend_from_slice(&entry.epoch.to_be_bytes());
        out.extend_from_slice(&entry.origin_incarnation);
        out.extend_from_slice(&entry.origin_sequence.to_be_bytes());
        out.extend_from_slice(&mut_len.to_be_bytes());
        out.extend_from_slice(&entry.mutation);
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&entry.payload_hash.0);
        out.extend_from_slice(&entry.payload);
    }
    Ok(out)
}

/// Decode and validate one [`ReplicatedBatch`] from its deterministic big-endian binary encoding.
pub fn decode_batch(bytes: &[u8]) -> Result<ReplicatedBatch> {
    let mut cursor = ByteCursor::new(bytes);
    let group = ReplicaGroupId(cursor.read_bytes::<16>()?);
    let term = AuthorityTerm(cursor.read_u64_be()?);
    let leader = ReplicaId(cursor.read_bytes::<16>()?);
    let prev_order = cursor.read_u64_be()?;
    let prev_term = AuthorityTerm(cursor.read_u64_be()?);
    let entry_term = AuthorityTerm(cursor.read_u64_be()?);
    let leader_commit = cursor.read_u64_be()?;
    let count = cursor.read_u32_be()? as usize;
    if count == 0 || count > MAX_BATCH_ENTRIES {
        return Err(Error::Corruption(
            "replicated batch entry count invalid".into(),
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let shard_id = cursor.read_u32_be()?;
        let order = cursor.read_u64_be()?;
        let epoch = cursor.read_u64_be()?;
        let origin_incarnation = cursor.read_bytes::<16>()?;
        let origin_sequence = cursor.read_u64_be()?;
        let mut_len = cursor.read_u32_be()? as usize;
        if mut_len == 0 || mut_len > MAX_ENTRY_BYTES {
            return Err(Error::Corruption(
                "replicated entry mutation length invalid".into(),
            ));
        }
        let mutation = cursor.read_slice(mut_len)?.to_vec();
        let payload_len = cursor.read_u32_be()? as usize;
        if payload_len > MAX_BATCH_BYTES {
            return Err(Error::Corruption(
                "replicated entry payload length invalid".into(),
            ));
        }
        let payload_hash = ChunkId(cursor.read_bytes::<32>()?);
        let payload = Bytes::copy_from_slice(cursor.read_slice(payload_len)?);
        entries.push(ReplicatedEntry {
            shard_id,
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
        entry_term,
        leader_commit,
        entries,
    };
    batch.validate()?;
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch() -> ReplicatedBatch {
        let p1 = Bytes::from_static(b"payload-one");
        let p2 = Bytes::from_static(b"payload-two");
        ReplicatedBatch {
            group: ReplicaGroupId([1; 16]),
            term: AuthorityTerm(2),
            leader: ReplicaId([3; 16]),
            prev_order: 10,
            prev_term: AuthorityTerm(2),
            entry_term: AuthorityTerm(2),
            leader_commit: 9,
            entries: vec![
                ReplicatedEntry {
                    shard_id: 0,
                    order: 11,
                    epoch: 2,
                    origin_incarnation: [4; 16],
                    origin_sequence: 11,
                    mutation: b"CTL1cmd1".to_vec(),
                    payload_hash: ChunkId::from_bytes(&p1),
                    payload: p1,
                },
                ReplicatedEntry {
                    shard_id: 3,
                    order: 12,
                    epoch: 2,
                    origin_incarnation: [4; 16],
                    origin_sequence: 12,
                    mutation: b"CTL1cmd2".to_vec(),
                    payload_hash: ChunkId::from_bytes(&p2),
                    payload: p2,
                },
            ],
        }
    }

    #[test]
    fn encode_decode_batch_roundtrip_and_fail_closed_checks() -> Result<()> {
        let batch = sample_batch();
        let encoded = encode_batch(&batch)?;
        let decoded = decode_batch(&encoded)?;
        assert_eq!(decoded, batch);

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(decode_batch(&trailing), Err(Error::Corruption(_))));

        assert!(matches!(
            decode_batch(&encoded[..encoded.len() - 1]),
            Err(Error::Corruption(_))
        ));

        let mut bad_hash = encoded.clone();
        let last = bad_hash.len() - 1;
        bad_hash[last] ^= 0xFF;
        assert!(matches!(decode_batch(&bad_hash), Err(Error::Corruption(_))));

        assert!(matches!(
            decode_batch(br#"{"group":"legacy"}"#),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
