//! Deterministic sealed binary codecs (`RPM1`, `RPD1`) and key helpers for Tier 1/2 state
//! built on [`model::binary`].

use super::{
    MAX_PENDING_DELETE_BYTES, META_BINARY_BYTES, META_CODEC_MAGIC, OrphanReason,
    PENDING_DELETE_BINARY_BYTES, PENDING_DELETE_CODEC_MAGIC, PENDING_DELETE_CODEC_VERSION,
    PENDING_DELETE_KEY_BYTES, PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplMeta,
    StoredPendingShardDelete,
};
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    slab::SlabId,
};
use model::{
    Error, Result,
    binary::{BLAKE3_TRAILER_LEN, Endian, open_sealed_frame, read_bytes, seal_versioned_frame},
};

pub(super) fn encode_meta(meta: &ReplMeta) -> Result<[u8; META_BINARY_BYTES]> {
    meta.validate()?;
    let body_len = META_BINARY_BYTES - META_CODEC_MAGIC.len() - 2 - BLAKE3_TRAILER_LEN;
    let frame = seal_versioned_frame(
        META_CODEC_MAGIC,
        meta.version,
        Endian::Little,
        body_len,
        |w| {
            w.write_bytes(&meta.group.0);
            w.write_bytes(&meta.replica.0);
            w.write_u64_le(meta.current_term.0);
            w.write_u64_le(meta.committed_order);
            w.write_u64_le(meta.committed_term.0);
            w.write_bytes(&meta.voted_for.map_or([0u8; 16], |candidate| candidate.0));
            Ok(())
        },
    )?;
    read_bytes::<META_BINARY_BYTES>(&frame)
}

pub(super) fn decode_meta(bytes: &[u8]) -> Result<ReplMeta> {
    if bytes.len() != META_BINARY_BYTES {
        return Err(Error::Corruption(
            "corrupt replication metadata: invalid binary length".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        META_CODEC_MAGIC,
        ReplMeta::VERSION,
        Endian::Little,
        "replication metadata",
    )?;
    let meta = ReplMeta {
        version: ReplMeta::VERSION,
        group: ReplicaGroupId(r.read_bytes::<16>()?),
        replica: ReplicaId(r.read_bytes::<16>()?),
        current_term: AuthorityTerm(r.read_u64_le()?),
        committed_order: r.read_u64_le()?,
        committed_term: AuthorityTerm(r.read_u64_le()?),
        voted_for: Some(ReplicaId(r.read_bytes::<16>()?)).filter(|id| id.0 != [0u8; 16]),
    };
    r.finish()?;
    meta.validate()?;
    Ok(meta)
}

pub(super) fn pending_delete_key(
    slab_id: SlabId,
    shard_index: u8,
    target_replica: ReplicaId,
) -> [u8; PENDING_DELETE_KEY_BYTES] {
    let mut out = [0u8; PENDING_DELETE_KEY_BYTES];
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    out[..p].copy_from_slice(PENDING_SHARD_DELETE_PREFIX);
    out[p..p + 8].copy_from_slice(&slab_id.0.to_be_bytes());
    out[p + 8] = shard_index;
    out[p + 9..p + 25].copy_from_slice(&target_replica.0);
    out
}

pub(super) fn decode_pending_delete_key(raw: &[u8]) -> Result<(SlabId, u8, ReplicaId)> {
    if raw.len() != PENDING_DELETE_KEY_BYTES || !raw.starts_with(PENDING_SHARD_DELETE_PREFIX) {
        return Err(Error::Corruption("invalid pending shard delete key".into()));
    }
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    let slab_id = SlabId(u64::from_be_bytes(read_bytes::<8>(&raw[p..p + 8])?));
    if slab_id.0 == 0 {
        return Err(Error::Corruption(
            "invalid pending shard delete slab_id".into(),
        ));
    }
    let shard_index = raw[p + 8];
    let target_replica = ReplicaId(read_bytes::<16>(&raw[p + 9..p + 25])?);
    target_replica.validate()?;
    Ok((slab_id, shard_index, target_replica))
}

pub(super) fn encode_pending_delete(
    record: &StoredPendingShardDelete,
) -> Result<[u8; PENDING_DELETE_BINARY_BYTES]> {
    record.entry.validate()?;
    let body_len =
        PENDING_DELETE_BINARY_BYTES - PENDING_DELETE_CODEC_MAGIC.len() - 2 - BLAKE3_TRAILER_LEN;
    let frame = seal_versioned_frame(
        PENDING_DELETE_CODEC_MAGIC,
        PENDING_DELETE_CODEC_VERSION,
        Endian::Little,
        body_len,
        |w| {
            w.write_u64_le(record.entry.slab_id.0);
            w.write_u8(record.entry.shard_index);
            w.write_bytes(&record.entry.target_replica.0);
            w.write_u64_le(record.entry.enqueued_at_ms);
            w.write_u64_le(record.entry.grace_until_ms);
            w.write_u8(match record.entry.reason {
                OrphanReason::HealerRelocated => 0,
                OrphanReason::StripeRetired => 1,
                OrphanReason::ManifestSuperseded => 2,
                OrphanReason::ReverseScrub => 3,
            });
            w.write_u64_le(record.shard_bytes);
            Ok(())
        },
    )?;
    read_bytes::<PENDING_DELETE_BINARY_BYTES>(&frame)
}

pub(super) fn decode_pending_delete(bytes: &[u8]) -> Result<StoredPendingShardDelete> {
    if bytes.len() > MAX_PENDING_DELETE_BYTES || bytes.len() != PENDING_DELETE_BINARY_BYTES {
        return Err(Error::Corruption(
            "corrupt pending shard delete: invalid binary length".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        PENDING_DELETE_CODEC_MAGIC,
        PENDING_DELETE_CODEC_VERSION,
        Endian::Little,
        "pending shard delete",
    )?;
    let slab_id = SlabId(r.read_u64_le()?);
    let shard_index = r.read_u8()?;
    let target_replica = ReplicaId(r.read_bytes::<16>()?);
    let enqueued_at_ms = r.read_u64_le()?;
    let grace_until_ms = r.read_u64_le()?;
    let reason = match r.read_u8()? {
        0 => OrphanReason::HealerRelocated,
        1 => OrphanReason::StripeRetired,
        2 => OrphanReason::ManifestSuperseded,
        3 => OrphanReason::ReverseScrub,
        _ => {
            return Err(Error::Corruption(
                "corrupt pending shard delete: invalid orphan reason tag".into(),
            ));
        }
    };
    let shard_bytes = r.read_u64_le()?;
    r.finish()?;
    let record = StoredPendingShardDelete {
        entry: PendingShardDelete {
            slab_id,
            shard_index,
            target_replica,
            enqueued_at_ms,
            grace_until_ms,
            reason,
        },
        shard_bytes,
    };
    record.entry.validate()?;
    Ok(record)
}

pub(super) fn encode_pending_delete_count(count: u64) -> [u8; 8] {
    count.to_le_bytes()
}

pub(super) fn decode_pending_delete_count(raw: &[u8]) -> Result<u64> {
    if raw.len() != 8 {
        return Err(Error::Corruption(
            "corrupt pending shard delete count: invalid binary length".into(),
        ));
    }
    Ok(u64::from_le_bytes(read_bytes::<8>(raw)?))
}
