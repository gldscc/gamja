//! Deterministic sealed binary codecs (`RPM1`, `RSM1`, `RPD1`, `RPL1`) and key helpers
//! for Tier 1/2 state built on [`model::binary`].

use super::{
    MANIFEST_CODEC_MAGIC, MANIFEST_MUTATION_BYTES, MANIFEST_MUTATION_MAGIC, MAX_DOMAIN_ID_BYTES,
    MAX_MANIFEST_BYTES, MAX_PENDING_DELETE_BYTES, META_BINARY_BYTES, META_CODEC_MAGIC,
    OP_DELETE_MANIFEST, OP_PUT_MANIFEST, OrphanReason, PENDING_DELETE_BINARY_BYTES,
    PENDING_DELETE_CODEC_MAGIC, PENDING_DELETE_CODEC_VERSION, PENDING_DELETE_KEY_BYTES,
    PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplMeta, STRIPE_PREFIX,
    StoredPendingShardDelete,
};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, MAX_SHARDS_PER_STRIPE, ReplicaGroupId, ReplicaId, SegmentId,
    ShardDigest, ShardKey, ShardPlacement, StripeManifest, StripeState,
};
use model::{
    ChunkId, Error, Result,
    binary::{
        BLAKE3_TRAILER_LEN, BinaryReader, Endian, open_sealed_frame, read_bytes,
        seal_versioned_frame,
    },
};

pub(super) fn encode_manifest_mutation(
    segment: SegmentId,
    manifest_epoch: u64,
    op: u8,
    dst: &mut [u8],
) {
    dst[..4].copy_from_slice(MANIFEST_MUTATION_MAGIC);
    dst[4..20].copy_from_slice(&segment.0);
    dst[20..28].copy_from_slice(&manifest_epoch.to_be_bytes());
    dst[28] = op;
}

pub(super) fn decode_manifest_mutation(mutation: &[u8]) -> Result<(SegmentId, u64, u8)> {
    if mutation.len() != MANIFEST_MUTATION_BYTES {
        return Err(Error::Corruption(
            "invalid RPL1 stripe manifest mutation".into(),
        ));
    }
    let mut r = BinaryReader::new(mutation, "RPL1 stripe manifest mutation");
    r.expect_magic(MANIFEST_MUTATION_MAGIC)?;
    let segment = SegmentId(r.read_bytes::<16>()?);
    segment.validate()?;
    let manifest_epoch = r.read_u64_be()?;
    if manifest_epoch == 0 {
        return Err(Error::Corruption(
            "RPL1 stripe manifest epoch must be nonzero".into(),
        ));
    }
    let op = r.read_u8()?;
    if !matches!(op, OP_PUT_MANIFEST | OP_DELETE_MANIFEST) {
        return Err(Error::Corruption(
            "invalid RPL1 stripe manifest mutation".into(),
        ));
    }
    r.finish()?;
    Ok((segment, manifest_epoch, op))
}

pub(super) fn check_manifest_cas(
    existing: Option<&StripeManifest>,
    next: &StripeManifest,
    expected_epoch: Option<u64>,
) -> Result<()> {
    match (expected_epoch, existing) {
        (None, None) => {
            if next.manifest_epoch != 1 {
                return Err(Error::InvalidArgument(
                    "new stripe manifest must start at manifest_epoch = 1".into(),
                ));
            }
            Ok(())
        }
        (None, Some(prev)) => {
            if prev == next {
                Ok(())
            } else {
                Err(Error::Conflict(
                    "stripe manifest already exists for segment".into(),
                ))
            }
        }
        (Some(expected), Some(prev)) => {
            if prev.manifest_epoch != expected {
                return Err(Error::Conflict(
                    format!(
                        "stripe manifest CAS epoch mismatch: expected {expected}, found {}",
                        prev.manifest_epoch
                    )
                    .into(),
                ));
            }
            let wanted_next = expected
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
            if next.manifest_epoch != wanted_next {
                return Err(Error::InvalidArgument(
                    "updated stripe manifest must increment manifest_epoch by 1".into(),
                ));
            }
            Ok(())
        }
        (Some(_), None) => Err(Error::NotFound),
    }
}

pub fn stripe_key(segment: SegmentId) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[..STRIPE_PREFIX.len()].copy_from_slice(STRIPE_PREFIX);
    key[STRIPE_PREFIX.len()..].copy_from_slice(&segment.0);
    key
}

pub fn decode_stripe_key(key: &[u8]) -> Result<SegmentId> {
    if key.len() != STRIPE_PREFIX.len() + 16 || !key.starts_with(STRIPE_PREFIX) {
        return Err(Error::Corruption("invalid stripe manifest key".into()));
    }
    let seg = SegmentId(read_bytes::<16>(&key[STRIPE_PREFIX.len()..])?);
    seg.validate()?;
    Ok(seg)
}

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

pub(super) fn encode_manifest(manifest: &StripeManifest) -> Result<Vec<u8>> {
    manifest.validate()?;
    let scheme_bytes = match manifest.scheme {
        ErasureScheme::Rs { .. } => 3,
        ErasureScheme::Lrc { .. } => 4,
    };
    let shards_bytes: usize = manifest
        .shards
        .iter()
        .map(|s| 1 + 16 + 2 + s.node.len() + 32)
        .sum();
    let body_len = 16 + 16 + 8 + scheme_bytes + 8 + 8 + 32 + 1 + 1 + 1 + shards_bytes;
    let total_len = MANIFEST_CODEC_MAGIC.len() + 2 + body_len + BLAKE3_TRAILER_LEN;
    if total_len > MAX_MANIFEST_BYTES {
        return Err(Error::InvalidArgument(
            "serialized stripe manifest exceeds 64 KiB bound".into(),
        ));
    }
    let out = seal_versioned_frame(
        MANIFEST_CODEC_MAGIC,
        manifest.version,
        Endian::Little,
        body_len,
        |w| {
            w.write_bytes(&manifest.segment.0);
            w.write_bytes(&manifest.group.0);
            w.write_u64_le(manifest.manifest_epoch);
            match manifest.scheme {
                ErasureScheme::Rs {
                    data_shards,
                    parity_shards,
                } => {
                    w.write_u8(0);
                    w.write_u8(data_shards);
                    w.write_u8(parity_shards);
                }
                ErasureScheme::Lrc {
                    data_shards,
                    local_parities,
                    global_parities,
                } => {
                    w.write_u8(1);
                    w.write_u8(data_shards);
                    w.write_u8(local_parities);
                    w.write_u8(global_parities);
                }
            }
            w.write_u64_le(manifest.segment_bytes);
            w.write_u64_le(manifest.shard_bytes);
            w.write_bytes(manifest.segment_digest.as_bytes());
            w.write_u8(match manifest.state {
                StripeState::Sealed => 0,
                StripeState::Repairing => 1,
                StripeState::Retired => 2,
            });
            w.write_bool(manifest.hot_local_released);
            w.write_u8(u8::try_from(manifest.shards.len()).map_err(|_| {
                Error::InvalidArgument("stripe manifest shard placement count exceeds u8".into())
            })?);
            for placement in &manifest.shards {
                w.write_u8(placement.shard_index);
                w.write_bytes(&placement.replica.0);
                w.write_str_u16(
                    &placement.node,
                    MAX_DOMAIN_ID_BYTES,
                    "stripe manifest node",
                    Endian::Little,
                )?;
                w.write_bytes(placement.digest.as_bytes());
            }
            Ok(())
        },
    )?;
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

pub fn decode_manifest(bytes: &[u8]) -> Result<StripeManifest> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::Corruption(
            "stripe manifest exceeds 64 KiB bound".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        MANIFEST_CODEC_MAGIC,
        StripeManifest::VERSION,
        Endian::Little,
        "stripe manifest",
    )?;
    let segment = SegmentId(r.read_bytes::<16>()?);
    let group = ReplicaGroupId(r.read_bytes::<16>()?);
    let manifest_epoch = r.read_u64_le()?;
    let scheme = match r.read_u8()? {
        0 => ErasureScheme::Rs {
            data_shards: r.read_u8()?,
            parity_shards: r.read_u8()?,
        },
        1 => ErasureScheme::Lrc {
            data_shards: r.read_u8()?,
            local_parities: r.read_u8()?,
            global_parities: r.read_u8()?,
        },
        _ => {
            return Err(Error::Corruption(
                "corrupt stripe manifest: invalid erasure scheme tag".into(),
            ));
        }
    };
    scheme.validate()?;
    let segment_bytes = r.read_u64_le()?;
    let shard_bytes = r.read_u64_le()?;
    let segment_digest = ShardDigest(ChunkId(r.read_bytes::<32>()?));
    let state = match r.read_u8()? {
        0 => StripeState::Sealed,
        1 => StripeState::Repairing,
        2 => StripeState::Retired,
        _ => {
            return Err(Error::Corruption(
                "corrupt stripe manifest: invalid state tag".into(),
            ));
        }
    };
    let hot_local_released = r.read_bool()?;
    let shard_count = usize::from(r.read_u8()?);
    if shard_count > MAX_SHARDS_PER_STRIPE || shard_count != scheme.total_shards() {
        return Err(Error::Corruption(
            "corrupt stripe manifest: shard count out of bounds".into(),
        ));
    }
    let mut shards = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let shard_index = r.read_u8()?;
        let replica = ReplicaId(r.read_bytes::<16>()?);
        let node = r.read_str_u16(MAX_DOMAIN_ID_BYTES, "node", Endian::Little)?;
        if node.is_empty() {
            return Err(Error::Corruption(
                "corrupt stripe manifest: empty node identifier".into(),
            ));
        }
        let digest = ShardDigest(ChunkId(r.read_bytes::<32>()?));
        shards.push(ShardPlacement {
            shard_index,
            replica,
            node: node.to_owned(),
            digest,
        });
    }
    r.finish()?;
    let manifest = StripeManifest {
        version: StripeManifest::VERSION,
        segment,
        group,
        manifest_epoch,
        scheme,
        segment_bytes,
        shard_bytes,
        segment_digest,
        shards,
        state,
        hot_local_released,
    };
    manifest.validate()?;
    Ok(manifest)
}

pub(super) fn pending_delete_key(
    key: ShardKey,
    target_replica: ReplicaId,
) -> [u8; PENDING_DELETE_KEY_BYTES] {
    let mut out = [0u8; PENDING_DELETE_KEY_BYTES];
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    out[..p].copy_from_slice(PENDING_SHARD_DELETE_PREFIX);
    out[p..p + 16].copy_from_slice(&key.segment.0);
    out[p + 16] = key.shard_index;
    out[p + 17..p + 33].copy_from_slice(&target_replica.0);
    out
}

pub(super) fn decode_pending_delete_key(raw: &[u8]) -> Result<(ShardKey, ReplicaId)> {
    if raw.len() != PENDING_DELETE_KEY_BYTES || !raw.starts_with(PENDING_SHARD_DELETE_PREFIX) {
        return Err(Error::Corruption("invalid pending shard delete key".into()));
    }
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    let segment = SegmentId(read_bytes::<16>(&raw[p..p + 16])?);
    let shard_index = raw[p + 16];
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate()?;
    let target_replica = ReplicaId(read_bytes::<16>(&raw[p + 17..p + 33])?);
    target_replica.validate()?;
    Ok((key, target_replica))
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
            w.write_bytes(&record.entry.key.segment.0);
            w.write_u8(record.entry.key.shard_index);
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
    let segment = SegmentId(r.read_bytes::<16>()?);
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
            key: ShardKey {
                segment,
                shard_index,
            },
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
