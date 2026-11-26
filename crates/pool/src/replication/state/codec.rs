//! Deterministic binary codecs (`RPM1`, `RSM1`, `RPD1`, `RPL1`) and key helpers for Tier 1/2 state.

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
use model::{ChunkId, Error, Result};

struct BinaryReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    label: &'static str,
}

impl<'a> BinaryReader<'a> {
    fn new(bytes: &'a [u8], label: &'static str) -> Self {
        Self {
            bytes,
            pos: 0,
            label,
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| Error::Corruption(format!("truncated {}", self.label)))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.fixed::<2>()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.fixed::<8>()?))
    }

    fn finish(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(Error::Corruption(format!(
                "trailing bytes in {}",
                self.label
            )));
        }
        Ok(())
    }
}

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
    if mutation.len() != MANIFEST_MUTATION_BYTES
        || !mutation.starts_with(MANIFEST_MUTATION_MAGIC)
        || !matches!(mutation[28], OP_PUT_MANIFEST | OP_DELETE_MANIFEST)
    {
        return Err(Error::Corruption(
            "invalid RPL1 stripe manifest mutation".into(),
        ));
    }
    let segment = SegmentId(mutation[4..20].try_into().unwrap());
    segment.validate()?;
    let manifest_epoch = u64::from_be_bytes(mutation[20..28].try_into().unwrap());
    if manifest_epoch == 0 {
        return Err(Error::Corruption(
            "RPL1 stripe manifest epoch must be nonzero".into(),
        ));
    }
    Ok((segment, manifest_epoch, mutation[28]))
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
                    "new stripe manifest must start at manifest_epoch = 1",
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
                return Err(Error::Conflict(format!(
                    "stripe manifest CAS epoch mismatch: expected {expected}, found {}",
                    prev.manifest_epoch
                )));
            }
            let wanted_next = expected
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
            if next.manifest_epoch != wanted_next {
                return Err(Error::InvalidArgument(
                    "updated stripe manifest must increment manifest_epoch by 1",
                ));
            }
            Ok(())
        }
        (Some(_), None) => Err(Error::NotFound),
    }
}

pub(crate) fn stripe_key(segment: SegmentId) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[..STRIPE_PREFIX.len()].copy_from_slice(STRIPE_PREFIX);
    key[STRIPE_PREFIX.len()..].copy_from_slice(&segment.0);
    key
}

pub(super) fn decode_stripe_key(key: &[u8]) -> Result<SegmentId> {
    if key.len() != STRIPE_PREFIX.len() + 16 || !key.starts_with(STRIPE_PREFIX) {
        return Err(Error::Corruption("invalid stripe manifest key".into()));
    }
    let seg = SegmentId(key[STRIPE_PREFIX.len()..].try_into().unwrap());
    seg.validate()?;
    Ok(seg)
}

pub(super) fn encode_meta(meta: &ReplMeta) -> Result<[u8; META_BINARY_BYTES]> {
    meta.validate()?;
    let mut out = [0u8; META_BINARY_BYTES];
    out[0..4].copy_from_slice(META_CODEC_MAGIC);
    out[4..6].copy_from_slice(&meta.version.to_le_bytes());
    out[6..22].copy_from_slice(&meta.group.0);
    out[22..38].copy_from_slice(&meta.replica.0);
    out[38..46].copy_from_slice(&meta.current_term.0.to_le_bytes());
    out[46..54].copy_from_slice(&meta.committed_order.to_le_bytes());
    out[54..62].copy_from_slice(&meta.committed_term.0.to_le_bytes());
    Ok(out)
}

pub(super) fn decode_meta(bytes: &[u8]) -> Result<ReplMeta> {
    if bytes.len() != META_BINARY_BYTES {
        return Err(Error::Corruption(
            "corrupt replication metadata: invalid binary length".into(),
        ));
    }
    if &bytes[0..4] != META_CODEC_MAGIC {
        return Err(Error::Corruption(
            "corrupt replication metadata: invalid magic".into(),
        ));
    }
    let meta = ReplMeta {
        version: u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
        group: ReplicaGroupId(bytes[6..22].try_into().unwrap()),
        replica: ReplicaId(bytes[22..38].try_into().unwrap()),
        current_term: AuthorityTerm(u64::from_le_bytes(bytes[38..46].try_into().unwrap())),
        committed_order: u64::from_le_bytes(bytes[46..54].try_into().unwrap()),
        committed_term: AuthorityTerm(u64::from_le_bytes(bytes[54..62].try_into().unwrap())),
    };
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
    let total_len = 4 + 2 + 16 + 16 + 8 + scheme_bytes + 8 + 8 + 32 + 1 + 1 + 1 + shards_bytes;
    if total_len > MAX_MANIFEST_BYTES {
        return Err(Error::InvalidArgument(
            "serialized stripe manifest exceeds 64 KiB bound",
        ));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(MANIFEST_CODEC_MAGIC);
    out.extend_from_slice(&manifest.version.to_le_bytes());
    out.extend_from_slice(&manifest.segment.0);
    out.extend_from_slice(&manifest.group.0);
    out.extend_from_slice(&manifest.manifest_epoch.to_le_bytes());
    match manifest.scheme {
        ErasureScheme::Rs {
            data_shards,
            parity_shards,
        } => {
            out.push(0);
            out.push(data_shards);
            out.push(parity_shards);
        }
        ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            out.push(1);
            out.push(data_shards);
            out.push(local_parities);
            out.push(global_parities);
        }
    }
    out.extend_from_slice(&manifest.segment_bytes.to_le_bytes());
    out.extend_from_slice(&manifest.shard_bytes.to_le_bytes());
    out.extend_from_slice(manifest.segment_digest.as_bytes());
    out.push(match manifest.state {
        StripeState::Sealed => 0,
        StripeState::Repairing => 1,
        StripeState::Retired => 2,
    });
    out.push(u8::from(manifest.hot_local_released));
    out.push(
        u8::try_from(manifest.shards.len()).map_err(|_| {
            Error::InvalidArgument("stripe manifest shard placement count exceeds u8")
        })?,
    );
    for placement in &manifest.shards {
        out.push(placement.shard_index);
        out.extend_from_slice(&placement.replica.0);
        let node_len = u16::try_from(placement.node.len())
            .map_err(|_| Error::InvalidArgument("stripe manifest node id exceeds u16"))?;
        out.extend_from_slice(&node_len.to_le_bytes());
        out.extend_from_slice(placement.node.as_bytes());
        out.extend_from_slice(placement.digest.as_bytes());
    }
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

pub(super) fn decode_manifest(bytes: &[u8]) -> Result<StripeManifest> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::Corruption(
            "stripe manifest exceeds 64 KiB bound".into(),
        ));
    }
    let mut r = BinaryReader::new(bytes, "stripe manifest");
    if &r.fixed::<4>()? != MANIFEST_CODEC_MAGIC {
        return Err(Error::Corruption(
            "corrupt stripe manifest: invalid magic".into(),
        ));
    }
    let version = r.u16()?;
    if version != StripeManifest::VERSION {
        return Err(Error::Corruption(
            "unsupported stripe manifest binary version".into(),
        ));
    }
    let segment = SegmentId(r.fixed::<16>()?);
    let group = ReplicaGroupId(r.fixed::<16>()?);
    let manifest_epoch = r.u64()?;
    let scheme = match r.u8()? {
        0 => ErasureScheme::Rs {
            data_shards: r.u8()?,
            parity_shards: r.u8()?,
        },
        1 => ErasureScheme::Lrc {
            data_shards: r.u8()?,
            local_parities: r.u8()?,
            global_parities: r.u8()?,
        },
        _ => {
            return Err(Error::Corruption(
                "corrupt stripe manifest: invalid erasure scheme tag".into(),
            ));
        }
    };
    scheme.validate()?;
    let segment_bytes = r.u64()?;
    let shard_bytes = r.u64()?;
    let segment_digest = ShardDigest(ChunkId(r.fixed::<32>()?));
    let state = match r.u8()? {
        0 => StripeState::Sealed,
        1 => StripeState::Repairing,
        2 => StripeState::Retired,
        _ => {
            return Err(Error::Corruption(
                "corrupt stripe manifest: invalid state tag".into(),
            ));
        }
    };
    let hot_local_released = match r.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(Error::Corruption(
                "corrupt stripe manifest: invalid hot_local_released flag".into(),
            ));
        }
    };
    let shard_count = usize::from(r.u8()?);
    if shard_count > MAX_SHARDS_PER_STRIPE || shard_count != scheme.total_shards() {
        return Err(Error::Corruption(
            "corrupt stripe manifest: shard count out of bounds".into(),
        ));
    }
    let mut shards = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let shard_index = r.u8()?;
        let replica = ReplicaId(r.fixed::<16>()?);
        let node_len = usize::from(r.u16()?);
        if node_len == 0 || node_len > MAX_DOMAIN_ID_BYTES {
            return Err(Error::Corruption(
                "corrupt stripe manifest: node identifier length out of bounds".into(),
            ));
        }
        let node_bytes = r.take(node_len)?;
        let node = std::str::from_utf8(node_bytes)
            .map_err(|_| {
                Error::Corruption("corrupt stripe manifest: invalid UTF-8 node id".into())
            })?
            .to_owned();
        let digest = ShardDigest(ChunkId(r.fixed::<32>()?));
        shards.push(ShardPlacement {
            shard_index,
            replica,
            node,
            digest,
        });
    }
    r.finish()?;
    let manifest = StripeManifest {
        version,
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
    let segment = SegmentId(raw[p..p + 16].try_into().unwrap());
    let shard_index = raw[p + 16];
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate()?;
    let target_replica = ReplicaId(raw[p + 17..p + 33].try_into().unwrap());
    target_replica.validate()?;
    Ok((key, target_replica))
}

pub(super) fn encode_pending_delete(
    record: &StoredPendingShardDelete,
) -> Result<[u8; PENDING_DELETE_BINARY_BYTES]> {
    record.entry.validate()?;
    let mut out = [0u8; PENDING_DELETE_BINARY_BYTES];
    out[0..4].copy_from_slice(PENDING_DELETE_CODEC_MAGIC);
    out[4..6].copy_from_slice(&PENDING_DELETE_CODEC_VERSION.to_le_bytes());
    out[6..22].copy_from_slice(&record.entry.key.segment.0);
    out[22] = record.entry.key.shard_index;
    out[23..39].copy_from_slice(&record.entry.target_replica.0);
    out[39..47].copy_from_slice(&record.entry.enqueued_at_ms.to_le_bytes());
    out[47..55].copy_from_slice(&record.entry.grace_until_ms.to_le_bytes());
    out[55] = match record.entry.reason {
        OrphanReason::HealerRelocated => 0,
        OrphanReason::StripeRetired => 1,
        OrphanReason::ManifestSuperseded => 2,
        OrphanReason::ReverseScrub => 3,
    };
    out[56..64].copy_from_slice(&record.shard_bytes.to_le_bytes());
    Ok(out)
}

pub(super) fn decode_pending_delete(bytes: &[u8]) -> Result<StoredPendingShardDelete> {
    if bytes.len() > MAX_PENDING_DELETE_BYTES || bytes.len() != PENDING_DELETE_BINARY_BYTES {
        return Err(Error::Corruption(
            "corrupt pending shard delete: invalid binary length".into(),
        ));
    }
    if &bytes[0..4] != PENDING_DELETE_CODEC_MAGIC {
        return Err(Error::Corruption(
            "corrupt pending shard delete: invalid magic".into(),
        ));
    }
    let version = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    if version != PENDING_DELETE_CODEC_VERSION {
        return Err(Error::Corruption(
            "unsupported pending shard delete binary version".into(),
        ));
    }
    let reason = match bytes[55] {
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
    let record = StoredPendingShardDelete {
        entry: PendingShardDelete {
            key: ShardKey {
                segment: SegmentId(bytes[6..22].try_into().unwrap()),
                shard_index: bytes[22],
            },
            target_replica: ReplicaId(bytes[23..39].try_into().unwrap()),
            enqueued_at_ms: u64::from_le_bytes(bytes[39..47].try_into().unwrap()),
            grace_until_ms: u64::from_le_bytes(bytes[47..55].try_into().unwrap()),
            reason,
        },
        shard_bytes: u64::from_le_bytes(bytes[56..64].try_into().unwrap()),
    };
    record.entry.validate()?;
    Ok(record)
}
