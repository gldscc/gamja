//! Cold Tier 2 `ColdTierSealer` Template Method unifying dense (`GJSCV2`) and sparse (`GJSCS2`)
//! snapshot-pack, snapshot-drop, erasure-seal, atomic manifest-publish, and cache invalidation.

use super::{
    ColdListExtent, ColdSealReport, ColdVectorManifest, ColdVectorTierPort,
    load_cold_manifest_snap, load_full_cold_posting_list,
};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind, codec::encode_raw_or_chunked_tx, store_io,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{
    replication::{SegmentId, StripeManifest},
    table::{TableId, TableSchema},
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
};
use vector::spfresh::PostingListId;
use volume::Snapshot;

/// Packed Cold Tier 2 segment payload produced from a read-only [`Snapshot`].
pub(crate) struct PreparedColdSegment<E, H> {
    pub segment_buf: Vec<u8>,
    pub extents: E,
    pub hot_to_delete: H,
}

/// Encoded binary manifest metadata ready for atomic publication in `TableWriteTx`.
pub(crate) struct EncodedColdManifest {
    pub meta_key: Vec<u8>,
    pub manifest_bytes: Vec<u8>,
    pub sealed_lists: usize,
}

/// Template Method unifying the Cold Tier 2 sealing lifecycle across dense (`GJSCV2`) and
/// sparse (`GJSCS2`) vector indexes while preserving crash-safe snapshot drop and epoch rules.
pub(crate) trait ColdTierSealer {
    /// Index-specific extent map embedded into the encoded cold manifest.
    type Extents;
    /// Hot extent identifiers deleted atomically alongside manifest publication.
    type HotKeys;

    /// Verifies that `index_name` exists in `schema`.
    fn validate_index(&self, schema: &TableSchema, index_name: &str) -> Result<()>;

    /// Reads hot and/or existing-cold entries from `snap` and packs them into `segment_buf`.
    /// Returns `Ok(None)` when there are no items to seal.
    fn pack_segment(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        index_id: u32,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<Option<PreparedColdSegment<Self::Extents, Self::HotKeys>>>;

    /// Builds and encodes the binary manifest (`GJSCV2` or `GJSCS2`) for the sealed segment.
    fn encode_manifest(
        &self,
        table_id: TableId,
        index_id: u32,
        segment_id: SegmentId,
        stripe_manifest: StripeManifest,
        extents: Self::Extents,
    ) -> Result<EncodedColdManifest>;

    /// Deletes sealed hot extents and applies any index-specific metadata updates inside the
    /// manifest commit transaction, returning total deleted hot extent bytes.
    fn cleanup_hot_tx(
        &self,
        tx: &mut TableWriteTx,
        table_id: TableId,
        index_id: u32,
        hot_to_delete: &Self::HotKeys,
    ) -> Result<u64>;

    /// Invalidates cached in-memory index state after the manifest transaction commits.
    fn invalidate_caches(&self, engine: &TableEngine, table_id: TableId, index_id: u32);
}

/// Appends `bytes` to `segment_buf`, returning `(offset, byte_len, blake3_digest)`.
pub(crate) fn append_segment_blob(
    segment_buf: &mut Vec<u8>,
    bytes: &[u8],
    overflow_msg: &'static str,
) -> Result<(u64, u32, [u8; 32])> {
    let offset = segment_buf.len() as u64;
    let byte_len =
        u32::try_from(bytes.len()).map_err(|_| Error::InvalidArgument(overflow_msg.into()))?;
    let digest = *blake3::hash(bytes).as_bytes();
    segment_buf.extend_from_slice(bytes);
    Ok((offset, byte_len, digest))
}

fn derive_segment_id(segment_buf: &[u8]) -> Result<SegmentId> {
    let seg_hash = blake3::hash(segment_buf);
    let mut seg_bytes: [u8; 16] = model::binary::read_bytes(&seg_hash.as_bytes()[..16])?;
    if seg_bytes == [0; 16] {
        seg_bytes[0] = 1;
    }
    Ok(SegmentId(seg_bytes))
}

/// Runs the shared Cold Tier 2 seal lifecycle:
/// maintenance lock -> schema check -> bridge `before_write` -> snapshot pack -> explicit
/// snapshot drop -> deterministic segment ID & erasure seal -> atomic manifest publish +
/// hot-extent deletion -> bridge `after_commit` -> cache invalidation & perf accounting.
pub(crate) fn run_cold_tier_seal<S: ColdTierSealer>(
    engine: &TableEngine,
    sealer: &S,
    table_id: TableId,
    index_name: &str,
    tier: &dyn ColdVectorTierPort,
) -> Result<ColdSealReport> {
    let _maint_guard = engine.vector_registry.lock_maint();
    let schema = engine.get_table_schema(table_id)?;
    sealer.validate_index(&schema, index_name)?;
    let index_id = keys::deterministic_index_id(index_name);

    let ctx = WriteContext {
        table_id,
        kind: WriteOpKind::VectorCompact,
    };
    engine.bridge.before_write(&ctx)?;

    let snap = engine.store.snapshot()?;
    let prepared = sealer.pack_segment(&snap, table_id, index_id, tier)?;
    drop(snap);

    let Some(PreparedColdSegment {
        segment_buf,
        extents,
        hot_to_delete,
    }) = prepared
    else {
        return Ok(ColdSealReport {
            segment_id: None,
            sealed_lists: 0,
            segment_bytes: 0,
            deleted_hot_bytes: 0,
        });
    };

    let segment_id = derive_segment_id(&segment_buf)?;
    let stripe_manifest = tier.seal_segment(segment_id, &segment_buf)?;
    let segment_bytes = segment_buf.len() as u64;

    let EncodedColdManifest {
        meta_key,
        manifest_bytes,
        sealed_lists,
    } = sealer.encode_manifest(table_id, index_id, segment_id, stripe_manifest, extents)?;

    let mut deleted_hot_bytes = 0u64;
    engine.execute_write_tx(table_id, &ctx, |tx| {
        let old_raw = tx.get(&meta_key)?;
        let stored =
            encode_raw_or_chunked_tx(tx, table_id, &meta_key, &manifest_bytes, old_raw.as_deref())?;
        tx.put(&meta_key, &stored)?;
        deleted_hot_bytes = sealer.cleanup_hot_tx(tx, table_id, index_id, &hot_to_delete)?;
        Ok(())
    })?;

    engine
        .bridge
        .after_commit(&ctx, engine.store.generation()?)?;
    sealer.invalidate_caches(engine, table_id, index_id);
    let perf = engine.cold_runtime.perf();
    perf.adjust_hot_extent_bytes(0, deleted_hot_bytes);
    perf.cold_lrc_segment_bytes
        .store(segment_bytes, Ordering::Relaxed);

    Ok(ColdSealReport {
        segment_id: Some(segment_id),
        sealed_lists,
        segment_bytes,
        deleted_hot_bytes,
    })
}

struct DenseColdTierSealer<'a> {
    list_ids: Option<&'a [PostingListId]>,
}

impl ColdTierSealer for DenseColdTierSealer<'_> {
    type Extents = BTreeMap<PostingListId, ColdListExtent>;
    type HotKeys = Vec<PostingListId>;

    fn validate_index(&self, schema: &TableSchema, index_name: &str) -> Result<()> {
        schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found".into()))?;
        Ok(())
    }

    fn pack_segment(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<Option<PreparedColdSegment<Self::Extents, Self::HotKeys>>> {
        let Some(dir) = store_io::load_centroid_directory(snap, table_id, vidx_id)? else {
            return Err(Error::NotFound);
        };
        let existing_cold = load_cold_manifest_snap(snap, table_id, vidx_id)?;

        let target_ids: Vec<PostingListId> = match self.list_ids {
            Some(ids) => {
                let mut merged = BTreeSet::new();
                if let Some(old) = &existing_cold {
                    merged.extend(old.lists.keys().copied());
                }
                for &id in ids {
                    if dir.entry(id).is_none() {
                        return Err(Error::NotFound);
                    }
                    merged.insert(id);
                }
                merged.into_iter().collect()
            }
            None => dir.entries.iter().map(|e| e.list_id).collect(),
        };

        if target_ids.is_empty() {
            return Ok(None);
        }

        let mut segment_buf = Vec::new();
        let mut cold_lists = BTreeMap::new();
        let mut hot_to_delete = Vec::new();

        for list_id in target_ids {
            let list = match store_io::load_posting_list(snap, table_id, vidx_id, list_id) {
                Ok(l) => {
                    hot_to_delete.push(list_id);
                    l
                }
                Err(Error::NotFound) => {
                    let old_cold = existing_cold.as_ref().ok_or(Error::NotFound)?;
                    load_full_cold_posting_list(tier, old_cold, list_id)?
                }
                Err(err) => return Err(err),
            };

            let encoded = list.encode()?;
            let (offset, byte_len, digest) = append_segment_blob(
                &mut segment_buf,
                &encoded,
                "cold posting list exceeds u32 length",
            )?;
            let (raw_offset, raw_byte_len, raw_digest) = append_segment_blob(
                &mut segment_buf,
                &list.raw_vecs,
                "cold raw_vecs exceeds u32 length",
            )?;

            cold_lists.insert(
                list_id,
                ColdListExtent {
                    offset,
                    byte_len,
                    digest,
                    raw_offset,
                    raw_byte_len,
                    raw_digest,
                },
            );
        }

        Ok(Some(PreparedColdSegment {
            segment_buf,
            extents: cold_lists,
            hot_to_delete,
        }))
    }

    fn encode_manifest(
        &self,
        table_id: TableId,
        vidx_id: u32,
        segment_id: SegmentId,
        stripe_manifest: StripeManifest,
        lists: Self::Extents,
    ) -> Result<EncodedColdManifest> {
        let sealed_lists = lists.len();
        let manifest = ColdVectorManifest {
            segment_id,
            stripe_manifest,
            lists,
        };
        Ok(EncodedColdManifest {
            meta_key: ColdVectorManifest::meta_key(table_id, vidx_id)?,
            manifest_bytes: manifest.encode()?,
            sealed_lists,
        })
    }

    fn cleanup_hot_tx(
        &self,
        tx: &mut TableWriteTx,
        table_id: TableId,
        vidx_id: u32,
        hot_to_delete: &Self::HotKeys,
    ) -> Result<u64> {
        let mut deleted_hot_bytes = 0u64;
        for list_id in hot_to_delete {
            let removed = store_io::delete_posting_list(tx, table_id, vidx_id, *list_id)?;
            deleted_hot_bytes = deleted_hot_bytes.saturating_add(removed);
        }
        Ok(deleted_hot_bytes)
    }

    fn invalidate_caches(&self, engine: &TableEngine, table_id: TableId, vidx_id: u32) {
        engine.invalidate_spfresh_index(table_id, vidx_id);
    }
}

impl TableEngine {
    /// Seals selected (or all) hot SPFresh posting lists + raw vectors into a Cold Tier 2
    /// erasure-coded segment via `tier`, persists [`ColdVectorManifest`], and atomically
    /// deletes the corresponding hot `b"\x82ext/vec/..."` & `b"\x82ext/vraw/..."` keys.
    pub fn seal_cold_vector_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<ColdSealReport> {
        run_cold_tier_seal(
            self,
            &DenseColdTierSealer { list_ids },
            table_id,
            index_name,
            tier,
        )
    }
}
