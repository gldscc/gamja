//! Cold Tier 2 `LRC(12,2,2)` range-read tiering for sparse `BlockMaxWandIndex` posting buckets.

use crate::{
    engine::{
        TableEngine,
        codec::{cleanup_chunked_blob_tx, decode_raw_or_chunked_snap},
        hybrid::codec::{
            ColdSparseExtent, ColdSparseManifest, SparseIndexMeta, decode_sparse_bucket,
            encode_sparse_bucket,
        },
        store_io,
        vector_tiering::{
            ColdSealReport, ColdTierSealer, ColdVectorTierPort, EncodedColdManifest,
            PreparedColdSegment, append_segment_blob, approx_sparse_bucket_mem_bytes,
            run_cold_tier_seal,
        },
        write_tx::{TableWriteTx, load_extent_snap},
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
    sync::Arc,
};
use vector::sparse::PostingList;
use volume::Snapshot;

pub(crate) fn load_cold_sparse_manifest_snap(
    snap: &Snapshot,
    table_id: TableId,
    sidx_id: u32,
) -> Result<Option<ColdSparseManifest>> {
    let key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    let bytes = decode_raw_or_chunked_snap(snap, &raw)?;
    ColdSparseManifest::decode(&bytes).map(Some)
}

pub(crate) fn load_cold_sparse_bucket_direct(
    tier: &dyn ColdVectorTierPort,
    manifest: &ColdSparseManifest,
    bucket_id: u32,
) -> Result<(BTreeMap<u32, PostingList>, u64)> {
    let entry = manifest.buckets.get(&bucket_id).ok_or(Error::NotFound)?;
    let mut buf = Vec::with_capacity(entry.byte_len as usize);
    let fetched = tier.read_range_direct(
        &manifest.stripe_manifest,
        entry.offset,
        u64::from(entry.byte_len),
        Some(entry.digest),
        &mut buf,
    )?;
    if buf.len() != entry.byte_len as usize {
        return Err(Error::corruption(
            "Cold Tier 2 sparse bucket range length mismatch",
        ));
    }
    let decoded = decode_sparse_bucket(&buf)?;
    Ok((decoded, fetched))
}

struct SparseColdTierSealer<'a> {
    term_ids: Option<&'a [u32]>,
}

impl ColdTierSealer for SparseColdTierSealer<'_> {
    type Extents = BTreeMap<u32, ColdSparseExtent>;
    type HotKeys = Vec<u32>;

    fn validate_index(&self, schema: &TableSchema, index_name: &str) -> Result<()> {
        schema
            .sparse_indexes
            .iter()
            .find(|s| s.name == index_name)
            .ok_or(Error::InvalidArgument("sparse index not found".into()))?;
        Ok(())
    }

    fn pack_segment(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        sidx_id: u32,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<Option<PreparedColdSegment<Self::Extents, Self::HotKeys>>> {
        let existing_cold = load_cold_sparse_manifest_snap(snap, table_id, sidx_id)?;

        let ext_prefix = keys::sparse_extent_index_prefix(table_id, sidx_id)?;
        let mut hot_buckets = BTreeSet::new();
        store_io::scan_snapshot_prefix(snap, &ext_prefix, None, true, |k, _v| {
            let bucket_id = keys::decode_sparse_extent_bucket_id(table_id, sidx_id, k)?;
            hot_buckets.insert(bucket_id);
            Ok(true)
        })?;

        let mut target_buckets = BTreeSet::new();
        if let Some(old) = &existing_cold {
            target_buckets.extend(old.buckets.keys().copied());
        }
        match self.term_ids {
            Some(ids) => {
                for &tid in ids {
                    let b = keys::sparse_bucket_id(tid);
                    if !hot_buckets.contains(&b) && !target_buckets.contains(&b) {
                        return Err(Error::NotFound);
                    }
                    target_buckets.insert(b);
                }
            }
            None => {
                target_buckets.extend(hot_buckets.iter().copied());
            }
        }

        if target_buckets.is_empty() {
            return Ok(None);
        }

        let mut segment_buf = Vec::new();
        let mut cold_buckets = BTreeMap::new();
        let mut hot_to_delete = Vec::new();

        for bucket_id in target_buckets {
            let encoded = if hot_buckets.contains(&bucket_id) {
                let key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
                let (_ext, bytes) = load_extent_snap(snap, &key)?;
                let _ = decode_sparse_bucket(&bytes)?;
                hot_to_delete.push(bucket_id);
                bytes
            } else {
                let old_cold = existing_cold.as_ref().ok_or(Error::NotFound)?;
                let (decoded, _) = load_cold_sparse_bucket_direct(tier, old_cold, bucket_id)?;
                encode_sparse_bucket(&decoded)?
            };

            let (offset, byte_len, digest) = append_segment_blob(
                &mut segment_buf,
                &encoded,
                "cold sparse bucket exceeds u32 length",
            )?;
            cold_buckets.insert(
                bucket_id,
                ColdSparseExtent {
                    offset,
                    byte_len,
                    digest,
                },
            );
        }

        Ok(Some(PreparedColdSegment {
            segment_buf,
            extents: cold_buckets,
            hot_to_delete,
        }))
    }

    fn encode_manifest(
        &self,
        table_id: TableId,
        sidx_id: u32,
        segment_id: SegmentId,
        stripe_manifest: StripeManifest,
        buckets: Self::Extents,
    ) -> Result<EncodedColdManifest> {
        let sealed_lists = buckets.len();
        let manifest = ColdSparseManifest {
            segment_id,
            stripe_manifest,
            buckets,
        };
        Ok(EncodedColdManifest {
            meta_key: ColdSparseManifest::meta_key(table_id, sidx_id)?,
            manifest_bytes: manifest.encode()?,
            sealed_lists,
        })
    }

    fn cleanup_hot_tx(
        &self,
        tx: &mut TableWriteTx,
        table_id: TableId,
        sidx_id: u32,
        hot_to_delete: &Self::HotKeys,
    ) -> Result<u64> {
        let mut deleted_hot_bytes = 0u64;
        for bucket_id in hot_to_delete {
            let key = keys::sparse_extent_key(table_id, sidx_id, *bucket_id)?;
            if let Some(len) = tx.extent_byte_len(&key)? {
                deleted_hot_bytes = deleted_hot_bytes.saturating_add(len);
                tx.delete_extent(&key)?;
            }
        }
        let smeta_key = keys::sparse_meta_key(table_id, sidx_id)?;
        let mut smeta = match tx.get(&smeta_key)? {
            Some(raw) => SparseIndexMeta::decode(&raw)?,
            None => SparseIndexMeta::default(),
        };
        smeta.version = smeta.version.saturating_add(1);
        tx.put(&smeta_key, &smeta.encode())?;
        Ok(deleted_hot_bytes)
    }

    fn invalidate_caches(&self, engine: &TableEngine, table_id: TableId, sidx_id: u32) {
        engine.invalidate_sparse_index(table_id, sidx_id);
    }
}

impl TableEngine {
    /// Seals selected (or all) hot sparse posting buckets into a Cold Tier 2 `LRC(12,2,2)`
    /// erasure-coded segment via `tier`, persists [`ColdSparseManifest`], and atomically
    /// deletes the corresponding hot `b"\x82ext/svec/..."` extent keys.
    pub fn seal_cold_sparse_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        term_ids: Option<&[u32]>,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<ColdSealReport> {
        run_cold_tier_seal(
            self,
            &SparseColdTierSealer { term_ids },
            table_id,
            index_name,
            tier,
        )
    }

    pub(crate) fn load_cold_sparse_bucket(
        &self,
        table_id: TableId,
        sidx_id: u32,
        manifest: &ColdSparseManifest,
        bucket_id: u32,
    ) -> Result<Arc<BTreeMap<u32, Arc<PostingList>>>> {
        let version = manifest.stripe_manifest.manifest_epoch;
        let cache_key = (table_id, sidx_id, bucket_id, version);
        let perf = self.cold_runtime.perf();
        if let Some(hit) = self.cold_runtime.cold_sparse_cache().get(&cache_key) {
            perf.cold_cache_hits_total.inc();
            return Ok(hit);
        }

        perf.cold_cache_misses_total.inc();
        let tier = self.cold_runtime.require_cold_tier()?;
        let (decoded, fetched) = load_cold_sparse_bucket_direct(tier, manifest, bucket_id)?;
        perf.cold_lrc_range_bytes_total.add(fetched);
        let approx = approx_sparse_bucket_mem_bytes(&decoded);
        let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
            .into_iter()
            .map(|(tid, list)| (tid, Arc::new(list)))
            .collect();
        let arc = Arc::new(wrapped);
        self.cold_runtime
            .cold_sparse_cache()
            .insert(cache_key, Arc::clone(&arc), approx);
        Ok(arc)
    }

    pub(crate) fn invalidate_sparse_index(&self, table_id: TableId, sidx_id: u32) {
        self.vector_registry.invalidate_sparse(table_id, sidx_id);
        self.cold_runtime.invalidate_sparse_index(table_id, sidx_id);
    }
}

pub(crate) fn remove_cold_bucket_tx(
    tx: &mut crate::engine::write_tx::TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
    bucket_id: u32,
) -> Result<()> {
    let cold_key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    let Some(old_raw) = tx.get(&cold_key)? else {
        return Ok(());
    };
    let mut manifest = {
        let bytes = crate::engine::codec::decode_raw_or_chunked_tx(tx, &old_raw)?;
        ColdSparseManifest::decode(&bytes)?
    };
    if manifest.buckets.remove(&bucket_id).is_none() {
        return Ok(());
    }
    if manifest.buckets.is_empty() {
        cleanup_chunked_blob_tx(tx, Some(&old_raw), 0)?;
        tx.delete_owned(cold_key)?;
    } else {
        let encoded = manifest.encode()?;
        let stored = crate::engine::codec::encode_raw_or_chunked_owned_tx(
            tx,
            table_id,
            &cold_key,
            encoded,
            Some(&old_raw),
        )?;
        tx.put_owned(cold_key, stored)?;
    }
    Ok(())
}
