//! Cold Tier 2 `LRC(12,2,2)` range-read tiering for sparse `BlockMaxWandIndex` posting buckets.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{
            cleanup_chunked_blob_tx, corrupt, decode_raw_or_chunked_snap, encode_raw_or_chunked_tx,
        },
        hybrid_codec::{
            ColdSparseExtent, ColdSparseManifest, SparseIndexMeta, decode_sparse_bucket,
            encode_sparse_bucket,
        },
        store_io,
        vector_tiering::{ColdSealReport, ColdVectorTierPort, approx_sparse_bucket_mem_bytes},
        write_tx::load_extent_snap,
    },
    keys,
};
use contracts::{replication::SegmentId, table::TableId};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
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
        return Err(corrupt("Cold Tier 2 sparse bucket range length mismatch"));
    }
    let decoded = decode_sparse_bucket(&buf)?;
    Ok((decoded, fetched))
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
        let _maint_guard = self.vector_maint_lock.lock();
        let schema = self.get_table_schema(table_id)?;
        let _sidx = schema
            .sparse_indexes
            .iter()
            .find(|s| s.name == index_name)
            .ok_or(Error::InvalidArgument("sparse index not found"))?;
        let sidx_id = keys::deterministic_index_id(index_name);

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.bridge.before_write(&ctx)?;

        let snap = self.store.snapshot()?;
        let existing_cold = load_cold_sparse_manifest_snap(&snap, table_id, sidx_id)?;

        let ext_prefix = keys::sparse_extent_index_prefix(table_id, sidx_id)?;
        let mut hot_buckets = BTreeSet::new();
        store_io::scan_snapshot_prefix(&snap, &ext_prefix, None, true, |k, _v| {
            let bucket_id = keys::decode_sparse_extent_bucket_id(table_id, sidx_id, k)?;
            hot_buckets.insert(bucket_id);
            Ok(true)
        })?;

        let mut target_buckets = BTreeSet::new();
        if let Some(old) = &existing_cold {
            target_buckets.extend(old.buckets.keys().copied());
        }
        match term_ids {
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
            return Ok(ColdSealReport {
                segment_id: None,
                sealed_lists: 0,
                segment_bytes: 0,
                deleted_hot_bytes: 0,
            });
        }

        let mut segment_buf = Vec::new();
        let mut cold_buckets = BTreeMap::new();
        let mut hot_to_delete = Vec::new();

        for bucket_id in target_buckets {
            let encoded = if hot_buckets.contains(&bucket_id) {
                let key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
                let (_ext, bytes) = load_extent_snap(&snap, &key)?;
                let _ = decode_sparse_bucket(&bytes)?;
                hot_to_delete.push(bucket_id);
                bytes
            } else {
                let old_cold = existing_cold.as_ref().ok_or(Error::NotFound)?;
                let (decoded, _) = load_cold_sparse_bucket_direct(tier, old_cold, bucket_id)?;
                encode_sparse_bucket(&decoded)?
            };

            let offset = segment_buf.len() as u64;
            let byte_len = u32::try_from(encoded.len())
                .map_err(|_| Error::InvalidArgument("cold sparse bucket exceeds u32 length"))?;
            let digest = *blake3::hash(&encoded).as_bytes();
            segment_buf.extend_from_slice(&encoded);
            cold_buckets.insert(
                bucket_id,
                ColdSparseExtent {
                    offset,
                    byte_len,
                    digest,
                },
            );
        }
        drop(snap);

        let seg_hash = blake3::hash(&segment_buf);
        let mut seg_bytes: [u8; 16] = model::binary::read_bytes(&seg_hash.as_bytes()[..16])?;
        if seg_bytes == [0; 16] {
            seg_bytes[0] = 1;
        }
        let segment_id = SegmentId(seg_bytes);
        let stripe_manifest = tier.seal_segment(segment_id, &segment_buf)?;
        let segment_bytes = segment_buf.len() as u64;

        let manifest = ColdSparseManifest {
            segment_id,
            stripe_manifest,
            buckets: cold_buckets,
        };
        let manifest_bytes = manifest.encode()?;
        let cold_meta_key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
        let smeta_key = keys::sparse_meta_key(table_id, sidx_id)?;

        let mut deleted_hot_bytes = 0u64;
        self.execute_write_tx(table_id, &ctx, |tx| {
            let old_raw = tx.get(&cold_meta_key)?;
            let stored = encode_raw_or_chunked_tx(
                tx,
                table_id,
                &cold_meta_key,
                &manifest_bytes,
                old_raw.as_deref(),
            )?;
            tx.put(&cold_meta_key, &stored)?;
            for bucket_id in &hot_to_delete {
                let key = keys::sparse_extent_key(table_id, sidx_id, *bucket_id)?;
                if let Some(len) = tx.extent_byte_len(&key)? {
                    deleted_hot_bytes = deleted_hot_bytes.saturating_add(len);
                    tx.delete_extent(&key)?;
                }
            }
            let mut smeta = match tx.get(&smeta_key)? {
                Some(raw) => SparseIndexMeta::decode(&raw)?,
                None => SparseIndexMeta::default(),
            };
            smeta.version = smeta.version.saturating_add(1);
            tx.put(&smeta_key, &smeta.encode())?;
            Ok(())
        })?;

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.invalidate_sparse_index(table_id, sidx_id);
        self.vector_perf
            .adjust_hot_extent_bytes(0, deleted_hot_bytes);
        self.vector_perf
            .cold_lrc_segment_bytes
            .store(segment_bytes, Ordering::Relaxed);

        Ok(ColdSealReport {
            segment_id: Some(segment_id),
            sealed_lists: manifest.buckets.len(),
            segment_bytes,
            deleted_hot_bytes,
        })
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
        if let Some(hit) = self.cold_sparse_cache.get(&cache_key) {
            self.vector_perf
                .cold_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(hit);
        }

        self.vector_perf
            .cold_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
        let tier = self.cold_tier.as_deref().ok_or(Error::InvalidArgument(
            "cold vector tier port not configured on TableEngine",
        ))?;
        let (decoded, fetched) = load_cold_sparse_bucket_direct(tier, manifest, bucket_id)?;
        self.vector_perf
            .cold_lrc_range_bytes_total
            .fetch_add(fetched, Ordering::Relaxed);
        let approx = approx_sparse_bucket_mem_bytes(&decoded);
        let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
            .into_iter()
            .map(|(tid, list)| (tid, Arc::new(list)))
            .collect();
        let arc = Arc::new(wrapped);
        self.cold_sparse_cache
            .insert(cache_key, Arc::clone(&arc), approx);
        Ok(arc)
    }

    pub(crate) fn invalidate_sparse_index(&self, table_id: TableId, sidx_id: u32) {
        self.sparse_indexes.write().remove(&(table_id, sidx_id));
        self.cold_sparse_cache.invalidate_index(table_id, sidx_id);
    }
}

pub(crate) fn remove_bucket_from_cold_manifest_tx(
    tx: &mut crate::engine::write_tx::TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
    bucket_id: u32,
) -> Result<()> {
    let cold_key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    let Some(old_raw) = tx.get(&cold_key)? else {
        return Ok(());
    };
    let bytes = if old_raw.first().copied() == Some(crate::engine::codec::ROW_TAG_CHUNKED) {
        crate::engine::codec::decode_chunked_payload(&old_raw[1..], |k| tx.get(k))?
    } else {
        old_raw.clone()
    };
    let mut manifest = ColdSparseManifest::decode(&bytes)?;
    if manifest.buckets.remove(&bucket_id).is_none() {
        return Ok(());
    }
    if manifest.buckets.is_empty() {
        cleanup_chunked_blob_tx(tx, Some(&old_raw), 0)?;
        tx.delete(&cold_key)?;
    } else {
        let encoded = manifest.encode()?;
        let stored = encode_raw_or_chunked_tx(tx, table_id, &cold_key, &encoded, Some(&old_raw))?;
        tx.put(&cold_key, &stored)?;
    }
    Ok(())
}
