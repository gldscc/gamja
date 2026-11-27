use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{
            SpfreshMapEntry, VecIndexManifest, corrupt, decode_spfresh_table_key, decode_vec_delta,
            encode_raw_or_chunked_tx, encode_spfresh_table_key, pk_hash_u64, to_vector_metric,
            to_vector_quantizer,
        },
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{
            ColdVectorManifest, ColdVectorTierPort, load_cold_manifest_snap,
            load_full_cold_posting_list,
        },
    },
    keys,
};
use contracts::table::{CompactVectorsResp, TableId, TableKey};
use model::{Error, Result, io};
use std::{collections::HashMap, sync::atomic::Ordering};
use vector::spfresh::{
    CentroidDirectory, PostingList, PostingListId, PostingStorage, SpfreshConfig, VectorDelete,
    VectorRecordId, VectorUpsert, apply_mutations,
};

struct SnapshotPostingStorage<'a> {
    snap: &'a volume::Snapshot,
    table_id: TableId,
    vidx_id: u32,
    cold_manifest: Option<&'a ColdVectorManifest>,
    cold_tier: Option<&'a dyn ColdVectorTierPort>,
}

impl PostingStorage for SnapshotPostingStorage<'_> {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        match store_io::load_posting_list(self.snap, self.table_id, self.vidx_id, list_id) {
            Ok(list) => Ok(list),
            Err(Error::NotFound) => {
                if let (Some(manifest), Some(tier)) = (self.cold_manifest, self.cold_tier)
                    && manifest.lists.contains_key(&list_id)
                {
                    return load_full_cold_posting_list(tier, manifest, list_id);
                }
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }
}

struct PendingUpsert {
    record_id: VectorRecordId,
    version: u64,
    pk_hash: u64,
    old_list_id: Option<PostingListId>,
    vector: Vec<f32>,
    key: TableKey,
    comp_key: Vec<u8>,
    is_new: bool,
}

/// Incremental SPFresh LIRE maintainer draining hot `vec_delta` entries into `CentroidDirectory`
/// and per-list `PostingList`s (`GJSPFR01`) without full-index rebuilds.
pub struct SpfreshMaintainer<'a> {
    engine: &'a TableEngine,
}

impl<'a> SpfreshMaintainer<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Incrementally drains pending hot `vec_delta` upserts and deletes into `spfresh::lire::apply_mutations`,
    /// persisting only touched posting lists, updated `CentroidDirectory`, `spfresh_map`/`spfresh_id`,
    /// and clearing drained `vec_delta` entries in bounded transactions under `io::Class::Background`.
    pub fn maintain_once(&self, table_id: TableId, index_name: &str) -> Result<CompactVectorsResp> {
        io::with_class(io::Class::Background, || {
            self.maintain_once_inner(table_id, index_name)
        })
    }

    fn maintain_once_inner(
        &self,
        table_id: TableId,
        index_name: &str,
    ) -> Result<CompactVectorsResp> {
        let _maint_guard = self.engine.vector_maint_lock.lock();
        let schema = self.engine.get_table_schema(table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found"))?;
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let dim = vidx.dimension as usize;
        let metric = to_vector_metric(vidx.metric);
        let quantizer = to_vector_quantizer(vidx.quantization);

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.engine.bridge.before_write(&ctx)?;

        let delta_tracker = self.engine.vec_delta_tracker(table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();

        let snap = self.engine.store.snapshot()?;
        let manifest_key = VecIndexManifest::meta_key(table_id, vidx_id)?;
        let old_manifest = match snap.get(&manifest_key)? {
            Some(raw) => VecIndexManifest::decode(&raw)?,
            None => VecIndexManifest::default(),
        };
        let dir = match store_io::load_centroid_directory(&snap, table_id, vidx_id)? {
            Some(d) => d,
            None => CentroidDirectory::new(SpfreshConfig::new(dim, metric, quantizer))?,
        };

        let mut next_record_id = old_manifest.next_record_id;
        let mut next_record_version = old_manifest.next_record_version;
        let mut pending_upserts: Vec<PendingUpsert> = Vec::new();
        let mut deletes: Vec<VectorDelete> = Vec::new();
        let mut deleted_records: Vec<(VectorRecordId, Vec<u8>)> = Vec::new();
        let mut delta_keys_to_clear: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        let delta_prefix = keys::vec_delta_index_prefix(table_id, vidx_id)?;
        scan_snapshot_prefix(&snap, &delta_prefix, None, true, |k, v| {
            let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
            let comp_key = key.encode_composite_key()?;
            let map_key = keys::spfresh_map_key(table_id, vidx_id, &comp_key)?;
            let existing = snap
                .get(&map_key)?
                .map(|raw| SpfreshMapEntry::decode(&raw))
                .transpose()?;
            match decode_vec_delta(v, dim)? {
                Some(vector) => {
                    let (record_id, old_list_id, is_new) = match existing {
                        Some(entry) => (entry.record_id, Some(entry.list_id), false),
                        None => {
                            let id = next_record_id;
                            next_record_id = next_record_id.checked_add(1).ok_or_else(|| {
                                Error::ResourceExhausted("SPFresh record id overflow".into())
                            })?;
                            (id, None, true)
                        }
                    };
                    let version = next_record_version;
                    next_record_version = next_record_version.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("SPFresh record version overflow".into())
                    })?;
                    let pk_hash = pk_hash_u64(&key.pk)?;
                    pending_upserts.push(PendingUpsert {
                        record_id,
                        version,
                        pk_hash,
                        old_list_id,
                        vector,
                        key,
                        comp_key,
                        is_new,
                    });
                }
                None => {
                    if let Some(entry) = existing {
                        deletes.push(VectorDelete {
                            id: entry.record_id,
                            list_id: entry.list_id,
                        });
                        deleted_records.push((entry.record_id, comp_key));
                    }
                }
            }
            delta_keys_to_clear.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })?;

        if delta_keys_to_clear.is_empty() {
            delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, snap.generation());
            return Ok(CompactVectorsResp {
                compacted_vectors: old_manifest.vector_count,
                segment_bytes: old_manifest.total_bytes,
            });
        }

        if pending_upserts.is_empty() && deletes.is_empty() {
            drop(snap);
            self.clear_delta_keys(table_id, &ctx, &delta_keys_to_clear)?;
            let post_gen = self.engine.store.generation()?;
            delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, post_gen);
            self.engine.bridge.after_commit(&ctx, post_gen)?;
            return Ok(CompactVectorsResp {
                compacted_vectors: old_manifest.vector_count,
                segment_bytes: old_manifest.total_bytes,
            });
        }

        let upsert_refs: Vec<VectorUpsert<'_>> = pending_upserts
            .iter()
            .map(|u| VectorUpsert {
                id: u.record_id,
                version: u.version,
                pk_hash: u.pk_hash,
                old_list_id: u.old_list_id,
                vector: &u.vector,
            })
            .collect();

        let cold_manifest = load_cold_manifest_snap(&snap, table_id, vidx_id)?;
        let mut storage = SnapshotPostingStorage {
            snap: &snap,
            table_id,
            vidx_id,
            cold_manifest: cold_manifest.as_ref(),
            cold_tier: self.engine.cold_tier().map(|t| t.as_ref()),
        };
        let outcome = apply_mutations(&dir, &mut storage, &upsert_refs, &deletes)?;
        let mut updated_cold_manifest = cold_manifest.and_then(|mut m| {
            let mut changed = false;
            for list in &outcome.updated_lists {
                if m.lists.remove(&list.list_id).is_some() {
                    changed = true;
                }
            }
            for id in &outcome.deleted_list_ids {
                if m.lists.remove(id).is_some() {
                    changed = true;
                }
            }
            changed.then_some(m)
        });

        let mut upsert_by_id: HashMap<VectorRecordId, &PendingUpsert> =
            HashMap::with_capacity(pending_upserts.len());
        for u in &pending_upserts {
            upsert_by_id.insert(u.record_id, u);
        }

        let mut kv_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
            Vec::with_capacity(deleted_records.len() * 2 + outcome.moved_records.len() * 2);
        for (rec_id, comp_key) in &deleted_records {
            kv_ops.push((keys::spfresh_map_key(table_id, vidx_id, comp_key)?, None));
            kv_ops.push((keys::spfresh_id_key(table_id, vidx_id, *rec_id)?, None));
        }

        let mut max_seen_version = next_record_version;
        for &(rec_id, new_list_id, final_ver) in &outcome.moved_records {
            max_seen_version = max_seen_version.max(final_ver.saturating_add(1));
            if let Some(u) = upsert_by_id.get(&rec_id) {
                let entry = SpfreshMapEntry {
                    record_id: rec_id,
                    list_id: new_list_id,
                    version: final_ver,
                    pk_hash: u.pk_hash,
                };
                kv_ops.push((
                    keys::spfresh_map_key(table_id, vidx_id, &u.comp_key)?,
                    Some(entry.encode().to_vec()),
                ));
                if u.is_new {
                    kv_ops.push((
                        keys::spfresh_id_key(table_id, vidx_id, rec_id)?,
                        Some(encode_spfresh_table_key(&u.key)?),
                    ));
                }
            } else {
                let id_key = keys::spfresh_id_key(table_id, vidx_id, rec_id)?;
                let raw_tk = snap
                    .get(&id_key)?
                    .ok_or_else(|| corrupt("spfresh_id missing moved record key"))?;
                let key = decode_spfresh_table_key(&raw_tk)?;
                let comp_key = key.encode_composite_key()?;
                let pk_hash = pk_hash_u64(&key.pk)?;
                let entry = SpfreshMapEntry {
                    record_id: rec_id,
                    list_id: new_list_id,
                    version: final_ver,
                    pk_hash,
                };
                kv_ops.push((
                    keys::spfresh_map_key(table_id, vidx_id, &comp_key)?,
                    Some(entry.encode().to_vec()),
                ));
            }
        }
        drop(snap);

        let vector_count: u64 = outcome
            .directory
            .entries
            .iter()
            .map(|e| e.count as u64)
            .sum();
        let list_count = u32::try_from(outcome.directory.entries.len())
            .map_err(|_| Error::InvalidArgument("SPFresh list count exceeds u32"))?;

        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        let max_bytes = (self.engine.store.limits().max_transfer_bytes / 2)
            .min(self.engine.store.limits().write_limit().bytes / 2)
            .max(64 * 1024);

        let mut list_idx = 0usize;
        let mut del_list_idx = 0usize;
        let mut kv_idx = 0usize;
        let mut delta_idx = 0usize;
        let mut dir_written = false;
        let mut bytes_added = 0u64;
        let mut bytes_removed = 0u64;
        let mut extent_bytes_added = 0u64;
        let mut extent_bytes_removed = 0u64;
        let mut final_total_bytes = old_manifest.total_bytes;

        loop {
            let mut invalidated_now = false;
            self.engine.execute_write_tx(table_id, &ctx, |tx| {
                while list_idx < outcome.updated_lists.len() {
                    let est_list = outcome.updated_lists[list_idx].raw_vecs.len() * 2 + 4096;
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() + 12 >= max_ops
                            || tx.estimated_tkv1_bytes() + est_list >= max_bytes)
                    {
                        return Ok(());
                    }
                    let (old_b, new_b) = store_io::write_posting_list(
                        tx,
                        table_id,
                        vidx_id,
                        &outcome.updated_lists[list_idx],
                    )?;
                    bytes_removed = bytes_removed.saturating_add(old_b);
                    bytes_added = bytes_added.saturating_add(new_b);
                    extent_bytes_removed = extent_bytes_removed.saturating_add(old_b);
                    extent_bytes_added = extent_bytes_added.saturating_add(new_b);
                    list_idx += 1;
                }

                while kv_idx < kv_ops.len() {
                    let (k, v_opt) = &kv_ops[kv_idx];
                    let est = k.len() + v_opt.as_ref().map_or(0, Vec::len) + 16;
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() + 4 >= max_ops
                            || tx.estimated_tkv1_bytes() + est >= max_bytes)
                    {
                        return Ok(());
                    }
                    match v_opt {
                        Some(v) => tx.put(k, v)?,
                        None => tx.delete(k)?,
                    }
                    kv_idx += 1;
                }

                if !dir_written {
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() + 8 >= max_ops
                            || tx.estimated_tkv1_bytes() >= max_bytes)
                    {
                        return Ok(());
                    }
                    while del_list_idx < outcome.deleted_list_ids.len()
                        && tx.staged_tx_ops() + 8 < max_ops
                        && tx.estimated_tkv1_bytes() + 128 < max_bytes
                    {
                        let old_b = store_io::delete_posting_list(
                            tx,
                            table_id,
                            vidx_id,
                            outcome.deleted_list_ids[del_list_idx],
                        )?;
                        bytes_removed = bytes_removed.saturating_add(old_b);
                        extent_bytes_removed = extent_bytes_removed.saturating_add(old_b);
                        del_list_idx += 1;
                    }
                    if let Some(cold_m) = updated_cold_manifest.take() {
                        let cold_key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
                        if cold_m.lists.is_empty() {
                            if let Some(old_raw) = tx.get(&cold_key)? {
                                crate::engine::codec::cleanup_chunked_blob_tx(
                                    tx,
                                    Some(&old_raw),
                                    0,
                                )?;
                                tx.delete(&cold_key)?;
                            }
                        } else {
                            let encoded_cold = cold_m.encode()?;
                            let old_raw = tx.get(&cold_key)?;
                            let stored = encode_raw_or_chunked_tx(
                                tx,
                                table_id,
                                &cold_key,
                                &encoded_cold,
                                old_raw.as_deref(),
                            )?;
                            tx.put(&cold_key, &stored)?;
                        }
                    }
                    let (old_dir_b, new_dir_b) = store_io::write_centroid_directory_tx(
                        tx,
                        table_id,
                        vidx_id,
                        &outcome.directory,
                    )?;
                    bytes_removed = bytes_removed.saturating_add(old_dir_b);
                    bytes_added = bytes_added.saturating_add(new_dir_b);
                    final_total_bytes = old_manifest
                        .total_bytes
                        .saturating_sub(bytes_removed)
                        .saturating_add(bytes_added);
                    let manifest = VecIndexManifest {
                        vector_count,
                        list_count,
                        total_bytes: final_total_bytes,
                        next_record_id,
                        next_record_version: max_seen_version,
                    };
                    tx.put(&manifest_key, &manifest.encode())?;
                    dir_written = true;
                    invalidated_now = true;
                }

                while del_list_idx < outcome.deleted_list_ids.len() {
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() + 4 >= max_ops
                            || tx.estimated_tkv1_bytes() >= max_bytes)
                    {
                        return Ok(());
                    }
                    let old_b = store_io::delete_posting_list(
                        tx,
                        table_id,
                        vidx_id,
                        outcome.deleted_list_ids[del_list_idx],
                    )?;
                    extent_bytes_removed = extent_bytes_removed.saturating_add(old_b);
                    del_list_idx += 1;
                }

                while delta_idx < delta_keys_to_clear.len() {
                    let (dk, expected_val) = &delta_keys_to_clear[delta_idx];
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() >= max_ops
                            || tx.estimated_tkv1_bytes() + dk.len() + 16 >= max_bytes)
                    {
                        return Ok(());
                    }
                    if tx.get(dk)?.as_deref() == Some(expected_val.as_slice()) {
                        tx.delete(dk)?;
                    }
                    delta_idx += 1;
                }
                Ok(())
            })?;

            if invalidated_now {
                self.engine.invalidate_spfresh_index(table_id, vidx_id);
            }
            if dir_written
                && list_idx == outcome.updated_lists.len()
                && del_list_idx == outcome.deleted_list_ids.len()
                && kv_idx == kv_ops.len()
                && delta_idx == delta_keys_to_clear.len()
            {
                break;
            }
        }

        self.engine
            .vector_perf
            .adjust_hot_extent_bytes(extent_bytes_added, extent_bytes_removed);
        if outcome.splits > 0 {
            self.engine
                .vector_perf
                .spfresh_splits_total
                .fetch_add(outcome.splits, Ordering::Relaxed);
        }
        if outcome.merges > 0 {
            self.engine
                .vector_perf
                .spfresh_merges_total
                .fetch_add(outcome.merges, Ordering::Relaxed);
        }

        let post_gen = self.engine.store.generation()?;
        delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, post_gen);
        self.engine.bridge.after_commit(&ctx, post_gen)?;
        Ok(CompactVectorsResp {
            compacted_vectors: vector_count,
            segment_bytes: final_total_bytes,
        })
    }

    fn clear_delta_keys(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        delta_keys: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<()> {
        let max_ops = (self.engine.store.limits().write_limit().operations / 2).max(16);
        for chunk in delta_keys.chunks(max_ops) {
            self.engine.execute_write_tx(table_id, ctx, |tx| {
                for (dk, expected_val) in chunk {
                    if tx.get(dk)?.as_deref() == Some(expected_val.as_slice()) {
                        tx.delete(dk)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
