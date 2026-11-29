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
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{CompactVectorsResp, TableId, TableKey};
use model::{Error, Result, io};
use std::{collections::HashMap, sync::atomic::Ordering};
use vector::spfresh::{
    CentroidDirectory, LireOutcome, PostingList, PostingListId, PostingStorage, SpfreshConfig,
    VectorDelete, VectorRecordId, VectorUpsert, apply_mutations,
};
use volume::Snapshot;

struct SnapshotPostingStorage<'a> {
    snap: &'a Snapshot,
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

#[derive(Clone, Copy)]
struct IndexTarget {
    table_id: TableId,
    vidx_id: u32,
    dim: usize,
}

struct CollectedDeltaBatch {
    pending_upserts: Vec<PendingUpsert>,
    deletes: Vec<VectorDelete>,
    deleted_records: Vec<(VectorRecordId, Vec<u8>)>,
    delta_keys_to_clear: Vec<(Vec<u8>, Vec<u8>)>,
    next_record_id: u64,
    next_record_version: u64,
}

type KvOp = (Vec<u8>, Option<Vec<u8>>);

struct KvOpsBatch {
    ops: Vec<KvOp>,
    max_seen_version: u64,
}

struct PersistPlan<'a> {
    manifest_key: &'a [u8],
    old_manifest: &'a VecIndexManifest,
    outcome: &'a LireOutcome,
    kv_ops: &'a [KvOp],
    delta_keys_to_clear: &'a [(Vec<u8>, Vec<u8>)],
    vector_count: u64,
    list_count: u32,
    next_record_id: u64,
    max_seen_version: u64,
    max_ops: usize,
    max_bytes: usize,
}

struct PersistState {
    updated_cold_manifest: Option<ColdVectorManifest>,
    list_idx: usize,
    del_list_idx: usize,
    kv_idx: usize,
    delta_idx: usize,
    dir_written: bool,
    bytes_added: u64,
    bytes_removed: u64,
    extent_bytes_added: u64,
    extent_bytes_removed: u64,
    final_total_bytes: u64,
}

impl PersistState {
    fn new(updated_cold_manifest: Option<ColdVectorManifest>, initial_total_bytes: u64) -> Self {
        Self {
            updated_cold_manifest,
            list_idx: 0,
            del_list_idx: 0,
            kv_idx: 0,
            delta_idx: 0,
            dir_written: false,
            bytes_added: 0,
            bytes_removed: 0,
            extent_bytes_added: 0,
            extent_bytes_removed: 0,
            final_total_bytes: initial_total_bytes,
        }
    }

    fn is_complete(&self, plan: &PersistPlan<'_>) -> bool {
        self.dir_written
            && self.list_idx == plan.outcome.updated_lists.len()
            && self.del_list_idx == plan.outcome.deleted_list_ids.len()
            && self.kv_idx == plan.kv_ops.len()
            && self.delta_idx == plan.delta_keys_to_clear.len()
    }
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
        let (target, config) = self.resolve_index(table_id, index_name)?;

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.engine.bridge.before_write(&ctx)?;

        let delta_tracker = self.engine.vec_delta_tracker(table_id, target.vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();

        let snap = self.engine.store.snapshot()?;
        let (old_manifest, dir, manifest_key) = load_index_state(&snap, &target, config)?;
        let batch = collect_delta_batch(&snap, &target, &old_manifest)?;

        if batch.delta_keys_to_clear.is_empty() {
            delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, snap.generation());
            return Ok(CompactVectorsResp {
                compacted_vectors: old_manifest.vector_count,
                segment_bytes: old_manifest.total_bytes,
            });
        }

        if batch.pending_upserts.is_empty() && batch.deletes.is_empty() {
            drop(snap);
            self.clear_delta_keys(table_id, &ctx, &batch.delta_keys_to_clear)?;
            let post_gen = self.engine.store.generation()?;
            delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, post_gen);
            self.engine.bridge.after_commit(&ctx, post_gen)?;
            return Ok(CompactVectorsResp {
                compacted_vectors: old_manifest.vector_count,
                segment_bytes: old_manifest.total_bytes,
            });
        }

        let (outcome, updated_cold_manifest) =
            self.apply_delta_mutations(&snap, &target, &dir, &batch)?;
        let kv_batch = build_kv_ops(&snap, &target, &batch, &outcome.moved_records)?;
        drop(snap);

        let vector_count: u64 = outcome
            .directory
            .entries
            .iter()
            .map(|e| e.count as u64)
            .sum();
        let list_count = u32::try_from(outcome.directory.entries.len())
            .map_err(|_| Error::InvalidArgument("SPFresh list count exceeds u32"))?;

        let (max_ops, max_bytes) = self.tx_batch_limits();
        let plan = PersistPlan {
            manifest_key: &manifest_key,
            old_manifest: &old_manifest,
            outcome: &outcome,
            kv_ops: &kv_batch.ops,
            delta_keys_to_clear: &batch.delta_keys_to_clear,
            vector_count,
            list_count,
            next_record_id: batch.next_record_id,
            max_seen_version: kv_batch.max_seen_version,
            max_ops,
            max_bytes,
        };
        let mut state = PersistState::new(updated_cold_manifest, old_manifest.total_bytes);
        self.persist_mutation_batches(&target, &ctx, &plan, &mut state)?;
        self.record_perf_metrics(&outcome, &state);

        let post_gen = self.engine.store.generation()?;
        delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, post_gen);
        self.engine.bridge.after_commit(&ctx, post_gen)?;
        Ok(CompactVectorsResp {
            compacted_vectors: vector_count,
            segment_bytes: state.final_total_bytes,
        })
    }

    fn resolve_index(
        &self,
        table_id: TableId,
        index_name: &str,
    ) -> Result<(IndexTarget, SpfreshConfig)> {
        let schema = self.engine.get_table_schema(table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found"))?;
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let dim = vidx.dimension as usize;
        let config = SpfreshConfig::new(
            dim,
            to_vector_metric(vidx.metric),
            to_vector_quantizer(vidx.quantization),
        );
        Ok((
            IndexTarget {
                table_id,
                vidx_id,
                dim,
            },
            config,
        ))
    }

    fn apply_delta_mutations(
        &self,
        snap: &Snapshot,
        target: &IndexTarget,
        dir: &CentroidDirectory,
        batch: &CollectedDeltaBatch,
    ) -> Result<(LireOutcome, Option<ColdVectorManifest>)> {
        let upsert_refs: Vec<VectorUpsert<'_>> = batch
            .pending_upserts
            .iter()
            .map(|u| VectorUpsert {
                id: u.record_id,
                version: u.version,
                pk_hash: u.pk_hash,
                old_list_id: u.old_list_id,
                vector: &u.vector,
            })
            .collect();

        let cold_manifest = load_cold_manifest_snap(snap, target.table_id, target.vidx_id)?;
        let mut storage = SnapshotPostingStorage {
            snap,
            table_id: target.table_id,
            vidx_id: target.vidx_id,
            cold_manifest: cold_manifest.as_ref(),
            cold_tier: self.engine.cold_tier().map(|t| t.as_ref()),
        };
        let outcome = apply_mutations(dir, &mut storage, &upsert_refs, &batch.deletes)?;
        let updated_cold_manifest = prune_cold_manifest(cold_manifest, &outcome);
        Ok((outcome, updated_cold_manifest))
    }

    fn tx_batch_limits(&self) -> (usize, usize) {
        let limits = self.engine.store.limits();
        let max_ops = (limits.write_limit().operations / 2).max(16);
        let max_bytes = (limits.max_transfer_bytes / 2)
            .min(limits.write_limit().bytes / 2)
            .max(64 * 1024);
        (max_ops, max_bytes)
    }

    fn persist_mutation_batches(
        &self,
        target: &IndexTarget,
        ctx: &WriteContext,
        plan: &PersistPlan<'_>,
        state: &mut PersistState,
    ) -> Result<()> {
        loop {
            let invalidated_now = self.engine.execute_write_tx(target.table_id, ctx, |tx| {
                stage_tx_batch(tx, target, plan, state)
            })?;
            if invalidated_now {
                self.engine
                    .invalidate_spfresh_index(target.table_id, target.vidx_id);
            }
            if state.is_complete(plan) {
                return Ok(());
            }
        }
    }

    fn record_perf_metrics(&self, outcome: &LireOutcome, state: &PersistState) {
        self.engine
            .vector_perf
            .adjust_hot_extent_bytes(state.extent_bytes_added, state.extent_bytes_removed);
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

fn load_index_state(
    snap: &Snapshot,
    target: &IndexTarget,
    config: SpfreshConfig,
) -> Result<(VecIndexManifest, CentroidDirectory, Vec<u8>)> {
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    let old_manifest = match snap.get(&manifest_key)? {
        Some(raw) => VecIndexManifest::decode(&raw)?,
        None => VecIndexManifest::default(),
    };
    let dir = match store_io::load_centroid_directory(snap, target.table_id, target.vidx_id)? {
        Some(d) => d,
        None => CentroidDirectory::new(config)?,
    };
    Ok((old_manifest, dir, manifest_key))
}

fn collect_delta_batch(
    snap: &Snapshot,
    target: &IndexTarget,
    old_manifest: &VecIndexManifest,
) -> Result<CollectedDeltaBatch> {
    let mut batch = CollectedDeltaBatch {
        pending_upserts: Vec::new(),
        deletes: Vec::new(),
        deleted_records: Vec::new(),
        delta_keys_to_clear: Vec::new(),
        next_record_id: old_manifest.next_record_id,
        next_record_version: old_manifest.next_record_version,
    };

    let delta_prefix = keys::vec_delta_index_prefix(target.table_id, target.vidx_id)?;
    scan_snapshot_prefix(snap, &delta_prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(target.table_id, target.vidx_id, k)?;
        let comp_key = key.encode_composite_key()?;
        let map_key = keys::spfresh_map_key(target.table_id, target.vidx_id, &comp_key)?;
        let existing = snap
            .get(&map_key)?
            .map(|raw| SpfreshMapEntry::decode(&raw))
            .transpose()?;
        match decode_vec_delta(v, target.dim)? {
            Some(vector) => {
                let (record_id, old_list_id, is_new) = match existing {
                    Some(entry) => (entry.record_id, Some(entry.list_id), false),
                    None => {
                        let id = batch.next_record_id;
                        batch.next_record_id =
                            batch.next_record_id.checked_add(1).ok_or_else(|| {
                                Error::ResourceExhausted("SPFresh record id overflow".into())
                            })?;
                        (id, None, true)
                    }
                };
                let version = batch.next_record_version;
                batch.next_record_version =
                    batch.next_record_version.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("SPFresh record version overflow".into())
                    })?;
                let pk_hash = pk_hash_u64(&key.pk)?;
                batch.pending_upserts.push(PendingUpsert {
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
                    batch.deletes.push(VectorDelete {
                        id: entry.record_id,
                        list_id: entry.list_id,
                    });
                    batch.deleted_records.push((entry.record_id, comp_key));
                }
            }
        }
        batch.delta_keys_to_clear.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })?;

    Ok(batch)
}

fn prune_cold_manifest(
    cold_manifest: Option<ColdVectorManifest>,
    outcome: &LireOutcome,
) -> Option<ColdVectorManifest> {
    cold_manifest.and_then(|mut m| {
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
    })
}

fn build_kv_ops(
    snap: &Snapshot,
    target: &IndexTarget,
    batch: &CollectedDeltaBatch,
    moved_records: &[(VectorRecordId, PostingListId, u64)],
) -> Result<KvOpsBatch> {
    let mut upsert_by_id: HashMap<VectorRecordId, &PendingUpsert> =
        HashMap::with_capacity(batch.pending_upserts.len());
    for u in &batch.pending_upserts {
        upsert_by_id.insert(u.record_id, u);
    }

    let mut ops: Vec<KvOp> =
        Vec::with_capacity(batch.deleted_records.len() * 2 + moved_records.len() * 2);
    for (rec_id, comp_key) in &batch.deleted_records {
        ops.push((
            keys::spfresh_map_key(target.table_id, target.vidx_id, comp_key)?,
            None,
        ));
        ops.push((
            keys::spfresh_id_key(target.table_id, target.vidx_id, *rec_id)?,
            None,
        ));
    }

    let mut max_seen_version = batch.next_record_version;
    for &(rec_id, new_list_id, final_ver) in moved_records {
        max_seen_version = max_seen_version.max(final_ver.saturating_add(1));
        if let Some(u) = upsert_by_id.get(&rec_id) {
            let entry = SpfreshMapEntry {
                record_id: rec_id,
                list_id: new_list_id,
                version: final_ver,
                pk_hash: u.pk_hash,
            };
            ops.push((
                keys::spfresh_map_key(target.table_id, target.vidx_id, &u.comp_key)?,
                Some(entry.encode().to_vec()),
            ));
            if u.is_new {
                ops.push((
                    keys::spfresh_id_key(target.table_id, target.vidx_id, rec_id)?,
                    Some(encode_spfresh_table_key(&u.key)?),
                ));
            }
        } else {
            let id_key = keys::spfresh_id_key(target.table_id, target.vidx_id, rec_id)?;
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
            ops.push((
                keys::spfresh_map_key(target.table_id, target.vidx_id, &comp_key)?,
                Some(entry.encode().to_vec()),
            ));
        }
    }

    Ok(KvOpsBatch {
        ops,
        max_seen_version,
    })
}

fn stage_tx_batch(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    if stage_updated_lists(tx, target, plan, state)? {
        return Ok(false);
    }
    if stage_kv_ops(tx, plan, state)? {
        return Ok(false);
    }
    let (budget_hit, invalidated_now) = stage_directory_and_manifest(tx, target, plan, state)?;
    if budget_hit {
        return Ok(invalidated_now);
    }
    if stage_remaining_deleted_lists(tx, target, plan, state)? {
        return Ok(invalidated_now);
    }
    stage_delta_clears(tx, plan, state)?;
    Ok(invalidated_now)
}

fn stage_updated_lists(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    while state.list_idx < plan.outcome.updated_lists.len() {
        let est_list = plan.outcome.updated_lists[state.list_idx].raw_vecs.len() * 2 + 4096;
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 12 >= plan.max_ops
                || tx.estimated_tkv1_bytes() + est_list >= plan.max_bytes)
        {
            return Ok(true);
        }
        let (old_b, new_b) = store_io::write_posting_list(
            tx,
            target.table_id,
            target.vidx_id,
            &plan.outcome.updated_lists[state.list_idx],
        )?;
        state.bytes_removed = state.bytes_removed.saturating_add(old_b);
        state.bytes_added = state.bytes_added.saturating_add(new_b);
        state.extent_bytes_removed = state.extent_bytes_removed.saturating_add(old_b);
        state.extent_bytes_added = state.extent_bytes_added.saturating_add(new_b);
        state.list_idx += 1;
    }
    Ok(false)
}

fn stage_kv_ops(
    tx: &mut TableWriteTx,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    while state.kv_idx < plan.kv_ops.len() {
        let (k, v_opt) = &plan.kv_ops[state.kv_idx];
        let est = k.len() + v_opt.as_ref().map_or(0, Vec::len) + 16;
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 4 >= plan.max_ops
                || tx.estimated_tkv1_bytes() + est >= plan.max_bytes)
        {
            return Ok(true);
        }
        match v_opt {
            Some(v) => tx.put(k, v)?,
            None => tx.delete(k)?,
        }
        state.kv_idx += 1;
    }
    Ok(false)
}

fn stage_directory_and_manifest(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<(bool, bool)> {
    if state.dir_written {
        return Ok((false, false));
    }
    if tx.staged_len() > 0
        && (tx.staged_tx_ops() + 8 >= plan.max_ops || tx.estimated_tkv1_bytes() >= plan.max_bytes)
    {
        return Ok((true, false));
    }

    while state.del_list_idx < plan.outcome.deleted_list_ids.len()
        && tx.staged_tx_ops() + 8 < plan.max_ops
        && tx.estimated_tkv1_bytes() + 128 < plan.max_bytes
    {
        let old_b = store_io::delete_posting_list(
            tx,
            target.table_id,
            target.vidx_id,
            plan.outcome.deleted_list_ids[state.del_list_idx],
        )?;
        state.bytes_removed = state.bytes_removed.saturating_add(old_b);
        state.extent_bytes_removed = state.extent_bytes_removed.saturating_add(old_b);
        state.del_list_idx += 1;
    }

    if let Some(cold_m) = state.updated_cold_manifest.take() {
        persist_cold_manifest(tx, target, cold_m)?;
    }

    let (old_dir_b, new_dir_b) = store_io::write_centroid_directory_tx(
        tx,
        target.table_id,
        target.vidx_id,
        &plan.outcome.directory,
    )?;
    state.bytes_removed = state.bytes_removed.saturating_add(old_dir_b);
    state.bytes_added = state.bytes_added.saturating_add(new_dir_b);
    state.final_total_bytes = plan
        .old_manifest
        .total_bytes
        .saturating_sub(state.bytes_removed)
        .saturating_add(state.bytes_added);

    let manifest = VecIndexManifest {
        vector_count: plan.vector_count,
        list_count: plan.list_count,
        total_bytes: state.final_total_bytes,
        next_record_id: plan.next_record_id,
        next_record_version: plan.max_seen_version,
    };
    tx.put(plan.manifest_key, &manifest.encode())?;
    state.dir_written = true;
    Ok((false, true))
}

fn persist_cold_manifest(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    cold_m: ColdVectorManifest,
) -> Result<()> {
    let cold_key = ColdVectorManifest::meta_key(target.table_id, target.vidx_id)?;
    if cold_m.lists.is_empty() {
        if let Some(old_raw) = tx.get(&cold_key)? {
            crate::engine::codec::cleanup_chunked_blob_tx(tx, Some(&old_raw), 0)?;
            tx.delete(&cold_key)?;
        }
    } else {
        let encoded_cold = cold_m.encode()?;
        let old_raw = tx.get(&cold_key)?;
        let stored = encode_raw_or_chunked_tx(
            tx,
            target.table_id,
            &cold_key,
            &encoded_cold,
            old_raw.as_deref(),
        )?;
        tx.put(&cold_key, &stored)?;
    }
    Ok(())
}

fn stage_remaining_deleted_lists(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    while state.del_list_idx < plan.outcome.deleted_list_ids.len() {
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 4 >= plan.max_ops
                || tx.estimated_tkv1_bytes() >= plan.max_bytes)
        {
            return Ok(true);
        }
        let old_b = store_io::delete_posting_list(
            tx,
            target.table_id,
            target.vidx_id,
            plan.outcome.deleted_list_ids[state.del_list_idx],
        )?;
        state.extent_bytes_removed = state.extent_bytes_removed.saturating_add(old_b);
        state.del_list_idx += 1;
    }
    Ok(false)
}

fn stage_delta_clears(
    tx: &mut TableWriteTx,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<()> {
    while state.delta_idx < plan.delta_keys_to_clear.len() {
        let (dk, expected_val) = &plan.delta_keys_to_clear[state.delta_idx];
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() >= plan.max_ops
                || tx.estimated_tkv1_bytes() + dk.len() + 16 >= plan.max_bytes)
        {
            return Ok(());
        }
        if tx.get(dk)?.as_deref() == Some(expected_val.as_slice()) {
            tx.delete(dk)?;
        }
        state.delta_idx += 1;
    }
    Ok(())
}
