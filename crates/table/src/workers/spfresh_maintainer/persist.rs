use super::{
    IndexTarget,
    collect::{CollectedDeltaBatch, PendingUpsert},
};
use crate::{
    engine::{
        TableEngine, WriteContext,
        codec::{
            SpfreshMapEntry, VecIndexManifest, decode_spfresh_table_key,
            encode_raw_or_slab_owned_tx, encode_spfresh_table_key, pk_hash_u64,
            release_slab_blob_tx,
        },
        store_io,
        vector_tiering::ColdVectorManifest,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{slab::ExtentPtr, table::TableId};
use model::Error;
use model::Result;
use std::collections::HashMap;
use vector::spfresh::{LireOutcome, PostingListId, VectorRecordId};
use volume::Snapshot;

pub(super) type KvOp = (Vec<u8>, Option<Vec<u8>>);

pub(super) struct KvOpsBatch {
    pub(super) ops: Vec<KvOp>,
    pub(super) max_seen_version: u64,
}

pub(super) struct PersistPlan<'a> {
    pub(super) manifest_key: &'a [u8],
    pub(super) old_manifest: &'a VecIndexManifest,
    pub(super) outcome: &'a LireOutcome,
    pub(super) kv_ops: &'a [KvOp],
    pub(super) delta_keys_to_clear: &'a [(Vec<u8>, Vec<u8>)],
    pub(super) vector_count: u64,
    pub(super) list_count: u32,
    pub(super) next_record_id: u64,
    pub(super) max_seen_version: u64,
    pub(super) max_ops: usize,
    pub(super) max_bytes: usize,
}

pub(super) struct PersistState {
    updated_cold_manifest: Option<ColdVectorManifest>,
    removed_cold_ptrs: Vec<ExtentPtr>,
    list_idx: usize,
    del_list_idx: usize,
    kv_idx: usize,
    delta_idx: usize,
    dir_written: bool,
    bytes_added: u64,
    bytes_removed: u64,
    pub(super) extent_bytes_added: u64,
    pub(super) extent_bytes_removed: u64,
    pub(super) final_total_bytes: u64,
}

impl PersistState {
    pub(super) fn new(
        updated_cold_manifest: Option<ColdVectorManifest>,
        removed_cold_ptrs: Vec<ExtentPtr>,
        initial_total_bytes: u64,
    ) -> Self {
        Self {
            updated_cold_manifest,
            removed_cold_ptrs,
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

pub(super) fn build_kv_ops(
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
                .ok_or_else(|| Error::corruption("spfresh_id missing moved record key"))?;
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

pub(super) fn tx_batch_limits(engine: &TableEngine) -> (usize, usize) {
    let limits = engine.store.limits();
    let max_ops = (limits.write_limit().operations / 2).max(16);
    let max_bytes = (limits.max_transfer_bytes / 2)
        .min(limits.write_limit().bytes / 2)
        .max(64 * 1024);
    (max_ops, max_bytes)
}

pub(super) fn persist_mutation_batches(
    engine: &TableEngine,
    target: &IndexTarget,
    ctx: &WriteContext,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<()> {
    loop {
        let invalidated_now = engine.execute_write_tx(target.table_id, ctx, |tx| {
            stage_tx_batch(tx, target, plan, state)
        })?;
        if invalidated_now {
            engine.invalidate_spfresh_index(target.table_id, target.vidx_id);
        }
        if state.is_complete(plan) {
            return Ok(());
        }
    }
}

pub(super) fn clear_delta_keys(
    engine: &TableEngine,
    table_id: TableId,
    ctx: &WriteContext,
    delta_keys: &[(Vec<u8>, Vec<u8>)],
) -> Result<()> {
    let max_ops = (engine.store.limits().write_limit().operations / 2).max(16);
    for chunk in delta_keys.chunks(max_ops) {
        engine.execute_write_tx(table_id, ctx, |tx| {
            for (dk, expected_val) in chunk {
                if tx.value_equals(dk, expected_val)? {
                    tx.delete(dk)?;
                }
            }
            Ok(())
        })?;
    }
    Ok(())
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
        persist_cold_manifest(tx, target, &cold_m)?;
        for ptr in state.removed_cold_ptrs.drain(..) {
            tx.schedule_slab_release(ptr);
        }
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
    cold_m: &ColdVectorManifest,
) -> Result<()> {
    let cold_key = ColdVectorManifest::meta_key(target.table_id, target.vidx_id)?;
    if cold_m.lists.is_empty() {
        if let Some(old_raw) = tx.get(&cold_key)? {
            release_slab_blob_tx(tx, Some(&old_raw))?;
            tx.delete(&cold_key)?;
        }
    } else {
        let encoded_cold = cold_m.encode()?;
        let old_raw = tx.get(&cold_key)?;
        let stored = encode_raw_or_slab_owned_tx(tx, encoded_cold, old_raw.as_deref())?;
        tx.put_owned(cold_key, stored)?;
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
        if tx.value_equals(dk, expected_val)? {
            tx.delete(dk)?;
        }
        state.delta_idx += 1;
    }
    Ok(())
}
