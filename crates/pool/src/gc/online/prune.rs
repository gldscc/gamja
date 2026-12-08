//! Dead-metadata pruning with `O(delta)` resurrection detection and exact-generation CAS.

use super::{MAX_CHECKPOINT_SETTLE_ROUNDS, MAX_PRUNE_CAS_RETRIES, engine::OnlineGcEngine};
use crate::gc::{
    Stats,
    mark::{self, OnlineMarks},
    native,
};
use model::{DatasetId, Error, OperationId, Result};
use std::collections::BTreeSet;
use volume::Snapshot;

#[derive(Default)]
pub(super) struct PruneStats {
    pub(super) gc: Stats,
    pub(super) cas_skipped: u64,
}

enum DeleteTarget {
    SharedManifest(Vec<u8>),
    ManifestBlock(Vec<u8>),
}

impl DeleteTarget {
    fn key(&self) -> &[u8] {
        match self {
            Self::SharedManifest(key) | Self::ManifestBlock(key) => key,
        }
    }
}

/// Return `true` when `stage` is a dead committed operation that has not yet been retired.
fn is_dead_committed_stage(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    operation: OperationId,
    stage: &native::Stage,
) -> Result<bool> {
    Ok(stage.kind == native::StageKind::Committed
        && marks.get(&mark::operation(dataset, operation))?.is_none()
        && native::retired(source, dataset, operation)?.is_none())
}

/// Construct the canonical retired-operation KV record `(key, value)` for a dead committed stage.
fn retired_record(
    dataset: DatasetId,
    operation: OperationId,
    stage: &native::Stage,
) -> Result<([u8; native::RETIRED.len() + 24], [u8; 41])> {
    let receipt = stage.receipt(dataset, operation)?;
    Ok((
        native::retired_key(dataset, operation),
        native::encode_retired(&receipt),
    ))
}

/// Return `true` when the independent `SHARED_MANIFEST` header for `body` is marked live.
fn shared_manifest_is_live(
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    body: native::ManifestId,
) -> Result<bool> {
    Ok(marks.get(&mark::manifest(dataset, body))?.is_some())
}

/// Retire dead stages & prune their manifest blocks safely under concurrent writers using
/// `O(delta)` `visit_prefix_changes` + exact-generation CAS, releasing slab extents after commit.
pub(super) fn prune_dead_metadata(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    check: &dyn Fn() -> Result<()>,
) -> Result<PruneStats> {
    let mut stats = PruneStats::default();

    if let Some(runtime) = &engine.runtime {
        let batch_limit = runtime.checkpoint_batch_limit();
        for _ in 0..MAX_CHECKPOINT_SETTLE_ROUNDS {
            check()?;
            if runtime.pending_status()?.total == 0 {
                break;
            }
            match runtime.checkpoint(batch_limit) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(Error::ResourceExhausted(_)) => break,
                Err(err) => return Err(err),
            }
        }
        if runtime.pending_status()?.total > 0 {
            return Ok(stats);
        }
    }

    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut dead_stages: Vec<(DatasetId, OperationId, native::Stage)> = Vec::new();
    let mut stages_export = snap_mark.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = stages_export.next_row()? {
        check()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if !is_dead_committed_stage(snap_mark, marks, dataset, op, &stage)? {
            continue;
        }
        dead_stages.push((dataset, op, stage));
        if dead_stages.len() >= engine.config.max_batch_chunks {
            retire_dead_stage_batch(engine, snap_mark, marks, &dead_stages, &mut stats)?;
            dead_stages.clear();
        }
    }
    drop(stages_export);
    if !dead_stages.is_empty() {
        retire_dead_stage_batch(engine, snap_mark, marks, &dead_stages, &mut stats)?;
    }

    Ok(stats)
}

fn retire_dead_stage_batch(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    batch: &[(DatasetId, OperationId, native::Stage)],
    stats: &mut PruneStats,
) -> Result<()> {
    let mut remaining: Vec<(DatasetId, OperationId, native::Stage)> = batch.to_vec();
    let max_ops = (engine.store.limits().max_write_operations / 2)
        .saturating_sub(1)
        .max(2);

    while !remaining.is_empty() {
        let mut committed = false;
        let mut next_remaining_start = 0usize;

        for _ in 0..MAX_PRUNE_CAS_RETRIES {
            let snap_check = engine.store.snapshot()?;
            let g_check = snap_check.generation();
            let resurrected_ops =
                collect_resurrected_operations(snap_mark, &snap_check, &remaining)?;
            let mut ops_to_retire = Vec::new();
            let mut keys_to_delete = Vec::new();
            let mut released_extents = Vec::new();
            let mut done_through = 0usize;

            for (idx, (dataset, op, stage)) in remaining.iter().enumerate() {
                if resurrected_ops.contains(&(*dataset, *op)) {
                    stats.cas_skipped += 1;
                    done_through = idx + 1;
                    continue;
                }
                if keys_to_delete.len() + ops_to_retire.len() >= max_ops {
                    break;
                }
                let body = stage.manifest_id(*op);
                // A canonical source body gains an independent `SharedManifest` header when it is
                // first cloned while its own stage keeps `shared = None`: the header (not the
                // operation mark) owns the blocks, exactly like every aliasing stage.
                let has_header = stage.shared.is_some()
                    || snap_check
                        .get(&native::shared_manifest(*dataset, body))?
                        .is_some();
                let body_still_live = has_header
                    && (shared_manifest_is_live(marks, *dataset, body)?
                        || resurrected_ops.contains(&(*dataset, OperationId(body.0))));
                if body_still_live {
                    let (ret_key, ret_val) = retired_record(*dataset, *op, stage)?;
                    ops_to_retire.push((*dataset, *op, ret_key, ret_val));
                    done_through = idx + 1;
                    continue;
                }

                let prefix = native::manifest_prefix(*dataset, body);
                let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
                let mut body_complete = true;
                let reserve_for_final = 1 + usize::from(has_header);
                while let Some(row) = export.next_row()? {
                    if !row.key().starts_with(&prefix) {
                        break;
                    }
                    if keys_to_delete.len() + ops_to_retire.len() + 1 + reserve_for_final > max_ops
                        && !keys_to_delete.is_empty()
                    {
                        body_complete = false;
                        break;
                    }
                    let block = native::Block::decode(row.value())?;
                    released_extents.extend(block.ptrs);
                    keys_to_delete.push(DeleteTarget::ManifestBlock(row.key().to_vec()));
                }
                drop(export);

                if body_complete {
                    if has_header {
                        keys_to_delete.push(DeleteTarget::SharedManifest(
                            native::shared_manifest(*dataset, body).to_vec(),
                        ));
                    }
                    let (ret_key, ret_val) = retired_record(*dataset, *op, stage)?;
                    ops_to_retire.push((*dataset, *op, ret_key, ret_val));
                    done_through = idx + 1;
                } else {
                    // Partial manifest batch: leave `retired_key` and `SharedManifest` intact
                    // until the final `ManifestBlock` batch deletes the remaining blocks.
                    break;
                }
            }
            drop(snap_check);

            if ops_to_retire.is_empty() && keys_to_delete.is_empty() {
                next_remaining_start = done_through;
                committed = true;
                break;
            }
            let mut tx = engine
                .store
                .begin_write_wait(engine.config.tx_wait_timeout)?;
            if tx.generation() != g_check {
                tx.abort()?;
                continue;
            }
            let mut retired_here = 0usize;
            for (dataset, op, ret_key, ret_val) in &ops_to_retire {
                let stage_key = native::stage(*dataset, *op);
                if tx.get(&stage_key)?.is_some() {
                    tx.put(ret_key, ret_val)?;
                    retired_here += 1;
                }
            }
            for target in &keys_to_delete {
                tx.delete(target.key())?;
            }
            if engine.blob.is_some()
                && !released_extents.is_empty()
                && let Some(first_key) = keys_to_delete.first().map(DeleteTarget::key)
                && let Some((intent_key, intent_val)) =
                    contracts::slab::release_intent::build_release_intent_entry(
                        b"pool-gc-prune",
                        first_key,
                        &released_extents,
                    )?
            {
                tx.put(&intent_key, &intent_val)?;
            }
            tx.commit()?;
            if let Some(blob) = &engine.blob {
                let _ = crate::gc::drain_slab_release_intents(&engine.store, blob.slab().as_ref())?;
            }
            stats
                .gc
                .record_released_slab_extents(released_extents.len() as u64)?;
            for _ in 0..retired_here {
                stats.gc.record_retired_operation()?;
            }
            for target in &keys_to_delete {
                match target {
                    DeleteTarget::SharedManifest(_) => stats.gc.record_pruned_shared_manifest()?,
                    DeleteTarget::ManifestBlock(_) => stats.gc.record_pruned_manifest_block()?,
                }
            }
            next_remaining_start = done_through;
            committed = true;
            break;
        }

        if !committed {
            stats.cas_skipped += remaining.len() as u64;
            return Ok(());
        }
        remaining.drain(..next_remaining_start);
    }
    Ok(())
}

/// Detect any stage/body from `batch` that was touched or cloned between `snap_mark` and `snap_check`.
fn collect_resurrected_operations(
    snap_mark: &Snapshot,
    snap_check: &Snapshot,
    batch: &[(DatasetId, OperationId, native::Stage)],
) -> Result<BTreeSet<(DatasetId, OperationId)>> {
    let mut resurrected = BTreeSet::new();
    if snap_check.generation() == snap_mark.generation() {
        return Ok(resurrected);
    }
    let stage_prefix = native::kind_prefix(native::STAGE);
    snap_check.visit_prefix_changes(snap_mark, &stage_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, op) = native::decode_stage(key)?;
            let stage = native::Stage::decode(bytes)?;
            resurrected.insert((dataset, op));
            if let Some(shared) = stage.shared {
                resurrected.insert((dataset, OperationId(shared.0)));
            }
        }
        Ok(())
    })?;
    let shared_prefix = native::kind_prefix(native::SHARED_MANIFEST);
    snap_check.visit_prefix_changes(snap_mark, &shared_prefix, |key, _| {
        let (dataset, id) = native::decode_shared_manifest_key(key)?;
        resurrected.insert((dataset, OperationId(id.0)));
        Ok(())
    })?;
    for (dataset, op, stage) in batch {
        if let Some(cur_bytes) = snap_check.get(&native::stage(*dataset, *op))? {
            if cur_bytes.as_ref() != stage.encode().as_ref() {
                resurrected.insert((*dataset, *op));
            }
        } else {
            resurrected.insert((*dataset, *op));
        }
    }
    Ok(resurrected)
}
