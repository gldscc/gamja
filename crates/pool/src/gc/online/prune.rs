//! Phase 2B dead-metadata pruning with `O(delta)` resurrection detection and exact-generation CAS.

use super::{
    MAX_CHECKPOINT_SETTLE_ROUNDS, MAX_PRUNE_CAS_RETRIES,
    compact::{TokenBucket, commit_relocate_batch},
    engine::OnlineGcEngine,
};
use crate::gc::{
    mark::{self, OnlineMarks},
    native,
};
use model::{DatasetId, Error, OperationId, Result};
use std::{collections::BTreeSet, time::Instant};
use volume::{SegmentRef, Snapshot};

#[derive(Default)]
pub(super) struct PruneStats {
    pub(super) pruned_locators: u64,
    pub(super) relocated_resurrected: u64,
    pub(super) relocated_bytes: u64,
    pub(super) cas_skipped: u64,
}

/// Prune dead stages/manifests and dead candidate-segment `(INDEX, LOCATOR)` pairs safely
/// under concurrent writers using `O(delta)` `visit_prefix_changes` + exact-generation CAS.
pub(super) fn prune_dead_metadata(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    marks: &mut OnlineMarks,
    candidate_set: &BTreeSet<SegmentRef>,
    bucket: &mut TokenBucket,
    deadline: Instant,
    check: &dyn Fn() -> Result<()>,
) -> Result<PruneStats> {
    let mut stats = PruneStats::default();

    // If a shared approval Runtime is attached, settle pending approvals first and ensure no
    // in-flight journal dedup frame holds a reference to an INDEX we might prune.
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
    if engine
        .blob
        .as_ref()
        .is_some_and(|b| b.active_journal_reuses() > 0)
    {
        return Ok(stats);
    }

    // Step 1: Retire dead committed stages & prune their manifest blocks in bounded batches
    // so stale receipts fail cleanly with NotFound rather than missing-locator corruption.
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
        if stage.kind != native::StageKind::Committed
            || marks.get(&mark::operation(dataset, op))?.is_some()
            || native::retired(snap_mark, dataset, op)?.is_some()
        {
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

    // Step 2: Prune dead `(INDEX, LOCATOR)` pairs pointing into candidate segments so those
    // closed segments drop to zero KV references and become reclaimable in Phase 3.
    let loc_prefix = native::kind_prefix(native::LOCATOR);
    let mut dead_locators: Vec<(DatasetId, u64, native::Locator)> =
        Vec::with_capacity(engine.config.max_batch_chunks);
    let mut loc_export = snap_mark.try_clone()?.export(Some(&loc_prefix))?;
    while let Some(row) = loc_export.next_row()? {
        check()?;
        if !row.key().starts_with(&loc_prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let loc = native::Locator::decode(dataset, handle, row.value())?;
        if volume::journal::is_segment_address(loc.address) {
            continue;
        }
        let seg = SegmentRef::from_address(loc.address);
        if !candidate_set.contains(&seg) {
            continue;
        }
        if marks.get(&mark::chunk(dataset, handle))?.is_some() {
            continue;
        }
        dead_locators.push((dataset, handle, loc));
        if dead_locators.len() >= engine.config.max_batch_chunks {
            prune_dead_locator_batch(
                engine,
                snap_mark,
                &dead_locators,
                bucket,
                deadline,
                &mut stats,
            )?;
            dead_locators.clear();
        }
    }
    drop(loc_export);
    if !dead_locators.is_empty() {
        prune_dead_locator_batch(
            engine,
            snap_mark,
            &dead_locators,
            bucket,
            deadline,
            &mut stats,
        )?;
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
    for _ in 0..MAX_PRUNE_CAS_RETRIES {
        let snap_check = engine.store.snapshot()?;
        let g_check = snap_check.generation();
        let resurrected_ops = collect_resurrected_operations(snap_mark, &snap_check, batch)?;
        // Collect manifest keys to prune (only for non-resurrected unshared/dead-shared bodies).
        let mut ops_to_retire = Vec::new();
        let mut keys_to_delete = Vec::new();
        for (dataset, op, stage) in batch {
            if resurrected_ops.contains(&(*dataset, *op)) {
                stats.cas_skipped += 1;
                continue;
            }
            let receipt = stage.receipt(*dataset, *op)?;
            ops_to_retire.push((*dataset, *op, receipt));
            let body = stage.manifest_id(*op);
            let body_still_live = if stage.shared.is_some() {
                marks.get(&mark::manifest(*dataset, body))?.is_some()
                    || resurrected_ops.contains(&(*dataset, OperationId(body.0)))
            } else {
                false
            };
            if !body_still_live {
                if stage.shared.is_some() {
                    keys_to_delete.push(native::shared_manifest(*dataset, body).to_vec());
                }
                let prefix = native::manifest_prefix(*dataset, body);
                let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
                while let Some(row) = export.next_row()? {
                    if !row.key().starts_with(&prefix) {
                        break;
                    }
                    keys_to_delete.push(row.key().to_vec());
                    // Keep each micro-batch strictly bounded below max_write_operations.
                    if keys_to_delete.len() + ops_to_retire.len()
                        >= engine.store.limits().max_write_operations / 2
                    {
                        break;
                    }
                }
            }
        }
        drop(snap_check);
        if ops_to_retire.is_empty() && keys_to_delete.is_empty() {
            return Ok(());
        }
        let mut tx = engine
            .store
            .begin_write_wait(engine.config.tx_wait_timeout)?;
        if tx.generation() != g_check {
            tx.abort()?;
            continue;
        }
        for (dataset, op, receipt) in &ops_to_retire {
            let stage_key = native::stage(*dataset, *op);
            if tx.get(&stage_key)?.is_some() {
                tx.put(
                    &native::retired_key(*dataset, *op),
                    &native::encode_retired(receipt),
                )?;
            }
        }
        for key in &keys_to_delete {
            tx.delete(key)?;
        }
        tx.commit()?;
        return Ok(());
    }
    stats.cas_skipped += batch.len() as u64;
    Ok(())
}

fn prune_dead_locator_batch(
    engine: &OnlineGcEngine,
    snap_mark: &Snapshot,
    batch: &[(DatasetId, u64, native::Locator)],
    bucket: &mut TokenBucket,
    deadline: Instant,
    stats: &mut PruneStats,
) -> Result<()> {
    let mut to_relocate: Vec<(DatasetId, u64, native::Locator, Vec<u8>)> = Vec::new();
    let mut committed_prune = false;

    for _ in 0..MAX_PRUNE_CAS_RETRIES {
        if let Some(rt) = &engine.runtime
            && rt.pending_status()?.total > 0
        {
            stats.cas_skipped += batch.len() as u64;
            return Ok(());
        }
        if engine
            .blob
            .as_ref()
            .is_some_and(|b| b.active_journal_reuses() > 0)
        {
            stats.cas_skipped += batch.len() as u64;
            return Ok(());
        }

        let snap_check = engine.store.snapshot()?;
        let g_check = snap_check.generation();
        let resurrected_handles = collect_resurrected_handles(snap_mark, &snap_check)?;
        drop(snap_check);

        let mut prune_candidates = Vec::new();
        to_relocate.clear();
        for &(dataset, handle, loc) in batch {
            if resurrected_handles.contains(&(dataset, handle)) {
                let encoded = native::encoded_chunk(snap_mark, loc)?;
                to_relocate.push((dataset, handle, loc, encoded));
            } else {
                prune_candidates.push((dataset, handle, loc));
            }
        }

        if prune_candidates.is_empty() {
            committed_prune = true;
            break;
        }

        let mut tx = engine
            .store
            .begin_write_wait(engine.config.tx_wait_timeout)?;
        if tx.generation() != g_check {
            tx.abort()?;
            continue;
        }
        if engine
            .blob
            .as_ref()
            .is_some_and(|b| b.active_journal_reuses() > 0)
        {
            tx.abort()?;
            stats.cas_skipped += prune_candidates.len() as u64;
            return Ok(());
        }

        let mut pruned_here = 0u64;
        for &(dataset, handle, old_loc) in &prune_candidates {
            let loc_key = native::locator(dataset, handle);
            let old_bytes = old_loc.encode();
            match tx.get(&loc_key)? {
                Some(cur) if cur.as_ref() == old_bytes.as_slice() => {
                    let idx_key = native::index(dataset, old_loc.hash);
                    if let Some(idx_val) = tx.get(&idx_key)?
                        && idx_val.as_ref() == handle.to_be_bytes().as_slice()
                    {
                        tx.delete(&idx_key)?;
                    }
                    tx.delete(&loc_key)?;
                    pruned_here += 1;
                }
                _ => {
                    stats.cas_skipped += 1;
                }
            }
        }
        tx.commit()?;
        stats.pruned_locators = stats.pruned_locators.saturating_add(pruned_here);
        committed_prune = true;
        break;
    }

    if !committed_prune {
        stats.cas_skipped += batch.len() as u64;
    }

    // Any handle resurrected concurrently between G_mark and G_check is safely relocated
    // instead of deleted so the candidate segment can still drain cleanly.
    if !to_relocate.is_empty() {
        let total_bytes: u64 = to_relocate.iter().map(|(_, _, _, e)| e.len() as u64).sum();
        bucket.acquire(total_bytes, deadline, &engine.stop)?;
        let (moved, bytes, skipped) = commit_relocate_batch(engine, &to_relocate)?;
        stats.relocated_resurrected = stats.relocated_resurrected.saturating_add(moved);
        stats.relocated_bytes = stats.relocated_bytes.saturating_add(bytes);
        stats.cas_skipped = stats.cas_skipped.saturating_add(skipped);
    }
    Ok(())
}

/// Detect any `(DatasetId, chunk handle)` referenced by newly added/modified `MANIFEST` or
/// `STAGE` rows between `snap_mark` and `snap_check` in `O(delta)` time.
fn collect_resurrected_handles(
    snap_mark: &Snapshot,
    snap_check: &Snapshot,
) -> Result<BTreeSet<(DatasetId, u64)>> {
    let mut resurrected = BTreeSet::new();
    if snap_check.generation() == snap_mark.generation() {
        return Ok(resurrected);
    }
    // 1. Any new or updated MANIFEST blocks directly expose referenced chunk handles.
    let manifest_prefix = native::kind_prefix(native::MANIFEST);
    snap_check.visit_prefix_changes(snap_mark, &manifest_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, _, _) = native::decode_manifest_key(key)?;
            let block = native::Block::decode(bytes)?;
            for item in &block.entries[..block.count] {
                resurrected.insert((dataset, item.handle));
            }
        }
        Ok(())
    })?;

    // 2. Any newly added/updated non-aborted STAGE (e.g. a shared-manifest clone) pins all
    //    handles in its target manifest body.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut touched_bodies = Vec::new();
    snap_check.visit_prefix_changes(snap_mark, &stage_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, op) = native::decode_stage(key)?;
            let stage = native::Stage::decode(bytes)?;
            if stage.kind != native::StageKind::Aborted {
                touched_bodies.push((dataset, stage.manifest_id(op)));
            }
        }
        Ok(())
    })?;
    for (dataset, body) in touched_bodies {
        let prefix = native::manifest_prefix(dataset, body);
        let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(&prefix) {
                break;
            }
            let block = native::Block::decode(row.value())?;
            for item in &block.entries[..block.count] {
                resurrected.insert((dataset, item.handle));
            }
        }
    }
    Ok(resurrected)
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
    // Also guard against any stage whose namespace/metadata row changed concurrently.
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
