#![forbid(unsafe_code)]
//! Snapshot-to-main COW block volume restoration for detached block volumes.

use super::get_block_volume;
use crate::{
    SCAN_PAGE, WRITE_WAIT,
    block::format::{SCOPE_BYTES, SECTOR_KEY_BYTES, Scope, Status, load},
    branch::{BranchOverlayView, BranchStore},
};
use branch::keys;
use contracts::{
    block::{BlockVolumeRestoreResp, BlockVolumeStatus, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, BranchStatus},
    routing::ShardId,
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc};
use volume::Store;

fn collect_restore_sector_keys(
    snap: &volume::Snapshot,
    scope: &Scope,
    sector_limit: u64,
    overlay: &BranchOverlayView,
) -> Result<BTreeSet<Vec<u8>>> {
    let mut keys_set = BTreeSet::new();
    // 1. Collect sectors modified inside the snapshot/branch ancestor overlay chain.
    for ancestor in overlay.parent_chain() {
        let mut pfx = keys::branch_overlay_prefix(ancestor);
        pfx.extend_from_slice(scope.key());
        if !snap.may_contain_prefix(&pfx) {
            continue;
        }
        let ov_base = keys::branch_overlay_prefix(ancestor);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(&pfx, cursor.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                break;
            }
            for (k, _) in &page.entries {
                if let Some(uk) = k.strip_prefix(ov_base.as_slice())
                    && uk.len() == SECTOR_KEY_BYTES
                    && uk.starts_with(scope.key())
                    && model::binary::read_u64_be(&uk[SCOPE_BYTES..])? < sector_limit
                {
                    keys_set.insert(uk.to_vec());
                }
            }
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
    }
    // 2. Collect sectors written on `main` after the snapshot's base generation.
    let mut hist_pfx = Vec::with_capacity(keys::HIST.len() + SCOPE_BYTES);
    hist_pfx.extend_from_slice(keys::HIST);
    hist_pfx.extend_from_slice(scope.key());
    if snap.may_contain_prefix(&hist_pfx) {
        let as_of_gen = overlay.as_of_generation();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(&hist_pfx, cursor.as_deref(), SCAN_PAGE)?;
            if page.entries.is_empty() {
                break;
            }
            for (k, _) in &page.entries {
                let (uk, write_gen) = keys::decode_branch_hist_key(k)?;
                if write_gen > as_of_gen
                    && uk.len() == SECTOR_KEY_BYTES
                    && uk.starts_with(scope.key())
                    && model::binary::read_u64_be(&uk[SCOPE_BYTES..])? < sector_limit
                {
                    keys_set.insert(uk.to_vec());
                }
            }
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
    }
    Ok(keys_set)
}

/// Restore a detached block volume's `main` sectors to the exact COW snapshot state of `branch_id`.
///
/// Fails closed with `Error::Conflict` if the volume is currently attached, retired, or relocating.
pub fn restore_volume_cow_branch(
    store: Arc<Store>,
    shard: Option<ShardId>,
    volume: VolumeId,
    branch_id: &BranchId,
) -> Result<BlockVolumeRestoreResp> {
    if branch_id.is_main() {
        return Err(Error::InvalidArgument(
            "cannot restore block volume from main".into(),
        ));
    }
    let volume_locks = crate::block::volume_locks_for_store(store.id());
    let _volume_guard = volume_locks.write(volume);
    let info = get_block_volume(&store, shard, volume)?.ok_or(Error::NotFound)?;
    if info.status != BlockVolumeStatus::Detached {
        return Err(Error::Conflict(
            "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
        ));
    }
    let branch_store = BranchStore::new(Arc::clone(&store));
    let branch_ref = branch_store.get_branch(branch_id)?;
    if branch_ref.status == BranchStatus::Deleted {
        return Err(Error::NotFound);
    }
    let expected_scope = BranchScope::Volume(volume.to_hex());
    if branch_ref.scope != expected_scope {
        return Err(Error::InvalidArgument(
            "snapshot branch does not belong to target block volume".into(),
        ));
    }

    let scope = Scope::new(info.shard, volume)?;
    let sector_limit = info.capacity_bytes / SECTOR_BYTES as u64;
    let overlay = BranchOverlayView::open(Arc::clone(&store), branch_id, None)?;
    let snap = store.snapshot()?;
    let affected = collect_restore_sector_keys(&snap, &scope, sector_limit, &overlay)?;

    let mut plan: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::with_capacity(affected.len());
    for sector_key in affected {
        let desired = overlay.get(&sector_key)?;
        let current = snap.get(&sector_key)?.map(|v| v.as_slice().to_vec());
        if desired != current {
            plan.push((sector_key, desired));
        }
    }
    let snap_gen = snap.generation();
    drop(snap);

    let now_ms = model::time::now_ms();
    if plan.is_empty() {
        // Re-verify detached state before returning success on a no-op restore.
        let latest = load(store.get(scope.key())?)?;
        if latest.status != Status::Detached {
            return Err(Error::Conflict(
                "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
            ));
        }
        return Ok(BlockVolumeRestoreResp {
            volume_id: info.volume_id,
            branch_id: branch_id.as_str().to_owned(),
            shard: info.shard,
            restored_sectors: 0,
            deleted_sectors: 0,
            committed_generation: snap_gen,
            restored_at_ms: now_ms,
        });
    }

    let limits = store.limits();
    let max_by_ops = limits.max_write_operations.saturating_sub(6) / 2;
    let max_by_bytes = limits.max_write_bytes / (SECTOR_KEY_BYTES * 2 + SECTOR_BYTES * 2 + 64);
    let batch_size = max_by_ops.min(max_by_bytes).clamp(1, 32);

    let mut restored_sectors = 0u64;
    let mut deleted_sectors = 0u64;
    let mut committed_generation = snap_gen;
    for chunk in plan.chunks(batch_size) {
        let (chunk_restored, chunk_deleted, write_gen) =
            store.transaction_wait(WRITE_WAIT, |tx| {
                let state = load(tx.get(scope.key())?)?;
                if state.status != Status::Detached {
                    return Err(Error::Conflict(
                        "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
                    ));
                }
                let pinned = branch_store.pin_cache().has_any_pins_tx(tx)?;
                let write_gen = tx.generation().saturating_add(1);
                let mut r = 0u64;
                let mut d = 0u64;
                for (sector_key, desired) in chunk {
                    if pinned {
                        crate::branch::record_main_preimage(tx, sector_key, write_gen)?;
                    }
                    match desired {
                        Some(bytes) => {
                            tx.put(sector_key, bytes)?;
                            r = r.saturating_add(1);
                        }
                        None => {
                            tx.delete(sector_key)?;
                            d = d.saturating_add(1);
                        }
                    }
                }
                tx.put(keys::MAIN_LAST_GEN, &write_gen.to_be_bytes())?;
                tx.put(
                    &keys::branch_ts_key(now_ms, write_gen),
                    &write_gen.to_be_bytes(),
                )?;
                Ok((r, d, write_gen))
            })?;
        restored_sectors = restored_sectors.saturating_add(chunk_restored);
        deleted_sectors = deleted_sectors.saturating_add(chunk_deleted);
        committed_generation = write_gen;
    }

    Ok(BlockVolumeRestoreResp {
        volume_id: info.volume_id,
        branch_id: branch_id.as_str().to_owned(),
        shard: info.shard,
        restored_sectors,
        deleted_sectors,
        committed_generation,
        restored_at_ms: now_ms,
    })
}
