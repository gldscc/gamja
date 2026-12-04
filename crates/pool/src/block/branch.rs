#![forbid(unsafe_code)]
//! O(1) COW block volume cloning, overlay I/O, diff, and restore via `BranchStore` + `BranchOverlayView`.

use super::{
    NativeBlockShard, cold,
    format::{
        PREFIX, SCOPE_BYTES, SECTOR_KEY_BYTES, SHARD_PREFIX_BYTES, Scope, State, Status, load,
    },
};
use crate::{
    SCAN_PAGE, WRITE_WAIT,
    branch::{BranchOverlayView, BranchStore},
};
use branch::keys;
use contracts::{
    block::{
        BlockVolumeInfo, BlockVolumeRestoreResp, BlockVolumeStatus, SECTOR_BYTES, VolumeId,
        checked_end,
    },
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport, MergeStrategy,
    },
    routing::ShardId,
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc};
use volume::Store;

/// Maximum number of block volumes returned by a single [`list_block_volumes`] call.
pub const MAX_LIST_BLOCK_VOLUMES: usize = 1024;

fn volume_info_from_state(shard: ShardId, volume: VolumeId, state: State) -> BlockVolumeInfo {
    BlockVolumeInfo {
        volume_id: volume.to_hex(),
        shard,
        owner_epoch: state.owner_epoch,
        capacity_bytes: state.bytes,
        status: state.status.to_contract(),
        attachment_generation: state.attachment.generation,
    }
}

fn scope_skip_cursor(scope_prefix: &[u8]) -> [u8; SECTOR_KEY_BYTES] {
    let mut cursor = [0xFFu8; SECTOR_KEY_BYTES];
    let n = scope_prefix.len().min(SCOPE_BYTES);
    cursor[..n].copy_from_slice(&scope_prefix[..n]);
    cursor
}

/// Enumerate real block volumes persisted in `store` in `O(#volumes)` seeks (never scans sectors).
pub fn list_block_volumes(
    store: &Store,
    shard: Option<ShardId>,
    limit: usize,
) -> Result<Vec<BlockVolumeInfo>> {
    let cap = limit.clamp(1, MAX_LIST_BLOCK_VOLUMES);
    let snap = store.snapshot()?;
    let prefix: Vec<u8> = match shard {
        Some(s) => Scope::shard_prefix(s).to_vec(),
        None => PREFIX.to_vec(),
    };
    if !snap.may_contain_prefix(&prefix) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    while out.len() < cap {
        let page = snap.scan_prefix(&prefix, cursor.as_deref(), 1)?;
        let Some((key, val)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(&prefix) {
            break;
        }
        if key.len() == SCOPE_BYTES {
            let shard_id = ShardId(model::binary::read_u32_be(
                &key[PREFIX.len()..SHARD_PREFIX_BYTES],
            )?);
            let vol_id = VolumeId(model::binary::read_bytes::<16>(
                &key[SHARD_PREFIX_BYTES..SCOPE_BYTES],
            )?);
            let state = State::decode(val)?;
            if state.status != Status::Retired {
                out.push(volume_info_from_state(shard_id, vol_id, state));
            }
            cursor = Some(scope_skip_cursor(key).to_vec());
        } else if key.len() > SCOPE_BYTES {
            cursor = Some(scope_skip_cursor(&key[..SCOPE_BYTES]).to_vec());
        } else {
            cursor = Some(key.clone());
        }
    }
    Ok(out)
}

/// Look up a single real block volume by `volume` ID (optionally constrained to `shard`).
pub fn get_block_volume(
    store: &Store,
    shard: Option<ShardId>,
    volume: VolumeId,
) -> Result<Option<BlockVolumeInfo>> {
    volume.validate()?;
    if let Some(s) = shard {
        let scope = Scope::new(s, volume)?;
        let snap = store.snapshot()?;
        let Some(raw) = snap.get(scope.key())? else {
            return Ok(None);
        };
        let state = State::decode(&raw)?;
        return Ok(Some(volume_info_from_state(s, volume, state)));
    }
    let snap = store.snapshot()?;
    if !snap.may_contain_prefix(PREFIX) {
        return Ok(None);
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(PREFIX, cursor.as_deref(), 1)?;
        let Some((key, val)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(PREFIX) {
            break;
        }
        if key.len() == SCOPE_BYTES {
            let shard_id = ShardId(model::binary::read_u32_be(
                &key[PREFIX.len()..SHARD_PREFIX_BYTES],
            )?);
            let vol_id = VolumeId(model::binary::read_bytes::<16>(
                &key[SHARD_PREFIX_BYTES..SCOPE_BYTES],
            )?);
            if vol_id == volume {
                let state = State::decode(val)?;
                return Ok(Some(volume_info_from_state(shard_id, vol_id, state)));
            }
            cursor = Some(scope_skip_cursor(key).to_vec());
        } else if key.len() > SCOPE_BYTES {
            cursor = Some(scope_skip_cursor(&key[..SCOPE_BYTES]).to_vec());
        } else {
            cursor = Some(key.clone());
        }
    }
    Ok(None)
}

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
                let pinned = crate::branch::has_any_branch_pins_tx(tx)?;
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

/// Isolated zero-copy COW branch view over a block [`VolumeId`] on a [`NativeBlockShard`].
#[derive(Clone)]
pub struct BlockBranchVolume {
    store: Arc<Store>,
    shard: ShardId,
    volume: VolumeId,
    branch_id: BranchId,
    bytes: u64,
    base_generation: u64,
    overlay: BranchOverlayView,
}

/// Create an O(1) zero-copy COW branch clone of `source_volume` without copying sectors.
pub fn clone_volume_cow_branch(
    store: Arc<Store>,
    shard: ShardId,
    source_volume: VolumeId,
    branch_id: BranchId,
    as_of: Option<AsOfPoint>,
) -> Result<BlockBranchVolume> {
    let scope = Scope::new(shard, source_volume)?;
    let snap = store.snapshot()?;
    let state = load(snap.get(scope.key())?)?;
    if matches!(state.status, Status::Retired | Status::MovingOut) {
        return Err(Error::Conflict(
            "cannot clone retired or relocating block volume".into(),
        ));
    }
    drop(snap);

    let branch_store = BranchStore::new(Arc::clone(&store));
    let branch_ref = branch_store.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Volume(model::hex::encode(&source_volume.0)),
        as_of,
    })?;
    let overlay = BranchOverlayView::open(Arc::clone(&store), &branch_id, as_of)?;
    Ok(BlockBranchVolume {
        store,
        shard,
        volume: source_volume,
        branch_id,
        bytes: state.bytes,
        base_generation: branch_ref.base_generation,
        overlay,
    })
}

/// Open an existing COW block branch volume after creation or reopen.
pub fn open_volume_cow_branch(
    store: Arc<Store>,
    shard: ShardId,
    volume: VolumeId,
    branch_id: BranchId,
    as_of: Option<AsOfPoint>,
) -> Result<BlockBranchVolume> {
    let scope = Scope::new(shard, volume)?;
    let snap = store.snapshot()?;
    let state = load(snap.get(scope.key())?)?;
    drop(snap);
    let branch_store = BranchStore::new(Arc::clone(&store));
    let branch_ref = branch_store.get_branch(&branch_id)?;
    let overlay = BranchOverlayView::open(Arc::clone(&store), &branch_id, as_of)?;
    Ok(BlockBranchVolume {
        store,
        shard,
        volume,
        branch_id,
        bytes: state.bytes,
        base_generation: branch_ref.base_generation,
        overlay,
    })
}

impl NativeBlockShard {
    /// Clone `source_volume` as an O(1) zero-copy COW branch on this shard.
    pub fn clone_volume_cow_branch(
        &self,
        source_volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BlockBranchVolume> {
        clone_volume_cow_branch(
            Arc::clone(&self.store),
            self.shard,
            source_volume,
            branch_id,
            as_of,
        )
    }

    /// Open an existing COW branch for `volume` on this shard.
    pub fn open_volume_cow_branch(
        &self,
        volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BlockBranchVolume> {
        open_volume_cow_branch(
            Arc::clone(&self.store),
            self.shard,
            volume,
            branch_id,
            as_of,
        )
    }
}

impl BlockBranchVolume {
    pub fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    pub const fn volume(&self) -> VolumeId {
        self.volume
    }

    pub const fn shard(&self) -> ShardId {
        self.shard
    }

    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    pub const fn base_generation(&self) -> u64 {
        self.base_generation
    }

    /// Read sectors from the branch overlay, falling back to the base block volume.
    pub fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        checked_end(self.bytes, offset, output.len())?;
        let scope = Scope::new(self.shard, self.volume)?;
        let view = self.store.snapshot()?;
        let mut cold = cold::ReadFrames::default();
        let first = offset / SECTOR_BYTES as u64;
        let limit = self.bytes / SECTOR_BYTES as u64;
        for (index, sector) in output
            .as_chunks_mut::<SECTOR_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            let sector_idx = first + index as u64;
            let key = scope.sector(sector_idx);
            match self.overlay.get(&key)? {
                Some(data) if data.len() == SECTOR_BYTES => sector.copy_from_slice(&data),
                Some(data) => cold.sector(&view, &scope, sector_idx, limit, &data, sector)?,
                None => sector.fill(0),
            }
        }
        Ok(())
    }

    /// Write sectors exclusively into this branch's COW overlay without modifying `main`.
    pub fn write(&self, offset: u64, input: &[u8]) -> Result<()> {
        checked_end(self.bytes, offset, input.len())?;
        let scope = Scope::new(self.shard, self.volume)?;
        let first = offset / SECTOR_BYTES as u64;
        let mut keys_buf = Vec::with_capacity(input.len() / SECTOR_BYTES);
        let mut ops_meta: Vec<(usize, Option<&[u8]>)> =
            Vec::with_capacity(input.len() / SECTOR_BYTES);
        for (index, sector) in input.as_chunks::<SECTOR_BYTES>().0.iter().enumerate() {
            let key = scope.sector(first + index as u64);
            let idx = keys_buf.len();
            keys_buf.push(key);
            let val = if sector.iter().all(|&b| b == 0) {
                None
            } else {
                Some(sector.as_slice())
            };
            ops_meta.push((idx, val));
        }
        let batch: Vec<(&[u8], Option<&[u8]>)> = ops_meta
            .iter()
            .map(|&(idx, val)| (keys_buf[idx].as_slice(), val))
            .collect();
        self.overlay.write_batch(&batch)
    }

    /// Discard (zero-tombstone) sectors inside this branch's COW overlay.
    pub fn discard(&self, offset: u64, bytes: usize) -> Result<()> {
        checked_end(self.bytes, offset, bytes)?;
        let scope = Scope::new(self.shard, self.volume)?;
        let first = offset / SECTOR_BYTES as u64;
        let count = bytes / SECTOR_BYTES;
        let keys_buf: Vec<_> = (0..count).map(|i| scope.sector(first + i as u64)).collect();
        let batch: Vec<(&[u8], Option<&[u8]>)> =
            keys_buf.iter().map(|k| (k.as_slice(), None)).collect();
        self.overlay.write_batch(&batch)
    }

    /// Compute `O(|modified_sectors|)` sector diff against `target_branch` (defaults to `main`).
    pub fn diff(&self, target_branch: Option<&BranchId>) -> Result<Vec<BranchDiffEntry>> {
        let scope = Scope::new(self.shard, self.volume)?;
        let branch_store = BranchStore::new(Arc::clone(&self.store));
        branch_store.diff_branches(&DiffBranchReq {
            source_branch: self.branch_id.clone(),
            target_branch: target_branch.cloned().unwrap_or_else(BranchId::main),
            prefix_hex: Some(model::hex::encode(scope.key())),
            limit: None,
        })
    }

    /// Atomically restore/merge this branch's modified sectors back into `main`.
    pub fn restore_to_main(&self, strategy: MergeStrategy) -> Result<MergeReport> {
        let branch_store = BranchStore::new(Arc::clone(&self.store));
        branch_store.merge_branch(&MergeBranchReq {
            source_branch: self.branch_id.clone(),
            target_branch: BranchId::main(),
            strategy,
        })
    }

    /// Delete this COW block branch and release its GC pins and modified sector overlays.
    pub fn delete(&self) -> Result<()> {
        let branch_store = BranchStore::new(Arc::clone(&self.store));
        branch_store.delete_branch(&DeleteBranchReq {
            branch_id: self.branch_id.clone(),
        })
    }
}
