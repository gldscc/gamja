#![forbid(unsafe_code)]
//! Zero-copy COW block branch clone, open, overlay read/write/discard, diff, merge, and delete.

use crate::{
    block::{
        NativeBlockShard,
        format::{Scope, Status, load},
        tier,
    },
    branch::{BranchOverlayView, BranchStore},
};
use contracts::{
    block::{SECTOR_BYTES, VolumeId, checked_end},
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, MergeBranchReq, MergeReport, MergeStrategy,
    },
    routing::ShardId,
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

/// Isolated zero-copy COW branch view over a block [`VolumeId`] on a [`NativeBlockShard`].
#[derive(Clone)]
pub struct BlockBranchVolume {
    store: Arc<Store>,
    slab: Arc<dyn contracts::slab::SlabPort>,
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
    let volume_locks = crate::block::volume_locks_for_store(store.id());
    let _volume_guard = volume_locks.write(source_volume);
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
    let slab = tier::default_slab_port(&store);
    Ok(BlockBranchVolume {
        store,
        slab,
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
    let slab = tier::default_slab_port(&store);
    Ok(BlockBranchVolume {
        store,
        slab,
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
        .map(|v| v.with_slab_port(Arc::clone(&self.slab)))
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
        .map(|v| v.with_slab_port(Arc::clone(&self.slab)))
    }
}

impl BlockBranchVolume {
    pub fn with_slab_port(mut self, slab: Arc<dyn contracts::slab::SlabPort>) -> Self {
        self.slab = slab;
        self
    }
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
        let mut cold = tier::ReadFrames::default();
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
                Some(data) => cold.sector_with(
                    &view,
                    tier::SectorRead {
                        slab: self.slab.as_ref(),
                        scope: &scope,
                        index: sector_idx,
                        limit,
                    },
                    &data,
                    sector,
                    |frame_key| self.overlay.get(frame_key),
                )?,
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
