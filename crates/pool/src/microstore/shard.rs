#![forbid(unsafe_code)]
//! Owner-scoped storage, telemetry, lifecycle, and replicated block-snapshot methods
//! on [`MicroStoreShard`] (sealing raw `volume::Store` field access).

use super::MicroStoreShard;
use contracts::{
    block::{BlockVolumeInfo, BlockVolumeRestoreResp, VolumeId},
    branch::{AsOfPoint, BranchId},
    routing::ShardId,
    slab::SlabPort,
    storage::KvDurabilityPort,
};
use model::Result;
use std::{path::Path, sync::Arc, time::Duration};
use volume::{
    Limits, MemoryTelemetry, Snapshot, Store, block_container::BlockContainer, device::Stats,
    telemetry::Counters, transaction::Activity,
};

impl MicroStoreShard {
    /// Return the underlying [`Store`] identity (`pool_id`).
    pub fn store_id(&self) -> [u8; 16] {
        self.store.id()
    }

    /// Return the backing [`Store`] limits.
    pub fn store_limits(&self) -> &Limits {
        self.store.limits()
    }

    /// Return `true` if this shard's backing store is currently draining.
    pub fn is_draining(&self) -> bool {
        self.store.is_draining()
    }

    /// Drain in-flight store operations up to `timeout`, returning the settled generation.
    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        self.store.drain(timeout)
    }

    /// Return read-only store snapshot for consistent local inspection.
    pub fn snapshot(&self) -> Result<Snapshot> {
        self.store.snapshot()
    }

    /// Borrow the shard's embedded [`BlockContainer`].
    pub fn block_container(&self) -> &Arc<BlockContainer> {
        self.store.block_container()
    }

    /// Return blocking storage device statistics.
    pub fn stats(&self) -> Result<Stats> {
        self.store.stats()
    }

    /// Return storage device statistics probed via health probe path.
    pub fn probe_stats(&self) -> Result<Stats> {
        self.store.probe_stats()
    }

    /// Return non-blocking cached storage device statistics.
    pub fn nonblocking_probe_stats(&self) -> Result<Stats> {
        self.store.nonblocking_probe_stats()
    }

    /// Return store memory telemetry.
    pub fn memory_telemetry(&self) -> MemoryTelemetry {
        self.store.memory_telemetry()
    }

    /// Return store activity counters.
    pub fn activity(&self) -> Activity {
        self.store.activity()
    }

    /// Return store I/O telemetry counters.
    pub fn telemetry(&self) -> Counters {
        self.store.telemetry()
    }

    /// Return reusable free segment count.
    pub fn reusable_free_segments(&self) -> u64 {
        self.store.reusable_free_segments()
    }

    /// Online grow of an image-backed member device.
    pub fn grow_online_image(&self, device: u32, capacity: u64) -> Result<u64> {
        self.store.grow_online_image(device, capacity)
    }

    /// Online grow of a raw block member device.
    pub fn grow_online_device(&self, device: u32) -> Result<u64> {
        self.store.grow_online_device(device)
    }

    /// Online join of a new image-backed member device.
    pub fn join_online_image(&self, path: &Path, capacity: u64) -> Result<u32> {
        self.store.join_online_image(path, capacity)
    }

    /// Online join of a blank raw block member device.
    pub fn join_online_blank_device(&self, path: &Path) -> Result<u32> {
        self.store.join_online_blank_device(path)
    }

    /// Enumerate active block shard IDs persisted on this shard.
    pub fn active_block_shards(&self) -> Result<Vec<ShardId>> {
        crate::block::active_block_shards(&self.store)
    }

    /// Enumerate real block volumes persisted on this shard.
    pub fn list_block_volumes(
        &self,
        shard: Option<ShardId>,
        limit: usize,
    ) -> Result<Vec<BlockVolumeInfo>> {
        crate::block::list_block_volumes(&self.store, shard, limit)
    }

    /// Look up a single real block volume on this shard.
    pub fn get_block_volume(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
    ) -> Result<Option<BlockVolumeInfo>> {
        crate::block::get_block_volume(&self.store, shard, volume)
    }

    /// Create an O(1) zero-copy COW block branch clone routed through this shard's
    /// Raft-replicated [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn clone_volume_cow_branch(
        &self,
        shard: ShardId,
        source_volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn SlabPort>,
    ) -> Result<crate::block::BlockBranchVolume> {
        crate::block::clone_volume_cow_branch(
            self.branch_store(),
            shard,
            source_volume,
            branch_id,
            as_of,
            slab,
        )
    }

    /// Open an existing COW block branch routed through this shard's Raft-replicated
    /// [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn open_volume_cow_branch(
        &self,
        shard: ShardId,
        volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn SlabPort>,
    ) -> Result<crate::block::BlockBranchVolume> {
        crate::block::open_volume_cow_branch(
            self.branch_store(),
            shard,
            volume,
            branch_id,
            as_of,
            slab,
        )
    }

    /// Restore a detached block volume from a COW snapshot branch through this shard's
    /// Raft-replicated [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn restore_volume_cow_branch(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
        branch_id: &BranchId,
    ) -> Result<BlockVolumeRestoreResp> {
        crate::block::restore_volume_cow_branch(&self.branch_store(), shard, volume, branch_id)
    }

    /// Return this shard's backing [`Store`] paired with its canonical [`KvDurabilityPort`]
    /// for L6 engine composition (`TableEngine`, `RdbEngine`, `SqsEngine`, replication catchup,
    /// and background read/maintenance workers).
    pub fn replicated_store(&self) -> (Arc<Store>, Arc<dyn KvDurabilityPort>) {
        (Arc::clone(&self.store), self.kv_durability())
    }

    /// Extract the underlying [`Store`] in tests or with `test-raw-store`.
    #[cfg(any(test, feature = "test-raw-store"))]
    pub fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }
}
