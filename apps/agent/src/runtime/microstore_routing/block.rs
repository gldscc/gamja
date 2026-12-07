//! Multi-disk [`BlockOwner`] + [`BlockAdmin`] + [`BlockImport`] router sharded by [`VolumeId`].
#![forbid(unsafe_code)]

use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, BlockVolumeInfo,
        MAX_BLOCK_IO_BYTES, Relocation, RelocationAction, RelocationChange, RelocationImport,
        RelocationRequest, RelocationRow, RelocationState, RelocationTicket, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::Result;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard, block::NativeBlockShard};
use std::{collections::HashMap, sync::Arc};

/// Static node-wide settings applied uniformly to every [`MicroStoreShard`] block owner.
#[derive(Clone)]
pub struct MicroStoreBlockRouterConfig {
    pub shard_id: ShardId,
    pub pool_id: [u8; 16],
    pub cold: Option<pool::block::ColdConfig>,
    pub standalone_attachment_recovery: bool,
}

/// Shared-approval [`BlockOwner`] + [`BlockAdmin`] handles bound to a shard's `BlockHandle`.
#[derive(Clone)]
pub struct ApprovalBlockBinding {
    pub store_id: [u8; 16],
    pub owner: Arc<dyn BlockOwner>,
    pub admin: Arc<dyn BlockAdmin>,
}

/// Routes `:7000` [`BlockOwner`], [`BlockAdmin`], and [`BlockImport`] calls deterministically
/// across healthy [`MicroStoreShard`]s by [`VolumeId`] with zero fallback.
pub struct MicroStoreBlockRouter {
    router: Arc<MicroStoreRouter>,
    config: MicroStoreBlockRouterConfig,
    approval_block: Option<ApprovalBlockBinding>,
    owners: Mutex<HashMap<(u32, ShardId), Arc<NativeBlockShard>>>,
}

impl MicroStoreBlockRouter {
    pub fn new(router: Arc<MicroStoreRouter>, config: MicroStoreBlockRouterConfig) -> Self {
        Self {
            router,
            config,
            approval_block: None,
            owners: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_approval_binding(mut self, binding: ApprovalBlockBinding) -> Self {
        self.approval_block = Some(binding);
        self
    }

    fn approval_for(
        &self,
        shard: &MicroStoreShard,
        block_shard: ShardId,
    ) -> Option<&ApprovalBlockBinding> {
        let binding = self.approval_block.as_ref()?;
        (shard.store.id() == binding.store_id && block_shard == self.config.shard_id)
            .then_some(binding)
    }

    fn shard_owner(
        &self,
        shard: &MicroStoreShard,
        block_shard: ShardId,
    ) -> Result<Arc<NativeBlockShard>> {
        let mut guard = self.owners.lock();
        if let Some(existing) = guard.get(&(shard.shard_id, block_shard)) {
            return Ok(Arc::clone(existing));
        }
        let mut owner = shard.pool.block_owner(block_shard);
        if let Some(cold) = self.config.cold {
            owner = owner.with_cold_storage(cold)?;
        }
        if self.config.standalone_attachment_recovery {
            owner = owner.with_standalone_attachment_recovery();
        }
        let owner = Arc::new(owner);
        guard.insert((shard.shard_id, block_shard), Arc::clone(&owner));
        Ok(owner)
    }

    fn owner_for_volume(
        &self,
        volume: VolumeId,
        block_shard: ShardId,
    ) -> Result<Arc<NativeBlockShard>> {
        let shard = self.router.shard_for_key_healthy(&volume.0)?;
        self.shard_owner(&shard, block_shard)
    }

    fn resolved_block_owner(
        &self,
        volume: VolumeId,
        block_shard: ShardId,
    ) -> Result<Arc<dyn BlockOwner>> {
        let shard = self.router.shard_for_key_healthy(&volume.0)?;
        if let Some(binding) = self.approval_for(&shard, block_shard) {
            return Ok(Arc::clone(&binding.owner));
        }
        Ok(self.shard_owner(&shard, block_shard)?)
    }

    fn resolved_block_admin(
        &self,
        volume: VolumeId,
        block_shard: ShardId,
    ) -> Result<Arc<dyn BlockAdmin>> {
        let shard = self.router.shard_for_key_healthy(&volume.0)?;
        if let Some(binding) = self.approval_for(&shard, block_shard) {
            return Ok(Arc::clone(&binding.admin));
        }
        Ok(self.shard_owner(&shard, block_shard)?)
    }

    /// Resolve the backing [`volume::Store`] for `volume` via deterministic `VolumeId` routing.
    pub fn store_for_volume(&self, volume: VolumeId) -> Result<Arc<volume::Store>> {
        let shard = self.router.shard_for_key_healthy(&volume.0)?;
        Ok(Arc::clone(&shard.store))
    }

    /// Resolve the backing [`MicroStoreShard`] for `volume`.
    pub fn shard_for_volume(&self, volume: VolumeId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(&volume.0)
    }

    /// Fan out block volume enumeration across all healthy [`MicroStoreShard`]s.
    pub fn list_volumes(
        &self,
        shard: Option<ShardId>,
        limit: usize,
    ) -> Result<Vec<BlockVolumeInfo>> {
        let cap = limit.clamp(1, pool::block::branch::MAX_LIST_BLOCK_VOLUMES);
        let mut out = Vec::new();
        for ms in self.router.healthy_shards() {
            out.extend(pool::block::list_block_volumes(&ms.store, shard, cap)?);
        }
        out.sort_unstable_by(|a, b| {
            a.volume_id
                .cmp(&b.volume_id)
                .then_with(|| a.shard.0.cmp(&b.shard.0))
        });
        out.truncate(cap);
        Ok(out)
    }

    /// Look up a single block volume directly on its owning [`MicroStoreShard`].
    pub fn get_volume(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
    ) -> Result<Option<BlockVolumeInfo>> {
        volume.validate()?;
        let ms = self.router.shard_for_key_healthy(&volume.0)?;
        pool::block::get_block_volume(&ms.store, shard, volume)
    }
}

impl BlockOwner for MicroStoreBlockRouter {
    fn max_io_bytes(&self) -> usize {
        if let Some(binding) = &self.approval_block {
            return binding.owner.max_io_bytes();
        }
        self.router
            .healthy_shards()
            .first()
            .and_then(|ms| self.shard_owner(ms, self.config.shard_id).ok())
            .map_or(MAX_BLOCK_IO_BYTES, |o| o.max_io_bytes())
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.resolved_block_owner(access.volume, access.shard)?
            .read(access, offset, output)
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.resolved_block_owner(access.volume, access.shard)?
            .write(access, offset, input)
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.resolved_block_owner(access.volume, access.shard)?
            .write_and_flush(access, offset, input)
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        self.resolved_block_owner(access.volume, access.shard)?
            .discard(access, offset, bytes)
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.resolved_block_owner(access.volume, access.shard)?
            .flush(access)
    }
}

impl BlockAdmin for MicroStoreBlockRouter {
    fn shard(&self) -> ShardId {
        self.config.shard_id
    }

    fn pool_id(&self) -> [u8; 16] {
        self.config.pool_id
    }

    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .create(volume, epoch, bytes)
    }

    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .grant(volume, epoch, attachment)
    }

    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .revoke(volume, epoch, attachment)
    }

    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.config.standalone_attachment_recovery
    }

    fn recover_attachment_capacity(&self) -> Result<()> {
        for ms in self.router.healthy_shards() {
            if let Some(binding) = self.approval_for(&ms, self.config.shard_id) {
                binding.admin.recover_attachment_capacity()?;
            } else {
                self.shard_owner(&ms, self.config.shard_id)?
                    .recover_attachment_capacity()?;
            }
        }
        Ok(())
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .delete(volume, epoch)
    }

    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }

    fn relocate(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        self.resolved_block_admin(request.source.volume, request.source.shard)?
            .relocate(request, action)
    }

    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .verify_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.resolved_block_admin(volume, self.config.shard_id)?
            .activate_relocation(volume, epoch, proof, attachment)
    }
}

impl BlockImport for MicroStoreBlockRouter {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .begin_import(import, resume)
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .import_rows(import, revision, after)
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .import_batch(import, revision, sequence, changes)
    }

    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .import_reserved_batch(import, revision, sequence, changes)
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .check_import(import, revision, sequence)
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.owner_for_volume(import.volume, self.config.shard_id)?
            .publish_import(import, revision, sequence)
    }
}
