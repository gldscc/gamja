//! Shared-approval Block owner, admin, and import implementations bound to `Runtime`.

use super::{
    Action, Control, Runtime,
    handles::{Completion, Pending},
};
use crate::block;
use bytes::Bytes;
use contracts::{
    admission::Credit,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, Relocation, RelocationChange,
        RelocationImport, RelocationRow, RelocationTicket, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};

/// The Block RPC worker retains its request credit over this synchronous call.
pub struct Block {
    runtime: Arc<Runtime>,
    pub(super) owner: Arc<block::NativeBlockShard>,
}

pub struct BlockWrite<'a> {
    block: &'a Block,
    pending: Pending<'a>,
    request: block::approval::Request,
}

impl BlockWrite<'_> {
    pub fn submit(self, body: Bytes) -> Result<Completion> {
        self.block.submit(self.pending, self.request, Some(body))
    }
}

impl Block {
    pub(super) fn new(runtime: Arc<Runtime>, owner: Arc<block::NativeBlockShard>) -> Self {
        Self { runtime, owner }
    }

    pub fn with_cold_storage(self, config: block::ColdConfig) -> Result<Self> {
        let owner = Arc::try_unwrap(self.owner)
            .map_err(|_| Error::Conflict("Block owner is already shared".into()))?;
        Ok(Self {
            runtime: self.runtime,
            owner: Arc::new(owner.with_cold_storage(config)?),
        })
    }

    pub fn cold_stats(&self) -> Option<block::ColdStats> {
        self.owner.cold_stats()
    }

    pub fn slab_port(&self) -> &Arc<dyn contracts::slab::SlabPort> {
        self.owner.slab_port()
    }

    pub fn with_standalone_attachment_recovery(self) -> Self {
        self.owner.enable_standalone_attachment_recovery();
        self
    }

    pub(crate) fn native(&self) -> &Arc<block::NativeBlockShard> {
        &self.owner
    }

    pub(crate) fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn prepare_owned_cow_relocation(
        self: &Arc<Self>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<block::CowRelocation<'static>> {
        block::CowRelocation::prepare_shared(
            self.owner.clone(),
            self.runtime.clone(),
            target,
            access,
        )
    }

    pub fn admit_write(
        &self,
        access: Access,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<BlockWrite<'_>> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), Some(credit), 0)?;
        Ok(BlockWrite {
            block: self,
            pending,
            request,
        })
    }

    pub(super) fn submit(
        &self,
        pending: Pending<'_>,
        request: block::approval::Request,
        body: Option<Bytes>,
    ) -> Result<Completion> {
        let mutation = request.prepare(&self.owner, body)?;
        pending.submit(Action::Block(self.owner.clone(), mutation), 0)
    }

    fn control(&self, volume: VolumeId, epoch: OwnerEpoch, control: Control) -> Result<()> {
        self.runtime
            .admit(
                block::approval::volume_barrier(self.owner.shard(), volume),
                None,
                0,
            )?
            .submit(
                Action::Control(self.owner.clone(), volume, epoch, control),
                0,
            )?
            .blocking_wait()
    }
}

impl BlockOwner for Block {
    fn max_io_bytes(&self) -> usize {
        self.owner.max_io_bytes()
    }

    fn has_background_checkpoint(&self) -> bool {
        self.owner.has_background_checkpoint()
    }

    fn background_checkpoint_interval(&self) -> Option<Duration> {
        self.owner.background_checkpoint_interval()
    }

    fn checkpoint_background(&self) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.checkpoint_background()
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.runtime.bound.shared.executor.require_healthy()?;
        self.runtime
            .bound
            .shared
            .block
            .read(&self.owner, access, offset, output)
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, input.len())?;
        self.submit(pending, request, Some(Bytes::copy_from_slice(input)))?
            .blocking_wait()
    }

    fn write_buffered(&self, access: Access, offset: u64, input: Bytes) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, Some(input))?.blocking_wait()
    }

    /// Single durable round-trip using a volume-wide footprint so any earlier
    /// in-flight writes on other ranges of this volume settle before this write
    /// is published and acknowledged.
    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self
            .runtime
            .admit(block::approval::barrier(access), None, input.len())?;
        self.submit(pending, request, Some(Bytes::copy_from_slice(input)))?
            .blocking_wait()
    }

    fn write_buffered_and_flush(&self, access: Access, offset: u64, input: Bytes) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self
            .runtime
            .admit(block::approval::barrier(access), None, 0)?;
        self.submit(pending, request, Some(input))?.blocking_wait()
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, None)?.blocking_wait()
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.runtime
            .admit(block::approval::barrier(access), None, 0)?
            .submit(Action::Flush(self.owner.clone(), access), 0)?
            .blocking_wait()
    }
}

impl BlockAdmin for Block {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }

    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }

    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }

    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.owner.supports_attachment_capacity_recovery()
    }

    fn recover_attachment_capacity(&self) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.recover_attachment_capacity()
    }

    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.control(volume, epoch, Control::Create(bytes))
    }

    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Grant(attachment))
    }

    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Revoke(attachment))
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.control(volume, epoch, Control::Delete)
    }

    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.verify_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(self.owner.shard(), volume))?;
        self.owner
            .activate_relocation(volume, epoch, proof, attachment)
    }
}

impl BlockImport for Block {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        self.runtime.require_healthy()?;
        let shard = self.owner.shard();
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(shard, import.volume))?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .block
                .has_pending_volume(shard, import.volume)
        })?;
        self.owner.begin_import(import, resume)
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        self.runtime.require_healthy()?;
        self.owner.import_rows(import, revision, after)
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.import_batch(import, revision, sequence, changes)
    }

    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner
            .import_reserved_batch(import, revision, sequence, changes)
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.check_import(import, revision, sequence)
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.runtime.require_healthy()?;
        let shard = self.owner.shard();
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(shard, import.volume))?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .block
                .has_pending_volume(shard, import.volume)
        })?;
        self.owner.publish_import(import, revision, sequence)
    }
}
