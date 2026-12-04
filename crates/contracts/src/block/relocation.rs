//! Block owner identity and the durable import/relocation contract.
use super::{Access, Attachment, BlockAdmin, SECTOR_BYTES, VolumeId};
use crate::routing::{OwnerEpoch, ShardId};
use model::{Error, Result};

/// The storage owner of one logical Block shard, independent of its transport address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRouteOwner {
    pub shard: ShardId,
    pub pool: [u8; 16],
    pub epoch: OwnerEpoch,
}

impl BlockRouteOwner {
    /// Compute the only valid successor identity for a move to another Pool.
    pub fn relocate_to(self, target_shard: ShardId, target_pool: [u8; 16]) -> Result<Self> {
        if self.shard != target_shard || self.pool == target_pool {
            return Err(Error::InvalidArgument(
                "block move requires distinct Pools with the same shard ID".into(),
            ));
        }
        if self.pool == [0; 16] || target_pool == [0; 16] || self.epoch.0 == 0 {
            return Err(Error::InvalidArgument(
                "invalid Block owner identity".into(),
            ));
        }
        let epoch = self.epoch.0.checked_add(1).ok_or(Error::InvalidArgument(
            "block owner epoch cannot advance".into(),
        ))?;
        Ok(Self {
            pool: target_pool,
            epoch: OwnerEpoch(epoch),
            ..self
        })
    }
}

/// Exact durable destination witness required for replacing a published stripe route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    pub source_pool: [u8; 16],
    pub bytes: u64,
    pub writer_generation: u64,
}

/// Maximum sectors per import publication. Each owner can negotiate
/// a smaller batch from its configured transfer and transaction limits.
pub const MAX_RELOCATION_SECTORS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct RelocationImport {
    pub volume: VolumeId,
    pub epoch: OwnerEpoch,
    pub source_pool: [u8; 16],
    pub bytes: u64,
    pub attachment: Attachment,
}

pub struct RelocationTicket {
    pub revision: u64,
    pub batch_sectors: usize,
    pub empty: bool,
}

pub struct RelocationRow {
    pub index: u64,
    pub digest: [u8; 32],
}

pub struct RelocationChange<'a> {
    pub index: u64,
    pub data: Option<&'a [u8; SECTOR_BYTES]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocationRequest {
    pub id: [u8; 16],
    pub source: Access,
    pub target_pool: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationAction {
    Prepare,
    CatchUp,
    Finish,
    Status,
    Abort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationState {
    Idle,
    Prepared,
    Published(OwnerEpoch),
}

/// Inbound copy authority for an authenticated owner performing a move.
/// Publication is called by the trusted source after it has retired durably.
pub trait BlockImport: BlockAdmin {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket>;
    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>>;
    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()>;
    /// The receiving transport holds an input reservation for this owner's Store.
    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.import_batch(import, revision, sequence, changes)
    }
    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()>;
    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()>;
}
