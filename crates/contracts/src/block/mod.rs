//! Logical block geometry and direct, bounded owner operations.

mod layout;

pub use layout::{BlockSpan, Segments, VolumeLayout, stripe_lane_bytes};

use crate::routing::{OwnerEpoch, ShardId};
use model::{Error, Result, io::PairApproval};
use serde::{Deserialize, Serialize};

pub const SECTOR_BYTES: usize = 4096;
pub const MAX_BLOCK_IO_BYTES: usize = 1024 * 1024;
pub const MAX_STRIPE_LANES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VolumeId(pub [u8; 16]);

impl VolumeId {
    pub fn validate(self) -> Result<()> {
        if self.0 == [0; 16] {
            return Err(Error::InvalidArgument("missing block volume identity"));
        }
        Ok(())
    }
}

/// The frontend identity and strictly increasing writer generation for a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub generation: u64,
    pub writer: [u8; 16],
}

impl Attachment {
    pub fn validate(self) -> Result<()> {
        if self.generation == 0 || self.writer == [0; 16] {
            return Err(Error::InvalidArgument("invalid block attachment identity"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub volume: VolumeId,
    pub shard: ShardId,
    pub owner_epoch: OwnerEpoch,
    /// Remote callers must bind this writer identity to their authenticated peer.
    pub attachment: Attachment,
}

#[derive(Clone, Copy)]
pub struct ReadySectorWrite<'a> {
    pub access: Access,
    pub offset: u64,
    pub bytes: &'a [u8],
}

/// A shard's offsets are in its compact logical space.
/// WRITE and DISCARD complete only after the data and its references are durable.
/// The caller must finish all preceding shard requests before issuing FLUSH.
/// A returned uncertain write outcome cannot be retried as a fresh mutation.
pub trait BlockOwner: Send + Sync {
    fn max_io_bytes(&self) -> usize {
        MAX_BLOCK_IO_BYTES
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()>;
    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()>;

    /// Finish earlier writes before submitting this write and owner barrier.
    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.write(access, offset, input)?;
        self.flush(access).map_err(flush_after_write_error)
    }

    fn coalesces_sector_writes(&self) -> bool {
        false
    }

    fn accepts_ready_sector_pairs(&self) -> bool {
        false
    }

    fn accepts_cross_volume_ready_pairs(&self) -> bool {
        false
    }

    /// Approve two already-ready sectors. Invoke first_done once after the first
    /// record is durable and visible. An outer error reports no confirmed ACK.
    fn try_write_ready_pair(
        &self,
        _: [ReadySectorWrite<'_>; 2],
        _: &mut dyn FnMut(),
    ) -> Result<PairApproval> {
        Ok(PairApproval::Declined)
    }

    fn has_background_checkpoint(&self) -> bool {
        false
    }

    fn background_checkpoint_interval(&self) -> Option<std::time::Duration> {
        None
    }

    fn background_checkpoint_due(&self) -> bool {
        false
    }

    fn checkpoint_background(&self) -> Result<()> {
        Ok(())
    }

    /// Ownership lets a ready RPC join another write without copying its payload.
    fn write_buffered(&self, access: Access, offset: u64, input: bytes::Bytes) -> Result<()> {
        self.write(access, offset, &input)
    }

    /// The owned-buffer form of WRITE+FLUSH, with the same prior-write ordering.
    fn write_buffered_and_flush(
        &self,
        access: Access,
        offset: u64,
        input: bytes::Bytes,
    ) -> Result<()> {
        self.write_buffered(access, offset, input)?;
        self.flush(access).map_err(flush_after_write_error)
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()>;
    fn flush(&self, access: Access) -> Result<()>;
}

/// Exact durable destination witness required for replacing a published stripe route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    pub source_pool: [u8; 16],
    pub bytes: u64,
    pub writer_generation: u64,
}

pub const MAX_RELOCATION_SECTORS: usize = 32;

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
    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()>;
    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()>;
}

/// Provisioning and fencing authority. A data-plane writer grant carries none of these rights.
pub trait BlockAdmin: Send + Sync {
    fn shard(&self) -> ShardId;
    fn pool_id(&self) -> [u8; 16];
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()>;
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()>;
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()>;
    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()>;
    fn import(&self) -> Option<&dyn BlockImport> {
        None
    }
    fn relocate(&self, _: RelocationRequest, _: RelocationAction) -> Result<RelocationState> {
        Err(Error::InvalidArgument(
            "owner does not support outbound Block relocation",
        ))
    }
    fn verify_relocation(&self, _: VolumeId, _: OwnerEpoch, _: Relocation) -> Result<()> {
        Err(Error::InvalidArgument(
            "owner does not expose durable relocation proof",
        ))
    }
    /// Carry the exact live writer to the new owner epoch once after durable relocation.
    fn activate_relocation(
        &self,
        _: VolumeId,
        _: OwnerEpoch,
        _: Relocation,
        _: Attachment,
    ) -> Result<()> {
        Err(Error::InvalidArgument(
            "owner does not support live Block activation",
        ))
    }
}

pub fn flush_after_write_error(error: Error) -> Error {
    Error::OutcomeUnknown(format!(
        "block write committed before its flush failed: {error}"
    ))
}

pub fn shared_approval_error(error: &Error) -> Error {
    match error {
        Error::Unauthorized => Error::Unauthorized,
        Error::NotFound => Error::NotFound,
        Error::InvalidArgument(message) => Error::InvalidArgument(message),
        Error::ResourceExhausted(message) => Error::ResourceExhausted(message.clone()),
        _ => Error::OutcomeUnknown(error.to_string()),
    }
}

/// Validates alignment and bounds before allocating buffers or touching an owner.
pub fn checked_end(capacity: u64, offset: u64, bytes: usize) -> Result<u64> {
    if bytes == 0
        || !bytes.is_multiple_of(SECTOR_BYTES)
        || !offset.is_multiple_of(SECTOR_BYTES as u64)
    {
        return Err(Error::InvalidArgument("unaligned or empty block access"));
    }
    offset
        .checked_add(bytes as u64)
        .filter(|end| *end <= capacity)
        .ok_or(Error::InvalidArgument("block access exceeds capacity"))
}
