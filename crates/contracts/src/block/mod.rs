//! Logical block geometry and direct, bounded owner operations.

mod layout;
mod relocation;

pub use layout::{BlockSpan, Segments, VolumeLayout, stripe_lane_bytes};
pub use relocation::{
    BlockImport, BlockRouteOwner, MAX_RELOCATION_SECTORS, Relocation, RelocationAction,
    RelocationChange, RelocationImport, RelocationRequest, RelocationRow, RelocationState,
    RelocationTicket,
};

use crate::routing::{OwnerEpoch, ShardId};
use model::{Error, Result};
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

pub struct BufferedSectorWrite {
    pub access: Access,
    pub offset: u64,
    pub body: bytes::Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadySectorPairing {
    Disabled,
    AtWriter,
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

    fn ready_sector_pairing(&self) -> ReadySectorPairing {
        ReadySectorPairing::Disabled
    }

    /// An AtWriter owner takes the peer once when its writer acquisition
    /// completes, including on acquisition failure. Each result is the final
    /// outcome for that sector. A successful write is durable and visible.
    fn write_and_claim_ready_peer(
        &self,
        first: BufferedSectorWrite,
        take: &mut dyn FnMut() -> Option<BufferedSectorWrite>,
    ) -> (Result<()>, Option<Result<()>>) {
        let peer = take();
        let first = self.write_and_flush(first.access, first.offset, &first.body);
        let peer = peer.map(|write| self.write_and_flush(write.access, write.offset, &write.body));
        (first, peer)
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

/// Provisioning and fencing authority. A data-plane writer grant carries none of these rights.
pub trait BlockAdmin: Send + Sync {
    fn shard(&self) -> ShardId;
    fn pool_id(&self) -> [u8; 16];
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()>;
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()>;
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()>;
    fn supports_attachment_capacity_recovery(&self) -> bool {
        false
    }
    /// Low-priority owner-local work after an authenticated grant hit the segment reserve.
    fn recover_attachment_capacity(&self) -> Result<()> {
        Ok(())
    }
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
        Error::InvalidInput(message) => Error::InvalidInput(message.clone()),
        Error::ResourceExhausted(message) => Error::ResourceExhausted(message.clone()),
        _ => Error::OutcomeUnknown(error.to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockBranchCloneReq {
    pub source_volume: VolumeId,
    pub shard: ShardId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlockBranchCloneResp {
    pub branch_id: String,
    pub base_generation: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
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
