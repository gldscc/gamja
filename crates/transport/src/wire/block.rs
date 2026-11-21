use super::{Decoder, Encoder, MAX_MESSAGE};
use contracts::{
    block::{Access, Attachment, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};

pub(crate) const READ: u8 = 30;
pub(crate) const WRITE: u8 = 31;
pub(crate) const DISCARD: u8 = 32;
pub(crate) const FLUSH: u8 = 33;
pub(crate) const LIMIT: u8 = 34;
pub(crate) const WRITE_AND_FLUSH: u8 = 35;
pub(crate) const CREATE: u8 = 36;
pub(crate) const GRANT: u8 = 37;
pub(crate) const REVOKE: u8 = 38;
pub(crate) const DELETE: u8 = 39;
pub(crate) const VERIFY_RELOCATION: u8 = 40;
// Request envelope, volume, shard, owner epoch, generation, writer, offset and length.
const WRITE_HEADER: usize = 11 + 16 + 4 + 8 + 8 + 16 + 8 + 4;
pub(crate) const WIRE_LIMIT: usize = {
    let message = (MAX_MESSAGE - WRITE_HEADER) / SECTOR_BYTES * SECTOR_BYTES;
    if message < MAX_BLOCK_IO_BYTES {
        message
    } else {
        MAX_BLOCK_IO_BYTES
    }
};

pub(crate) fn encode(e: &mut Encoder, access: Access) {
    e.fixed(&access.volume.0);
    e.u32(access.shard.0);
    e.u64(access.owner_epoch.0);
    e.u64(access.attachment.generation);
    e.fixed(&access.attachment.writer);
}

pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Access> {
    let access = Access {
        volume: VolumeId(d.take(16)?.try_into().unwrap()),
        shard: ShardId(d.u32()?),
        owner_epoch: OwnerEpoch(d.u64()?),
        attachment: Attachment {
            generation: d.u64()?,
            writer: d.take(16)?.try_into().unwrap(),
        },
    };
    access.volume.validate()?;
    access.attachment.validate()?;
    if access.owner_epoch.0 == 0 {
        return Err(Error::InvalidArgument("invalid block owner epoch"));
    }
    Ok(access)
}

pub(crate) fn bounds(offset: u64, length: usize, limit: usize) -> Result<()> {
    if length > limit {
        return Err(Error::InvalidArgument(
            "block RPC exceeds owner transfer limit",
        ));
    }
    contracts::block::checked_end(u64::MAX, offset, length)?;
    Ok(())
}
