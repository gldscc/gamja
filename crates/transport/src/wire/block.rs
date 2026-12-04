use super::{Decoder, Encoder, MAX_MESSAGE};
use contracts::{
    block::{
        Access, Attachment, MAX_BLOCK_IO_BYTES, RelocationAction, RelocationImport,
        RelocationState, SECTOR_BYTES, VolumeId,
    },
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
pub(crate) const BEGIN_IMPORT: u8 = 41;
pub(crate) const IMPORT_ROWS: u8 = 42;
pub(crate) const IMPORT_BATCH: u8 = 43;
pub(crate) const CHECK_IMPORT: u8 = 44;
pub(crate) const PUBLISH_IMPORT: u8 = 45;
pub(crate) const RELOCATE: u8 = 46;
pub(crate) const ACTIVATE_RELOCATION: u8 = 47;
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
        volume: VolumeId(model::binary::read_bytes(d.take(16)?)?),
        shard: ShardId(d.u32()?),
        owner_epoch: OwnerEpoch(d.u64()?),
        attachment: Attachment {
            generation: d.u64()?,
            writer: model::binary::read_bytes(d.take(16)?)?,
        },
    };
    access.volume.validate()?;
    access.attachment.validate()?;
    if access.owner_epoch.0 == 0 {
        return Err(Error::InvalidArgument("invalid block owner epoch".into()));
    }
    Ok(access)
}

pub(crate) fn encode_import(e: &mut Encoder, import: RelocationImport) {
    e.fixed(&import.source_pool);
    e.u64(import.bytes);
    e.u64(import.attachment.generation);
    e.fixed(&import.attachment.writer);
}

pub(crate) fn decode_import(
    d: &mut Decoder<'_>,
    volume: VolumeId,
    epoch: OwnerEpoch,
) -> Result<RelocationImport> {
    Ok(RelocationImport {
        volume,
        epoch,
        source_pool: model::binary::read_bytes(d.take(16)?)?,
        bytes: d.u64()?,
        attachment: Attachment {
            generation: d.u64()?,
            writer: model::binary::read_bytes(d.take(16)?)?,
        },
    })
}

pub(crate) fn flag(d: &mut Decoder<'_>) -> Result<bool> {
    match d.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidArgument("invalid Block import flag".into())),
    }
}

pub(crate) fn encode_action(e: &mut Encoder, action: RelocationAction) {
    e.u8(match action {
        RelocationAction::Prepare => 1,
        RelocationAction::CatchUp => 2,
        RelocationAction::Finish => 3,
        RelocationAction::Status => 4,
        RelocationAction::Abort => 5,
    });
}

pub(crate) fn decode_action(d: &mut Decoder<'_>) -> Result<RelocationAction> {
    match d.u8()? {
        1 => Ok(RelocationAction::Prepare),
        2 => Ok(RelocationAction::CatchUp),
        3 => Ok(RelocationAction::Finish),
        4 => Ok(RelocationAction::Status),
        5 => Ok(RelocationAction::Abort),
        _ => Err(Error::InvalidArgument(
            "unknown Block relocation action".into(),
        )),
    }
}

pub(crate) fn encode_state(e: &mut Encoder, state: RelocationState) {
    match state {
        RelocationState::Idle => e.u8(0),
        RelocationState::Prepared => e.u8(1),
        RelocationState::Published(epoch) => {
            e.u8(2);
            e.u64(epoch.0);
        }
    }
}

pub(crate) fn decode_state(d: &mut Decoder<'_>) -> Result<RelocationState> {
    match d.u8()? {
        0 => Ok(RelocationState::Idle),
        1 => Ok(RelocationState::Prepared),
        2 => Ok(RelocationState::Published(OwnerEpoch(d.u64()?))),
        _ => Err(Error::Corruption("invalid Block relocation status".into())),
    }
}

pub(crate) fn bounds(offset: u64, length: usize, limit: usize) -> Result<()> {
    if length > limit {
        return Err(Error::InvalidArgument(
            "block RPC exceeds owner transfer limit".into(),
        ));
    }
    contracts::block::checked_end(u64::MAX, offset, length)?;
    Ok(())
}
