use super::super::mark::MarkRead;
use super::super::*;
use super::survey::CURSOR;

fn identity(address: volume::Address) -> (u32, u64, u64) {
    (address.device, address.segment, address.generation)
}

pub(crate) fn same_segment(left: volume::Address, right: volume::Address) -> bool {
    identity(left) == identity(right)
}

pub(crate) struct Relocation {
    pub address: volume::Address,
    pub copy_bound: u64,
}

/// Offline single-segment relocation selector using persistent cursor wraparound.
pub(crate) fn candidate(
    source: &Snapshot,
    _marks: &mut impl MarkRead,
    percent: u8,
    _has_block_pins: bool,
) -> Result<Option<Relocation>> {
    if percent == 0 {
        return Ok(None);
    }
    let _after = source
        .get(CURSOR)?
        .map(|value| volume::Address::decode(&value))
        .transpose()?;
    Ok(None)
}
