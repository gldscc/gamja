use super::super::mark::{self as gc_mark, MarkRead};
use super::super::*;
use super::survey::{CURSOR, max_pinned_generation};

/// Evaluate shared segment relocation eligibility against pin rules and `threshold_pct`.
/// Returns `Some((live_bytes, total_bytes))` if the segment qualifies for relocation.
pub(crate) fn segment_relocation_stats(
    marks: &mut impl MarkRead,
    address: volume::Address,
    threshold_pct: u8,
    max_pin: Option<u64>,
    has_block_pins: bool,
    require_live_mark: bool,
) -> Result<Option<(u64, u64)>> {
    if max_pin.is_some_and(|pin| address.generation <= pin) {
        return Ok(None);
    }
    if has_block_pins
        && volume::journal::is_segment_address(address)
        && marks
            .get_mark(&gc_mark::pinned_block_segment(address))?
            .is_some()
    {
        // The Blob relocator cannot change Block tree references.
        return Ok(None);
    }
    let live = match marks.get_mark(&gc_mark::segment(address))? {
        Some(live) => live,
        None if !require_live_mark => 0,
        None => return Err(Error::corruption("marked chunk has no live segment count")),
    };
    let total = match marks.get_mark(&gc_mark::segment_total(address))? {
        Some(total) if total > 0 => total,
        Some(_) => return Ok(None),
        None if !require_live_mark => return Ok(None),
        None => return Err(Error::corruption("segment has no total payload count")),
    };
    if live >= total || live * 100 >= total * u64::from(threshold_pct) {
        return Ok(None);
    }
    Ok(Some((live, total)))
}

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

fn consider(best: &mut Option<Relocation>, address: volume::Address, bytes: u64) -> Result<()> {
    let best = best.get_or_insert(Relocation {
        address,
        copy_bound: 0,
    });
    match identity(address).cmp(&identity(best.address)) {
        std::cmp::Ordering::Greater => return Ok(()),
        std::cmp::Ordering::Equal => {}
        std::cmp::Ordering::Less => {
            // Segment eligibility is fixed for this walk. A new minimum has
            // not appeared before, so no earlier live locator was missed.
            best.address = address;
            best.copy_bound = 0;
        }
    }
    add(&mut best.copy_bound, bytes)
}

/// Offline single-segment relocation selector using persistent cursor wraparound.
pub(crate) fn candidate(
    source: &Snapshot,
    marks: &mut impl MarkRead,
    percent: u8,
    has_block_pins: bool,
) -> Result<Option<Relocation>> {
    if percent == 0 {
        return Ok(None);
    }
    let after = source
        .get(CURSOR)?
        .map(|value| volume::Address::decode(&value))
        .transpose()?;
    let max_branch_pin = max_pinned_generation(source)?;
    let mut wrapped = None;
    let mut following = None;
    for_each_native_locator(source, 0, &|| Ok(()), |dataset, handle, mut location| {
        if marks.get_mark(&gc_mark::chunk(dataset, handle))?.is_none() {
            return Ok(());
        }
        if segment_relocation_stats(
            marks,
            location.address,
            percent,
            max_branch_pin,
            has_block_pins,
            true,
        )?
        .is_none()
        {
            return Ok(());
        }
        location.address.offset = PAGE_BYTES as u32;
        let address = location.address;
        let bytes = u64::from(location.stored_bytes) + PAGE_BYTES as u64;
        if after.is_none_or(|value| identity(address) > identity(value)) {
            consider(&mut following, address, bytes)?;
        } else {
            consider(&mut wrapped, address, bytes)?;
        }
        Ok(())
    })?;
    Ok(following.or(wrapped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_segment_keeps_each_interleaved_copy_charge() -> Result<()> {
        let address = |device, segment, generation| volume::Address {
            device,
            segment,
            generation,
            offset: PAGE_BYTES as u32,
        };
        let chosen = address(0, 7, 3);
        let visits = [
            (address(1, 0, 1), 1),
            (address(0, 8, 1), 2),
            (chosen, 3),
            (address(0, 7, 4), 4),
            (chosen, 5),
            (address(2, 0, 1), 6),
            (chosen, 7),
        ];
        for rotating_start in 0..visits.len() {
            let mut best = None;
            for &(address, bytes) in visits
                .iter()
                .cycle()
                .skip(rotating_start)
                .take(visits.len())
            {
                consider(&mut best, address, bytes)?;
            }
            let best = best.unwrap();
            assert_eq!(best.address, chosen);
            assert_eq!(best.copy_bound, 15);
        }
        Ok(())
    }
}
