//! Unified 4 KiB dual-copy proof ring with contiguous batch publication and one durable barrier.
use super::{
    Identity, IoFile, JournalPhase, PAGE_BYTES, Page, Record, Result, SLOTS, corrupt, frames,
    offsets, proof_slot,
};
use std::io;

static ZERO_SLOT: [[u8; PAGE_BYTES]; 2] = [[0; PAGE_BYTES]; 2];

/// Persist 1..=SLOTS contiguous proof records (two 4 KiB copies each) with exactly one
/// durability barrier for the entire batch, handling ring wrap cleanly.
pub(super) fn publish_batch(file: &IoFile, records: &[Record]) -> io::Result<()> {
    debug_assert!(!records.is_empty() && records.len() <= SLOTS as usize);
    let mut pages = Vec::with_capacity(records.len());
    for record in records {
        pages.push(record.encode());
    }
    let start_slot = proof_slot(records[0].sequence()) as usize;
    let first_run = records.len().min(SLOTS as usize - start_slot);
    let second_run = records.len() - first_run;
    let total_bytes = records.len() * 2 * PAGE_BYTES;

    let slices = |range: std::ops::Range<usize>| {
        pages[range]
            .iter()
            .flat_map(|page| [page.as_slice(), page.as_slice()])
    };

    if second_run == 0 && total_bytes <= file.max_transfer() {
        let at = offsets(records[0].sequence())[0];
        return file.observe_journal_phase(JournalPhase::Proof, || {
            frames::write_durable(file, at, slices(0..first_run))
        });
    }

    frames::write(
        file,
        offsets(records[0].sequence())[0],
        slices(0..first_run),
    )?;
    if second_run != 0 {
        frames::write(
            file,
            offsets(records[first_run].sequence())[0],
            slices(first_run..records.len()),
        )?;
    }
    file.observe_journal_phase(JournalPhase::Proof, || file.sync_data())
}

pub(super) fn read(
    file: &IoFile,
    at: u64,
    identity: Identity,
    minimum: u64,
) -> Result<Option<Record>> {
    let mut copies = [[0; PAGE_BYTES]; 2];
    file.read_exact_at(copies.as_flattened_mut(), at)?;
    decode(&copies[0], &copies[1], identity, minimum)
}

pub(super) fn clear_slot(file: &IoFile, at: u64) -> io::Result<()> {
    frames::write(file, at, std::iter::once(ZERO_SLOT.as_flattened()))
}

fn decode(a: &Page, b: &Page, identity: Identity, minimum: u64) -> Result<Option<Record>> {
    let first = Record::decode(a, identity)?;
    let second = if first.is_some() && a == b {
        None
    } else {
        Record::decode(b, identity)?
    };
    if first.is_none()
        && second.is_none()
        && a.iter().any(|&byte| byte != 0)
        && b.iter().any(|&byte| byte != 0)
    {
        return Err(corrupt("both journal approval copies are invalid"));
    }
    let first = first.filter(|record| record.sequence() > minimum);
    let second = second.filter(|record| record.sequence() > minimum);
    if first
        .as_ref()
        .zip(second.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        return Err(corrupt("conflicting journal approval copies"));
    }
    Ok(first.or(second))
}
