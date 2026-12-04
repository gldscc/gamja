//! Unified 4 KiB dual-copy proof ring with contiguous batch publication and one durable barrier.
use super::{
    Identity, IoFile, JournalPhase, PAGE_BYTES, Page, Record, RecordData, Result, SLOTS, frames,
    offsets, proof_slot,
};
use crate::Error;
use crate::device::{AlignedBuf, AlignedPair, DirectOp, IoOp, direct_io};
use std::io;

static ZERO_SLOT: AlignedPair = AlignedPair::zeroed();

/// Encode 1..=SLOTS records into contiguous 8 KiB dual-copy slots inside `out`.
pub(super) fn encode_batch_into(records: &[RecordData<'_>], out: &mut [u8]) -> Result<()> {
    debug_assert_eq!(out.len(), records.len() * 2 * PAGE_BYTES);
    for (idx, record) in records.iter().enumerate() {
        let encoded = record.encode()?;
        let base = idx * 2 * PAGE_BYTES;
        out[base..base + PAGE_BYTES].copy_from_slice(&encoded);
        out[base + PAGE_BYTES..base + 2 * PAGE_BYTES].copy_from_slice(&encoded);
    }
    Ok(())
}

/// Persist 1..=SLOTS contiguous proof records (two 4 KiB copies each) with exactly one
/// durability barrier for the entire batch, handling ring wrap cleanly via `direct_io::submit_batch`.
pub(super) fn publish_batch(file: &IoFile, records: &[RecordData<'_>]) -> io::Result<()> {
    debug_assert!(!records.is_empty() && records.len() <= SLOTS as usize);
    let total_bytes = records.len() * 2 * PAGE_BYTES;
    let mut buf =
        AlignedBuf::new_zeroed(total_bytes, None).map_err(|e| io::Error::other(e.to_string()))?;
    encode_batch_into(records, buf.as_mut_slice())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let start_slot = proof_slot(records[0].sequence()) as usize;
    let first_run = records.len().min(SLOTS as usize - start_slot);
    let second_run = records.len() - first_run;
    let first_bytes = first_run * 2 * PAGE_BYTES;
    let second_bytes = second_run * 2 * PAGE_BYTES;
    let at0 = offsets(records[0].sequence())[0];

    if total_bytes <= file.max_transfer() {
        return file
            .observe_journal_phase(JournalPhase::Proof, || {
                file.queued(IoOp::DurableWrite, total_bytes, || {
                    if second_run == 0 {
                        let mut ops = [
                            DirectOp::Write {
                                file,
                                offset: at0,
                                buf: buf.as_slice(),
                                link: true,
                            },
                            DirectOp::Fsync {
                                file,
                                datasync: true,
                                link: false,
                            },
                        ];
                        let res = direct_io::submit_batch(&mut ops)?;
                        res.check_exact(0, total_bytes)?;
                        res.result(1)?;
                    } else {
                        let at1 = offsets(records[first_run].sequence())[0];
                        let mut ops = [
                            DirectOp::Write {
                                file,
                                offset: at0,
                                buf: &buf.as_slice()[..first_bytes],
                                link: true,
                            },
                            DirectOp::Write {
                                file,
                                offset: at1,
                                buf: &buf.as_slice()[first_bytes..],
                                link: true,
                            },
                            DirectOp::Fsync {
                                file,
                                datasync: true,
                                link: false,
                            },
                        ];
                        let res = direct_io::submit_batch(&mut ops)?;
                        res.check_exact(0, first_bytes)?;
                        res.check_exact(1, second_bytes)?;
                        res.result(2)?;
                    }
                    Ok(total_bytes)
                })
            })
            .map(|_| ());
    }

    frames::write(file, at0, std::iter::once(&buf.as_slice()[..first_bytes]))?;
    if second_run != 0 {
        let at1 = offsets(records[first_run].sequence())[0];
        frames::write(file, at1, std::iter::once(&buf.as_slice()[first_bytes..]))?;
    }
    file.observe_journal_phase(JournalPhase::Proof, || file.sync_data())
}

pub(super) fn read(
    file: &IoFile,
    at: u64,
    identity: Identity,
    minimum: u64,
) -> Result<Option<Record>> {
    let mut copies = AlignedPair::zeroed();
    file.read_exact_at(copies.as_mut_slice(), at)?;
    let (a, b) = copies.split_pages();
    decode(a, b, identity, minimum)
}

pub(super) fn clear_slot(file: &IoFile, at: u64) -> io::Result<()> {
    frames::write(file, at, std::iter::once(ZERO_SLOT.as_slice()))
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
        return Err(Error::corruption(
            "both journal approval copies are invalid",
        ));
    }
    let first = first.filter(|record| record.sequence() > minimum);
    let second = second.filter(|record| record.sequence() > minimum);
    if first
        .as_ref()
        .zip(second.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        return Err(Error::corruption("conflicting journal approval copies"));
    }
    Ok(first.or(second))
}
