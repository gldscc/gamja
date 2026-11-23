//! Orders in-flight Store approvals by their complete logical footprints.
mod executor;
mod replay;
pub use executor::{BarrierGuard, Executor, Publication, Work};
pub use replay::{ApprovalJournal, Checkpoint, Decision, LaneCheckpoint, Payload, PendingStatus};

use crate::{Error, Result};
use std::cmp::Ordering;

pub struct Access<R> {
    pub resource: R,
    pub start: u64,
    pub end: u64,
    pub write: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    schedule: u64,
    slot: u8,
    sequence: u64,
}

impl Receipt {
    pub fn sequence(self) -> u64 {
        self.sequence
    }
}

enum Phase<D> {
    Preparing,
    Prepared(D),
    BarrierWaiting,
    Running,
}

struct Entry<F, D> {
    receipt: Receipt,
    footprint: F,
    before: u64,
    after: u64,
    phase: Phase<D>,
}

/// A Store executor registers each whole request before its body is prepared.
/// The caller supplies footprint storage charged to the existing request budget.
struct Schedule<F, D, const SLOTS: usize> {
    identity: u64,
    entries: [Option<Entry<F, D>>; SLOTS],
    active: u64,
    closed: bool,
    ready: u64,
    barriers: u64,
    sequence: u64,
    next_ready: u32,
}

impl<F, D, const SLOTS: usize> Schedule<F, D, SLOTS> {
    fn new(last_sequence: u64) -> Result<Self> {
        if !(1..=64).contains(&SLOTS) {
            return Err(Error::InvalidArgument("approval slots must be in 1..=64"));
        }
        Ok(Self {
            identity: super::next_owner()?,
            entries: std::array::from_fn(|_| None),
            active: 0,
            closed: false,
            ready: 0,
            barriers: 0,
            sequence: last_sequence,
            next_ready: 0,
        })
    }

    #[cfg(test)]
    fn register<R: Ord>(&mut self, footprint: F) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        self.register_canonical(footprint)
    }

    fn register_canonical<R: Ord>(&mut self, footprint: F) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        let accesses = footprint.as_ref();
        let slot = self.active.trailing_ones() as usize;
        if slot >= SLOTS {
            return Err(Error::ResourceExhausted(
                "approval request slots are occupied".into(),
            ));
        }
        let sequence = self.sequence.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("approval receipt sequence exhausted".into())
        })?;
        let receipt = Receipt {
            schedule: self.identity,
            slot: slot as u8,
            sequence,
        };
        let bit = 1 << slot;
        let mut before = 0;
        visit_bits(self.active, |index, predecessor| {
            let entry = self.entries[index].as_mut().expect("live approval slot");
            if conflicts(accesses, entry.footprint.as_ref()) {
                before |= predecessor;
                entry.after |= bit;
            }
        });
        self.entries[slot] = Some(Entry {
            receipt,
            footprint,
            before,
            after: 0,
            phase: Phase::Preparing,
        });
        self.active |= bit;
        self.sequence = sequence;
        Ok(receipt)
    }

    fn register_barrier_waiting<R: Ord>(&mut self, footprint: F) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        let receipt = self.register_canonical(footprint)?;
        let entry = self.entry(receipt).expect("just registered approval slot");
        entry.phase = Phase::BarrierWaiting;
        Ok(receipt)
    }

    fn try_activate_barrier(&mut self, receipt: Receipt) -> Result<bool> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::BarrierWaiting) {
            return Err(Error::Conflict(
                "approval receipt is not a waiting barrier".into(),
            ));
        }
        if entry.before != 0 {
            return Ok(false);
        }
        entry.phase = Phase::Running;
        Ok(true)
    }

    /// The body is ready. Conflicting predecessors still have to settle.
    #[cfg(test)]
    fn prepared(&mut self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, false)
    }

    fn prepare(&mut self, receipt: Receipt, decision: D, barrier: bool) -> Result<()> {
        let entry = self.entry(receipt)?;
        if !matches!(entry.phase, Phase::Preparing) {
            return Err(Error::Conflict("approval was already prepared".into()));
        }
        entry.phase = Phase::Prepared(decision);
        let ready = entry.before == 0;
        let bit = 1 << receipt.slot;
        if barrier {
            self.barriers |= bit;
        }
        if ready {
            self.ready |= bit;
        }
        Ok(())
    }

    #[cfg(test)]
    fn take_ready(&mut self) -> Option<(Receipt, D)> {
        self.take_dispatchable(true)
            .map(|(receipt, decision, _)| (receipt, decision))
    }

    fn take_dispatchable(&mut self, has_lane: bool) -> Option<(Receipt, D, bool)> {
        let ready = if has_lane {
            self.ready
        } else {
            self.ready & self.barriers
        };
        if ready == 0 {
            return None;
        }
        // Rotate the starting bit so recycled low slots cannot starve high slots.
        let slot = (ready.rotate_right(self.next_ready).trailing_zeros() + self.next_ready) % 64;
        let entry = self.entries[slot as usize]
            .as_mut()
            .expect("ready approval slot");
        let Phase::Prepared(decision) = std::mem::replace(&mut entry.phase, Phase::Running) else {
            unreachable!("ready approval has a prepared decision");
        };
        self.ready &= !(1 << slot);
        self.next_ready = (slot + 1) % 64;
        Some((entry.receipt, decision, self.barriers & (1 << slot) != 0))
    }

    /// The executor releases the footprint after settling the outcome and read view.
    fn finish(&mut self, receipt: Receipt) -> Result<F> {
        if !matches!(self.entry(receipt)?.phase, Phase::Running) {
            return Err(Error::Conflict("approval has not been dispatched".into()));
        }
        Ok(self.release(receipt).footprint)
    }

    /// Only work that has never reached a publisher can be abandoned.
    fn cancel(&mut self, receipt: Receipt) -> Result<(F, Option<D>)> {
        if matches!(self.entry(receipt)?.phase, Phase::Running) {
            return Err(Error::Conflict(
                "approval outcome must be settled by its executor".into(),
            ));
        }
        let entry = self.release(receipt);
        let decision = match entry.phase {
            Phase::Prepared(decision) => Some(decision),
            _ => None,
        };
        Ok((entry.footprint, decision))
    }

    fn entry(&mut self, receipt: Receipt) -> Result<&mut Entry<F, D>> {
        self.entries
            .get_mut(receipt.slot as usize)
            .and_then(Option::as_mut)
            .filter(|entry| entry.receipt == receipt)
            .ok_or_else(|| Error::Conflict("approval receipt is no longer active".into()))
    }

    fn release(&mut self, receipt: Receipt) -> Entry<F, D> {
        let bit = 1 << receipt.slot;
        let entry = self.entries[receipt.slot as usize]
            .take()
            .expect("released approval slot");
        self.active &= !bit;
        self.ready &= !bit;
        self.barriers &= !bit;
        visit_bits(entry.before, |index, _| {
            self.entries[index]
                .as_mut()
                .expect("predecessor approval slot")
                .after &= !bit;
        });
        visit_bits(entry.after, |index, successor| {
            let entry = self.entries[index]
                .as_mut()
                .expect("successor approval slot");
            entry.before &= !bit;
            if entry.before == 0 && matches!(entry.phase, Phase::Prepared(_)) {
                self.ready |= successor;
            }
        });
        entry
    }
}

fn visit_bits(mut bits: u64, mut visit: impl FnMut(usize, u64)) {
    while bits != 0 {
        let slot = bits.trailing_zeros();
        bits &= bits - 1;
        visit(slot as usize, 1 << slot);
    }
}

fn check_footprint<R: Ord>(accesses: &[Access<R>]) -> Result<()> {
    let canonical = !accesses.is_empty()
        && accesses.iter().all(|access| access.start < access.end)
        && accesses
            .windows(2)
            .all(|pair| match pair[0].resource.cmp(&pair[1].resource) {
                Ordering::Less => true,
                Ordering::Equal => pair[0].end <= pair[1].start,
                Ordering::Greater => false,
            });
    if !canonical {
        return Err(Error::InvalidArgument(
            "approval footprint is not canonical",
        ));
    }
    Ok(())
}

fn conflicts<R: Ord>(mut left: &[Access<R>], mut right: &[Access<R>]) -> bool {
    while let ([a, left_tail @ ..], [b, right_tail @ ..]) = (left, right) {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => left = left_tail,
            Ordering::Greater => right = right_tail,
            Ordering::Equal => {
                if (a.write || b.write) && a.start < b.end && b.start < a.end {
                    return true;
                }
                if a.end <= b.end {
                    left = left_tail;
                } else {
                    right = right_tail;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;
