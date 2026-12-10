//! Startup proof-ring verification, torn-tail cleanup, and payload digest recovery for journal shards.

use super::{Record, SLOTS, Shard, format::Cursor, offsets, proof};
use crate::{Error, PAGE_BYTES, Result};

enum BatchStep {
    Advance { tail: Cursor, consumed: usize },
    Stop(Cursor),
}

fn matches_batch(record: &Record, expected_seq: u64, batch_len: usize) -> bool {
    record.batch_start == expected_seq && usize::from(record.batch_len) == batch_len
}

/// Check the `batch.len()` effective members of a batch whose records declare `declared`.
fn inspect_batch_members(
    batch: &[Option<Record>],
    expected_seq: u64,
    declared: usize,
) -> Result<bool> {
    let mut complete = true;
    for slot in batch.iter().skip(1) {
        let Some(member) = slot.as_ref() else {
            complete = false;
            continue;
        };
        if !matches_batch(member, expected_seq, declared) {
            return Err(Error::corruption("conflicting shard publication batch"));
        }
    }
    Ok(complete)
}

fn is_valid_torn_tail(
    window: &[Option<Record>],
    expected_seq: u64,
    first_present: &Record,
    batch_len: usize,
) -> bool {
    if batch_len == 0 || first_present.batch_start != expected_seq || batch_len > window.len() {
        return false;
    }
    let batch_members_match = window[1..batch_len]
        .iter()
        .flatten()
        .all(|r| matches_batch(r, expected_seq, batch_len));
    let no_later_records = window[batch_len..].iter().all(Option::is_none);
    batch_members_match && no_later_records
}

impl Shard {
    pub(in crate::journal) fn record(
        &self,
        sequence: u64,
        checkpoint: u64,
    ) -> Result<Option<Record>> {
        self.read_approval(sequence, checkpoint)
    }

    fn read_approval(&self, sequence: u64, checkpoint: u64) -> Result<Option<Record>> {
        self.barriers
            .proof_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let minimum = checkpoint.max(sequence.saturating_sub(SLOTS));
        let result = proof::read(&self.io.log, offsets(sequence)[0], self.identity, minimum)?;
        if result
            .as_ref()
            .is_some_and(|record| record.sequence() != sequence)
        {
            return Err(Error::corruption(
                "publication sequence is outside its slot",
            ));
        }
        Ok(result)
    }

    fn load_slot_window(
        &self,
        checkpoint: u64,
        slots: &mut [Option<Record>; SLOTS as usize],
    ) -> Result<usize> {
        let mut valid_len = 0usize;
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpoint.checked_add(delta) else {
                break;
            };
            slots[(delta - 1) as usize] = self.read_approval(sequence, checkpoint)?;
            valid_len = delta as usize;
        }
        Ok(valid_len)
    }

    fn clear_torn_tail(&self, base_seq: u64, records: &[Option<Record>]) -> Result<()> {
        let mut cleared = false;
        for (idx, slot) in records.iter().enumerate() {
            if slot.is_none() {
                continue;
            }
            let seq = base_seq + idx as u64;
            proof::clear_slot(&self.io.log, offsets(seq)[0])?;
            cleared = true;
        }
        if cleared {
            self.io.log.sync_data()?;
        }
        Ok(())
    }

    pub(super) fn verify_settled(&self, checkpointed: Cursor) -> Result<()> {
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpointed.sequence.checked_add(delta) else {
                break;
            };
            if self
                .read_approval(sequence, checkpointed.sequence)?
                .is_some()
            {
                return Err(Error::Conflict(
                    "Pool has uncheckpointed shared approvals".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn recover(&self, checkpointed: Cursor) -> Result<Cursor> {
        self.settle_removal(checkpointed)?;
        self.retire_residual_heads(checkpointed.sequence)?;
        let mut slots: [Option<Record>; SLOTS as usize] = std::array::from_fn(|_| None);
        let valid_len = self.load_slot_window(checkpointed.sequence, &mut slots)?;

        let mut tail = checkpointed;
        let mut i = 0usize;
        while i < valid_len {
            let expected_seq = checkpointed.sequence + 1 + i as u64;
            if slots[i].is_none() {
                self.recover_missing_head(expected_seq, &slots[i..valid_len])?;
                break;
            }
            match self.recover_present_batch(expected_seq, tail, &mut slots[i..valid_len])? {
                BatchStep::Advance {
                    tail: next_tail,
                    consumed,
                } => {
                    tail = next_tail;
                    i += consumed;
                }
                BatchStep::Stop(final_tail) => {
                    tail = final_tail;
                    break;
                }
            }
        }
        self.io.segments.recover_tail(tail.tail)?;
        Ok(tail)
    }

    fn recover_present_batch(
        &self,
        expected_seq: u64,
        mut tail: Cursor,
        window: &mut [Option<Record>],
    ) -> Result<BatchStep> {
        let Some(first) = window[0].as_ref() else {
            return Err(Error::corruption("shard publication batch member missing"));
        };
        if first.batch_start != expected_seq {
            return Err(Error::corruption(
                "shard publication batch boundary mismatch",
            ));
        }
        let declared = usize::from(first.batch_len);
        let batch_len = self.effective_batch_len(expected_seq, declared)?;
        if batch_len > window.len() {
            return Err(Error::corruption(
                "shard publication batch exceeds slot window",
            ));
        }
        if !inspect_batch_members(&window[..batch_len], expected_seq, declared)? {
            // Incomplete batch: valid ONLY if no later batch exists beyond it.
            if window[batch_len..].iter().any(Option::is_some) {
                return Err(Error::corruption("shard publication has a gap"));
            }
            self.clear_torn_tail(expected_seq, &window[..batch_len])?;
            return Ok(BatchStep::Stop(tail));
        }

        for slot in &mut window[..batch_len] {
            let Some(mut record) = slot.take() else {
                return Err(Error::corruption("shard publication batch member missing"));
            };
            tail = self.advance(tail, record.extent())?;
            record.cut = tail;
            self.verify(&record)?;
        }
        Ok(BatchStep::Advance {
            tail,
            consumed: batch_len,
        })
    }

    fn recover_missing_head(&self, expected_seq: u64, window: &[Option<Record>]) -> Result<()> {
        let Some(first_present) = window[1..].iter().flatten().next() else {
            return Ok(());
        };
        let batch_len = usize::from(first_present.batch_len);
        if !is_valid_torn_tail(window, expected_seq, first_present, batch_len) {
            return Err(Error::corruption("shard publication has a gap"));
        }
        self.clear_torn_tail(expected_seq, &window[..batch_len])
    }

    fn verify(&self, record: &Record) -> Result<()> {
        let mut hash = blake3::Hasher::new();
        let mut scratch = [0; PAGE_BYTES];
        let mut read = 0;
        while read < record.bytes {
            let n = (record.bytes - read).min(PAGE_BYTES as u64) as usize;
            self.io
                .segments
                .read(record.offset + read, &mut scratch[..n])
                .map_err(|e| match e {
                    Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        Error::corruption("published payload is truncated")
                    }
                    e => e,
                })?;
            hash.update(&scratch[..n]);
            read += n as u64;
        }
        if *hash.finalize().as_bytes() != record.payload_hash {
            return Err(Error::corruption("published payload digest differs"));
        }
        Ok(())
    }
}
