//! Startup proof-ring verification, torn-tail cleanup, and payload digest recovery for journal shards.

use super::{
    Record, SLOTS, Shard,
    format::{Cursor, corrupt},
    fs_ops::offsets,
    proof, segments,
};
use crate::{Error, PAGE_BYTES, Result};

impl Shard {
    pub(in crate::journal) fn record(
        &self,
        sequence: u64,
        checkpoint: u64,
    ) -> Result<Option<Record>> {
        self.read_approval(sequence, checkpoint)
    }

    fn read_approval(&self, sequence: u64, checkpoint: u64) -> Result<Option<Record>> {
        let minimum = checkpoint.max(sequence.saturating_sub(SLOTS));
        let result = proof::read(&self.log, offsets(sequence)[0], self.identity, minimum)?;
        if result
            .as_ref()
            .is_some_and(|record| record.sequence() != sequence)
        {
            return Err(corrupt("publication sequence is outside its slot"));
        }
        Ok(result)
    }

    fn clear_torn_tail(&self, base_seq: u64, records: &[Option<Record>]) -> Result<()> {
        let mut cleared = false;
        for (idx, slot) in records.iter().enumerate() {
            if slot.is_some() {
                let seq = base_seq + idx as u64;
                proof::clear_slot(&self.log, offsets(seq)[0])?;
                cleared = true;
            }
        }
        if cleared {
            self.log.sync_data()?;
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
        let mut slots: [Option<Record>; SLOTS as usize] = std::array::from_fn(|_| None);
        let mut valid_len = 0usize;
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpointed.sequence.checked_add(delta) else {
                break;
            };
            slots[(delta - 1) as usize] = self.read_approval(sequence, checkpointed.sequence)?;
            valid_len = delta as usize;
        }

        let mut tail = checkpointed;
        let mut i = 0usize;
        while i < valid_len {
            let expected_seq = checkpointed.sequence + 1 + i as u64;
            match &slots[i] {
                Some(first) => {
                    if first.batch_start != expected_seq {
                        return Err(corrupt("shard publication batch boundary mismatch"));
                    }
                    let batch_len = usize::from(first.batch_len);
                    if i + batch_len > valid_len {
                        return Err(corrupt("shard publication batch exceeds slot window"));
                    }
                    let mut complete = true;
                    for m in 1..batch_len {
                        match &slots[i + m] {
                            Some(member)
                                if member.batch_start == expected_seq
                                    && usize::from(member.batch_len) == batch_len => {}
                            Some(_) => {
                                return Err(corrupt("conflicting shard publication batch"));
                            }
                            None => {
                                complete = false;
                            }
                        }
                    }
                    if complete {
                        for m in 0..batch_len {
                            let Some(mut record) = slots[i + m].take() else {
                                return Err(corrupt("shard publication batch member missing"));
                            };
                            tail = self.advance(tail, record.extent())?;
                            record.cut = tail;
                            self.verify(&record)?;
                        }
                        i += batch_len;
                    } else {
                        // Incomplete batch: valid ONLY if no later batch exists beyond it.
                        if slots[i + batch_len..valid_len].iter().any(Option::is_some) {
                            return Err(corrupt("shard publication has a gap"));
                        }
                        self.clear_torn_tail(expected_seq, &slots[i..i + batch_len])?;
                        break;
                    }
                }
                None => {
                    let Some(rel) = slots[i + 1..valid_len].iter().position(Option::is_some) else {
                        break;
                    };
                    let Some(first_present) = slots[i + 1 + rel].as_ref() else {
                        break;
                    };
                    let batch_len = usize::from(first_present.batch_len);
                    let batch_end = i + batch_len;
                    let is_torn_tail = first_present.batch_start == expected_seq
                        && batch_end <= valid_len
                        && slots[i + 1..batch_end].iter().all(|slot| match slot {
                            None => true,
                            Some(r) => {
                                r.batch_start == expected_seq
                                    && usize::from(r.batch_len) == batch_len
                            }
                        })
                        && slots[batch_end..valid_len].iter().all(Option::is_none);
                    if !is_torn_tail {
                        return Err(corrupt("shard publication has a gap"));
                    }
                    self.clear_torn_tail(expected_seq, &slots[i..batch_end])?;
                    break;
                }
            }
        }
        self.segments.recover_tail(tail.tail)?;
        Ok(tail)
    }

    fn verify(&self, record: &Record) -> Result<()> {
        let mut hash = blake3::Hasher::new();
        let mut scratch = [0; PAGE_BYTES];
        let mut read = 0;
        while read < record.bytes {
            let n = (record.bytes - read).min(PAGE_BYTES as u64) as usize;
            self.segments
                .read(record.offset + read, &mut scratch[..n])
                .map_err(segments::missing_segment)
                .map_err(|e| match e {
                    Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        corrupt("published payload is truncated")
                    }
                    e => e,
                })?;
            hash.update(&scratch[..n]);
            read += n as u64;
        }
        if *hash.finalize().as_bytes() != record.payload_hash {
            return Err(corrupt("published payload digest differs"));
        }
        Ok(())
    }
}
