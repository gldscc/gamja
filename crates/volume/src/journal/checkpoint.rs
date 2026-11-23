//! Checkpoint publication and the durable cursor for a shard's approved prefix.
use super::{ApprovedExtent, BUFFER_CHARGE, Cursor, Record, SLOTS, Shard, corrupt};
use crate::{Error, Result, Snapshot, Transaction};
use std::{cell::Cell, sync::atomic::Ordering, time::Duration};

impl Shard {
    /// Commit a caller's ordered prefix and its cut from already approved publications.
    pub fn checkpoint_prefix(
        &self,
        first: ApprovedExtent,
        last: ApprovedExtent,
        materialize: impl FnOnce(&dyn Fn(&mut Transaction<'_>) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        let _checkpoint = self
            .checkpointer
            .lock()
            .map_err(|_| corrupt("checkpointer poisoned"))?;
        let (start, committed) = {
            let state = self.state()?;
            #[cfg(test)]
            if state.derived.is_some() {
                return Err(Error::Conflict(
                    "derived checkpoint requires certification".into(),
                ));
            }
            (state.checkpointed, state.committed)
        };
        let cursor = self.validate_prefix(start, committed, first, last)?;
        let publication = Cell::new(None);
        let result = materialize(&|tx| {
            self.stage_checkpoint_cursor(tx, start, cursor)?;
            publication.set(Some(tx.checkpoint_publication()?));
            Ok(())
        });
        let committed = publication
            .into_inner()
            .is_some_and(|witness| witness.committed());
        if let Err(error) = result {
            if committed || matches!(error, Error::OutcomeUnknown(_)) {
                self.fenced.store(true, Ordering::Release);
            }
            return if committed && !matches!(error, Error::OutcomeUnknown(_)) {
                Err(Error::OutcomeUnknown(format!(
                    "checkpoint committed before the caller failed: {error}"
                )))
            } else {
                Err(error)
            };
        }
        if !committed {
            self.fenced.store(true, Ordering::Release);
            return Err(corrupt(
                "typed checkpoint did not commit the durable cursor",
            ));
        }
        self.state()?.checkpointed = cursor;
        Ok(())
    }

    pub(super) fn validate_prefix(
        &self,
        start: Cursor,
        committed: Cursor,
        first: ApprovedExtent,
        last: ApprovedExtent,
    ) -> Result<Cursor> {
        let cursor = last.cut;
        if first.owner != self.owner
            || last.owner != self.owner
            || first.extent.incarnation != self.identity.incarnation
            || last.extent.incarnation != self.identity.incarnation
            || start.sequence.checked_add(1) != Some(first.sequence())
            || last.sequence() > committed.sequence
            || last
                .sequence()
                .checked_sub(first.sequence())
                .is_none_or(|distance| distance >= SLOTS)
            || self.advance(start, first.extent)? != first.cut
            || (0..2).any(|i| !(first.cut.tails[i]..=committed.tails[i]).contains(&cursor.tails[i]))
            || (first.sequence() == last.sequence() && first != last)
        {
            return Err(corrupt("checkpoint does not cover the pending prefix"));
        }
        Ok(cursor)
    }

    pub(super) fn stage_checkpoint_cursor(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        self.validate_checkpoint_root(tx, start)?;
        self.identity.put_cursor(tx, cursor)
    }

    fn validate_checkpoint_root(&self, tx: &mut Transaction<'_>, start: Cursor) -> Result<()> {
        if !tx.belongs_to(&self.store) {
            return Err(corrupt("checkpoint transaction belongs to another store"));
        }
        let saved = tx.get(&self.identity.checkpoint_key())?;
        if self.identity.read_cursor(saved.as_deref())? != start {
            return Err(corrupt("durable checkpoint and shard cut disagree"));
        }
        Ok(())
    }

    /// The checkpoint sequence recorded in this exact admitted root.
    pub fn checkpoint_sequence(&self, snapshot: &Snapshot) -> Result<u64> {
        if !snapshot.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "journal snapshot belongs to another store",
            ));
        }
        let value = snapshot.get(&self.identity.checkpoint_key())?;
        Ok(self.identity.read_cursor(value.as_deref())?.sequence)
    }

    /// Apply at most `maximum` decisions and move the cut in the same durable COW transaction.
    /// Payload already resides in the shard; the callback materializes references and metadata.
    pub fn checkpoint(
        &self,
        maximum: usize,
        apply: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        self.checkpoint_through(maximum, u64::MAX, apply)
    }

    pub(super) fn checkpoint_through(
        &self,
        maximum: usize,
        through: u64,
        mut apply: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        self.validate_checkpoint_maximum(maximum)?;
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let _checkpoint = self
            .checkpointer
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("shard checkpoint is busy".into()))?;
        let (start, end) = self.checkpoint_range(maximum, through)?;
        if start.sequence >= end {
            return Ok(0);
        }
        self.commit_checkpoint(start, Duration::from_secs(2), |tx| {
            self.walk_checkpoint(start, end, |record| apply(tx, record))
        })?;
        Ok((end - start.sequence) as usize)
    }

    /// The caller pins the checkpoint gate until the range is read.
    pub(super) fn checkpoint_range(&self, maximum: usize, through: u64) -> Result<(Cursor, u64)> {
        let state = self.state()?;
        #[cfg(test)]
        if state.derived.is_some() {
            return Err(Error::Conflict(
                "derived checkpoint requires certification".into(),
            ));
        }
        let start = state.checkpointed;
        let end = state
            .committed
            .sequence
            .min(through)
            .min(start.sequence.saturating_add(maximum as u64));
        Ok((start, end))
    }

    pub(super) fn walk_checkpoint(
        &self,
        start: Cursor,
        end: u64,
        mut visit: impl FnMut(&Record) -> Result<()>,
    ) -> Result<Cursor> {
        let mut cursor = start;
        for sequence in start.sequence + 1..=end {
            let mut record = self
                .record(sequence, start.sequence)?
                .ok_or_else(|| corrupt("checkpoint publication missing"))?;
            cursor = self.advance(cursor, record.extent())?;
            record.cut = cursor;
            visit(&record)?;
        }
        Ok(cursor)
    }

    pub(super) fn validate_checkpoint_maximum(&self, maximum: usize) -> Result<()> {
        if maximum == 0
            || maximum as u64 > SLOTS
            || maximum >= self.store.limits().max_write_operations
        {
            return Err(Error::InvalidArgument(
                "checkpoint batch outside Store limits",
            ));
        }
        Ok(())
    }

    fn commit_checkpoint(
        &self,
        start: Cursor,
        writer_wait: Duration,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<Cursor>,
    ) -> Result<()> {
        let tx = self.begin_checkpoint_write(writer_wait)?;
        self.commit_checkpoint_in(start, tx, materialize)
    }

    pub(super) fn begin_checkpoint_write(&self, writer_wait: Duration) -> Result<Transaction<'_>> {
        if writer_wait.is_zero() {
            self.store.begin_write()
        } else {
            self.store.begin_write_wait(writer_wait)
        }
    }

    pub(super) fn commit_checkpoint_in(
        &self,
        start: Cursor,
        mut tx: Transaction<'_>,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<Cursor>,
    ) -> Result<()> {
        self.validate_checkpoint_root(&mut tx, start)?;
        let cursor = materialize(&mut tx)?;
        self.identity.put_cursor(&mut tx, cursor)?;
        if let Err(e) = tx.commit() {
            // Store fences any failed publication or rollback. A resource
            // refusal before publication with successful rollback leaves the cut live.
            if !matches!(e, Error::ResourceExhausted(_)) || self.store.is_fenced() {
                self.fenced.store(true, Ordering::Release);
            }
            return Err(e);
        }
        self.state()?.checkpointed = cursor;
        Ok(())
    }
}
