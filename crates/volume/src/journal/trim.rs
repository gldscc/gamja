//! Crash-safe removal of an uncheckpointed publication suffix from one shard.
//!
//! A removal is recorded in a durable COW [`Removal`] marker BEFORE any proof slot is cleared,
//! so a crash at any point leaves either the old publication or a marker that recovery
//! completes. When the cut falls inside a publication batch, the same transaction records the
//! batch's surviving head length, so recovery accepts that head as a complete batch instead of
//! discarding it as a torn tail.
//!
//! A head override lives exactly as long as some surviving member of its batch is above the
//! durable checkpoint: the checkpoint transaction that covers the last surviving member deletes
//! it, so the cursor advance and the retirement commit together and no crash boundary leaves an
//! orphan. Recovery sweeps residue left by stores written before retirement existed.

use super::{
    Shard,
    format::{Cursor, Removal},
    offsets, proof,
};
use crate::{Error, Result, Transaction, tree::ScanPage};
use std::time::Duration;

const TRIM_WRITER_WAIT: Duration = Duration::from_secs(5);
/// Overrides scanned per page; live overrides above the checkpoint are bounded by the proof ring.
const HEAD_SCAN_PAGE: usize = 16;

/// Obsolete override keys in one scan page, and the cursor to continue after, if any.
type HeadPage = (Vec<Vec<u8>>, Option<Vec<u8>>);

impl Shard {
    /// Remove every publication after sequence `keep`, rewinding the shard's committed cursor.
    ///
    /// Only uncheckpointed sequences can be removed: `keep` below the checkpoint is rejected with
    /// [`Error::Conflict`]. A failure after the marker is durable fences the shard.
    pub(in crate::journal) fn trim_after(&self, keep: u64) -> Result<()> {
        let _writer = self.lock_writer()?;
        let Some((removal, kept)) = self.stage_removal(keep)? else {
            return Ok(());
        };
        self.complete_removal(removal, kept)
            .inspect_err(|_| self.fence())
    }

    /// Simulate a crash right after the removal marker became durable.
    #[cfg(test)]
    pub(in crate::journal) fn trim_after_crash_before_clear(&self, keep: u64) -> Result<()> {
        let _writer = self.lock_writer()?;
        self.stage_removal(keep).map(drop)
    }

    /// Durably record the removal (and any surviving batch head) without touching the ring.
    fn stage_removal(&self, keep: u64) -> Result<Option<(Removal, Cursor)>> {
        let (checkpointed, committed) = {
            let state = self.state()?;
            (state.checkpointed, state.committed)
        };
        if keep >= committed.sequence {
            return Ok(None);
        }
        if keep < checkpointed.sequence {
            return Err(Error::Conflict(
                "journal trim would remove checkpointed publications".into(),
            ));
        }
        let mut kept = checkpointed;
        for sequence in checkpointed.sequence + 1..=keep {
            let record = self
                .record(sequence, checkpointed.sequence)?
                .ok_or_else(|| Error::corruption("journal trim walked past a missing record"))?;
            kept = self.advance(kept, record.extent())?;
        }
        let first_void = self
            .record(keep + 1, checkpointed.sequence)?
            .ok_or_else(|| Error::corruption("journal trim target is missing"))?;
        // A surviving head the checkpoint already covers is never consulted by recovery again.
        let head = (first_void.batch_start() <= keep).then(|| {
            let start = first_void.batch_start();
            let live = keep > checkpointed.sequence;
            (start, live.then_some((keep - start + 1) as u16))
        });
        // Sequences after `keep` are reused by later publications, so the head lengths of
        // batches that start inside the removed suffix must not outlive it.
        let mut voided_heads = Vec::new();
        for sequence in keep + 1..=committed.sequence {
            let record = self
                .record(sequence, checkpointed.sequence)?
                .ok_or_else(|| Error::corruption("journal trim walked past a missing record"))?;
            if record.batch_start() == sequence {
                voided_heads.push(sequence);
            }
        }
        let removal = Removal {
            keep_through: keep,
            void_through: committed.sequence,
        };
        let removal_key = self.identity.removal_key();
        let removal_value = self.identity.encode_removal(removal);
        self.store
            .transaction_wait(TRIM_WRITER_WAIT, |tx| {
                for start in &voided_heads {
                    tx.delete(&self.identity.batch_head_key(*start))?;
                }
                match head {
                    Some((start, Some(members))) => tx.put(
                        &self.identity.batch_head_key(start),
                        &self.identity.encode_batch_head(members),
                    )?,
                    Some((start, None)) => tx.delete(&self.identity.batch_head_key(start))?,
                    None => {}
                }
                tx.put(&removal_key, &removal_value)
            })
            .inspect_err(|_| self.fence())?;
        Ok(Some((removal, kept)))
    }

    /// Clear the void range of a durable removal, rewind the payload tail, and retire the marker.
    fn complete_removal(&self, removal: Removal, kept: Cursor) -> Result<()> {
        self.clear_void(removal)?;
        self.io.segments.rewind_tail(kept.tail)?;
        self.retire_removal()?;
        let mut state = self.state()?;
        state.committed = kept;
        Ok(())
    }

    fn clear_void(&self, removal: Removal) -> Result<()> {
        for sequence in removal.keep_through + 1..=removal.void_through {
            proof::clear_slot(&self.io.log, offsets(sequence)[0])?;
        }
        self.io.log.sync_data()?;
        Ok(())
    }

    fn retire_removal(&self) -> Result<()> {
        let key = self.identity.removal_key();
        self.store
            .transaction_wait(TRIM_WRITER_WAIT, |tx| tx.delete(&key))
    }

    /// Finish a removal that a crash interrupted, before recovery scans the proof ring.
    pub(super) fn settle_removal(&self, checkpointed: Cursor) -> Result<()> {
        let key = self.identity.removal_key();
        let Some(removal) = self
            .store
            .snapshot()?
            .get_with(&key, |raw| self.identity.decode_removal(Some(raw)))?
            .flatten()
        else {
            return Ok(());
        };
        if removal.keep_through < checkpointed.sequence {
            return Err(Error::corruption(
                "interrupted journal trim precedes the checkpoint",
            ));
        }
        self.clear_void(removal)?;
        self.retire_removal()
    }

    /// Effective member count of the batch starting at `batch_start` that declares `declared`.
    pub(super) fn effective_batch_len(&self, batch_start: u64, declared: usize) -> Result<usize> {
        let key = self.identity.batch_head_key(batch_start);
        Ok(self
            .store
            .snapshot()?
            .get_with(&key, |raw| self.identity.decode_batch_head(Some(raw)))?
            .flatten()
            .map_or(declared, |members| usize::from(members).min(declared)))
    }

    /// Stage, in the checkpoint transaction advancing the cut to `through`, the deletion of every
    /// override whose surviving members are all at or below `through`.
    pub(super) fn retire_checkpointed_heads(
        &self,
        tx: &mut Transaction<'_>,
        through: u64,
    ) -> Result<()> {
        let mut after = self.identity.batch_head_key(0).to_vec();
        loop {
            let (obsolete, next) = {
                let page = tx.scan(Some(&after), HEAD_SCAN_PAGE)?;
                self.obsolete_heads(&page, through)?
            };
            for key in &obsolete {
                tx.delete(key)?;
            }
            let Some(next) = next else {
                return Ok(());
            };
            after = next;
        }
    }

    /// Delete overrides already covered by the durable checkpoint `through` at recovery, one
    /// bounded page per transaction, so residue from earlier stores cannot accumulate.
    pub(super) fn retire_residual_heads(&self, through: u64) -> Result<()> {
        let mut after = self.identity.batch_head_key(0).to_vec();
        loop {
            let (obsolete, next) = {
                let page = self.store.scan(Some(&after), HEAD_SCAN_PAGE)?;
                self.obsolete_heads(&page, through)?
            };
            if !obsolete.is_empty() {
                self.store.transaction_wait(TRIM_WRITER_WAIT, |tx| {
                    obsolete.iter().try_for_each(|key| tx.delete(key))
                })?;
            }
            let Some(next) = next else {
                return Ok(());
            };
            after = next;
        }
    }

    /// Overrides in `page` that `through` fully covers, and the cursor to continue after while
    /// the scan is still inside this shard's overrides at or below `through`.
    fn obsolete_heads(&self, page: &ScanPage, through: u64) -> Result<HeadPage> {
        let mut obsolete = Vec::new();
        for (key, value) in &page.entries {
            let Some(start) = self
                .identity
                .batch_head_start(key)
                .filter(|s| *s <= through)
            else {
                return Ok((obsolete, None));
            };
            let members = self
                .identity
                .decode_batch_head(Some(value))?
                .ok_or_else(|| Error::corruption("empty shard batch head"))?;
            if start.saturating_add(u64::from(members) - 1) <= through {
                obsolete.push(key.clone());
            }
        }
        Ok((obsolete, page.next_cursor.clone()))
    }
}
