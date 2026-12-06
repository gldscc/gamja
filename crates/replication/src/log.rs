//! The Tier 1 replicated log: one authority and one derived archive.
//!
//! The approval journal (behind [`ApprovalApplyPort`]) is the single durable authority of every
//! replicated entry: its order, creation term, origin and payload. [`CatchupLog`] is only an
//! archive derived from it, written by [`ReplicatedLog::archive_through`] from journal reads and
//! holding nothing but committed entries. Because the archive never holds an entry the journal
//! could still remove, and the journal never checkpoints an entry the archive does not yet hold,
//! the two cannot disagree after a crash at any point:
//!
//! * `checkpoint <= projected <= committed` inside the journal (see
//!   `volume::journal::approval::ApprovalJournal::projected_order`);
//! * `archive.last >= checkpoint`, since commit archives before it projects;
//! * truncation never reaches below [`ReplicatedLog::committed_floor`].
//!
//! Every shipper (leader `LogGap` repair, `FetchLog`) reads through [`ReplicatedLog::read`].

use crate::CatchupLog;
use crate::catchup::FetchSlice;
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, LogCursor, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, ReplicatedEntry,
};
use model::{ChunkId, Error, Result};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
};
use volume::journal::approval::{LogEntry, ReplicatedRecord};

/// Narrow hexagonal port onto the local approval journal (`pool::approval::Runtime`).
pub trait ApprovalApplyPort: Send + Sync {
    /// Highest durable approval order held on this local replica (committed or not).
    fn last_order(&self) -> u64;

    /// Creation term of the highest durable approval order (`0` before the first term).
    fn last_term(&self) -> u64;

    /// Highest order projected into read views: the locally applied committed prefix.
    fn projected_order(&self) -> u64;

    /// Durably append a contiguous batch of replicated records as uncommitted log entries.
    fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize>;

    /// Durably append an uncommitted leadership barrier created in `term`; returns its order.
    fn append_barrier(&self, term: u64) -> Result<u64>;

    /// Project every held entry through `order` (the caller asserts it is committed).
    fn project_through(&self, order: u64) -> Result<u64>;

    /// Remove the uncommitted suffix after `order`; refuses to cross the projected order.
    fn truncate_after(&self, order: u64) -> Result<()>;

    /// Read held entries after `after_order` (entries below the checkpoint are not held).
    fn read_log(
        &self,
        after_order: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<Vec<LogEntry>>;

    /// Creation term of the held entry at `order` (`Some(0)` for order `0`).
    fn term_at(&self, order: u64) -> Result<Option<u64>>;

    /// Recommended maximum number of records to checkpoint per retry step.
    fn checkpoint_batch_limit(&self) -> usize;

    /// Checkpoint up to `maximum` projected records, returning the number checkpointed.
    fn checkpoint(&self, maximum: usize) -> Result<usize>;

    /// Wake the background checkpoint worker if checkpointable records crossed the threshold.
    fn notify_checkpoint_if_needed(&self);
}

/// The replicated log of one replica: the journal authority plus its committed archive.
pub struct ReplicatedLog {
    group: ReplicaGroupId,
    replica: ReplicaId,
    /// `Weak` because the runtime owns the coordinator that owns this log.
    journal: Weak<dyn ApprovalApplyPort>,
    archive: Arc<CatchupLog>,
    /// Serializes archive extension and projection so commit progresses in one order.
    commit: Mutex<()>,
}

impl ReplicatedLog {
    pub fn new(
        group: ReplicaGroupId,
        replica: ReplicaId,
        journal: &Arc<dyn ApprovalApplyPort>,
        archive: Arc<CatchupLog>,
    ) -> Result<Arc<Self>> {
        group.validate()?;
        replica.validate()?;
        Ok(Arc::new(Self {
            group,
            replica,
            journal: Arc::downgrade(journal),
            archive,
            commit: Mutex::new(()),
        }))
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.group
    }

    pub fn archive(&self) -> &Arc<CatchupLog> {
        &self.archive
    }

    fn journal(&self) -> Result<Arc<dyn ApprovalApplyPort>> {
        self.journal.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown("approval runtime of replicated log closed".into())
        })
    }

    /// Raft cursor of the last held entry (creation term, order).
    pub fn last_log(&self) -> Result<LogCursor> {
        let journal = self.journal()?;
        Ok(LogCursor::new(
            AuthorityTerm(journal.last_term()),
            journal.last_order(),
        ))
    }

    /// Highest order this replica knows committed: projected or archived. Never truncated.
    pub fn committed_floor(&self) -> Result<u64> {
        Ok(self
            .journal()?
            .projected_order()
            .max(self.archive.last_order()))
    }

    /// Creation term of the entry at `order`, from the journal or else the archive.
    pub fn term_at(&self, order: u64) -> Result<Option<AuthorityTerm>> {
        if let Some(term) = self.journal()?.term_at(order)? {
            return Ok(Some(AuthorityTerm(term)));
        }
        Ok(self.archive.term_at(order))
    }

    /// Archive committed journal entries through `order`, which this log must hold.
    ///
    /// The leader calls this once quorum is reached, before its entries become visible.
    pub fn archive_through(&self, order: u64) -> Result<u64> {
        let _commit = self.commit.lock();
        self.archive_locked(order)
    }

    /// Append a leadership barrier created in `term` after the held log end.
    ///
    /// Returns the cursor the barrier follows and the barrier as a shippable entry. Like every
    /// appended entry it is uncommitted until a quorum of `term` holds it.
    pub fn append_barrier(&self, term: AuthorityTerm) -> Result<(LogCursor, ReplicatedEntry)> {
        let _commit = self.commit.lock();
        let prev = self.last_log()?;
        let order = self.journal()?.append_barrier(term.get())?;
        if order != prev.order + 1 {
            return Err(Error::Corruption(
                "leadership barrier does not follow the held log end".into(),
            ));
        }
        let mut held = self.held_entries(prev.order, order)?;
        match (held.pop(), held.is_empty()) {
            (Some((held_term, barrier)), true) if held_term == term => Ok((prev, barrier)),
            _ => Err(Error::Corruption(
                "leadership barrier read back differs from its append".into(),
            )),
        }
    }

    /// Commit every held entry through `order`: archive it, then project it into read views.
    pub fn commit_through(&self, order: u64) -> Result<u64> {
        let _commit = self.commit.lock();
        self.archive_locked(order)?;
        self.journal()?.project_through(order)
    }

    /// Remove the uncommitted suffix after `order`. Committed entries are never removed.
    pub fn truncate_after(&self, order: u64) -> Result<()> {
        let _commit = self.commit.lock();
        let floor = self.committed_floor()?;
        if order < floor {
            return Err(Error::Conflict(
                format!(
                    "replicated log truncation after {order} would remove committed order {floor}"
                )
                .into(),
            ));
        }
        self.journal()?.truncate_after(order)
    }

    fn archive_locked(&self, order: u64) -> Result<u64> {
        let journal = self.journal()?;
        let target = order;
        if target > journal.last_order() {
            return Err(Error::Corruption(
                format!(
                    "commit through order {target} exceeds the held log end {}",
                    journal.last_order()
                )
                .into(),
            ));
        }
        loop {
            let archived = self.archive.last_order();
            if archived >= target {
                return Ok(archived);
            }
            let mut entries: VecDeque<LogEntry> = journal
                .read_log(archived, MAX_BATCH_ENTRIES, MAX_BATCH_BYTES, true)?
                .into();
            let Some(first) = entries.front() else {
                return Err(Error::Corruption(
                    "approval journal lost entries the replicated archive still needs".into(),
                ));
            };
            if archived != 0 && first.order != archived + 1 {
                return Err(Error::Corruption(
                    "approval journal retired entries the replicated archive does not hold".into(),
                ));
            }
            let prev_order = first.order - 1;
            let prev_term = self.prev_term(prev_order)?;
            let mut batch = self.batch_from(prev_order, prev_term, &mut entries, target)?;
            batch.leader_commit = batch.last_order();
            self.archive.append(&batch)?;
        }
    }

    fn prev_term(&self, prev_order: u64) -> Result<AuthorityTerm> {
        self.term_at(prev_order)?.ok_or_else(|| {
            Error::Corruption(
                format!("replicated log holds no term for predecessor order {prev_order}").into(),
            )
        })
    }

    /// One contiguous single-term batch from the head of `entries`, bounded by `through`.
    fn batch_from(
        &self,
        prev_order: u64,
        prev_term: AuthorityTerm,
        entries: &mut VecDeque<LogEntry>,
        through: u64,
    ) -> Result<ReplicatedBatch> {
        let entry_term = AuthorityTerm(entries.front().map_or(0, |entry| entry.term));
        let mut batch = ReplicatedBatch {
            group: self.group,
            term: entry_term,
            leader: self.replica,
            prev_order,
            prev_term,
            entry_term,
            leader_commit: 0,
            entries: Vec::new(),
        };
        let mut bytes = 0usize;
        while let Some(entry) = entries.front() {
            let size = entry.payload.as_ref().map_or(0, Vec::len);
            if entry.order > through
                || entry.term != entry_term.get()
                || batch.entries.len() >= MAX_BATCH_ENTRIES
                || (!batch.entries.is_empty() && bytes.saturating_add(size) > MAX_BATCH_BYTES)
            {
                break;
            }
            bytes = bytes.saturating_add(size);
            if let Some(entry) = entries.pop_front() {
                batch.entries.push(replicated_entry(entry)?);
            }
        }
        batch.validate()?;
        Ok(batch)
    }

    /// Read held entries strictly after `after_order` as shippable batches.
    ///
    /// The committed prefix comes from the archive once the journal checkpointed it; the rest
    /// comes from the journal itself. Batches carry this replica's committed floor as
    /// `leader_commit` and must be re-wrapped with [`ReplicatedBatch::with_authority`].
    pub fn read(
        &self,
        after_order: u64,
        max_batches: usize,
        max_bytes: usize,
    ) -> Result<FetchSlice> {
        let journal = self.journal()?;
        let committed = self.committed_floor()?;
        let last = journal.last_order();
        if after_order < self.archive.last_order() {
            let mut slice = self.archive.fetch(after_order, max_batches, max_bytes)?;
            slice.has_more |= slice
                .batches
                .last()
                .is_some_and(|batch| batch.last_order() < last);
            return Ok(slice);
        }
        let earliest_retained_order = self.archive.earliest_retained_order();
        let mut slice = FetchSlice {
            earliest_retained_order,
            batches: Vec::new(),
            has_more: false,
        };
        if after_order >= last {
            return Ok(slice);
        }
        let mut entries: VecDeque<LogEntry> = journal
            .read_log(
                after_order,
                max_batches.saturating_mul(MAX_BATCH_ENTRIES),
                max_bytes,
                true,
            )?
            .into();
        match entries.front() {
            Some(first) if first.order == after_order + 1 => {}
            Some(first) => {
                return Err(CatchupLog::cursor_pruned_error(after_order, first.order));
            }
            None => return Err(CatchupLog::cursor_pruned_error(after_order, last)),
        }
        let mut prev_order = after_order;
        let mut prev_term = self.prev_term(after_order)?;
        while !entries.is_empty() && slice.batches.len() < max_batches {
            let mut batch = self.batch_from(prev_order, prev_term, &mut entries, u64::MAX)?;
            batch.leader_commit = committed;
            prev_order = batch.last_order();
            prev_term = batch.entry_term;
            slice.batches.push(batch);
        }
        slice.has_more = prev_order < last;
        Ok(slice)
    }

    /// Every held entry in `(after_order, through]` with its creation term, in order.
    pub fn held_entries(
        &self,
        after_order: u64,
        through: u64,
    ) -> Result<Vec<(AuthorityTerm, ReplicatedEntry)>> {
        let mut held = Vec::new();
        let mut cursor = after_order;
        while cursor < through {
            let slice = self.read(cursor, MAX_BATCH_ENTRIES, MAX_BATCH_BYTES)?;
            if slice.batches.is_empty() {
                break;
            }
            for batch in slice.batches {
                for entry in batch.entries {
                    if entry.order > through {
                        return Ok(held);
                    }
                    if entry.order != cursor + 1 {
                        return Err(Error::Corruption(
                            "replicated log read is not contiguous".into(),
                        ));
                    }
                    cursor = entry.order;
                    held.push((batch.entry_term, entry));
                }
            }
        }
        if cursor < through {
            return Err(Error::Corruption(
                format!("replicated log does not hold orders through {through}").into(),
            ));
        }
        Ok(held)
    }
}

fn replicated_entry(entry: LogEntry) -> Result<ReplicatedEntry> {
    let payload = entry
        .payload
        .ok_or_else(|| Error::Corruption("replicated log entry read without its payload".into()))?;
    Ok(ReplicatedEntry {
        order: entry.order,
        epoch: entry.epoch,
        origin_incarnation: entry.origin_incarnation,
        origin_sequence: entry.origin_sequence,
        mutation: entry.mutation,
        payload: Bytes::from(payload),
        payload_hash: ChunkId(entry.payload_hash),
    })
}
