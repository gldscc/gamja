//! Recovery, checkpointing, fencing, and status queries for [`ApprovalJournal`].

use super::{
    ApprovalJournal, Checkpoint, Decision, Payload, PendingStatus,
    merge::{Replay, checkpoint_key, decode_checkpoint_cursor, merge},
};
use crate::journal::{BUFFER_CHARGE, BarrierCounts, Record, SLOTS, Shard, format::Cursor};
use crate::{Error, Result, Transaction};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

impl ApprovalJournal {
    /// Opens the exact pair of lanes and derives the next order from durable state.
    /// The caller publishes the replayed view only after recovery succeeds.
    pub fn recover(
        lanes: [Shard; 2],
        mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Self> {
        if !Arc::ptr_eq(&lanes[0].store, &lanes[1].store)
            || lanes[0].identity.shard == lanes[1].identity.shard
        {
            return Err(Error::InvalidArgument(
                "approval lanes must be distinct in one Store",
            ));
        }
        let snapshot = lanes[0].store.snapshot()?;
        let lane0_seq = lanes[0].state()?.committed.sequence;
        let lane1_seq = lanes[1].state()?.committed.sequence;
        let visible = [lane0_seq, lane1_seq];
        let mut streams = [
            Replay::new(&lanes[0], visible[0])?,
            Replay::new(&lanes[1], visible[1])?,
        ];
        let key = checkpoint_key(&lanes);
        let (checkpoint_order, checkpoint_term) =
            decode_checkpoint_cursor(snapshot.get(&key)?.as_deref())?;
        if checkpoint_order == 0 && streams.iter().any(|stream| stream.cursor.sequence != 0) {
            return Err(Error::Corruption(
                "approval checkpoint is missing its order".into(),
            ));
        }
        drop(snapshot);
        let _memory = lanes[0].store.reserve_memory(lanes.len() * BUFFER_CHARGE)?;
        let (_, last_replayed, last_replayed_term, _) =
            merge(&mut streams, usize::MAX, |payload, record, decision| {
                apply(payload, record, decision).map(|()| true)
            })?;
        Ok(Self {
            lanes,
            active: AtomicU8::new(0),
            order: AtomicU64::new(checkpoint_order.max(last_replayed)),
            term: AtomicU64::new(checkpoint_term.max(last_replayed_term)),
            visible: visible.map(AtomicU64::new),
            checkpoint: Mutex::new(()),
            replication_gate: Mutex::new(()),
        })
    }

    #[cfg(test)]
    pub(in crate::journal::approval) fn checkpoint<'store>(
        &'store self,
        maximum: usize,
        mut apply: impl FnMut(
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<Transaction<'store>>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.checkpoint_prepared(
            maximum,
            |_| Ok(()),
            |_, tx, payload, record, decision| {
                apply(tx, payload, record, decision).map(|tx| (tx, true))
            },
            retire,
        )
    }

    /// Prepare against the captured lane prefixes before taking the Store writer.
    pub(in crate::journal::approval) fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        mut apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.healthy()?;
        let store = &self.lanes[0].store;
        if maximum == 0 || maximum.saturating_add(3) > store.limits().max_write_operations {
            return Err(Error::InvalidArgument(
                "approval checkpoint batch outside Store limits",
            ));
        }
        let _checkpoint = self
            .checkpoint
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("approval checkpoint is busy".into()))?;
        // Each frontier is monotone. Two equal observations describe one common
        // instant, so the cut cannot contain a dependent without its predecessor.
        let read_cut = || {
            self.visible
                .each_ref()
                .map(|lane| lane.load(Ordering::SeqCst))
        };
        let visible = read_cut();
        if visible != read_cut() {
            return Err(Error::ResourceExhausted(
                "approval checkpoint cut changed".into(),
            ));
        }
        let mut streams = [
            Replay::new(&self.lanes[0], visible[0])?,
            Replay::new(&self.lanes[1], visible[1])?,
        ];
        let starts = streams.each_ref().map(|stream| stream.cursor);
        if starts.each_ref().map(|cursor| cursor.sequence) == visible {
            return Ok(self.checkpoint_result(starts, 0));
        }
        let _memory = store.reserve_memory(self.lanes.len() * BUFFER_CHARGE)?;
        let context = prepare(visible)?;
        let mut writer = Some(store.begin_write()?);
        let (count, last_order, last_term, ends) =
            merge(&mut streams, maximum, |lane, record, decision| {
                let tx = writer
                    .take()
                    .ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
                let (tx, applied) = apply(&context, tx, lane, record, decision)?;
                writer = Some(tx);
                Ok(applied)
            })?;
        if count == 0 {
            return Err(Error::ResourceExhausted(
                "first approval does not fit a checkpoint".into(),
            ));
        }
        let mut tx = writer.ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
        for (index, shard) in self.lanes.iter().enumerate() {
            shard.stage_checkpoint_cursor(&mut tx, starts[index], ends[index])?;
        }
        let key = checkpoint_key(&self.lanes);
        let (previous_order, previous_term) = decode_checkpoint_cursor(tx.get(&key)?.as_deref())?;
        let new_order = previous_order.max(last_order);
        let new_term = previous_term.max(last_term);
        if new_term == 0 {
            tx.put(&key, &new_order.to_be_bytes())?;
        } else {
            let mut value = [0u8; 16];
            value[..8].copy_from_slice(&new_order.to_be_bytes());
            value[8..].copy_from_slice(&new_term.to_be_bytes());
            tx.put(&key, &value)?;
        }
        if let Err(error) = tx.commit() {
            if store.is_fenced() || matches!(error, Error::OutcomeUnknown(_)) {
                self.fence();
            }
            return Err(error);
        }
        let cut = self.checkpoint_result(ends, count);
        // The root is durable, but neither proof ring may reuse the committed
        // slots until the caller has retired both sides of the read view.
        if let Err(error) = retire(&cut) {
            self.fence();
            return Err(Error::OutcomeUnknown(format!(
                "approval checkpoint committed but projection retirement failed: {error}"
            )));
        }
        for (shard, end) in self.lanes.iter().zip(ends) {
            match shard.state() {
                Ok(mut state) => state.checkpointed = end,
                Err(error) => {
                    self.fence();
                    return Err(Error::OutcomeUnknown(format!(
                        "approval checkpoint committed but needs recovery: {error}"
                    )));
                }
            }
        }
        Ok(cut)
    }

    fn checkpoint_result(&self, ends: [Cursor; 2], count: usize) -> Checkpoint {
        Checkpoint {
            store: self.store().id(),
            lanes: std::array::from_fn(|lane| {
                (self.lanes[lane].identity.incarnation, ends[lane].sequence)
            }),
            count,
        }
    }

    pub(in crate::journal::approval) fn fence(&self) {
        for lane in &self.lanes {
            lane.fence();
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self, lane: usize) {
        self.lanes[lane].inject_proof_write_failure();
    }

    pub(in crate::journal::approval) fn healthy(&self) -> Result<()> {
        if self.store().is_fenced() {
            return Err(crate::transaction::fenced());
        }
        for shard in &self.lanes {
            shard.healthy()?;
        }
        Ok(())
    }

    pub(in crate::journal::approval) fn require_checkpointed(&self) -> Result<()> {
        self.healthy()?;
        for lane in &self.lanes {
            if lane.has_pending()? {
                return Err(Error::Conflict(
                    "shared GC requires checkpointed approval lanes".into(),
                ));
            }
        }
        Ok(())
    }

    /// Report uncheckpointed record occupancy for each physical lane.
    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.healthy()?;
        let mut lanes = [0usize; 2];
        for (slot, shard) in lanes.iter_mut().zip(&self.lanes) {
            let state = shard.state()?;
            let pending = state
                .committed
                .sequence
                .checked_sub(state.checkpointed.sequence)
                .ok_or_else(|| {
                    Error::Corruption(
                        "approval checkpoint sequence exceeds committed sequence".into(),
                    )
                })?;
            *slot = usize::try_from(pending).map_err(|_| {
                Error::Corruption("approval pending count exceeds platform width".into())
            })?;
        }
        Ok(PendingStatus {
            lanes,
            total: lanes[0] + lanes[1],
            max_lane: SLOTS as usize,
        })
    }

    pub fn barrier_counts(&self) -> [BarrierCounts; 2] {
        [
            self.lanes[0].barrier_counts(),
            self.lanes[1].barrier_counts(),
        ]
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.store(), store)
    }

    /// Highest durable global approval decision order assigned or applied in this journal.
    pub fn last_order(&self) -> u64 {
        self.order.load(Ordering::Acquire)
    }

    /// Highest durable replicated authority term assigned or applied in this journal (`0` for `GJA1`).
    pub fn last_term(&self) -> u64 {
        self.term.load(Ordering::Acquire)
    }

    /// Current contiguous visibility frontier sequences on lanes `[0, 1]`.
    pub fn visible_sequences(&self) -> [u64; 2] {
        [
            self.visible[0].load(Ordering::SeqCst),
            self.visible[1].load(Ordering::SeqCst),
        ]
    }

    pub(in crate::journal::approval) fn store(&self) -> &crate::Store {
        &self.lanes[0].store
    }
}
