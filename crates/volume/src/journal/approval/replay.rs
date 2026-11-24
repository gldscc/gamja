//! One durable decision order across the Store's independent physical append lanes.
use super::MAX_BATCH;
use crate::journal::format::{Cursor, Identity};
use crate::journal::{
    BUFFER_CHARGE, BarrierCounts, BatchPayload, Extent, MAX_MUTATION_BYTES, PublishedRecord,
    Record, SLOTS, Shard,
};
use crate::{Error, Result, Transaction};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

const HEADER: usize = 20;
const REPLICATED_HEADER: usize = 52;
const MAGIC: &[u8; 4] = b"GJA1";
const REPLICATED_MAGIC: &[u8; 4] = b"GJA2";

/// One pre-ordered replicated entry for deterministic follower application onto lane 0.
pub struct ReplicatedRecord<'a> {
    pub order: u64,
    pub epoch: u64,
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: &'a [u8],
    pub payload: &'a [u8],
}

/// One validated survivor entry ready for batched group commit on a claimed lane.
pub struct BatchRecord<'a> {
    /// Index in the dispatched `Work::Mutations` batch (0..batch.len()).
    pub batch_index: usize,
    /// Validated protocol epoch stamped into the durable decision header.
    pub epoch: u64,
    /// Caller-owned scratch buffer: `[0..Decision::HEADER_BYTES]` is stamped by the
    /// journal; `[Decision::HEADER_BYTES..]` carries the logical mutation descriptor.
    pub encoded: &'a mut [u8],
    /// Optional prefix frame written contiguously before `frames` (empty if unused).
    pub descriptor: &'a [u8],
    /// Borrowed payload frame slices written contiguously after `descriptor`.
    pub frames: &'a [&'a [u8]],
}

/// Reuses the Store's two existing append slots. Lane numbers here describe
/// local proof streams and have no relationship to the distributed owner map.
pub struct ApprovalJournal {
    pub(super) lanes: [Shard; 2],
    active: AtomicU8,
    order: AtomicU64,
    term: AtomicU64,
    visible: [AtomicU64; 2],
    checkpoint: Mutex<()>,
    replication_gate: Mutex<()>,
}

pub(super) struct Lane<'a> {
    journal: &'a ApprovalJournal,
    index: usize,
}

impl Drop for Lane<'_> {
    fn drop(&mut self) {
        self.journal
            .active
            .fetch_and(!(1 << self.index), Ordering::Release);
    }
}

/// A read of the payload named by this exact decision, on its originating lane.
pub struct Payload<'a> {
    lane: usize,
    shard: &'a Shard,
    extent: Extent,
    sequence: u64,
}

impl Payload<'_> {
    pub fn lane(&self) -> usize {
        self.lane
    }

    pub fn incarnation(&self) -> [u8; 16] {
        self.shard.identity.incarnation
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(&*self.shard.store, store)
    }

    pub fn checkpoint_reader(&self) -> LaneCheckpoint {
        LaneCheckpoint(self.shard.identity)
    }

    pub fn operation_id(&self, part: u8) -> u128 {
        self.shard.operation_id(self.sequence, part)
    }

    /// Derive the logical `OperationId` using the decision's primary origin identity
    /// when present (`GJA2`), or the local shard identity for single-node (`GJA1`) records.
    pub fn operation_id_for(&self, decision: &Decision<'_>, part: u8) -> u128 {
        match decision.origin {
            Some((incarnation, sequence)) => derive_operation_id(incarnation, sequence, part),
            None => self.operation_id(part),
        }
    }

    pub fn read(&self, output: &mut [u8]) -> Result<()> {
        self.shard.read_payload(self.extent, output)
    }

    /// The caller verifies the frame digest for a partial read.
    pub fn read_part(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        self.shard.read_part(self.extent, offset, output)
    }

    /// Resolve an immutable reference without copying the payload into the COW tree.
    pub fn segment_address(&self, offset: u64, bytes: usize) -> Result<crate::Address> {
        self.shard.segment_address(self.extent, offset, bytes)
    }
}

/// Resolves a lane's cut from the reader's exact immutable COW snapshot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LaneCheckpoint(Identity);

impl LaneCheckpoint {
    pub fn sequence(self, store: &crate::Store, snapshot: &crate::Snapshot) -> Result<u64> {
        if self.0.pool != store.id() || !snapshot.belongs_to(store) {
            return Err(Error::InvalidArgument(
                "approval checkpoint belongs to another Store",
            ));
        }
        let key = self.0.checkpoint_key();
        Ok(self.0.read_cursor(snapshot.get(&key)?.as_deref())?.sequence)
    }
}

/// Uncheckpointed approval occupancy across the Store's two physical lanes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PendingStatus {
    /// Number of uncheckpointed durable records currently queued in each lane.
    pub lanes: [usize; 2],
    /// Total uncheckpointed durable records across both lanes.
    pub total: usize,
    /// Maximum uncheckpointed records per lane before checkpointing is required.
    pub max_lane: usize,
}

impl PendingStatus {
    pub fn is_empty(self) -> bool {
        self.total == 0
    }

    pub fn max_occupied(self) -> usize {
        self.lanes[0].max(self.lanes[1])
    }
}

/// The durable prefixes included in one successful checkpoint transaction.
pub struct Checkpoint {
    store: [u8; 16],
    lanes: [([u8; 16], u64); 2],
    count: usize,
}

impl Checkpoint {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        self.store == store.id()
    }

    pub fn includes(&self, lane: usize, incarnation: [u8; 16], sequence: u64) -> bool {
        self.lanes
            .get(lane)
            .is_some_and(|&(saved, through)| incarnation == saved && sequence <= through)
    }
}

pub struct Decision<'a> {
    pub order: u64,
    pub epoch: u64,
    pub term: u64,
    pub origin: Option<([u8; 16], u64)>,
    pub mutation: &'a [u8],
}

impl<'a> Decision<'a> {
    pub const HEADER_BYTES: usize = HEADER;
    pub const REPLICATED_HEADER_BYTES: usize = REPLICATED_HEADER;

    pub fn decode(record: &'a Record) -> Result<Self> {
        let bytes = record.mutation();
        if bytes.len() > HEADER && &bytes[..4] == MAGIC {
            let order = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
            let epoch = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
            if order == 0 {
                return Err(Error::Corruption("invalid Store approval order".into()));
            }
            return Ok(Self {
                order,
                epoch,
                term: 0,
                origin: None,
                mutation: &bytes[HEADER..],
            });
        }
        if bytes.len() > REPLICATED_HEADER && &bytes[..4] == REPLICATED_MAGIC {
            let order = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
            let epoch = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
            let term = u64::from_be_bytes(bytes[20..28].try_into().unwrap());
            let origin_incarnation: [u8; 16] = bytes[28..44].try_into().unwrap();
            let origin_sequence = u64::from_be_bytes(bytes[44..52].try_into().unwrap());
            if order == 0 || term == 0 || origin_incarnation == [0; 16] || origin_sequence == 0 {
                return Err(Error::Corruption(
                    "invalid replicated Store approval header".into(),
                ));
            }
            return Ok(Self {
                order,
                epoch,
                term,
                origin: Some((origin_incarnation, origin_sequence)),
                mutation: &bytes[REPLICATED_HEADER..],
            });
        }
        Err(Error::Corruption("invalid Store approval decision".into()))
    }
}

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
        let visible = [
            lanes[0].state()?.committed.sequence,
            lanes[1].state()?.committed.sequence,
        ];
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
    pub(super) fn checkpoint<'store>(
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
    pub(super) fn checkpoint_prepared<'store, C>(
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
                let tx = writer.take().expect("checkpoint owns its writer");
                let (tx, applied) = apply(&context, tx, lane, record, decision)?;
                writer = Some(tx);
                Ok(applied)
            })?;
        if count == 0 {
            return Err(Error::ResourceExhausted(
                "first approval does not fit a checkpoint".into(),
            ));
        }
        let mut tx = writer.expect("checkpoint owns its writer");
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

    pub(super) fn fence(&self) {
        for lane in &self.lanes {
            lane.fence();
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self, lane: usize) {
        self.lanes[lane].inject_proof_write_failure();
    }

    pub(super) fn healthy(&self) -> Result<()> {
        if self.store().is_fenced() {
            return Err(crate::transaction::fenced());
        }
        for shard in &self.lanes {
            shard.healthy()?;
        }
        Ok(())
    }

    pub(super) fn require_checkpointed(&self) -> Result<()> {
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

    pub(super) fn store(&self) -> &crate::Store {
        &self.lanes[0].store
    }

    /// Deterministically apply a pre-ordered replicated batch onto lane 0 for a Tier 1 follower.
    pub fn apply_replicated_batch(
        &self,
        records: &[ReplicatedRecord<'_>],
        mut project: impl FnMut(usize, Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Vec<PublishedRecord>> {
        self.healthy()?;
        let count = records.len();
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "replicated approval batch size outside lane bound",
            ));
        }
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.healthy()?;
        let (_lane, free) = self.claim_lane_zero()?;
        if count > free {
            return Err(Error::ResourceExhausted(
                "Store approval lane needs checkpoint space".into(),
            ));
        }

        let current_order = self.order.load(Ordering::Acquire);
        let current_term = self.term.load(Ordering::Acquire);
        let mut prev_term = current_term;
        let mut total_encoded = 0usize;
        for (idx, record) in records.iter().enumerate() {
            let expected_order = current_order
                .checked_add(1 + idx as u64)
                .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
            if record.order != expected_order {
                return Err(Error::Conflict(
                    "replicated approval batch does not continue local order".into(),
                ));
            }
            if record.term == 0 || record.term < prev_term {
                return Err(Error::Conflict(
                    "replicated approval batch term regressed".into(),
                ));
            }
            prev_term = record.term;
            if record.origin_incarnation == [0; 16] || record.origin_sequence == 0 {
                return Err(Error::InvalidArgument(
                    "replicated approval origin identity must be nonzero",
                ));
            }
            let encoded_len = REPLICATED_HEADER
                .checked_add(record.mutation.len())
                .filter(|&len| len > REPLICATED_HEADER && len <= MAX_MUTATION_BYTES)
                .ok_or(Error::InvalidArgument(
                    "replicated approval mutation outside proof size bound",
                ))?;
            total_encoded = total_encoded
                .checked_add(encoded_len)
                .ok_or(Error::InvalidArgument("replicated batch size overflow"))?;
        }

        let _scratch = self.store().reserve_memory(total_encoded)?;
        let mut buf = vec![0u8; total_encoded];
        let mut slices: Vec<&mut [u8]> = Vec::with_capacity(count);
        let mut rest = buf.as_mut_slice();
        for record in records {
            let encoded_len = REPLICATED_HEADER + record.mutation.len();
            let (slot, tail) = rest.split_at_mut(encoded_len);
            rest = tail;
            stamp_gja2(
                slot,
                record.order,
                record.epoch,
                record.term,
                record.origin_incarnation,
                record.origin_sequence,
            );
            slot[REPLICATED_HEADER..].copy_from_slice(record.mutation);
            slices.push(slot);
        }

        let mut frame_storage: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut payloads = Vec::with_capacity(count);
        for ((slot, record), frame_buf) in slices
            .into_iter()
            .zip(records.iter())
            .zip(frame_storage[..count].iter_mut())
        {
            let frames: &[&[u8]] = if record.payload.is_empty() {
                &[]
            } else {
                frame_buf[0] = record.payload;
                &frame_buf[..1]
            };
            payloads.push(BatchPayload {
                encoded: slot,
                descriptor: &[],
                frames,
            });
        }

        let final_order = records.last().expect("non-empty batch").order;
        let final_term = records.last().expect("non-empty batch").term;
        let shard = &self.lanes[0];
        let published = shard
            .publish_batch(&mut payloads, |_| self.healthy())
            .inspect_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    self.fence();
                }
            })?;

        for (idx, record) in published.iter().enumerate() {
            let decision = Decision::decode(record).map_err(|error| {
                self.fence();
                Error::OutcomeUnknown(format!(
                    "replicated approval durable but decode failed: {error}"
                ))
            })?;
            project(
                idx,
                Payload {
                    lane: 0,
                    shard,
                    extent: record.extent(),
                    sequence: record.sequence(),
                },
                record,
                decision,
            )
            .map_err(|error| {
                self.fence();
                Error::OutcomeUnknown(format!(
                    "replicated approval is durable but needs projection replay: {error}"
                ))
            })?;
        }
        let last_seq = published.last().expect("non-empty batch").sequence();
        self.visible[0].store(last_seq, Ordering::SeqCst);
        self.term.store(final_term, Ordering::Release);
        self.order.store(final_order, Ordering::Release);
        Ok(published)
    }

    fn claim_lane_zero(&self) -> Result<(Lane<'_>, usize)> {
        self.healthy()?;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current & 1 == 0).then_some(current | 1)
            })
            .map_err(|_| Error::ResourceExhausted("Store approval lane 0 is busy".into()))?;
        let lane = Lane {
            journal: self,
            index: 0,
        };
        let free = self.lanes[0].free_slots()?;
        Ok((lane, free))
    }

    #[cfg(test)]
    pub(super) fn approve_batch(
        &self,
        records: &mut [BatchRecord<'_>],
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let (lane, free) = self.claim_lane()?;
        if records.len() > free {
            return Err(Error::ResourceExhausted(
                "Store approval lane needs checkpoint space".into(),
            ));
        }
        lane.approve_batch(records, project)
    }

    pub(super) fn claim_lane(&self) -> Result<(Lane<'_>, usize)> {
        self.healthy()?;
        let mut candidates = (1 << self.lanes.len()) - 1;
        while candidates != 0 {
            let previous = self
                .active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    let available = !current & candidates;
                    (available != 0).then(|| current | (1 << available.trailing_zeros()))
                })
                .map_err(|_| Error::ResourceExhausted("Store approval lanes are busy".into()))?;
            let index = (!previous & candidates).trailing_zeros() as usize;
            let lane = Lane {
                journal: self,
                index,
            };
            let free = self.lanes[index].free_slots()?;
            if free > 0 {
                return Ok((lane, free));
            }
            candidates &= !(1 << index);
        }
        Err(Error::ResourceExhausted(
            "Store approval lanes need checkpoint space".into(),
        ))
    }
}

impl Lane<'_> {
    pub(super) fn operation_id_at(&self, offset: usize, part: u8) -> Result<u128> {
        self.journal.lanes[self.index].operation_id_at(offset, part)
    }

    pub(super) fn approve_batch(
        &self,
        records: &mut [BatchRecord<'_>],
        mut project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let count = records.len();
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "approval batch size outside lane bound",
            ));
        }
        let mut epochs = [0u64; MAX_BATCH];
        for (idx, record) in records.iter().enumerate() {
            if !(HEADER + 1..=MAX_MUTATION_BYTES).contains(&record.encoded.len()) {
                return Err(Error::InvalidArgument(
                    "approval decision outside proof size bound",
                ));
            }
            epochs[idx] = record.epoch;
        }
        let shard = &self.journal.lanes[self.index];
        let mut payloads = Vec::with_capacity(count);
        for record in records.iter_mut() {
            payloads.push(BatchPayload {
                encoded: record.encoded,
                descriptor: record.descriptor,
                frames: record.frames,
            });
        }
        let published = shard
            .publish_batch(&mut payloads, |staged| {
                let count_u64 = staged.len() as u64;
                let base_order = self
                    .journal
                    .order
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |order| {
                        order.checked_add(count_u64)
                    })
                    .map_err(|_| {
                        Error::ResourceExhausted("Store approval order exhausted".into())
                    })?;
                for (idx, item) in staged.iter_mut().enumerate() {
                    let order = base_order + 1 + idx as u64;
                    item.encoded[..4].copy_from_slice(MAGIC);
                    item.encoded[4..12].copy_from_slice(&order.to_be_bytes());
                    item.encoded[12..HEADER].copy_from_slice(&epochs[idx].to_be_bytes());
                }
                self.journal.healthy()
            })
            .inspect_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    self.journal.fence();
                }
            })?;
        for (idx, record) in published.iter().enumerate() {
            project(
                idx,
                Payload {
                    lane: self.index,
                    shard,
                    extent: record.extent(),
                    sequence: record.sequence(),
                },
                record,
            )
            .map_err(|error| {
                self.journal.fence();
                Error::OutcomeUnknown(format!(
                    "approval is durable but needs projection replay: {error}"
                ))
            })?;
        }
        // Publish the lane's contiguous visibility frontier once all batch items are projected.
        let last_seq = published.last().expect("non-empty batch").sequence();
        self.journal.visible[self.index].store(last_seq, Ordering::SeqCst);
        Ok((self.index, published))
    }

    pub(super) fn approve_batch_replicated(
        &self,
        term: u64,
        records: &mut [BatchRecord<'_>],
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<()>,
        mut project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let count = records.len();
        if term == 0 {
            return Err(Error::InvalidArgument(
                "replicated approval term must be nonzero",
            ));
        }
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "approval batch size outside lane bound",
            ));
        }
        let mut epochs = [0u64; MAX_BATCH];
        let mut total_encoded = 0usize;
        for (idx, record) in records.iter().enumerate() {
            if record.encoded.len() <= HEADER {
                return Err(Error::InvalidArgument(
                    "approval decision outside proof size bound",
                ));
            }
            let logical_len = record.encoded.len() - HEADER;
            let replicated_len = REPLICATED_HEADER
                .checked_add(logical_len)
                .filter(|&len| len <= MAX_MUTATION_BYTES)
                .ok_or(Error::InvalidArgument(
                    "replicated approval decision exceeds proof size bound",
                ))?;
            total_encoded =
                total_encoded
                    .checked_add(replicated_len)
                    .ok_or(Error::InvalidArgument(
                        "replicated approval batch size overflow",
                    ))?;
            epochs[idx] = record.epoch;
        }

        let _gate = self.journal.replication_gate.lock().map_err(|_| {
            self.journal.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.journal.healthy()?;
        if term < self.journal.term.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "replicated approval term precedes journal term".into(),
            ));
        }

        let shard = &self.journal.lanes[self.index];
        let base_sequence = shard.state()?.committed.sequence;
        let incarnation = shard.identity.incarnation;
        base_sequence
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;

        let _scratch = self.journal.store().reserve_memory(total_encoded)?;
        let mut buf = vec![0u8; total_encoded];
        let mut slices: Vec<&mut [u8]> = Vec::with_capacity(count);
        let mut rest = buf.as_mut_slice();
        for record in records.iter() {
            let logical = &record.encoded[HEADER..];
            let (slot, tail) = rest.split_at_mut(REPLICATED_HEADER + logical.len());
            rest = tail;
            slot[REPLICATED_HEADER..].copy_from_slice(logical);
            slices.push(slot);
        }

        let mut payloads = Vec::with_capacity(count);
        for (slot, record) in slices.into_iter().zip(records.iter()) {
            payloads.push(BatchPayload {
                encoded: slot,
                descriptor: record.descriptor,
                frames: record.frames,
            });
        }

        let base_order = self.journal.order.load(Ordering::Acquire);
        let final_order = base_order
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;

        let published = shard
            .publish_batch(&mut payloads, |staged| {
                for (idx, item) in staged.iter_mut().enumerate() {
                    let order = base_order + 1 + idx as u64;
                    let origin_seq = base_sequence + 1 + idx as u64;
                    stamp_gja2(
                        item.encoded,
                        order,
                        epochs[idx],
                        term,
                        incarnation,
                        origin_seq,
                    );
                }
                self.journal.healthy()
            })
            .inspect_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    self.journal.fence();
                }
            })?;

        // Replicate to Tier 1 quorum BEFORE projecting into read views or advancing `visible[lane]`.
        if let Err(error) = after_local_durable(self.index, &published) {
            self.journal.fence();
            return Err(match error {
                Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message),
                other => Error::OutcomeUnknown(format!(
                    "approval is locally durable but quorum replication failed: {other}"
                )),
            });
        }

        for (idx, record) in published.iter().enumerate() {
            project(
                idx,
                Payload {
                    lane: self.index,
                    shard,
                    extent: record.extent(),
                    sequence: record.sequence(),
                },
                record,
            )
            .map_err(|error| {
                self.journal.fence();
                Error::OutcomeUnknown(format!(
                    "approval is durable but needs projection replay: {error}"
                ))
            })?;
        }
        let last_seq = published.last().expect("non-empty batch").sequence();
        self.journal.visible[self.index].store(last_seq, Ordering::SeqCst);
        self.journal.term.store(term, Ordering::Release);
        self.journal.order.store(final_order, Ordering::Release);
        Ok((self.index, published))
    }
}

struct Replay<'a> {
    shard: &'a Shard,
    checkpoint: u64,
    cursor: Cursor,
    end: u64,
}

impl<'a> Replay<'a> {
    fn new(shard: &'a Shard, end: u64) -> Result<Self> {
        let state = shard.state()?;
        if !(state.checkpointed.sequence..=state.committed.sequence).contains(&end) {
            return Err(Error::Corruption(
                "approval cut outside durable prefix".into(),
            ));
        }
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: state.checkpointed,
            end,
        })
    }

    fn read(&mut self) -> Result<Option<Record>> {
        if self.cursor.sequence == self.end {
            return Ok(None);
        }
        let mut record = self
            .shard
            .record(self.cursor.sequence + 1, self.checkpoint)?
            .ok_or_else(|| {
                Error::Corruption("Store approval proof missing from recovered lane".into())
            })?;
        self.cursor = self.shard.advance(self.cursor, record.extent())?;
        record.cut = self.cursor;
        Ok(Some(record))
    }
}

fn merge(
    streams: &mut [Replay<'_>; 2],
    maximum: usize,
    mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<bool>,
) -> Result<(usize, u64, u64, [Cursor; 2])> {
    let mut ends = streams.each_ref().map(|stream| stream.cursor);
    let mut heads = [streams[0].read()?, streams[1].read()?];
    let mut count = 0;
    let mut last_order = 0;
    let mut last_term = 0;
    while count < maximum {
        let Some(lane) = next_lane(&heads)? else {
            break;
        };
        let record = heads[lane].take().expect("selected approval record");
        let decision = Decision::decode(&record)?;
        if decision.order <= last_order {
            return Err(Error::Corruption(
                "Store approval order repeated or reversed".into(),
            ));
        }
        if decision.term < last_term {
            return Err(Error::Corruption("Store approval term reversed".into()));
        }
        let order = decision.order;
        let term = decision.term;
        let payload = Payload {
            lane,
            shard: streams[lane].shard,
            extent: record.extent(),
            sequence: record.sequence(),
        };
        if !apply(payload, &record, decision)? {
            break;
        }
        last_order = order;
        last_term = term;
        ends[lane] = record.cut;
        drop(record);
        count += 1;
        if count < maximum {
            heads[lane] = streams[lane].read()?;
        }
    }
    Ok((count, last_order, last_term, ends))
}

fn stamp_gja2(
    dst: &mut [u8],
    order: u64,
    epoch: u64,
    term: u64,
    origin_incarnation: [u8; 16],
    origin_sequence: u64,
) {
    dst[..4].copy_from_slice(REPLICATED_MAGIC);
    dst[4..12].copy_from_slice(&order.to_be_bytes());
    dst[12..20].copy_from_slice(&epoch.to_be_bytes());
    dst[20..28].copy_from_slice(&term.to_be_bytes());
    dst[28..44].copy_from_slice(&origin_incarnation);
    dst[44..REPLICATED_HEADER].copy_from_slice(&origin_sequence.to_be_bytes());
}

fn derive_operation_id(incarnation: [u8; 16], sequence: u64, part: u8) -> u128 {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/journal/operation/v1");
    hash.update(&incarnation);
    hash.update(&sequence.to_be_bytes());
    if part != 0 {
        hash.update(&[part]);
    }
    u128::from_be_bytes(hash.finalize().as_bytes()[..16].try_into().unwrap()) >> 1
}

fn checkpoint_key(lanes: &[Shard; 2]) -> [u8; 32] {
    let mut key = *b"\x80volume/approval-checkpoint/\x00\x00\x00\x00";
    let mut ids = lanes.each_ref().map(|lane| lane.identity.shard);
    ids.sort_unstable();
    key[28..30].copy_from_slice(&ids[0].to_be_bytes());
    key[30..].copy_from_slice(&ids[1].to_be_bytes());
    key
}

fn decode_checkpoint_cursor(value: Option<&[u8]>) -> Result<(u64, u64)> {
    let Some(value) = value else {
        return Ok((0, 0));
    };
    match value.len() {
        8 => {
            let order = u64::from_be_bytes(value.try_into().unwrap());
            if order == 0 {
                return Err(Error::Corruption(
                    "invalid approval checkpoint order".into(),
                ));
            }
            Ok((order, 0))
        }
        16 => {
            let order = u64::from_be_bytes(value[..8].try_into().unwrap());
            let term = u64::from_be_bytes(value[8..].try_into().unwrap());
            if order == 0 || term == 0 {
                return Err(Error::Corruption(
                    "invalid replicated approval checkpoint cursor".into(),
                ));
            }
            Ok((order, term))
        }
        _ => Err(Error::Corruption(
            "invalid approval checkpoint order".into(),
        )),
    }
}

fn next_lane(heads: &[Option<Record>; 2]) -> Result<Option<usize>> {
    match heads {
        [Some(left), Some(right)] => {
            let left = Decision::decode(left)?.order;
            let right = Decision::decode(right)?.order;
            if left == right {
                return Err(Error::Corruption("Store approval order repeated".into()));
            }
            Ok(Some(usize::from(left > right)))
        }
        [Some(_), None] => Ok(Some(0)),
        [None, Some(_)] => Ok(Some(1)),
        [None, None] => Ok(None),
    }
}
