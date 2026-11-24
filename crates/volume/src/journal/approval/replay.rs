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
const MAGIC: &[u8; 4] = b"GJA1";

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
    visible: [AtomicU64; 2],
    checkpoint: Mutex<()>,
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
    pub mutation: &'a [u8],
}

impl<'a> Decision<'a> {
    pub const HEADER_BYTES: usize = HEADER;

    pub fn decode(record: &'a Record) -> Result<Self> {
        let bytes = record.mutation();
        if bytes.len() <= HEADER || &bytes[..4] != MAGIC {
            return Err(Error::Corruption("invalid Store approval decision".into()));
        }
        let order = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
        let epoch = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        if order == 0 {
            return Err(Error::Corruption("invalid Store approval order".into()));
        }
        Ok(Self {
            order,
            epoch,
            mutation: &bytes[HEADER..],
        })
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
        let checkpoint_order = decode_checkpoint_order(snapshot.get(&key)?.as_deref())?;
        if checkpoint_order == 0 && streams.iter().any(|stream| stream.cursor.sequence != 0) {
            return Err(Error::Corruption(
                "approval checkpoint is missing its order".into(),
            ));
        }
        drop(snapshot);
        let _memory = lanes[0].store.reserve_memory(lanes.len() * BUFFER_CHARGE)?;
        let (_, last_replayed, _) =
            merge(&mut streams, usize::MAX, |payload, record, decision| {
                apply(payload, record, decision).map(|()| true)
            })?;
        Ok(Self {
            lanes,
            active: AtomicU8::new(0),
            order: AtomicU64::new(checkpoint_order.max(last_replayed)),
            visible: visible.map(AtomicU64::new),
            checkpoint: Mutex::new(()),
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
        let (count, last_order, ends) = merge(&mut streams, maximum, |lane, record, decision| {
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
        let previous_order = decode_checkpoint_order(tx.get(&key)?.as_deref())?;
        tx.put(&key, &previous_order.max(last_order).to_be_bytes())?;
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

    pub(super) fn store(&self) -> &crate::Store {
        &self.lanes[0].store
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
) -> Result<(usize, u64, [Cursor; 2])> {
    let mut ends = streams.each_ref().map(|stream| stream.cursor);
    let mut heads = [streams[0].read()?, streams[1].read()?];
    let mut count = 0;
    let mut last_order = 0;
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
        let order = decision.order;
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
        ends[lane] = record.cut;
        drop(record);
        count += 1;
        if count < maximum {
            heads[lane] = streams[lane].read()?;
        }
    }
    Ok((count, last_order, ends))
}

fn checkpoint_key(lanes: &[Shard; 2]) -> [u8; 32] {
    let mut key = *b"\x80volume/approval-checkpoint/\x00\x00\x00\x00";
    let mut ids = lanes.each_ref().map(|lane| lane.identity.shard);
    ids.sort_unstable();
    key[28..30].copy_from_slice(&ids[0].to_be_bytes());
    key[30..].copy_from_slice(&ids[1].to_be_bytes());
    key
}

fn decode_checkpoint_order(value: Option<&[u8]>) -> Result<u64> {
    let Some(value) = value else {
        return Ok(0);
    };
    let order = u64::from_be_bytes(
        value
            .try_into()
            .map_err(|_| Error::Corruption("invalid approval checkpoint order".into()))?,
    );
    if order == 0 {
        return Err(Error::Corruption(
            "invalid approval checkpoint order".into(),
        ));
    }
    Ok(order)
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
