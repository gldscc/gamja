//! One durable decision order across the Store's independent physical append lanes.
use crate::journal::format::Cursor;
use crate::journal::{Append, BUFFER_CHARGE, MAX_MUTATION_BYTES, PublishedRecord, Record, Shard};
use crate::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

const HEADER: usize = 20;
const MAGIC: &[u8; 4] = b"GJA1";

/// Reuses the Store's two existing append slots. Lane numbers here describe
/// local proof streams and have no relationship to the distributed owner map.
pub struct ApprovalJournal {
    lanes: [Shard; 2],
    active: AtomicU8,
    order: AtomicU64,
}

struct Lane<'a> {
    active: &'a AtomicU8,
    index: usize,
}

impl Drop for Lane<'_> {
    fn drop(&mut self) {
        self.active.fetch_and(!(1 << self.index), Ordering::Release);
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
    /// The caller opens both shards from the same durable checkpoint before
    /// accepting I/O. The checkpoint's high order may exceed some pending
    /// orders when earlier independent transactions finished out of order.
    pub fn recover(
        lanes: [Shard; 2],
        checkpoint_order: u64,
        mut apply: impl FnMut(usize, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Self> {
        if !Arc::ptr_eq(&lanes[0].store, &lanes[1].store)
            || lanes[0].identity.shard == lanes[1].identity.shard
        {
            return Err(Error::InvalidArgument(
                "approval lanes must be distinct in one Store",
            ));
        }
        let _memory = lanes[0].store.reserve_memory(lanes.len() * BUFFER_CHARGE)?;
        let mut streams = [Replay::new(&lanes[0])?, Replay::new(&lanes[1])?];
        let mut heads = [streams[0].read()?, streams[1].read()?];
        let mut last_replayed = 0;
        while let Some(lane) = next_lane(&heads)? {
            let record = heads[lane].take().expect("selected approval record");
            let decision = Decision::decode(&record)?;
            if decision.order <= last_replayed {
                return Err(Error::Corruption(
                    "Store approval order repeated or reversed".into(),
                ));
            }
            last_replayed = decision.order;
            apply(lane, &record, decision)?;
            heads[lane] = streams[lane].read()?;
        }
        Ok(Self {
            lanes,
            active: AtomicU8::new(0),
            order: AtomicU64::new(checkpoint_order.max(last_replayed)),
        })
    }

    /// `encoded` is caller-owned budgeted scratch. Its first HEADER_BYTES are
    /// reserved for the durable envelope and the remaining bytes are the logical edits.
    /// The executor keeps the receipt until projection of the published decision settles.
    pub fn approve(
        &self,
        epoch: u64,
        encoded: &mut [u8],
        stage: impl for<'a> FnOnce(&'a Shard) -> Result<Append<'a>>,
    ) -> Result<(usize, PublishedRecord)> {
        if !(HEADER + 1..=MAX_MUTATION_BYTES).contains(&encoded.len()) {
            return Err(Error::InvalidArgument(
                "approval decision outside proof size bound",
            ));
        }
        let lane = self.claim_lane()?;
        let shard = &self.lanes[lane.index];
        // Allocate only once this append owns its physical writer. Orders within
        // one lane are monotone even if different lanes stabilize out of order.
        let append = stage(shard)?;
        if !std::ptr::eq(append.shard, shard) {
            return Err(Error::InvalidArgument(
                "prepared append belongs to another approval lane",
            ));
        }
        let order = self
            .order
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |order| {
                order.checked_add(1)
            })
            .map_err(|_| Error::ResourceExhausted("Store approval order exhausted".into()))?
            + 1;
        encoded[..4].copy_from_slice(MAGIC);
        encoded[4..12].copy_from_slice(&order.to_be_bytes());
        encoded[12..HEADER].copy_from_slice(&epoch.to_be_bytes());
        Ok((lane.index, append.publish(encoded)?))
    }

    fn claim_lane(&self) -> Result<Lane<'_>> {
        let mask = (1 << self.lanes.len()) - 1;
        let previous = self
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let available = !current & mask;
                (available != 0).then(|| current | (1 << available.trailing_zeros()))
            })
            .map_err(|_| Error::ResourceExhausted("Store approval lanes are busy".into()))?;
        Ok(Lane {
            active: &self.active,
            index: (!previous & mask).trailing_zeros() as usize,
        })
    }
}

struct Replay<'a> {
    shard: &'a Shard,
    checkpoint: u64,
    cursor: Cursor,
    end: u64,
}

impl<'a> Replay<'a> {
    fn new(shard: &'a Shard) -> Result<Self> {
        let state = shard.state()?;
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: state.checkpointed,
            end: state.committed.sequence,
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
