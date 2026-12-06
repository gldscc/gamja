//! Block's range decisions for the shared Store approval engine.
mod record;

use super::{
    Access, MAX_BLOCK_IO_BYTES, NativeBlockShard, SECTOR_BYTES, SECTOR_KEY_BYTES, Scope, VolumeId,
    checked_end,
};
use crate::approval::{
    Footprint, Resource,
    slot_window::{SlotEntry, SlotWindow},
};
use bytes::Bytes;
use contracts::routing::ShardId;
use model::{Error, Result};
use record::{Entry, MAX_SECTORS, REFERENCE_BYTES, Range, SectorReference};
use std::sync::Arc;
use volume::{
    Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access as RangeAccess, BatchPublication, Checkpoint, Decision, Payload},
    },
};

pub(super) use record::SectorReference as ApprovedSector;

/// Route a durable Store decision to the Block projection and checkpoint codec.
pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(record::KIND)
}
pub(crate) const ROOT_PREFIX: &[u8] = super::format::PREFIX;

pub(crate) fn checkpointed_reference(key: &[u8], value: &[u8]) -> Result<Option<volume::Address>> {
    if key.len() != SECTOR_KEY_BYTES || !key.starts_with(ROOT_PREFIX) {
        return Ok(None);
    }
    let Some(reference) = SectorReference::decode(value)? else {
        return Ok(None);
    };
    let index = model::binary::read_u64_be(&key[super::SCOPE_BYTES..])?;
    if index >= u64::MAX / SECTOR_BYTES as u64
        || !volume::journal::is_segment_address(reference.address)
    {
        return Err(Error::Corruption(
            "invalid checkpointed Block approval reference".into(),
        ));
    }
    Ok(Some(reference.address))
}

pub fn barrier(access: Access) -> Footprint {
    volume_barrier(access.shard, access.volume)
}

pub(crate) fn volume_barrier(shard: ShardId, volume: VolumeId) -> Footprint {
    Footprint::Single([RangeAccess {
        resource: Resource::Block(shard.0, volume.0),
        start: 0,
        end: u64::MAX,
        write: true,
    }])
}

pub(crate) fn validate_barrier(
    owner: &NativeBlockShard,
    view: &View,
    access: Access,
) -> Result<()> {
    view.check_owner(owner)?;
    owner.checked_journal_scope(access)?;
    Ok(())
}

fn resource(access: Access) -> Resource {
    Resource::Block(access.shard.0, access.volume.0)
}

/// A logical range can be admitted as soon as the request header is available.
pub struct Request {
    access: Access,
    span: Range,
}

impl Request {
    pub fn new(access: Access, offset: u64, bytes: usize) -> Result<Self> {
        access.volume.validate()?;
        access.attachment.validate()?;
        if bytes > MAX_BLOCK_IO_BYTES {
            return Err(Error::InvalidArgument(
                "Block approval exceeds transfer bound".into(),
            ));
        }
        checked_end(u64::MAX, offset, bytes)?;
        let span = Range {
            shard: access.shard,
            volume: access.volume,
            first: offset / SECTOR_BYTES as u64,
            count: bytes / SECTOR_BYTES,
        };
        Ok(Self { access, span })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::Single([RangeAccess {
            resource: resource(self.access),
            start: self.span.first,
            end: self.span.end(),
            write: true,
        }])
    }

    /// Encode integrity proofs before acquiring a physical approval lane.
    /// The ingress caller retains its byte credit for the owned body.
    pub fn prepare(self, owner: &NativeBlockShard, body: Option<Bytes>) -> Result<Mutation> {
        let bytes = self.span.count * SECTOR_BYTES;
        owner.check_transfer(bytes)?;
        owner.access_scope(self.access)?;
        if body.as_ref().is_some_and(|data| data.len() != bytes) {
            return Err(Error::InvalidArgument(
                "Block body length differs from admitted range".into(),
            ));
        }
        let cost = range_checkpoint_cost(self.span.count);
        if !cost.fits(owner.store.limits().write_limit()) {
            return Err(volume::journal::approval::ApprovalJournal::request_unfit(
                "Block",
            ));
        }
        let size = Decision::HEADER_BYTES + self.span.encoded_len(body.is_some());
        let memory = owner.store.reserve_memory(size)?;
        let mut encoded = Vec::new();
        encoded.try_reserve_exact(size).map_err(|_| {
            Error::ResourceExhausted("Block approval descriptor allocation failed".into())
        })?;
        encoded.resize(size, 0);
        self.span
            .encode(body.as_deref(), &mut encoded[Decision::HEADER_BYTES..]);
        Ok(Mutation {
            request: self,
            body,
            encoded,
            memory,
        })
    }
}

pub struct Mutation {
    request: Request,
    body: Option<Bytes>,
    encoded: Vec<u8>,
    memory: MemoryLease,
}

/// Validated Block mutation split into staging buffers and projection context for group commit.
pub struct PreparedStage {
    body: Option<Bytes>,
    encoded: Vec<u8>,
    epoch: u64,
    _memory: MemoryLease,
}

pub struct PreparedContext {
    access: Access,
    offset: u64,
    bytes: usize,
}

impl PreparedStage {
    pub fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (
            self.epoch,
            &mut self.encoded,
            self.body.as_deref().unwrap_or_default(),
        )
    }
}

impl PreparedContext {
    pub fn project(&self, view: &View, payload: Payload<'_>, record: &Record) -> Result<()> {
        view.project(payload, record, Decision::decode(record)?)
    }

    pub fn record_access(&self, owner: &NativeBlockShard) {
        owner.record_access(self.access, self.offset, self.bytes);
    }
}

impl Mutation {
    /// Validate ownership, attachment/epoch scope, and capacity before lane sequence assignment.
    pub fn prepare_batch(
        self,
        owner: &NativeBlockShard,
        view: &View,
        publication: &BatchPublication<'_>,
    ) -> Result<(PreparedStage, PreparedContext)> {
        view.check_owner(owner)?;
        if !publication.belongs_to(&owner.store) || !owner.store.owns_memory_lease(&self.memory) {
            return Err(Error::Conflict(
                "Block request was dispatched by a different Store".into(),
            ));
        }
        let bytes = self.request.span.count * SECTOR_BYTES;
        let offset = self.request.span.first * SECTOR_BYTES as u64;
        let (_, capacity) = owner.checked_journal_scope(self.request.access)?;
        checked_end(capacity, offset, bytes)?;
        let stage = PreparedStage {
            body: self.body,
            encoded: self.encoded,
            epoch: self.request.access.owner_epoch.0,
            _memory: self.memory,
        };
        let context = PreparedContext {
            access: self.request.access,
            offset,
            bytes,
        };
        Ok((stage, context))
    }
}

/// A bounded read overlay keyed by physical proof slot. The journal cannot
/// reuse a slot until the old decision is present in the checkpoint tree.
pub struct View {
    entries: SlotWindow<Arc<Published>>,
    store: Arc<Store>,
    _pin_cache: Arc<crate::branch::BranchPinPresenceCache>,
}

struct Published {
    incarnation: [u8; 16],
    sequence: u64,
    entry: Entry,
}

impl SlotEntry for Published {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[derive(Clone, Copy)]
struct Projected {
    order: u64,
    sector: Option<SectorReference>,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let entries = SlotWindow::new(store.clone(), "Block approval projection")?;
        let pin_cache = crate::branch::pin_cache_for_store(store.id());
        Ok(Self {
            entries,
            store,
            _pin_cache: pin_cache,
        })
    }

    fn check_owner(&self, owner: &NativeBlockShard) -> Result<()> {
        if !Arc::ptr_eq(&self.store, &owner.store) {
            return Err(Error::Conflict(
                "Block approval view requires this Store's Block owner".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn has_pending_volume(&self, shard: ShardId, volume: VolumeId) -> Result<bool> {
        self.entries.any(|published| {
            published.entry.span.shard == shard && published.entry.span.volume == volume
        })
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        self.entries.check_payload(&payload)?;
        let entry = Entry::decode(&payload, record, decision)?;
        self.entries.insert(
            &payload,
            record,
            Arc::new(Published {
                incarnation: payload.incarnation(),
                sequence: record.sequence(),
                entry,
            }),
        )
    }

    /// Retire only projections covered by the committed root. Slot reuse can
    /// race with this cleanup, so test the incarnation and sequence again.
    pub fn retire(&self, cut: &Checkpoint) -> Result<()> {
        self.entries.retire(cut)
    }

    pub fn read(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        output: &mut [u8],
    ) -> Result<()> {
        self.check_owner(owner)?;
        owner.check_transfer(output.len())?;
        let scope = owner.access_scope(access)?;
        let first = offset / SECTOR_BYTES as u64;
        let end = checked_end(u64::MAX, offset, output.len())? / SECTOR_BYTES as u64;
        let mut plan = [None::<Projected>; MAX_SECTORS];
        let (snapshot, _) = self.entries.snapshot_and_read(
            || (),
            |entries| {
                // Capture the root while proof-slot replacement is excluded. A slot
                // already replaced in this view has its older value in that root.
                for entry in entries
                    .iter()
                    .flatten()
                    .map(|published| &published.entry)
                    .filter(|entry| {
                        entry.span.shard == access.shard
                            && entry.span.volume == access.volume
                            && entry.span.first < end
                            && entry.span.end() > first
                    })
                {
                    for index in first.max(entry.span.first)..end.min(entry.span.end()) {
                        let selected = &mut plan[(index - first) as usize];
                        if selected.is_none_or(|previous| previous.order < entry.order) {
                            *selected = Some(Projected {
                                order: entry.order,
                                sector: entry.sector(index),
                            });
                        }
                    }
                }
                Ok(())
            },
        )?;
        let state = owner.load_state(snapshot.get(scope.key())?)?;
        state.check_access(access)?;
        checked_end(state.bytes, offset, output.len())?;
        owner.record_read_access(access, offset, output.len());
        let capacity = state.bytes / SECTOR_BYTES as u64;
        let mut cold = super::tier::ReadFrames::default();
        for (index, sector) in output
            .as_chunks_mut::<SECTOR_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            match plan[index] {
                Some(Projected {
                    sector: Some(reference),
                    ..
                }) => reference.read(&snapshot, sector)?,
                Some(Projected { sector: None, .. }) => sector.fill(0),
                None => match snapshot.get(&scope.sector(first + index as u64))? {
                    Some(value) => cold.sector(
                        &snapshot,
                        super::tier::SectorRead {
                            slab: owner.slab.as_ref(),
                            scope: &scope,
                            index: first + index as u64,
                            limit: capacity,
                        },
                        &value,
                        sector,
                    )?,
                    None => sector.fill(0),
                },
            }
        }
        Ok(())
    }
}

fn range_checkpoint_cost(sectors: usize) -> WriteCost {
    WriteCost {
        operations: sectors + 3,
        // Two cursor keys/values and the paired order key/value use fewer than 256 bytes.
        bytes: sectors * (SECTOR_KEY_BYTES + REFERENCE_BYTES) + 256,
    }
}

/// Materialize the approved range using canonical payload addresses. Both
/// lane cursors and these edits advance in the executor's same transaction.
/// Returns `Ok((tx, false))` without mutating `tx` when the next record would
/// exceed the transaction write budget, allowing clean batch splits.
pub fn checkpoint<'store>(
    mut tx: Transaction<'store>,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    let entry = Entry::decode(&payload, record, decision)?;
    let pinned = crate::branch::has_any_branch_pins_cached_tx(&mut tx)?;
    let cost = if pinned {
        WriteCost {
            operations: entry.span.count * 2 + 3,
            bytes: entry.span.count * (SECTOR_KEY_BYTES * 2 + REFERENCE_BYTES * 2 + 32) + 256,
        }
    } else {
        range_checkpoint_cost(entry.span.count)
    };
    if tx.write_cost().operations > 0 && !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    entry.checkpoint(&mut tx, pinned)?;
    Ok((tx, true))
}

#[cfg(test)]
mod tests;
