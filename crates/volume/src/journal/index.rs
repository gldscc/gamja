//! Exact lookup and bounded ordered scans across a shard's COW checkpoint and live journal.
use super::{
    Append, Cursor, Extent, MAX_MUTATION_BYTES, PublishedRecord, Record, SLOTS, Shard,
    format::corrupt,
};
use crate::{
    Error, PAGE_BYTES, Result, Snapshot, Transaction, Value,
    budget::{MemoryLease, WriteCost},
    tree::Mutation,
};
use std::{
    collections::BTreeMap,
    mem::size_of,
    sync::{
        MutexGuard, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

mod live;
mod mutation;
mod ordered;
mod pages;
#[cfg(feature = "journal-pipeline-experiment")]
mod pipeline;
mod reclaim;
use live::Live;
use mutation::{DELETE, MAX_KEY, PUT, decode, encode_pair, validate_key};
pub use pages::CheckpointedPages;
#[cfg(feature = "journal-pipeline-experiment")]
pub use pipeline::{
    PipelineCheckpointPlan, PipelinePageIndex, PipelineReuseScan, PipelineReuseWindow,
};

const PREFIX: &[u8] = b"\x81volume/shard-index/";
const SCOPED_KEY_BYTES: usize = PREFIX.len() + 16 + live::KEY_BYTES;
type PageWrite<'a> = dyn FnMut(&[u8], Option<&[u8; PAGE_BYTES]>) -> Result<()> + 'a;

enum Location {
    Extent(Extent),
    Base(Value),
}

/// A shard whose publication mutations are exact index keys. A checkpoint stores references to
/// the immutable payload extents; it does not read or reappend the payload.
pub struct Index {
    shard: Shard,
    prefix: [u8; PREFIX.len() + 16],
    live: Option<RwLock<Live>>,
    ordered_checkpoint_preparations: AtomicU64,
}

pub struct IndexPage {
    entries: Vec<(Vec<u8>, Extent)>,
    _memory: MemoryLease,
}

/// A Store-budgeted checkpoint prefix captured from one live index owner.
pub struct ProjectedCheckpoint {
    owner: u64,
    start: Cursor,
    end: Cursor,
    edits: Vec<(live::Key, Option<Extent>)>,
    _memory: MemoryLease,
}

struct CheckpointEdit {
    key: [u8; SCOPED_KEY_BYTES],
    length: usize,
    value: Option<[u8; Extent::ENCODED_BYTES]>,
}

impl IndexPage {
    pub fn entries(&self) -> &[(Vec<u8>, Extent)] {
        &self.entries
    }
}

struct View {
    base: Snapshot,
    cut: u64,
    published: u64,
}

impl Index {
    /// The caller must dedicate this shard to mutations written through this index.
    pub fn new(shard: Shard) -> Self {
        let mut prefix = [0; PREFIX.len() + 16];
        prefix[..PREFIX.len()].copy_from_slice(PREFIX);
        prefix[PREFIX.len()..].copy_from_slice(&shard.identity.incarnation);
        Self {
            shard,
            prefix,
            live: None,
            ordered_checkpoint_preparations: AtomicU64::new(0),
        }
    }

    pub fn ordered_checkpoint_preparations(&self) -> u64 {
        self.ordered_checkpoint_preparations.load(Ordering::Relaxed)
    }

    /// Rebuild a fixed latest-key table for keys up to 64 bytes. The reserved memory
    /// depends on the journal window, independent of the checkpoint tree's size.
    pub fn with_live_projection(shard: Shard) -> Result<Self> {
        let live = Live::replay(&shard)?;
        let mut index = Self::new(shard);
        index.live = Some(live);
        Ok(index)
    }

    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<PublishedRecord> {
        let (mutation, _memory) = self.encode_mutation(PUT, key)?;
        self.publish(self.shard.append(value)?, &mutation)
    }

    /// Approve two distinct writes under one sequence and one pair of durability barriers.
    /// Both payloads stay in the original extent. Each key gets its own checked range.
    pub fn put_pair(
        &self,
        [(first_key, first), (second_key, second)]: [(&[u8], &[u8]); 2],
    ) -> Result<PublishedRecord> {
        self.validate_write_key(first_key)?;
        self.validate_write_key(second_key)?;
        // An acknowledged decision must fit in at least a one-record checkpoint.
        let materialize = WriteCost {
            operations: 2,
            bytes: first_key
                .len()
                .saturating_add(second_key.len())
                .saturating_add(2 * (self.prefix.len() + Extent::ENCODED_BYTES)),
        };
        (materialize + self.shard.checkpoint_cost())
            .check(self.shard.store.limits().write_limit())?;
        let (mutation, _memory) = encode_pair(
            &self.shard.store,
            [(first_key, first), (second_key, second)],
        )?;
        self.publish(
            self.shard.append_frame_pair([
                (b"".as_slice(), std::iter::once(first)),
                (b"".as_slice(), std::iter::once(second)),
            ])?,
            &mutation,
        )
    }

    pub fn delete(&self, key: &[u8]) -> Result<()> {
        let (mutation, _memory) = self.encode_mutation(DELETE, key)?;
        self.publish(self.shard.append_empty_index_edit()?, &mutation)?;
        Ok(())
    }

    pub fn read(&self, extent: Extent, out: &mut [u8]) -> Result<()> {
        self.shard.read_payload(extent, out)
    }

    /// The checkpoint gate pins the bounded journal interval. It is independent of publication.
    fn view(&self) -> Result<(std::sync::MutexGuard<'_, ()>, View)> {
        let gate = self
            .shard
            .checkpointer
            .lock()
            .map_err(|_| corrupt("shard checkpoint lock poisoned"))?;
        self.shard.healthy()?;
        let base = self.shard.store.snapshot()?;
        let cut = self.shard.checkpoint_sequence(&base)?;
        let published = self.live.as_ref().map_or_else(
            || Ok(self.shard.published_sequence.load(Ordering::Acquire)),
            |live| {
                live.read()
                    .map(|live| live.sequence())
                    .map_err(|_| corrupt("live index lock poisoned"))
            },
        )?;
        if published
            .checked_sub(cut)
            .is_none_or(|distance| distance > SLOTS)
        {
            return Err(corrupt("invalid live publication interval"));
        }
        Ok((
            gate,
            View {
                base,
                cut,
                published,
            },
        ))
    }

    fn pending(&self, view: &View, sequence: u64) -> Result<Record> {
        self.shard
            .record(sequence, view.cut)?
            .ok_or_else(|| corrupt("index publication is missing"))
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Extent>> {
        self.locate(key)?
            .map(|location| match location {
                Location::Extent(extent) => Ok(extent),
                Location::Base(raw) => Extent::decode(&raw),
            })
            .transpose()
    }

    /// Read one page from this dedicated page index, including large-write COW values.
    pub fn read_page_value(&self, key: &[u8], out: &mut [u8; PAGE_BYTES]) -> Result<bool> {
        let Some(location) = self.locate(key)? else {
            return Ok(false);
        };
        let extent = match location {
            Location::Base(raw) if raw.len() == PAGE_BYTES => {
                out.copy_from_slice(&raw);
                return Ok(true);
            }
            Location::Base(raw) => Extent::decode(&raw)?,
            Location::Extent(extent) => extent,
        };
        self.read(extent, out)?;
        Ok(true)
    }

    /// Atomic wide-write fallback. The journal must already be fully checkpointed.
    pub fn update_checkpointed_pages(
        &self,
        apply: impl FnOnce(&mut PageWrite<'_>) -> Result<()>,
    ) -> Result<()> {
        let _writer = self.shard.lock_writer()?;
        if self.pending_approvals()? != 0 {
            return Err(Error::Conflict(
                "page index still has pending approvals".into(),
            ));
        }
        self.shard
            .store
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                apply(&mut |key, body| {
                    self.validate_write_key(key)?;
                    let _memory = self
                        .shard
                        .store
                        .reserve_memory(self.prefix.len() + key.len())?;
                    let key = self.base_key(key);
                    match body {
                        Some(page) => tx.put(&key, page),
                        None => tx.delete(&key),
                    }
                })
            })
    }

    pub fn page_key_overhead(&self) -> usize {
        self.prefix.len()
    }

    pub fn pending_approvals(&self) -> Result<u64> {
        let state = self.shard.state()?;
        Ok(state.committed.sequence - state.checkpointed.sequence)
    }

    fn locate(&self, key: &[u8]) -> Result<Option<Location>> {
        validate_key(key)?;
        if let Some(live) = &self.live {
            let live = live
                .read()
                .map_err(|_| corrupt("live index lock poisoned"))?;
            self.shard.healthy()?;
            if let Some(hit) = live.get(key) {
                let _permit = self.shard.store.admit(crate::transaction::Kind::View)?;
                return Ok(hit.map(Location::Extent));
            }
            // Take the snapshot before releasing the projection. A miss after prune
            // must see the checkpoint that made its old projection entry redundant.
            let base = self.shard.store.snapshot()?;
            drop(live);
            let _memory = self
                .shard
                .store
                .reserve_memory(self.prefix.len() + key.len())?;
            return Ok(base.get(&self.base_key(key))?.map(Location::Base));
        }
        let _memory = self
            .shard
            .store
            .reserve_memory(super::BUFFER_CHARGE + self.prefix.len() + key.len())?;
        let (_gate, view) = self.view()?;
        for distance in 0..view.published - view.cut {
            let record = self.pending(&view, view.published - distance)?;
            for (candidate, extent) in decode(&record)?.into_iter().flatten() {
                if candidate == key {
                    return Ok(extent.map(Location::Extent));
                }
            }
        }
        Ok(view.base.get(&self.base_key(key))?.map(Location::Base))
    }

    /// Return the first `limit` live keys strictly after `after`, in byte order.
    /// At most one fixed journal window of tombstones can hide checkpoint entries.
    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<IndexPage> {
        if let Some(after) = after {
            validate_key(after)?;
        }
        if limit == 0 || limit > SLOTS as usize {
            return Err(Error::InvalidArgument(
                "shard index scan limit outside journal window",
            ));
        }
        let base_limit = limit + SLOTS as usize;
        let charge = super::BUFFER_CHARGE
            + self.prefix.len()
            + MAX_KEY
            + (base_limit + SLOTS as usize) * MAX_KEY
            + (base_limit + 2 * SLOTS as usize) * (size_of::<Extent>() + 128);
        let mut memory = self.shard.store.reserve_memory(charge)?;
        let (_gate, view) = self.view()?;
        let mut map = BTreeMap::new();
        let scan = view
            .base
            .scan(Some(&self.base_key(after.unwrap_or_default())), base_limit)?;
        for (key, value) in &scan.entries {
            let Some(key) = key.strip_prefix(self.prefix.as_slice()) else {
                break;
            };
            validate_key(key)?;
            map.insert(key.to_vec(), Extent::decode(value)?);
        }
        drop(scan);
        for distance in 1..=view.published - view.cut {
            let record = self.pending(&view, view.cut + distance)?;
            for (key, extent) in decode(&record)?.into_iter().flatten() {
                if after.is_some_and(|after| key <= after) {
                    continue;
                }
                match extent {
                    Some(extent) => {
                        map.insert(key.to_vec(), extent);
                    }
                    None => {
                        map.remove(key);
                    }
                }
            }
        }
        let mut entries = Vec::with_capacity(limit.min(map.len()));
        entries.extend(map.into_iter().take(limit));
        let bytes = size_of::<IndexPage>()
            + entries.capacity() * size_of::<(Vec<u8>, Extent)>()
            + entries
                .iter()
                .map(|(key, _)| key.capacity() + 128)
                .sum::<usize>();
        memory.resize(bytes)?;
        Ok(IndexPage {
            entries,
            _memory: memory,
        })
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<usize> {
        self.shard.validate_checkpoint_maximum(maximum)?;
        let through = self.visible_sequence()?;
        if self.live.is_some() {
            let _checkpoint = self.try_checkpoint_gate()?;
            let (start, end) = self.shard.checkpoint_range(maximum, through)?;
            if start.sequence >= end {
                return Ok(0);
            }
            if let Some(plan) = self.ordered_projection(start, end)? {
                return self.apply_projection(&plan, Duration::from_secs(2));
            }
        }
        let count = self
            .shard
            .checkpoint_through(maximum, through, |tx, record| {
                for (key, extent) in decode(record)?.into_iter().flatten() {
                    let key = self.base_key(key);
                    match extent {
                        Some(extent) => tx.put(&key, &extent.encode())?,
                        None => tx.delete(&key)?,
                    }
                }
                Ok(())
            })?;
        if count != 0
            && let Some(live) = &self.live
        {
            let cut = self.shard.state()?.checkpointed.sequence;
            live.write()
                .map_err(|_| corrupt("live index lock poisoned"))?
                .prune(cut);
        }
        Ok(count)
    }

    fn visible_sequence(&self) -> Result<u64> {
        self.live.as_ref().map_or_else(
            || Ok(u64::MAX),
            |live| {
                live.read()
                    .map(|live| live.sequence())
                    .map_err(|_| corrupt("live index lock poisoned"))
            },
        )
    }

    /// Materialize the complete live window without rereading approvals when it fits.
    /// A partial cut must use ordered history because a later edit may shadow it.
    pub fn checkpoint_projected(&self, maximum: usize) -> Result<usize> {
        self.shard.validate_checkpoint_maximum(maximum)?;
        {
            let _checkpoint = self.try_checkpoint_gate()?;
            if let Some(plan) = self.snapshot_projection(maximum)? {
                return self.apply_projection(&plan, Duration::from_secs(2));
            }
            if self.pending_approvals()? == 0 {
                return Ok(0);
            }
        }
        self.checkpoint(maximum)
    }

    /// Relieve a full publication window in one commit when its actual edits fit.
    /// Refusal leaves the caller free to consume its existing smaller checkpoint.
    pub fn try_checkpoint_full_window(&self) -> Result<Option<usize>> {
        let _checkpoint = self.try_checkpoint_gate()?;
        if self.pending_approvals()? != SLOTS {
            return Ok(None);
        }
        let plan = match self.snapshot_projection(SLOTS as usize) {
            Ok(Some(plan)) => plan,
            Ok(None) | Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut prepared = false;
        let result = self.with_projected_edits(&plan, |edits| {
            prepared = true;
            // A timed-out writer admission must not start another wait through the fallback.
            let tx = self.shard.store.begin_write_wait(Duration::from_secs(2))?;
            match self.apply_projection_in(&plan, edits, tx) {
                Err(Error::ResourceExhausted(_)) if !self.shard.fenced.load(Ordering::Acquire) => {
                    Ok(None)
                }
                result => result.map(Some),
            }
        });
        match result {
            Err(Error::ResourceExhausted(_)) if !prepared => Ok(None),
            result => result,
        }
    }

    pub fn prepare_projected_checkpoint(
        &self,
        maximum: usize,
    ) -> Result<Option<ProjectedCheckpoint>> {
        self.shard.validate_checkpoint_maximum(maximum)?;
        let _checkpoint = self.try_checkpoint_gate()?;
        self.snapshot_projection(maximum)
    }

    /// Prepare either a complete live projection or an ordered, bounded prefix.
    /// A caller can retry the returned plan without rereading the publication pages.
    pub fn prepare_checkpoint_prefix(&self, maximum: usize) -> Result<Option<ProjectedCheckpoint>> {
        self.shard.validate_checkpoint_maximum(maximum)?;
        if self.live.is_none() {
            return Ok(None);
        }
        let _checkpoint = self.try_checkpoint_gate()?;
        if let Some(plan) = self.snapshot_projection(maximum)? {
            return Ok(Some(plan));
        }
        let (start, end) = self
            .shard
            .checkpoint_range(maximum, self.visible_sequence()?)?;
        if start.sequence >= end {
            return Ok(None);
        }
        self.ordered_projection(start, end)
    }

    pub fn commit_projected_checkpoint(
        &self,
        plan: &ProjectedCheckpoint,
        writer_wait: Duration,
    ) -> Result<usize> {
        let _checkpoint = self.try_checkpoint_gate()?;
        self.apply_projection(plan, writer_wait)
    }

    fn try_checkpoint_gate(&self) -> Result<MutexGuard<'_, ()>> {
        self.shard
            .checkpointer
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("shard checkpoint is busy".into()))
    }

    fn snapshot_projection(&self, maximum: usize) -> Result<Option<ProjectedCheckpoint>> {
        let Some(projection) = &self.live else {
            return Ok(None);
        };
        let _writer = self.shard.lock_writer()?;
        let (start, end) = {
            let state = self.shard.state()?;
            (state.checkpointed, state.committed)
        };
        let Some(count) = end
            .sequence
            .checked_sub(start.sequence)
            .filter(|&n| n <= SLOTS)
        else {
            return Err(corrupt("invalid projected checkpoint interval"));
        };
        if count == 0 || count > maximum as u64 {
            return Ok(None);
        }
        let view = projection
            .read()
            .map_err(|_| corrupt("live index lock poisoned"))?;
        if !view.covers(start.sequence, end.sequence) {
            return Err(corrupt("live projection does not cover checkpoint"));
        }
        let (cost, entries) = view.latest_after(start.sequence).fold(
            (self.shard.checkpoint_cost(), 0),
            |(cost, entries), (key, extent)| {
                let edit = self.projection_edit_cost(&key, extent);
                (cost + edit, entries + 1)
            },
        );
        if !cost.fits(self.shard.store.limits().write_limit()) {
            return Ok(None);
        }
        let memory = self
            .shard
            .store
            .reserve_memory(entries * size_of::<(live::Key, Option<Extent>)>())?;
        let mut edits = Vec::new();
        edits.try_reserve_exact(entries).map_err(|_| {
            Error::ResourceExhausted("checkpoint snapshot allocation failed".into())
        })?;
        edits.extend(view.latest_after(start.sequence));
        Ok(Some(ProjectedCheckpoint {
            owner: self.shard.owner,
            start,
            end,
            edits,
            _memory: memory,
        }))
    }

    fn apply_projection(&self, plan: &ProjectedCheckpoint, writer_wait: Duration) -> Result<usize> {
        self.with_projected_edits(plan, |edits| {
            let tx = self.shard.begin_checkpoint_write(writer_wait)?;
            self.apply_projection_in(plan, edits, tx)
        })
    }

    fn apply_projection_in(
        &self,
        plan: &ProjectedCheckpoint,
        edits: &[Mutation<'_>],
        tx: Transaction<'_>,
    ) -> Result<usize> {
        let key = self.shard.identity.checkpoint_key();
        let mut validated = false;
        let committed = tx.commit_sorted_with_check(edits, |read| {
            self.shard
                .validate_checkpoint_cursor(plan.start, read(&key)?)?;
            validated = true;
            Ok(())
        });
        if !validated {
            committed?;
        } else {
            self.shard.finish_checkpoint(plan.end, committed)?;
        }
        self.prune_projection(plan)?;
        Ok((plan.end.sequence - plan.start.sequence) as usize)
    }

    fn validate_projection(&self, plan: &ProjectedCheckpoint) -> Result<()> {
        if plan.owner != self.shard.owner {
            return Err(Error::InvalidArgument(
                "checkpoint belongs to another index owner",
            ));
        }
        if self.shard.state()?.checkpointed != plan.start {
            return Err(Error::Conflict(
                "projected checkpoint cut has advanced".into(),
            ));
        }
        Ok(())
    }

    fn with_projected_edits<T>(
        &self,
        plan: &ProjectedCheckpoint,
        apply: impl FnOnce(&[Mutation<'_>]) -> Result<T>,
    ) -> Result<T> {
        self.validate_projection(plan)?;
        let count = plan.edits.len();
        let _memory = self.shard.store.reserve_memory(
            count * size_of::<CheckpointEdit>() + (count + 1) * size_of::<Mutation<'_>>(),
        )?;
        let mut encoded = Vec::new();
        let mut edits = Vec::new();
        encoded
            .try_reserve_exact(count)
            .map_err(|_| crate::budget::exhausted())?;
        edits
            .try_reserve_exact(count + 1)
            .map_err(|_| crate::budget::exhausted())?;
        let key = self.shard.identity.checkpoint_key();
        let (cursor, length) = self.shard.identity.encode_cursor(plan.end);
        // The cut key sorts before the index keys and publishes in the same root.
        edits.push(Mutation {
            key: &key,
            value: Some(&cursor[..length]),
        });
        for (key, extent) in &plan.edits {
            let key = key.as_slice();
            let length = self.prefix.len() + key.len();
            let mut scoped = [0; SCOPED_KEY_BYTES];
            scoped[..self.prefix.len()].copy_from_slice(&self.prefix);
            scoped[self.prefix.len()..length].copy_from_slice(key);
            encoded.push(CheckpointEdit {
                key: scoped,
                length,
                value: extent.map(Extent::encode),
            });
        }
        edits.extend(encoded.iter().map(|edit| Mutation {
            key: &edit.key[..edit.length],
            value: edit.value.as_ref().map(|value| value.as_slice()),
        }));
        apply(&edits)
    }

    fn projection_edit_cost(&self, key: &live::Key, extent: Option<Extent>) -> WriteCost {
        WriteCost {
            operations: 1,
            bytes: self.prefix.len()
                + key.as_slice().len()
                + extent.map_or(0, |_| Extent::ENCODED_BYTES),
        }
    }

    fn prune_projection(&self, plan: &ProjectedCheckpoint) -> Result<()> {
        self.live
            .as_ref()
            .ok_or_else(|| corrupt("checkpoint requires a live index"))?
            .write()
            .map_err(|_| corrupt("live index lock poisoned"))?
            .prune(plan.end.sequence);
        Ok(())
    }

    fn base_key(&self, key: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(self.prefix.len() + key.len());
        encoded.extend(self.prefix);
        encoded.extend(key);
        encoded
    }

    fn encode_mutation(&self, tag: u8, key: &[u8]) -> Result<(Vec<u8>, MemoryLease)> {
        self.validate_write_key(key)?;
        let memory = self.shard.store.reserve_memory(key.len() + 1)?;
        let mut encoded = Vec::with_capacity(key.len() + 1);
        encoded.push(tag);
        encoded.extend(key);
        Ok((encoded, memory))
    }

    fn validate_write_key(&self, key: &[u8]) -> Result<()> {
        validate_key(key)?;
        if self.live.is_some() && key.len() > live::KEY_BYTES {
            return Err(Error::InvalidArgument("key exceeds live index bound"));
        }
        Ok(())
    }

    fn publish(&self, append: Append<'_>, mutation: &[u8]) -> Result<PublishedRecord> {
        match &self.live {
            None => append.publish(mutation),
            Some(live) => append.publish_inner(mutation, None, |record, cut| {
                live.write()
                    .map_err(|_| corrupt("live index lock poisoned"))?
                    .install(record, cut)
            }),
        }
    }
}
