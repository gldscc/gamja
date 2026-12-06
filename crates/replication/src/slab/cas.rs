//! Stage B: 64-shard epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index
//! with `O(1)` atomic capacity accounting and `O(K_slab)` retirement (`Live -> Draining`).
#![forbid(unsafe_code)]

use contracts::slab::{ContentId, ExtentPtr, SlabCodec, SlabId};
use model::{CachePadded, Error, Result, io::Blake3Sink};
use parking_lot::RwLock;
use std::{
    collections::HashMap,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const CAS_SHARDS: usize = 64;
const CAS_SHARD_MASK: usize = CAS_SHARDS - 1;

pub(super) type CasCheckpointSnapshot = (Vec<(SlabId, u64)>, Vec<(ExtentPtr, u64)>);

/// Lifecycle state of a CAS index entry or slab segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasState {
    Live,
    Draining,
}

#[derive(Clone, Debug)]
struct CasEntry {
    ptr: ExtentPtr,
    state: CasState,
    epoch: u64,
    refcount: u64,
}

#[inline]
fn sub_sat(atom: &AtomicU64, delta: u64) {
    let _ = atom.try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
        Some(c.saturating_sub(delta))
    });
}

/// Owned RAII base-chunk pin keeping a `DeltaBasePtr` `Live` until stripe commit completes (`SF-36`).
pub(super) struct BasePinGuard {
    cas: Arc<CasIndex>,
    content_id: ContentId,
}

impl Drop for BasePinGuard {
    fn drop(&mut self) {
        let mut shard = self.cas.entries[shard_index(self.content_id)].write();
        if let Some(entry) = shard.get_mut(&self.content_id) {
            entry.refcount = entry.refcount.saturating_sub(1);
        }
    }
}

#[derive(Default)]
struct SlabUsage {
    total_stored_bytes: u64,
    live_stored_bytes: AtomicU64,
    live_extents: AtomicU64,
    draining: AtomicBool,
    retired: AtomicBool,
    extents: HashMap<ContentId, ExtentPtr>,
}

impl SlabUsage {
    fn is_closed(&self) -> bool {
        self.draining.load(Ordering::Acquire) || self.retired.load(Ordering::Acquire)
    }

    fn live_ratio_pct(&self) -> u64 {
        if self.total_stored_bytes == 0 {
            return 0;
        }
        self.live_stored_bytes
            .load(Ordering::Acquire)
            .saturating_mul(100)
            / self.total_stored_bytes
    }
}

#[inline]
fn shard_index(content_id: ContentId) -> usize {
    (content_id.0[0] as usize) & CAS_SHARD_MASK
}

/// Thread-safe, 64-shard epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index.
///
/// Lock-ordering invariant: `entries[shard]` may be held across `slabs` reads/writes; `slabs`
/// is NEVER held while acquiring `entries[shard]`.
pub struct CasIndex {
    epoch: CachePadded<AtomicU64>,
    dedup_hits: CachePadded<AtomicU64>,
    total_stored_bytes: CachePadded<AtomicU64>,
    live_stored_bytes: CachePadded<AtomicU64>,
    entries: [CachePadded<RwLock<HashMap<ContentId, CasEntry>>>; CAS_SHARDS],
    slabs: RwLock<HashMap<SlabId, SlabUsage>>,
}

impl Default for CasIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CasIndex {
    pub fn new() -> Self {
        Self {
            epoch: CachePadded::new(AtomicU64::new(1)),
            dedup_hits: CachePadded::new(AtomicU64::new(0)),
            total_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            live_stored_bytes: CachePadded::new(AtomicU64::new(0)),
            entries: std::array::from_fn(|_| CachePadded::new(RwLock::new(HashMap::new()))),
            slabs: RwLock::new(HashMap::new()),
        }
    }

    /// Hash raw plaintext chunk bytes using the canonical `model::io::Blake3Sink`.
    pub fn hash_plaintext(raw: &[u8]) -> ContentId {
        let mut sink = Blake3Sink::new();
        let _ = sink.write_all(raw);
        ContentId(sink.finalize_bytes())
    }

    /// Current monotonic CAS epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Total CAS dedup hits served without compression, EC, or disk I/O.
    pub fn dedup_hits(&self) -> u64 {
        self.dedup_hits.load(Ordering::Relaxed)
    }

    /// Probe CAS for `content_id` and pin by `1`.
    pub fn lookup_live_and_pin(&self, content_id: ContentId) -> Option<ExtentPtr> {
        self.lookup_live_and_pin_n(content_id, 1)
    }

    /// Probe CAS for `content_id` and atomically pin by `count` (`SF-3` intra-batch dedup).
    pub fn lookup_live_and_pin_n(&self, content_id: ContentId, count: u64) -> Option<ExtentPtr> {
        let count = count.max(1);
        let idx = shard_index(content_id);
        let mut shard = self.entries[idx].write();
        let entry = shard.get_mut(&content_id)?;
        if entry.state != CasState::Live {
            return None;
        }
        let ptr = entry.ptr;
        let slabs = self.slabs.read();
        if !ptr.slab_id.is_zero() && slabs.get(&ptr.slab_id).is_none_or(SlabUsage::is_closed) {
            return None;
        }
        let prev_rc = entry.refcount;
        entry.refcount = prev_rc.saturating_add(count);
        if !ptr.slab_id.is_zero()
            && let Some(usage) = slabs.get(&ptr.slab_id)
        {
            usage.live_extents.fetch_add(count, Ordering::AcqRel);
            if prev_rc == 0 {
                let bytes = u64::from(ptr.stored_len);
                usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
                self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
            }
        }
        drop(slabs);
        drop(shard);
        self.dedup_hits.fetch_add(count, Ordering::Relaxed);
        Some(ptr)
    }

    /// Read-only lookup of a `Live` extent pointer (without mutating refcounts).
    pub fn lookup_live_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let shard = self.entries[shard_index(content_id)].read();
        let entry = shard.get(&content_id)?;
        if entry.state != CasState::Live {
            return None;
        }
        if !entry.ptr.slab_id.is_zero()
            && self
                .slabs
                .read()
                .get(&entry.ptr.slab_id)
                .is_none_or(SlabUsage::is_closed)
        {
            return None;
        }
        Some(entry.ptr)
    }

    /// Check whether `content_id` is currently `Live` and pin it with an owned guard (`SF-36`).
    pub(super) fn try_pin_live_base_owned(
        cas: &Arc<CasIndex>,
        content_id: ContentId,
    ) -> Option<BasePinGuard> {
        let mut shard = cas.entries[shard_index(content_id)].write();
        let entry = shard.get_mut(&content_id)?;
        if entry.state != CasState::Live || entry.ptr.codec == SlabCodec::ZstdDeltaDepth1 {
            return None;
        }
        if !entry.ptr.slab_id.is_zero()
            && cas
                .slabs
                .read()
                .get(&entry.ptr.slab_id)
                .is_none_or(SlabUsage::is_closed)
        {
            return None;
        }
        entry.refcount = entry.refcount.saturating_add(1);
        drop(shard);
        Some(BasePinGuard {
            cas: Arc::clone(cas),
            content_id,
        })
    }

    /// Record total stored bytes added to `slab_id` when a stripe flushes.
    pub fn register_slab_bytes(&self, slab_id: SlabId, stored_bytes: u64) {
        if slab_id.is_zero() {
            return;
        }
        let mut slabs = self.slabs.write();
        let usage = slabs.entry(slab_id).or_default();
        usage.total_stored_bytes = usage.total_stored_bytes.saturating_add(stored_bytes);
        self.total_stored_bytes
            .fetch_add(stored_bytes, Ordering::AcqRel);
    }

    /// Commit a freshly written `Live` extent into the CAS index with `refcount = 1`.
    pub fn commit_live(&self, ptr: ExtentPtr, expected_epoch: Option<u64>) -> Result<ExtentPtr> {
        self.commit_live_with_refs(ptr, expected_epoch, 1)
    }

    /// Commit a freshly written `Live` extent into the CAS index with `refs` logical references.
    ///
    /// Fails closed if `ptr.slab_id` became `Draining` before commit.
    pub fn commit_live_with_refs(
        &self,
        ptr: ExtentPtr,
        expected_epoch: Option<u64>,
        refs: u64,
    ) -> Result<ExtentPtr> {
        let refs = refs.max(1);
        ptr.validate()?;
        if !ptr.slab_id.is_zero()
            && self
                .slabs
                .read()
                .get(&ptr.slab_id)
                .is_some_and(SlabUsage::is_closed)
        {
            return Err(Error::Conflict(
                "target slab transitioned to Draining during concurrent write".into(),
            ));
        }

        if let Some(base) = ptr.delta_base {
            let base_ok = {
                let base_shard = self.entries[shard_index(base.content_id)].read();
                let slabs = self.slabs.read();
                base_shard.get(&base.content_id).is_some_and(|e| {
                    e.state == CasState::Live
                        && slabs.get(&e.ptr.slab_id).is_some_and(|s| !s.is_closed())
                })
            };
            if !base_ok {
                return Err(Error::Conflict(
                    "delta base chunk is not Live at commit time".into(),
                ));
            }
        }

        let _ = expected_epoch;
        let epoch = self.epoch.load(Ordering::Acquire);
        let idx = shard_index(ptr.content_id);
        let mut shard = self.entries[idx].write();

        // If another writer raced and already committed a Live entry for the same ContentId,
        // deduplicate to the existing Live entry if it is still healthy.
        if let Some(existing) = shard.get_mut(&ptr.content_id)
            && existing.state == CasState::Live
        {
            let existing_ptr = existing.ptr;
            let slabs = self.slabs.read();
            if !slabs
                .get(&existing_ptr.slab_id)
                .is_some_and(SlabUsage::is_closed)
            {
                existing.refcount = existing.refcount.saturating_add(refs);
                if let Some(usage) = slabs.get(&existing_ptr.slab_id) {
                    usage.live_extents.fetch_add(refs, Ordering::AcqRel);
                }
                return Ok(existing_ptr);
            }
        }

        shard.insert(
            ptr.content_id,
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: refs,
            },
        );
        drop(shard);

        if !ptr.slab_id.is_zero() {
            let mut slabs = self.slabs.write();
            let usage = slabs.entry(ptr.slab_id).or_default();
            let bytes = u64::from(ptr.stored_len);
            usage.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
            usage.live_extents.fetch_add(refs, Ordering::AcqRel);
            usage.extents.insert(ptr.content_id, ptr);
            self.live_stored_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
        if let Some(base) = ptr.delta_base {
            let mut base_shard = self.entries[shard_index(base.content_id)].write();
            if let Some(base_entry) = base_shard.get_mut(&base.content_id) {
                base_entry.refcount = base_entry.refcount.saturating_add(1);
            }
            drop(base_shard);
            if let Some(base_usage) = self.slabs.read().get(&base.slab_id) {
                base_usage.live_extents.fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(ptr)
    }

    /// Release one logical reference to `ptr`, matching by `ContentId` so post-compaction
    /// manifests holding stale `SlabId` pointers still reclaim the relocated live extent (`SF-31`).
    pub fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        ptr.validate()?;
        let mut next = Some((ptr.content_id, Some(ptr.raw_len)));
        while let Some((cid, expected_raw_len)) = next.take() {
            if expected_raw_len == Some(0) || cid == ContentId::ZERO {
                continue;
            }
            let mut released_ptr: Option<ExtentPtr> = None;
            let mut became_zero = false;
            {
                let mut shard = self.entries[shard_index(cid)].write();
                if let Some(entry) = shard.get_mut(&cid)
                    && expected_raw_len.is_none_or(|len| entry.ptr.raw_len == len)
                {
                    let live_ptr = entry.ptr;
                    if live_ptr.codec == SlabCodec::Zero {
                        continue;
                    }
                    released_ptr = Some(live_ptr);
                    let prev = entry.refcount;
                    entry.refcount = prev.saturating_sub(1);
                    if prev <= 1 {
                        became_zero = true;
                        next = live_ptr.delta_base.map(|b| (b.content_id, Some(b.raw_len)));
                        shard.remove(&cid);
                    }
                }
            }
            let Some(live_ptr) = released_ptr else {
                continue;
            };
            if became_zero {
                let mut slabs = self.slabs.write();
                if let Some(usage) = slabs.get_mut(&live_ptr.slab_id) {
                    sub_sat(&usage.live_extents, 1);
                    let bytes = u64::from(live_ptr.stored_len);
                    sub_sat(&usage.live_stored_bytes, bytes);
                    sub_sat(&self.live_stored_bytes, bytes);
                    usage.extents.remove(&live_ptr.content_id);
                }
            } else if let Some(usage) = self.slabs.read().get(&live_ptr.slab_id) {
                sub_sat(&usage.live_extents, 1);
            }
        }
        Ok(())
    }

    /// Transition `slab_id` and all CAS entries pointing into it from `Live` to `Draining`,
    /// advancing the global CAS epoch so concurrent dedup probes NEVER reuse a draining slab.
    pub fn begin_drain_slab(&self, slab_id: SlabId) -> Vec<(ContentId, ExtentPtr, u64)> {
        let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let slab_extents: Vec<(ContentId, ExtentPtr)> = {
            let slabs = self.slabs.read();
            let Some(usage) = slabs.get(&slab_id) else {
                return Vec::new();
            };
            usage.draining.store(true, Ordering::Release);
            usage
                .extents
                .iter()
                .map(|(&cid, &ptr)| (cid, ptr))
                .collect()
        };
        let mut to_relocate = Vec::with_capacity(slab_extents.len());
        for (cid, ptr) in slab_extents {
            let mut shard = self.entries[shard_index(cid)].write();
            if let Some(entry) = shard.get_mut(&cid)
                && entry.ptr.slab_id == slab_id
            {
                entry.state = CasState::Draining;
                entry.epoch = new_epoch;
                if entry.refcount > 0 {
                    to_relocate.push((cid, ptr, entry.refcount));
                }
            }
        }
        to_relocate
    }

    /// Update CAS mapping during compaction relocation without losing existing refcounts.
    pub fn commit_relocated(&self, old_ptr: &ExtentPtr, new_ptr: ExtentPtr) -> Result<()> {
        new_ptr.validate()?;
        let epoch = self.epoch.load(Ordering::Acquire);
        let old_rc = {
            let mut shard = self.entries[shard_index(old_ptr.content_id)].write();
            let rc = shard
                .get(&old_ptr.content_id)
                .map_or(1, |e| e.refcount.max(1));
            if new_ptr.codec == SlabCodec::Zero {
                shard.remove(&old_ptr.content_id);
            } else {
                shard.insert(
                    new_ptr.content_id,
                    CasEntry {
                        ptr: new_ptr,
                        state: CasState::Live,
                        epoch,
                        refcount: rc,
                    },
                );
            }
            rc
        };

        let mut slabs = self.slabs.write();
        if !new_ptr.slab_id.is_zero() {
            let new_usage = slabs.entry(new_ptr.slab_id).or_default();
            let new_bytes = u64::from(new_ptr.stored_len);
            new_usage
                .live_stored_bytes
                .fetch_add(new_bytes, Ordering::AcqRel);
            new_usage.live_extents.fetch_add(old_rc, Ordering::AcqRel);
            new_usage.extents.insert(new_ptr.content_id, new_ptr);
            self.live_stored_bytes
                .fetch_add(new_bytes, Ordering::AcqRel);
        }
        if let Some(old_usage) = slabs.get_mut(&old_ptr.slab_id) {
            let old_bytes = u64::from(old_ptr.stored_len);
            sub_sat(&old_usage.live_stored_bytes, old_bytes);
            sub_sat(&old_usage.live_extents, old_rc);
            sub_sat(&self.live_stored_bytes, old_bytes);
            old_usage.extents.remove(&old_ptr.content_id);
        }
        Ok(())
    }

    /// Mark a drained slab retired in `O(K_slab)` and remove its `SlabUsage` from `slabs`.
    pub fn mark_slab_retired(&self, slab_id: SlabId) {
        let removed = self.slabs.write().remove(&slab_id);
        let Some(mut usage) = removed else {
            return;
        };
        usage.draining.store(true, Ordering::Release);
        usage.retired.store(true, Ordering::Release);
        let rem_total = usage.total_stored_bytes;
        let rem_live = usage.live_stored_bytes.load(Ordering::Acquire);
        if rem_total > 0 {
            sub_sat(&self.total_stored_bytes, rem_total);
        }
        if rem_live > 0 {
            sub_sat(&self.live_stored_bytes, rem_live);
        }
        for (cid, _) in usage.extents.drain() {
            let mut shard = self.entries[shard_index(cid)].write();
            if shard.get(&cid).is_some_and(|e| e.ptr.slab_id == slab_id) {
                shard.remove(&cid);
            }
        }
    }

    /// Snapshot live slab totals and CAS entries for atomic WAL checkpointing (`SF-11`).
    pub(super) fn snapshot_for_checkpoint(&self) -> CasCheckpointSnapshot {
        let mut live_entries = Vec::new();
        for shard in &self.entries {
            let guard = shard.read();
            for entry in guard.values() {
                if entry.state == CasState::Live && entry.refcount > 0 {
                    live_entries.push((entry.ptr, entry.refcount));
                }
            }
        }
        let slabs = self.slabs.read();
        let slab_totals: Vec<(SlabId, u64)> = slabs
            .iter()
            .filter(|(_, u)| !u.retired.load(Ordering::Acquire) && u.total_stored_bytes > 0)
            .map(|(&id, u)| (id, u.total_stored_bytes))
            .collect();
        (slab_totals, live_entries)
    }

    /// Restore a live entry during WAL checkpoint replay (`SF-11`).
    pub(super) fn restore_live(&self, ptr: ExtentPtr, refcount: u64) -> Result<()> {
        self.commit_live_with_refs(ptr, None, refcount.max(1))
            .map(|_| ())
    }

    /// Sum live stored bytes across all tracked slabs in `O(1)`.
    pub fn live_bytes(&self) -> u64 {
        self.live_stored_bytes.load(Ordering::Acquire)
    }

    /// Sum total committed stored bytes across all non-retired slabs in `O(1)`.
    pub fn total_bytes(&self) -> u64 {
        self.total_stored_bytes.load(Ordering::Acquire)
    }

    /// Identify closed slabs whose live-byte ratio is `< 50%` (excluding `active_slab`).
    pub fn eligible_compaction_slabs(&self, active_slab: Option<SlabId>) -> (usize, Vec<SlabId>) {
        let slabs = self.slabs.read();
        let mut scanned = 0usize;
        let mut eligible = Vec::new();
        for (&slab_id, usage) in slabs.iter() {
            if Some(slab_id) == active_slab || usage.retired.load(Ordering::Acquire) {
                continue;
            }
            scanned += 1;
            if usage.total_stored_bytes > 0 && usage.live_ratio_pct() < 50 {
                eligible.push(slab_id);
            }
        }
        eligible.sort_unstable();
        (scanned, eligible)
    }

    /// Return current `(total_stored_bytes, live_stored_bytes)` for `slab_id`.
    pub fn slab_usage(&self, slab_id: SlabId) -> Option<(u64, u64)> {
        self.slabs.read().get(&slab_id).map(|u| {
            (
                u.total_stored_bytes,
                u.live_stored_bytes.load(Ordering::Acquire),
            )
        })
    }

    /// Return current tracked `live_extents` count for `slab_id`.
    pub fn slab_live_extents(&self, slab_id: SlabId) -> Option<u64> {
        self.slabs
            .read()
            .get(&slab_id)
            .map(|u| u.live_extents.load(Ordering::Acquire))
    }

    /// Return current [`CasState`] and `epoch` for `content_id` (primarily for diagnostics/tests).
    pub fn inspect_entry(&self, content_id: ContentId) -> Option<(CasState, u64, SlabId)> {
        self.entries[shard_index(content_id)]
            .read()
            .get(&content_id)
            .map(|e| (e.state, e.epoch, e.ptr.slab_id))
    }
}
