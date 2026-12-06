//! Stage B: Epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index and
//! per-slab live-byte tracker (`Live -> Draining` GC race prevention).
#![forbid(unsafe_code)]

use contracts::slab::{ContentId, ExtentPtr, SlabCodec, SlabId};
use model::{Error, Result, io::Blake3Sink};
use parking_lot::RwLock;
use std::{
    collections::HashMap,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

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
    refcount: Arc<AtomicU64>,
}

/// RAII pin holding a live reference to a CAS entry or pinning the current epoch during writes.
pub struct CasRefGuard {
    refcount: Arc<AtomicU64>,
    released: bool,
}

impl CasRefGuard {
    pub fn into_raw(mut self) -> Arc<AtomicU64> {
        self.released = true;
        Arc::clone(&self.refcount)
    }
}

impl Drop for CasRefGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = self
                .refcount
                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(1))
                });
        }
    }
}

#[derive(Default)]
struct SlabUsage {
    total_stored_bytes: u64,
    live_stored_bytes: u64,
    live_extents: u64,
    draining: bool,
    retired: bool,
    extents: HashMap<ContentId, ExtentPtr>,
}

impl SlabUsage {
    fn live_ratio_pct(&self) -> u64 {
        if self.total_stored_bytes == 0 {
            return 0;
        }
        self.live_stored_bytes.saturating_mul(100) / self.total_stored_bytes
    }
}

#[derive(Default)]
struct CasInner {
    epoch: u64,
    entries: HashMap<ContentId, CasEntry>,
    slabs: HashMap<SlabId, SlabUsage>,
    dedup_hits: u64,
}

/// Thread-safe, epoch-pinned pre-compression `BLAKE3-256` CAS deduplication index.
pub struct CasIndex {
    inner: RwLock<CasInner>,
}

impl Default for CasIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CasIndex {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(CasInner {
                epoch: 1,
                entries: HashMap::new(),
                slabs: HashMap::new(),
                dedup_hits: 0,
            }),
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
        self.inner.read().epoch
    }

    /// Total CAS dedup hits served without compression, EC, or disk I/O.
    pub fn dedup_hits(&self) -> u64 {
        self.inner.read().dedup_hits
    }

    /// Probe CAS for `content_id`.
    ///
    /// - Returns `Some(ptr)` and increments refcount/live counts ONLY if `state == CasState::Live`
    ///   and the backing slab is not `Draining`.
    /// - If `state == CasState::Draining`, returns `None` so concurrent writers emit a fresh write
    ///   instead of resurrecting a dying slab.
    pub fn lookup_live_and_pin(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let mut inner = self.inner.write();
        let (ptr, refcount) = {
            let entry = inner.entries.get(&content_id)?;
            if entry.state != CasState::Live {
                return None;
            }
            if !entry.ptr.slab_id.is_zero()
                && inner
                    .slabs
                    .get(&entry.ptr.slab_id)
                    .is_none_or(|s| s.draining || s.retired)
            {
                return None;
            }
            (entry.ptr, Arc::clone(&entry.refcount))
        };
        refcount.fetch_add(1, Ordering::AcqRel);
        if !ptr.slab_id.is_zero()
            && let Some(usage) = inner.slabs.get_mut(&ptr.slab_id)
        {
            usage.live_extents = usage.live_extents.saturating_add(1);
            // If this chunk had previously dropped to 0 logical refs before being cleaned,
            // restore its live byte contribution only on 0 -> 1 transition.
            if refcount.load(Ordering::Acquire) == 1 {
                usage.live_stored_bytes = usage
                    .live_stored_bytes
                    .saturating_add(u64::from(ptr.stored_len));
            }
        }
        inner.dedup_hits = inner.dedup_hits.saturating_add(1);
        Some(ptr)
    }

    /// Read-only lookup of a `Live` extent pointer (without mutating refcounts).
    pub fn lookup_live_ptr(&self, content_id: ContentId) -> Option<ExtentPtr> {
        let inner = self.inner.read();
        let entry = inner.entries.get(&content_id)?;
        if entry.state != CasState::Live {
            return None;
        }
        if !entry.ptr.slab_id.is_zero()
            && inner
                .slabs
                .get(&entry.ptr.slab_id)
                .is_none_or(|s| s.draining || s.retired)
        {
            return None;
        }
        Some(entry.ptr)
    }

    /// Check whether `content_id` is currently `Live` and pin it (used for `DeltaBasePtr` verification).
    pub fn try_pin_live_base(&self, content_id: ContentId) -> Option<CasRefGuard> {
        let inner = self.inner.read();
        let entry = inner.entries.get(&content_id)?;
        if entry.state != CasState::Live || entry.ptr.codec == SlabCodec::ZstdDeltaDepth1 {
            return None;
        }
        if !entry.ptr.slab_id.is_zero()
            && inner
                .slabs
                .get(&entry.ptr.slab_id)
                .is_none_or(|s| s.draining || s.retired)
        {
            return None;
        }
        entry.refcount.fetch_add(1, Ordering::AcqRel);
        Some(CasRefGuard {
            refcount: Arc::clone(&entry.refcount),
            released: false,
        })
    }

    /// Record total stored bytes added to `slab_id` when a stripe flushes.
    pub fn register_slab_bytes(&self, slab_id: SlabId, stored_bytes: u64) {
        if slab_id.is_zero() {
            return;
        }
        let mut inner = self.inner.write();
        let usage = inner.slabs.entry(slab_id).or_default();
        usage.total_stored_bytes = usage.total_stored_bytes.saturating_add(stored_bytes);
    }

    /// Commit a freshly written `Live` extent into the CAS index.
    ///
    /// Fails closed if `ptr.slab_id` became `Draining` before commit.
    pub fn commit_live(&self, ptr: ExtentPtr, expected_epoch: Option<u64>) -> Result<ExtentPtr> {
        ptr.validate()?;
        let mut inner = self.inner.write();
        if !ptr.slab_id.is_zero()
            && inner
                .slabs
                .get(&ptr.slab_id)
                .is_some_and(|s| s.draining || s.retired)
        {
            return Err(Error::Conflict(
                "target slab transitioned to Draining during concurrent write".into(),
            ));
        }

        // If another writer raced and already committed a Live entry for the same ContentId,
        // deduplicate to the existing Live entry if it is still healthy.
        if let Some(existing) = inner.entries.get(&ptr.content_id)
            && existing.state == CasState::Live
            && !inner
                .slabs
                .get(&existing.ptr.slab_id)
                .is_some_and(|s| s.draining || s.retired)
        {
            let existing_ptr = existing.ptr;
            let rc = Arc::clone(&existing.refcount);
            rc.fetch_add(1, Ordering::AcqRel);
            if let Some(usage) = inner.slabs.get_mut(&existing_ptr.slab_id) {
                usage.live_extents = usage.live_extents.saturating_add(1);
            }
            return Ok(existing_ptr);
        }

        if let Some(base) = ptr.delta_base {
            let base_ok = inner.entries.get(&base.content_id).is_some_and(|e| {
                e.state == CasState::Live
                    && inner
                        .slabs
                        .get(&e.ptr.slab_id)
                        .is_some_and(|s| !s.draining && !s.retired)
            });
            if !base_ok {
                return Err(Error::Conflict(
                    "delta base chunk is not Live at commit time".into(),
                ));
            }
        }
        let _ = expected_epoch;
        let epoch = inner.epoch;
        inner.entries.insert(
            ptr.content_id,
            CasEntry {
                ptr,
                state: CasState::Live,
                epoch,
                refcount: Arc::new(AtomicU64::new(1)),
            },
        );
        if !ptr.slab_id.is_zero() {
            let usage = inner.slabs.entry(ptr.slab_id).or_default();
            usage.live_stored_bytes = usage
                .live_stored_bytes
                .saturating_add(u64::from(ptr.stored_len));
            usage.live_extents = usage.live_extents.saturating_add(1);
            usage.extents.insert(ptr.content_id, ptr);
        }
        if let Some(base) = ptr.delta_base {
            if let Some(base_entry) = inner.entries.get(&base.content_id) {
                base_entry.refcount.fetch_add(1, Ordering::AcqRel);
            }
            if let Some(base_usage) = inner.slabs.get_mut(&base.slab_id) {
                base_usage.live_extents = base_usage.live_extents.saturating_add(1);
            }
        }
        Ok(ptr)
    }

    /// Release one logical reference to `ptr`, updating CAS refcounts and slab live-byte tracking.
    pub fn release_extent(&self, ptr: &ExtentPtr) -> Result<()> {
        ptr.validate()?;
        if ptr.codec == SlabCodec::Zero {
            return Ok(());
        }
        let mut inner = self.inner.write();
        Self::release_inner(&mut inner, ptr);
        Ok(())
    }

    fn release_inner(inner: &mut CasInner, ptr: &ExtentPtr) {
        let mut drop_delta_base = None;
        let mut became_zero = false;
        if let Some(entry) = inner.entries.get(&ptr.content_id)
            && entry.ptr == *ptr
        {
            let prev = entry
                .refcount
                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(1))
                })
                .unwrap_or(0);
            if prev == 1 {
                became_zero = true;
                drop_delta_base = ptr.delta_base;
            }
        }
        if let Some(usage) = inner.slabs.get_mut(&ptr.slab_id) {
            usage.live_extents = usage.live_extents.saturating_sub(1);
            if became_zero {
                usage.live_stored_bytes = usage
                    .live_stored_bytes
                    .saturating_sub(u64::from(ptr.stored_len));
                usage.extents.remove(&ptr.content_id);
            }
        }
        if became_zero {
            inner.entries.remove(&ptr.content_id);
            if let Some(base) = drop_delta_base {
                let base_ptr = base.into_extent_ptr();
                Self::release_inner(inner, &base_ptr);
            }
        }
    }

    /// Transition `slab_id` and all CAS entries pointing into it from `Live` to `Draining`,
    /// advancing the global CAS epoch so concurrent dedup probes NEVER reuse a draining slab.
    ///
    /// Returns the live extents still residing in `slab_id` that compaction must relocate.
    pub fn begin_drain_slab(&self, slab_id: SlabId) -> Vec<(ContentId, ExtentPtr, u64)> {
        let mut inner = self.inner.write();
        inner.epoch = inner.epoch.saturating_add(1);
        let new_epoch = inner.epoch;

        let mut to_relocate = Vec::new();
        let slab_extents = if let Some(usage) = inner.slabs.get_mut(&slab_id) {
            usage.draining = true;
            usage
                .extents
                .iter()
                .map(|(&cid, &ptr)| (cid, ptr))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        for (cid, ptr) in slab_extents {
            if let Some(entry) = inner.entries.get_mut(&cid)
                && entry.ptr.slab_id == slab_id
            {
                entry.state = CasState::Draining;
                entry.epoch = new_epoch;
                let rc = entry.refcount.load(Ordering::Acquire);
                if rc > 0 {
                    to_relocate.push((cid, ptr, rc));
                }
            }
        }
        to_relocate
    }

    /// Update CAS mapping during compaction relocation without losing existing refcounts.
    pub fn commit_relocated(&self, old_ptr: &ExtentPtr, new_ptr: ExtentPtr) -> Result<()> {
        new_ptr.validate()?;
        let mut inner = self.inner.write();
        let old_rc = inner
            .entries
            .get(&old_ptr.content_id)
            .map_or(1, |e| e.refcount.load(Ordering::Acquire).max(1));
        let epoch = inner.epoch;
        inner.entries.insert(
            new_ptr.content_id,
            CasEntry {
                ptr: new_ptr,
                state: CasState::Live,
                epoch,
                refcount: Arc::new(AtomicU64::new(old_rc)),
            },
        );
        if let Some(new_usage) = inner.slabs.get_mut(&new_ptr.slab_id) {
            new_usage.live_stored_bytes = new_usage
                .live_stored_bytes
                .saturating_add(u64::from(new_ptr.stored_len));
            new_usage.live_extents = new_usage.live_extents.saturating_add(old_rc);
            new_usage.extents.insert(new_ptr.content_id, new_ptr);
        }
        if let Some(old_usage) = inner.slabs.get_mut(&old_ptr.slab_id) {
            old_usage.live_stored_bytes = old_usage
                .live_stored_bytes
                .saturating_sub(u64::from(old_ptr.stored_len));
            old_usage.live_extents = 0;
            old_usage.extents.remove(&old_ptr.content_id);
        }
        Ok(())
    }

    /// Mark a drained slab retired once all live extents have been relocated or released.
    pub fn mark_slab_retired(&self, slab_id: SlabId) {
        let mut inner = self.inner.write();
        if let Some(usage) = inner.slabs.get_mut(&slab_id) {
            usage.draining = true;
            usage.retired = true;
            usage.live_stored_bytes = 0;
            usage.live_extents = 0;
            usage.extents.clear();
        }
        inner
            .entries
            .retain(|_, entry| entry.ptr.slab_id != slab_id);
    }

    /// Sum live stored bytes across all tracked slabs.
    pub fn live_bytes(&self) -> u64 {
        self.inner
            .read()
            .slabs
            .values()
            .map(|s| s.live_stored_bytes)
            .sum()
    }

    /// Sum total committed stored bytes across all non-retired slabs.
    pub fn total_bytes(&self) -> u64 {
        self.inner
            .read()
            .slabs
            .values()
            .filter(|s| !s.retired)
            .map(|s| s.total_stored_bytes)
            .sum()
    }

    /// Identify closed slabs whose live-byte ratio is `< 50%` (excluding `active_slab`).
    pub fn eligible_compaction_slabs(&self, active_slab: Option<SlabId>) -> (usize, Vec<SlabId>) {
        let inner = self.inner.read();
        let mut scanned = 0usize;
        let mut eligible = Vec::new();
        for (&slab_id, usage) in &inner.slabs {
            if Some(slab_id) == active_slab || usage.retired {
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
        let inner = self.inner.read();
        inner
            .slabs
            .get(&slab_id)
            .map(|u| (u.total_stored_bytes, u.live_stored_bytes))
    }

    /// Return current [`CasState`] and `epoch` for `content_id` (primarily for diagnostics/tests).
    pub fn inspect_entry(&self, content_id: ContentId) -> Option<(CasState, u64, SlabId)> {
        let inner = self.inner.read();
        inner
            .entries
            .get(&content_id)
            .map(|e| (e.state, e.epoch, e.ptr.slab_id))
    }
}
