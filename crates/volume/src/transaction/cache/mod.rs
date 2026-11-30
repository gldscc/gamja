#![forbid(unsafe_code)]

mod shard;
#[cfg(test)]
mod tests;

use std::{
    cell::RefCell,
    mem::size_of,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use model::CachePadded;

use shard::{CacheShard, CachedPage, ENTRY_BYTES, ReclaimTier, address_hash, is_branch_page};

use crate::{
    Address, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease, Reclaimer},
    device::SnapshotReader,
    page::{MemoizedPage, PageRead, VerifiedPage},
};

const MAX_SHARDS: usize = 64;
const MIN_SLOTS_PER_MULTI_SHARD: usize = 16;
const L1_BRANCH_SLOTS: usize = 16;
const L1_BRANCH_MASK: usize = L1_BRANCH_SLOTS - 1;

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct L1BranchEntry {
    cache_id: u64,
    clear_epoch: u64,
    address: Address,
    page: Arc<MemoizedPage>,
}

thread_local! {
    static L1_BRANCH_CACHE: RefCell<[Option<L1BranchEntry>; L1_BRANCH_SLOTS]> =
        const { RefCell::new([const { None }; L1_BRANCH_SLOTS]) };
}

#[inline]
fn l1_slot_index(cache_id: u64, hash: u64) -> usize {
    ((hash ^ cache_id.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize) & L1_BRANCH_MASK
}

#[inline]
fn l1_lookup(
    cache_id: u64,
    clear_epoch: u64,
    address: Address,
    hash: u64,
) -> Option<Arc<MemoizedPage>> {
    let idx = l1_slot_index(cache_id, hash);
    L1_BRANCH_CACHE
        .try_with(|cell| {
            let slots = cell.try_borrow().ok()?;
            let entry = slots[idx].as_ref()?;
            if entry.cache_id == cache_id
                && entry.clear_epoch == clear_epoch
                && entry.address == address
            {
                Some(Arc::clone(&entry.page))
            } else {
                None
            }
        })
        .ok()
        .flatten()
}

#[inline]
fn l1_update(
    cache_id: u64,
    clear_epoch: u64,
    address: Address,
    hash: u64,
    page: Arc<MemoizedPage>,
) {
    let idx = l1_slot_index(cache_id, hash);
    let _ = L1_BRANCH_CACHE.try_with(|cell| {
        if let Ok(mut slots) = cell.try_borrow_mut() {
            slots[idx] = Some(L1BranchEntry {
                cache_id,
                clear_epoch,
                address,
                page,
            });
        }
    });
}

#[inline]
fn l1_evict(cache_id: u64, address: Address, hash: u64) {
    let idx = l1_slot_index(cache_id, hash);
    let _ = L1_BRANCH_CACHE.try_with(|cell| {
        if let Ok(mut slots) = cell.try_borrow_mut()
            && slots[idx]
                .as_ref()
                .is_some_and(|entry| entry.cache_id == cache_id && entry.address == address)
        {
            slots[idx] = None;
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheGeometry {
    shards: usize,
    slots_per_shard: usize,
    metadata_bytes: usize,
}

fn choose_shard_count(total_slots: usize) -> usize {
    if total_slots == 0 {
        return 0;
    }
    if total_slots < MIN_SLOTS_PER_MULTI_SHARD {
        return 1;
    }
    let max_shards = (total_slots / MIN_SLOTS_PER_MULTI_SHARD).clamp(1, MAX_SHARDS);
    1usize << (usize::BITS - 1 - max_shards.leading_zeros())
}

fn plan_geometry(cache_bytes: usize) -> CacheGeometry {
    let max_slots = cache_bytes / ENTRY_BYTES;
    if max_slots == 0 {
        return CacheGeometry {
            shards: 0,
            slots_per_shard: 0,
            metadata_bytes: 0,
        };
    }

    let mut total_slots = max_slots;
    while total_slots > 0 {
        let shards = choose_shard_count(total_slots);
        let slots_per_shard = total_slots / shards;
        if slots_per_shard == 0 {
            break;
        }
        let actual_slots = shards * slots_per_shard;
        let metadata_bytes =
            shards * (size_of::<CacheShard>() + shard::Shard::metadata_bytes(slots_per_shard));
        if metadata_bytes
            .checked_add(actual_slots.saturating_mul(ENTRY_BYTES))
            .is_some_and(|total| total <= cache_bytes)
        {
            return CacheGeometry {
                shards,
                slots_per_shard,
                metadata_bytes,
            };
        }
        total_slots = total_slots.saturating_sub(if total_slots > shards { shards } else { 1 });
    }

    CacheGeometry {
        shards: 0,
        slots_per_shard: 0,
        metadata_bytes: 0,
    }
}

/// Snapshot of S3-FIFO page cache occupancy and hit/miss/promotion counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheTelemetry {
    pub small_entries: u64,
    pub main_entries: u64,
    pub ghost_entries: u64,
    pub hits_total: u64,
    pub misses_total: u64,
    pub promotions_total: u64,
}

/// Power-of-two sharded S3-FIFO + B+Tree Branch-priority page cache.
///
/// All metadata and resident pages are strictly accounted to `Budget` (`Class::Cache`),
/// and `Cache` registers as an elastic `Reclaimer` to yield memory under `Class::General`
/// pressure in strict ROI order: `Small` -> `Main` (cold/warm Regular) -> `Branch`.
pub(crate) struct Cache {
    cache_id: u64,
    shards: Box<[CacheShard]>,
    shard_mask: usize,
    reclaim_cursor: CachePadded<AtomicUsize>,
    clear_epoch: CachePadded<AtomicU64>,
    _metadata_lease: Lease,
    #[cfg(test)]
    slots_per_shard: usize,
    #[cfg(test)]
    page_reads: AtomicUsize,
}

impl Cache {
    pub fn new(budget: &Budget) -> Result<Arc<Self>> {
        let geometry = plan_geometry(budget.limits().cache_bytes);
        let metadata_lease = budget.reserve(geometry.metadata_bytes, Class::Cache)?;
        let shards = (0..geometry.shards)
            .map(|_| CacheShard::new(geometry.slots_per_shard))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let shard_mask = geometry.shards.saturating_sub(1);
        let cache = Arc::new(Self {
            cache_id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            shards,
            shard_mask,
            reclaim_cursor: CachePadded::new(AtomicUsize::new(0)),
            clear_epoch: CachePadded::new(AtomicU64::new(0)),
            _metadata_lease: metadata_lease,
            #[cfg(test)]
            slots_per_shard: geometry.slots_per_shard,
            #[cfg(test)]
            page_reads: AtomicUsize::new(0),
        });
        if !cache.shards.is_empty() {
            budget.register_reclaimer(Arc::downgrade(&cache) as Weak<dyn Reclaimer>);
        }
        Ok(cache)
    }

    pub fn telemetry(&self) -> CacheTelemetry {
        let mut small = 0u64;
        let mut main = 0u64;
        let mut ghost = 0u64;
        let mut hits = 0u64;
        let mut misses = 0u64;
        let mut promotions = 0u64;
        for shard in &self.shards {
            let guard = shard.lock.read();
            let (s, m, g) = guard.queue_counts();
            small = small.saturating_add(s as u64);
            main = main.saturating_add(m as u64);
            ghost = ghost.saturating_add(g as u64);
            drop(guard);
            hits = hits.saturating_add(shard.counters.hits.load(Ordering::Relaxed));
            misses = misses.saturating_add(shard.counters.misses.load(Ordering::Relaxed));
            promotions =
                promotions.saturating_add(shard.counters.promotions.load(Ordering::Relaxed));
        }
        CacheTelemetry {
            small_entries: small,
            main_entries: main,
            ghost_entries: ghost,
            hits_total: hits,
            misses_total: misses,
            promotions_total: promotions,
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let drained = {
                let mut guard = shard.lock.write();
                guard.clear()
            };
            // Always drop leases outside the shard lock.
            drop(drained);
        }
        self.clear_epoch.fetch_add(1, Ordering::SeqCst);
    }

    pub fn read(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
    ) -> Result<[u8; PAGE_BYTES]> {
        self.read_with(reader, budget, address, |page| Ok(*page.bytes()))
    }

    pub fn read_verified(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
    ) -> Result<VerifiedPage> {
        self.read_with(reader, budget, address, MemoizedPage::verified_arc)
    }

    pub(super) fn peek_verified(&self, address: Address) -> Option<VerifiedPage> {
        if self.shards.is_empty() {
            return None;
        }
        let hash = address_hash(address);
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let entry = {
            let guard = shard.lock.try_read()?;
            guard.get(address, hash)?
        };
        let verified = MemoizedPage::verified_arc(&entry.page).ok()?;
        entry.record_hit();
        shard.counters.hits.fetch_add(1, Ordering::Relaxed);
        Some(verified)
    }

    fn read_with<T>(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
        consume: impl FnOnce(&Arc<MemoizedPage>) -> Result<T>,
    ) -> Result<T> {
        let hash = address_hash(address);
        if !self.shards.is_empty() {
            let shard = &self.shards[(hash as usize) & self.shard_mask];
            let l1_epoch = self.clear_epoch.load(Ordering::Acquire);
            if let Some(page) = l1_lookup(self.cache_id, l1_epoch, address, hash) {
                reader.validate_read(address, PAGE_BYTES)?;
                let result = consume(&page);
                if result.is_ok() {
                    shard.counters.hits.fetch_add(1, Ordering::Relaxed);
                    return result;
                }
                l1_evict(self.cache_id, address, hash);
                return result;
            }
            let l2_epoch = self.clear_epoch.load(Ordering::Acquire);
            let cached = {
                let guard = shard.lock.read();
                guard.get(address, hash)
            };
            if let Some(entry) = cached {
                reader.validate_read(address, PAGE_BYTES)?;
                let result = consume(&entry.page);
                if result.is_err() {
                    let removed = {
                        let mut guard = shard.lock.write();
                        guard.remove_if_ptr_eq(address, hash, &entry)
                    };
                    drop(removed);
                } else {
                    entry.record_hit();
                    shard.counters.hits.fetch_add(1, Ordering::Relaxed);
                    if is_branch_page(&entry.page) {
                        l1_update(
                            self.cache_id,
                            l2_epoch,
                            address,
                            hash,
                            Arc::clone(&entry.page),
                        );
                    }
                }
                return result;
            }
            shard.counters.misses.fetch_add(1, Ordering::Relaxed);
        }

        #[cfg(test)]
        self.page_reads.fetch_add(1, Ordering::Relaxed);

        let page = Arc::new(MemoizedPage::new(reader.read_page(address)?));
        // Verify before inserting: failed checksums never become cached proofs or entries.
        let result = consume(&page)?;
        if self.shards.is_empty() {
            return Ok(result);
        }
        if let Some(insert_epoch) = self.insert(budget, address, hash, Arc::clone(&page))?
            && is_branch_page(&page)
        {
            l1_update(self.cache_id, insert_epoch, address, hash, page);
        }
        Ok(result)
    }

    fn insert(
        &self,
        budget: &Budget,
        address: Address,
        hash: u64,
        page: Arc<MemoizedPage>,
    ) -> Result<Option<u64>> {
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let is_branch = is_branch_page(&page);

        let lease = match budget.reserve(ENTRY_BYTES, Class::Cache) {
            Ok(lease) => lease,
            Err(_) => {
                // Global cache or total budget is full: evict one victim from this shard,
                // drop its Arc outside the lock to free its MemoryLease, then retry once.
                let epoch_before = self.clear_epoch.load(Ordering::Acquire);
                let mut already_present = false;
                let evicted = {
                    let mut guard = shard.lock.write();
                    if guard.contains(address, hash) {
                        already_present = true;
                        None
                    } else {
                        guard.evict_one_for_space(is_branch, hash, &shard.counters.promotions)
                    }
                };
                if already_present {
                    return Ok(Some(epoch_before));
                }
                drop(evicted);
                match budget.reserve(ENTRY_BYTES, Class::Cache) {
                    Ok(lease) => lease,
                    Err(_) => return Ok(None),
                }
            }
        };

        let entry = Arc::new(CachedPage::new(address, hash, page, lease));
        let insert_epoch = self.clear_epoch.load(Ordering::Acquire);
        let evicted = {
            let mut guard = shard.lock.write();
            if guard.contains(address, hash) {
                Some(entry)
            } else {
                guard.insert(entry, is_branch, &shard.counters.promotions)
            }
        };
        drop(evicted);
        Ok(Some(insert_epoch))
    }

    #[cfg(test)]
    pub(crate) fn page_reads(&self) -> usize {
        self.page_reads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn clear_epoch(&self) -> u64 {
        self.clear_epoch.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn cache_id(&self) -> u64 {
        self.cache_id
    }

    #[cfg(test)]
    pub(crate) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[cfg(test)]
    pub(crate) fn capacity_pages(&self) -> usize {
        self.shards.len() * self.slots_per_shard
    }

    #[cfg(test)]
    fn counts(&self) -> shard::ShardCounts {
        let mut total = shard::ShardCounts::default();
        for shard in &self.shards {
            let c = shard.lock.read().counts();
            total.total += c.total;
            total.small += c.small;
            total.main += c.main;
            total.branches += c.branches;
            total.regulars += c.regulars;
            total.ghost += c.ghost;
        }
        total
    }

    #[cfg(test)]
    pub(super) fn exact_cache_bytes_for_slots(slots: usize) -> usize {
        assert!(slots > 0);
        let shards = choose_shard_count(slots);
        let slots_per_shard = slots.div_ceil(shards);
        let meta =
            shards * (size_of::<CacheShard>() + shard::Shard::metadata_bytes(slots_per_shard));
        meta + shards * slots_per_shard * ENTRY_BYTES
    }
}

impl Reclaimer for Cache {
    fn reclaim(&self, deficit_bytes: usize) -> usize {
        if deficit_bytes == 0 || self.shards.is_empty() {
            return 0;
        }
        let shard_count = self.shards.len();
        let mut freed_bytes = 0usize;
        let mut victims: Vec<Arc<CachedPage>> = Vec::new();

        for tier in [
            ReclaimTier::Small,
            ReclaimTier::MainColdRegular,
            ReclaimTier::MainWarmRegular,
            ReclaimTier::Branch,
        ] {
            for pass in 0..2 {
                if freed_bytes >= deficit_bytes {
                    return freed_bytes;
                }
                let remaining_pages = (deficit_bytes - freed_bytes).div_ceil(ENTRY_BYTES);
                let per_shard = if pass == 0 {
                    remaining_pages.div_ceil(shard_count)
                } else {
                    remaining_pages
                };
                let start = self.reclaim_cursor.fetch_add(1, Ordering::Relaxed) & self.shard_mask;
                let mut tier_freed = 0usize;

                for offset in 0..shard_count {
                    if freed_bytes >= deficit_bytes {
                        return freed_bytes;
                    }
                    let still_needed = (deficit_bytes - freed_bytes).div_ceil(ENTRY_BYTES);
                    let want = per_shard.min(still_needed);
                    let idx = (start + offset) & self.shard_mask;
                    let evicted_count = {
                        let mut guard = self.shards[idx].lock.write();
                        guard.reclaim_tier(tier, want, &mut victims)
                    };
                    if evicted_count > 0 && matches!(tier, ReclaimTier::Branch) {
                        self.clear_epoch.fetch_add(1, Ordering::SeqCst);
                    }
                    // Drop evicted leases strictly outside every shard lock.
                    for victim in victims.drain(..) {
                        if let Some(owned) = Arc::into_inner(victim) {
                            drop(owned);
                            freed_bytes = freed_bytes.saturating_add(ENTRY_BYTES);
                            tier_freed = tier_freed.saturating_add(ENTRY_BYTES);
                        }
                    }
                }
                if tier_freed == 0 {
                    break;
                }
            }
        }
        freed_bytes
    }
}
