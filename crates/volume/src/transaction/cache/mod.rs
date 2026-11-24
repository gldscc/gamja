#![forbid(unsafe_code)]

mod shard;
#[cfg(test)]
mod tests;

use std::{
    mem::size_of,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use shard::{CachedPage, ENTRY_BYTES, ReclaimTier, Shard, address_hash, is_branch_page};

use crate::{
    Address, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease, Reclaimer},
    device::SnapshotReader,
    page::{MemoizedPage, PageRead, VerifiedPage},
};

const MAX_SHARDS: usize = 64;
const MIN_SLOTS_PER_MULTI_SHARD: usize = 16;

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
            shards * (size_of::<Mutex<Shard>>() + Shard::metadata_bytes(slots_per_shard));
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
    shards: Box<[Mutex<Shard>]>,
    shard_mask: usize,
    reclaim_cursor: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    promotions: AtomicU64,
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
            .map(|_| Mutex::new(Shard::new(geometry.slots_per_shard)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let shard_mask = geometry.shards.saturating_sub(1);
        let cache = Arc::new(Self {
            shards,
            shard_mask,
            reclaim_cursor: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            promotions: AtomicU64::new(0),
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
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(|error| error.into_inner());
            let (s, m, g) = guard.queue_counts();
            small = small.saturating_add(s as u64);
            main = main.saturating_add(m as u64);
            ghost = ghost.saturating_add(g as u64);
        }
        CacheTelemetry {
            small_entries: small,
            main_entries: main,
            ghost_entries: ghost,
            hits_total: self.hits.load(Ordering::Relaxed),
            misses_total: self.misses.load(Ordering::Relaxed),
            promotions_total: self.promotions.load(Ordering::Relaxed),
        }
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let drained = {
                let mut guard = shard.lock().unwrap_or_else(|error| error.into_inner());
                guard.clear()
            };
            // Always drop leases outside the shard mutex.
            drop(drained);
        }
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
        self.read_with(reader, budget, address, MemoizedPage::verified)
    }

    pub(super) fn peek_verified(&self, address: Address) -> Option<VerifiedPage> {
        if self.shards.is_empty() {
            return None;
        }
        let hash = address_hash(address);
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let entry = {
            let guard = shard.try_lock().ok()?;
            guard.get(address, hash)?
        };
        let verified = entry.page.verified().ok()?;
        entry.record_hit();
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(verified)
    }

    fn read_with<T>(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
        consume: impl FnOnce(&MemoizedPage) -> Result<T>,
    ) -> Result<T> {
        let hash = address_hash(address);
        let cached = if self.shards.is_empty() {
            None
        } else {
            let shard = &self.shards[(hash as usize) & self.shard_mask];
            let guard = shard.lock().map_err(|_| super::lock_error())?;
            guard.get(address, hash)
        };
        if let Some(entry) = cached {
            reader.validate_read(address, PAGE_BYTES)?;
            let result = consume(&entry.page);
            if result.is_err() {
                let removed = {
                    let shard = &self.shards[(hash as usize) & self.shard_mask];
                    let mut guard = shard.lock().map_err(|_| super::lock_error())?;
                    guard.remove_if_ptr_eq(address, hash, &entry)
                };
                drop(removed);
            } else {
                entry.record_hit();
                self.hits.fetch_add(1, Ordering::Relaxed);
            }
            return result;
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.page_reads.fetch_add(1, Ordering::Relaxed);

        let page = MemoizedPage::new(reader.read_page(address)?);
        // Verify before inserting: failed checksums never become cached proofs or entries.
        let result = consume(&page)?;
        if self.shards.is_empty() {
            return Ok(result);
        }
        self.insert(budget, address, hash, page)?;
        Ok(result)
    }

    fn insert(
        &self,
        budget: &Budget,
        address: Address,
        hash: u64,
        page: MemoizedPage,
    ) -> Result<()> {
        let shard = &self.shards[(hash as usize) & self.shard_mask];
        let is_branch = is_branch_page(&page);

        let lease = match budget.reserve(ENTRY_BYTES, Class::Cache) {
            Ok(lease) => lease,
            Err(_) => {
                // Global cache or total budget is full: evict one victim from this shard,
                // drop its Arc outside the lock to free its MemoryLease, then retry once.
                let evicted = {
                    let mut guard = shard.lock().map_err(|_| super::lock_error())?;
                    if guard.contains(address, hash) {
                        return Ok(());
                    }
                    guard.evict_one_for_space(is_branch, hash, &self.promotions)
                };
                drop(evicted);
                match budget.reserve(ENTRY_BYTES, Class::Cache) {
                    Ok(lease) => lease,
                    Err(_) => return Ok(()),
                }
            }
        };

        let entry = Arc::new(CachedPage::new(address, hash, page, lease));
        let evicted = {
            let mut guard = shard.lock().map_err(|_| super::lock_error())?;
            if guard.contains(address, hash) {
                Some(entry)
            } else {
                guard.insert(entry, is_branch, &self.promotions)
            }
        };
        drop(evicted);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn page_reads(&self) -> usize {
        self.page_reads.load(Ordering::Relaxed)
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
            let c = shard.lock().unwrap().counts();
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
        let meta = shards * (size_of::<Mutex<Shard>>() + Shard::metadata_bytes(slots_per_shard));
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
                    {
                        let mut guard = self.shards[idx]
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        guard.reclaim_tier(tier, want, &mut victims);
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
