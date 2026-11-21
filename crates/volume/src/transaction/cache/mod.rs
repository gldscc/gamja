use std::{
    mem::size_of,
    sync::{Arc, Mutex},
};

use crate::{
    Address, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease},
    device::SnapshotReader,
    page::{MemoizedPage, PageRead, VerifiedPage},
};

struct CachedPage {
    address: Address,
    page: MemoizedPage,
    _lease: Lease,
}
const ENTRY_BYTES: usize = size_of::<CachedPage>() + 2 * size_of::<usize>() + 64;

/// Fixed-slot direct-mapped cache; collisions evict, never allocate an unbounded key map.
pub(crate) struct Cache {
    slots: Mutex<Box<[Option<Arc<CachedPage>>]>>,
    _slots_lease: Lease,
    #[cfg(test)]
    page_reads: std::sync::atomic::AtomicUsize,
}

impl Cache {
    pub fn clear(&self) {
        let mut slots = self.slots.lock().unwrap_or_else(|error| error.into_inner());
        for slot in slots.iter_mut() {
            *slot = None;
        }
    }

    pub fn new(budget: &Budget) -> Result<Self> {
        let count =
            budget.limits().cache_bytes / (ENTRY_BYTES + size_of::<Option<Arc<CachedPage>>>());
        let lease = budget.reserve(count * size_of::<Option<Arc<CachedPage>>>(), Class::Cache)?;
        let slots = std::iter::repeat_with(|| None)
            .take(count)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Self {
            slots: Mutex::new(slots),
            _slots_lease: lease,
            #[cfg(test)]
            page_reads: std::sync::atomic::AtomicUsize::new(0),
        })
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
        let page = {
            let slots = self.slots.try_lock().ok()?;
            if slots.is_empty() {
                return None;
            }
            slots[index(address, slots.len())]
                .as_ref()
                .filter(|entry| entry.address == address)?
                .clone()
        };
        page.page.verified().ok()
    }

    fn read_with<T>(
        &self,
        reader: &SnapshotReader,
        budget: &Budget,
        address: Address,
        consume: impl FnOnce(&MemoizedPage) -> Result<T>,
    ) -> Result<T> {
        let cached = {
            let slots = self.slots.lock().map_err(|_| super::lock_error())?;
            if slots.is_empty() {
                None
            } else {
                slots[index(address, slots.len())]
                    .as_ref()
                    .filter(|page| page.address == address)
                    .cloned()
            }
        };
        if let Some(page) = cached {
            reader.validate_read(address, PAGE_BYTES)?;
            let result = consume(&page.page);
            if result.is_err() {
                let mut slots = self.slots.lock().map_err(|_| super::lock_error())?;
                let selected = index(address, slots.len());
                let slot = &mut slots[selected];
                if slot
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &page))
                {
                    *slot = None;
                }
            }
            return result;
        }
        #[cfg(test)]
        self.page_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let page = MemoizedPage::new(reader.read_page(address)?);
        // Verify before inserting: failed checksums never become cached proofs or entries.
        let result = consume(&page)?;
        let evicted = {
            let mut slots = self.slots.lock().map_err(|_| super::lock_error())?;
            if slots.is_empty() {
                return Ok(result);
            }
            let index = index(address, slots.len());
            let slot = &mut slots[index];
            // A concurrent miss may have published this immutable page during our read.
            if slot
                .as_ref()
                .is_some_and(|cached| cached.address == address)
            {
                return Ok(result);
            }
            // Refill an unpinned slot using its existing allocation and budget lease.
            if let Some(cached) = slot.as_mut().and_then(Arc::get_mut) {
                cached.address = address;
                cached.page = page;
                return Ok(result);
            }
            slot.take()
        };
        drop(evicted);
        // An evicted page still pinned by another reader remains charged. Skip caching if full.
        if let Ok(lease) = budget.reserve(ENTRY_BYTES, Class::Cache) {
            let page = Arc::new(CachedPage {
                address,
                page,
                _lease: lease,
            });
            let mut slots = self.slots.lock().map_err(|_| super::lock_error())?;
            let index = index(address, slots.len());
            let slot = &mut slots[index];
            if slot.as_ref().is_none_or(|cached| cached.address != address) {
                *slot = Some(page);
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn page_reads(&self) -> usize {
        self.page_reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn index(address: Address, count: usize) -> usize {
    let mut hash = 0x9e3779b97f4a7c15u64;
    for byte in address.encode() {
        hash = (hash ^ byte as u64).wrapping_mul(0x100000001b3);
    }
    (hash % (count as u64)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, Limits, device::Group};

    #[test]
    fn cache_hits_still_validate_the_readers_committed_bounds_and_generation() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("pool"), 32 << 20).unwrap();
        let before_append = group.snapshot_reader().unwrap();
        let address = group.append_page(&[7; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        let current = group.snapshot_reader().unwrap();
        assert!(current.committed_page_candidate(address).unwrap());
        assert!(!before_append.committed_page_candidate(address).unwrap());
        let budget = Budget::new(Limits::default()).unwrap();
        let cache = Cache::new(&budget).unwrap();
        assert_eq!(
            cache.read(&current, &budget, address).unwrap(),
            [7; PAGE_BYTES]
        );
        assert_eq!(cache.page_reads(), 1);
        // This is an exact address hit, but the earlier root has not acknowledged these bytes.
        assert!(matches!(
            cache.read(&before_append, &budget, address),
            Err(Error::Corruption(_))
        ));
        assert_eq!(cache.page_reads(), 1);
        let stale = Address {
            generation: address.generation + 1,
            ..address
        };
        assert!(matches!(
            cache.read(&current, &budget, stale),
            Err(Error::Corruption(_))
        ));
        drop(before_append);
        drop(current);
        // Cached bytes own no read pin: fully drained GC can retire and reuse this extent.
        assert!(group.collect_segments(|_, _| Ok(())).unwrap().free_segments > 0);
        let reused = group.append_page(&[9; PAGE_BYTES]).unwrap();
        assert_eq!(reused.segment, address.segment);
        assert_eq!(reused.offset, address.offset);
        assert_ne!(reused.generation, address.generation);
        group.commit(None).unwrap();
        let current = group.snapshot_reader().unwrap();
        // The old exact address is still cached; validation must reject its retired generation.
        assert!(matches!(
            current.committed_page_candidate(address),
            Err(Error::Corruption(_))
        ));
        assert!(current.committed_page_candidate(reused).unwrap());
        assert!(matches!(
            cache.read(&current, &budget, address),
            Err(Error::Corruption(_))
        ));
        assert_eq!(cache.page_reads(), 2); // The deliberately incorrect generation above missed.
        assert_eq!(
            cache.read(&current, &budget, reused).unwrap(),
            [9; PAGE_BYTES]
        );
    }

    #[test]
    fn concurrent_fill_keeps_the_already_published_page() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("cache-race"), 32 << 20).unwrap();
        let address = group.append_page(&[7; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        let budget = Budget::new(Limits::default()).unwrap();
        let cache = Cache::new(&budget).unwrap();
        let published = cache
            .read_with(&reader, &budget, address, |_| {
                // The nested read fills the slot while the outer miss owns its result.
                assert_eq!(cache.read(&reader, &budget, address)?, [7; PAGE_BYTES]);
                let slots = cache.slots.lock().unwrap();
                Ok(slots[index(address, slots.len())].as_ref().unwrap().clone())
            })
            .unwrap();
        let slots = cache.slots.lock().unwrap();
        assert!(Arc::ptr_eq(
            slots[index(address, slots.len())].as_ref().unwrap(),
            &published
        ));
    }

    #[test]
    fn refill_reuses_an_unpinned_slot_and_preserves_pinned_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let mut group =
            Group::create_image(directory.path().join("cache-refill"), 32 << 20).unwrap();
        let a = group.append_page(&[7; PAGE_BYTES]).unwrap();
        let b = group.append_page(&[8; PAGE_BYTES]).unwrap();
        let c = group.append_page(&[9; PAGE_BYTES]).unwrap();
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        let budget = Budget::new(Limits {
            cache_bytes: ENTRY_BYTES + size_of::<Option<Arc<CachedPage>>>(),
            ..Limits::default()
        })
        .unwrap();
        let cache = Cache::new(&budget).unwrap();

        assert_eq!(cache.read(&reader, &budget, a).unwrap(), [7; PAGE_BYTES]);
        let allocation = Arc::as_ptr(cache.slots.lock().unwrap()[0].as_ref().unwrap());
        let charged = budget.stats().cache_bytes;
        assert_eq!(cache.read(&reader, &budget, b).unwrap(), [8; PAGE_BYTES]);
        let pinned = cache.slots.lock().unwrap()[0].as_ref().unwrap().clone();
        assert_eq!(Arc::as_ptr(&pinned), allocation);
        assert_eq!(budget.stats().cache_bytes, charged);

        assert_eq!(cache.read(&reader, &budget, c).unwrap(), [9; PAGE_BYTES]);
        assert_eq!(pinned.address, b);
        assert_eq!(pinned.page.bytes(), &[8; PAGE_BYTES]);
        assert_eq!(budget.stats().cache_bytes, charged);
    }

    #[test]
    fn checksum_failures_never_insert_proofs_and_evict_unverified_cached_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("bad-page"), 32 << 20).unwrap();
        let tree = crate::tree::Tree::empty()
            .insert(&mut group, b"key", b"value")
            .unwrap();
        let mut bad = group.read_page(tree.root().unwrap()).unwrap();
        bad[100] ^= 1;
        let address = group.append_page(&bad).unwrap();
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        let budget = Budget::new(Limits::default()).unwrap();
        let cache = Cache::new(&budget).unwrap();
        let before = crate::tree::codec::checksum_checks();
        for _ in 0..2 {
            assert!(cache.read_verified(&reader, &budget, address).is_err());
        }
        assert_eq!(crate::tree::codec::checksum_checks() - before, 2);
        assert_eq!(cache.page_reads(), 2);
        assert!(cache.slots.lock().unwrap().iter().all(Option::is_none));
        // Raw PageRead remains available, but it cannot manufacture a checksum proof.
        cache.read(&reader, &budget, address).unwrap();
        assert!(cache.read_verified(&reader, &budget, address).is_err());
        assert!(cache.slots.lock().unwrap().iter().all(Option::is_none));
        assert!(budget.stats().cache_bytes <= Limits::default().cache_bytes);
    }

    #[test]
    fn cached_checksum_proof_never_authorizes_a_collected_or_reused_generation() {
        let directory = tempfile::tempdir().unwrap();
        let mut group = Group::create_image(directory.path().join("proof-aba"), 32 << 20).unwrap();
        let old = crate::tree::Tree::empty()
            .insert(&mut group, b"old", b"value")
            .unwrap()
            .root()
            .unwrap();
        group.commit(None).unwrap();
        let budget = Budget::new(Limits::default()).unwrap();
        let cache = Cache::new(&budget).unwrap();
        let reader = group.snapshot_reader().unwrap();
        let before = crate::tree::codec::checksum_checks();
        cache.read_verified(&reader, &budget, old).unwrap();
        assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
        drop(reader);
        group.collect_segments(|_, _| Ok(())).unwrap();
        let reused = crate::tree::Tree::empty()
            .insert(&mut group, b"new", b"correct")
            .unwrap()
            .root()
            .unwrap();
        assert_eq!((old.segment, old.offset), (reused.segment, reused.offset));
        assert_ne!(old.generation, reused.generation);
        group.commit(None).unwrap();
        let reader = group.snapshot_reader().unwrap();
        assert!(cache.read_verified(&reader, &budget, old).is_err());
        assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
        let page = cache.read_verified(&reader, &budget, reused).unwrap();
        assert_eq!(page.bytes(), &group.read_page(reused).unwrap());
        assert_eq!(crate::tree::codec::checksum_checks() - before, 2);
    }
}
