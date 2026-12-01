//! Thread-local direct-mapped L1 branch-page cache for wait-free hot path hits.

use std::{cell::RefCell, sync::Arc};

use crate::{Address, page::MemoizedPage};

const L1_BRANCH_SLOTS: usize = 16;
const L1_BRANCH_MASK: usize = L1_BRANCH_SLOTS - 1;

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
pub(super) fn l1_lookup(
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
pub(super) fn l1_update(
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
pub(super) fn l1_evict(cache_id: u64, address: Address, hash: u64) {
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
