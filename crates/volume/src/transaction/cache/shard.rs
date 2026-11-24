#![forbid(unsafe_code)]

use std::{
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};

use crate::{Address, budget::Lease, page::MemoizedPage};

pub(super) const MAX_REGULAR_FREQ: u8 = 3;
pub(super) const BRANCH_INITIAL_FREQ: u8 = 2;
pub(super) const MAX_BRANCH_FREQ: u8 = 7;

const NONE: u32 = u32::MAX;

pub(super) struct CachedPage {
    pub(super) address: Address,
    pub(super) hash: u64,
    pub(super) page: MemoizedPage,
    pub(super) freq: AtomicU8,
    _lease: Lease,
}

pub(super) const ENTRY_BYTES: usize = size_of::<CachedPage>() + 2 * size_of::<usize>() + 64;

impl CachedPage {
    pub(super) fn new(address: Address, hash: u64, page: MemoizedPage, lease: Lease) -> Self {
        let init_freq = if is_branch_page(&page) {
            BRANCH_INITIAL_FREQ
        } else {
            0
        };
        Self {
            address,
            hash,
            page,
            freq: AtomicU8::new(init_freq),
            _lease: lease,
        }
    }

    #[inline]
    pub(super) fn is_branch(&self) -> bool {
        is_branch_page(&self.page)
    }

    #[inline]
    pub(super) fn record_hit(&self) {
        let cap = if self.is_branch() {
            MAX_BRANCH_FREQ
        } else {
            MAX_REGULAR_FREQ
        };
        let cur = self.freq.load(Ordering::Relaxed);
        if cur < cap {
            let _ = self
                .freq
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(super) fn decrement_freq(&self) -> bool {
        self.freq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_sub(1))
            .is_ok()
    }
}

#[inline]
pub(super) fn is_branch_page(page: &MemoizedPage) -> bool {
    page.cached_header()
        .is_some_and(|h| h.kind == crate::tree::codec::BRANCH && h.level > 0)
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
pub(super) fn address_hash(address: Address) -> u64 {
    let mut h = splitmix64(address.segment);
    h = splitmix64(h ^ address.generation);
    let dev_off = (u64::from(address.device) << 32) | u64::from(address.offset);
    splitmix64(h ^ dev_off)
}

/// Non-zero 64-bit fingerprint stored in the fixed-capacity `GhostRing`.
#[inline]
fn fingerprint(hash: u64) -> u64 {
    if hash == 0 { 1 } else { hash }
}

/// 32-bit intra-shard bucket hash tag orthogonal to the low 6 shard-selection bits.
#[inline]
fn bucket_tag(hash: u64) -> u32 {
    (hash >> 16) as u32
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReclaimTier {
    Small,
    MainColdRegular,
    MainWarmRegular,
    Branch,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum QueueKind {
    Free,
    Small,
    Main,
}

struct Slot {
    page: Option<Arc<CachedPage>>,
    queue: QueueKind,
    prev: u32,
    next: u32,
}

#[derive(Clone, Copy)]
struct Bucket {
    tag: u32,
    slot: u32,
}

impl Bucket {
    const EMPTY: Self = Self { tag: 0, slot: NONE };
}

#[derive(Clone, Copy)]
struct SlotList {
    head: u32,
    tail: u32,
    len: usize,
}

impl SlotList {
    const EMPTY: Self = Self {
        head: NONE,
        tail: NONE,
        len: 0,
    };
}

/// Fixed-capacity FIFO ghost ring with an open-addressed index table for O(1) lookup and
/// tombstone-free backward-shift deletion. Fully accounted up front in `MemoryLease`.
struct GhostRing {
    ring: Box<[u64]>,
    table: Box<[u32]>,
    head: usize,
    len: usize,
}

impl GhostRing {
    fn metadata_bytes(cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let table_len = (cap * 2).next_power_of_two();
        cap * size_of::<u64>() + table_len * size_of::<u32>()
    }

    fn new(cap: usize) -> Self {
        if cap == 0 {
            return Self {
                ring: Box::new([]),
                table: Box::new([]),
                head: 0,
                len: 0,
            };
        }
        let table_len = (cap * 2).next_power_of_two();
        Self {
            ring: vec![0u64; cap].into_boxed_slice(),
            table: vec![NONE; table_len].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn home(&self, fp: u64) -> usize {
        ((fp >> 16) as usize) & (self.table.len() - 1)
    }

    fn find_bucket(&self, fp: u64) -> Option<usize> {
        if self.table.is_empty() || fp == 0 {
            return None;
        }
        let mask = self.table.len() - 1;
        let mut pos = self.home(fp);
        loop {
            let slot = self.table[pos];
            if slot == NONE {
                return None;
            }
            if self.ring[slot as usize] == fp {
                return Some(pos);
            }
            pos = (pos + 1) & mask;
        }
    }

    fn remove_bucket(&mut self, mut hole: usize) {
        let mask = self.table.len() - 1;
        let mut probe = (hole + 1) & mask;
        while self.table[probe] != NONE {
            let slot = self.table[probe];
            let ideal = self.home(self.ring[slot as usize]);
            let dist_probe = probe.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_probe {
                self.table[hole] = slot;
                hole = probe;
            }
            probe = (probe + 1) & mask;
        }
        self.table[hole] = NONE;
    }

    fn contains(&self, fp: u64) -> bool {
        self.find_bucket(fp).is_some()
    }

    fn take(&mut self, fp: u64) -> bool {
        let Some(bucket) = self.find_bucket(fp) else {
            return false;
        };
        let ring_idx = self.table[bucket] as usize;
        self.remove_bucket(bucket);
        self.ring[ring_idx] = 0;
        self.len -= 1;
        true
    }

    fn insert(&mut self, fp: u64) {
        if self.ring.is_empty() || fp == 0 || self.find_bucket(fp).is_some() {
            return;
        }
        let old = self.ring[self.head];
        if old != 0 {
            if let Some(bucket) = self.find_bucket(old) {
                self.remove_bucket(bucket);
            }
            self.ring[self.head] = 0;
            self.len -= 1;
        }
        let ring_idx = self.head;
        self.ring[ring_idx] = fp;
        let mask = self.table.len() - 1;
        let mut pos = self.home(fp);
        while self.table[pos] != NONE {
            pos = (pos + 1) & mask;
        }
        self.table[pos] = ring_idx as u32;
        self.len += 1;
        self.head += 1;
        if self.head == self.ring.len() {
            self.head = 0;
        }
    }

    fn clear(&mut self) {
        self.ring.fill(0);
        self.table.fill(NONE);
        self.head = 0;
        self.len = 0;
    }
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ShardCounts {
    pub(super) total: usize,
    pub(super) small: usize,
    pub(super) main: usize,
    pub(super) branches: usize,
    pub(super) regulars: usize,
    pub(super) ghost: usize,
}

/// One fixed-capacity S3-FIFO + B+Tree Branch-priority shard.
///
/// All heap allocations are performed once at construction and bounded by `metadata_bytes(cap)`.
/// Callers MUST drop returned `Arc<CachedPage>`s strictly outside the shard mutex.
pub(super) struct Shard {
    cap: usize,
    small_cap: usize,
    main_cap: usize,
    slots: Box<[Slot]>,
    table: Box<[Bucket]>,
    small: SlotList,
    main: SlotList,
    free_head: u32,
    ghost: GhostRing,
}

impl Shard {
    fn queue_capacities(cap: usize) -> (usize, usize, usize) {
        if cap == 0 {
            (0, 0, 0)
        } else if cap == 1 {
            (0, 1, 0)
        } else {
            let small_cap = (cap / 10).max(1);
            let main_cap = cap - small_cap;
            let ghost_cap = main_cap;
            (small_cap, main_cap, ghost_cap)
        }
    }

    pub(super) fn metadata_bytes(cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let (_, _, ghost_cap) = Self::queue_capacities(cap);
        let table_len = (cap * 2).next_power_of_two();
        cap * size_of::<Slot>()
            + table_len * size_of::<Bucket>()
            + GhostRing::metadata_bytes(ghost_cap)
    }

    pub(super) fn new(cap: usize) -> Self {
        let (small_cap, main_cap, ghost_cap) = Self::queue_capacities(cap);
        if cap == 0 {
            return Self {
                cap: 0,
                small_cap: 0,
                main_cap: 0,
                slots: Box::new([]),
                table: Box::new([]),
                small: SlotList::EMPTY,
                main: SlotList::EMPTY,
                free_head: NONE,
                ghost: GhostRing::new(0),
            };
        }
        let mut slots = Vec::with_capacity(cap);
        for index in 0..cap {
            let next = if index + 1 < cap {
                (index + 1) as u32
            } else {
                NONE
            };
            slots.push(Slot {
                page: None,
                queue: QueueKind::Free,
                prev: NONE,
                next,
            });
        }
        let table_len = (cap * 2).next_power_of_two();
        Self {
            cap,
            small_cap,
            main_cap,
            slots: slots.into_boxed_slice(),
            table: vec![Bucket::EMPTY; table_len].into_boxed_slice(),
            small: SlotList::EMPTY,
            main: SlotList::EMPTY,
            free_head: 0,
            ghost: GhostRing::new(ghost_cap),
        }
    }

    pub(super) fn get(&self, address: Address, hash: u64) -> Option<Arc<CachedPage>> {
        let slot = self.table_find_slot(address, hash)?;
        self.slots[slot as usize].page.clone()
    }

    pub(super) fn contains(&self, address: Address, hash: u64) -> bool {
        self.table_find_slot(address, hash).is_some()
    }

    pub(super) fn remove_if_ptr_eq(
        &mut self,
        address: Address,
        hash: u64,
        expected: &Arc<CachedPage>,
    ) -> Option<Arc<CachedPage>> {
        let slot = self.table_find_slot(address, hash)?;
        let matches = self.slots[slot as usize]
            .page
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, expected));
        if !matches {
            return None;
        }
        self.unlink(slot);
        Some(self.evict_unlinked_slot(slot))
    }

    /// Evict a single S3-FIFO victim to free one `MemoryLease` when global cache budget is full.
    pub(super) fn evict_one_for_space(
        &mut self,
        is_branch: bool,
        hash: u64,
        promotions: &AtomicU64,
    ) -> Option<Arc<CachedPage>> {
        if self.small.len == 0 && self.main.len == 0 {
            return None;
        }
        let fp = fingerprint(hash);
        let target_main = is_branch || self.ghost.contains(fp) || self.small_cap == 0;
        if target_main {
            if self.main.len >= self.main_cap || self.small.len == 0 {
                self.evict_from_main()
            } else {
                self.evict_from_small(true, promotions)
            }
        } else if self.small.len > 0 {
            self.evict_from_small(true, promotions)
        } else {
            self.evict_from_main()
        }
    }

    /// Insert a new entry according to S3-FIFO + B+Tree Branch priority, returning at most one
    /// evicted `Arc<CachedPage>` to be dropped strictly outside the shard lock.
    pub(super) fn insert(
        &mut self,
        entry: Arc<CachedPage>,
        is_branch: bool,
        promotions: &AtomicU64,
    ) -> Option<Arc<CachedPage>> {
        if self.cap == 0 {
            return Some(entry);
        }
        let fp = fingerprint(entry.hash);
        let ghost_hit = self.ghost.take(fp);
        if ghost_hit {
            promotions.fetch_add(1, Ordering::Relaxed);
        }
        let target_main = is_branch || ghost_hit || self.small_cap == 0;

        let evicted = if target_main {
            if self.main.len >= self.main_cap {
                self.evict_from_main()
            } else if self.free_head == NONE {
                self.evict_from_small(true, promotions)
            } else {
                None
            }
        } else if self.small.len >= self.small_cap {
            self.evict_from_small(false, promotions)
        } else if self.free_head == NONE {
            self.evict_from_main()
        } else {
            None
        };

        let Some(slot) = self.alloc_slot() else {
            return Some(entry);
        };
        let hash = entry.hash;
        self.slots[slot as usize].page = Some(entry);
        self.table_insert(slot, hash);
        self.push_front(
            if target_main {
                QueueKind::Main
            } else {
                QueueKind::Small
            },
            slot,
        );
        evicted
    }

    /// Reclaim up to `max_pages` strictly unpinned (`Arc::strong_count == 1`) entries in `tier`.
    /// Evicted `Arc`s are appended to `out` so the caller drops them outside the shard lock.
    pub(super) fn reclaim_tier(
        &mut self,
        tier: ReclaimTier,
        max_pages: usize,
        out: &mut Vec<Arc<CachedPage>>,
    ) -> usize {
        if max_pages == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        let mut cursor = match tier {
            ReclaimTier::Small => self.small.tail,
            ReclaimTier::MainColdRegular | ReclaimTier::MainWarmRegular | ReclaimTier::Branch => {
                self.main.tail
            }
        };
        while cursor != NONE && reclaimed < max_pages {
            let slot = cursor;
            cursor = self.slots[slot as usize].prev;
            let matches = {
                let page = self.slots[slot as usize]
                    .page
                    .as_ref()
                    .expect("queued slot holds page");
                if Arc::strong_count(page) != 1 {
                    false
                } else {
                    match tier {
                        ReclaimTier::Small => true,
                        ReclaimTier::MainColdRegular => {
                            !page.is_branch() && page.freq.load(Ordering::Relaxed) == 0
                        }
                        ReclaimTier::MainWarmRegular => !page.is_branch(),
                        ReclaimTier::Branch => page.is_branch(),
                    }
                }
            };
            if matches {
                self.unlink(slot);
                let page = self.evict_unlinked_slot(slot);
                if matches!(tier, ReclaimTier::Small) {
                    self.ghost.insert(fingerprint(page.hash));
                }
                out.push(page);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Drain all entries and reset queues/ghost ring, returning entries to drop outside lock.
    pub(super) fn clear(&mut self) -> Vec<Arc<CachedPage>> {
        let mut drained = Vec::with_capacity(self.small.len + self.main.len);
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(page) = slot.page.take() {
                drained.push(page);
            }
            slot.queue = QueueKind::Free;
            slot.prev = NONE;
            slot.next = if index + 1 < self.cap {
                (index + 1) as u32
            } else {
                NONE
            };
        }
        self.table.fill(Bucket::EMPTY);
        self.small = SlotList::EMPTY;
        self.main = SlotList::EMPTY;
        self.free_head = if self.cap > 0 { 0 } else { NONE };
        self.ghost.clear();
        drained
    }

    fn evict_from_small(
        &mut self,
        must_evict: bool,
        promotions: &AtomicU64,
    ) -> Option<Arc<CachedPage>> {
        while self.small.len > 0 {
            let slot = self.small.tail;
            debug_assert_ne!(slot, NONE);
            self.unlink(slot);
            let freq = self.slots[slot as usize]
                .page
                .as_ref()
                .expect("small slot holds page")
                .freq
                .load(Ordering::Relaxed);
            if freq > 0 {
                self.slots[slot as usize]
                    .page
                    .as_ref()
                    .expect("small slot holds page")
                    .freq
                    .store(0, Ordering::Relaxed);
                let evicted = if self.main.len >= self.main_cap {
                    self.evict_from_main()
                } else {
                    None
                };
                self.push_front(QueueKind::Main, slot);
                promotions.fetch_add(1, Ordering::Relaxed);
                if evicted.is_some() || !must_evict {
                    return evicted;
                }
            } else {
                let page = self.evict_unlinked_slot(slot);
                self.ghost.insert(fingerprint(page.hash));
                return Some(page);
            }
        }
        if must_evict {
            self.evict_from_main()
        } else {
            None
        }
    }

    fn evict_from_main(&mut self) -> Option<Arc<CachedPage>> {
        if self.main.len == 0 {
            return None;
        }
        let max_steps = (usize::from(MAX_BRANCH_FREQ) + 1) * self.main.len + 1;
        for _ in 0..max_steps {
            let slot = self.main.tail;
            debug_assert_ne!(slot, NONE);
            self.unlink(slot);
            let keep = self.slots[slot as usize]
                .page
                .as_ref()
                .expect("main slot holds page")
                .decrement_freq();
            if keep {
                self.push_front(QueueKind::Main, slot);
            } else {
                return Some(self.evict_unlinked_slot(slot));
            }
        }
        let slot = self.main.tail;
        self.unlink(slot);
        Some(self.evict_unlinked_slot(slot))
    }

    fn evict_unlinked_slot(&mut self, slot: u32) -> Arc<CachedPage> {
        let page = self.slots[slot as usize]
            .page
            .take()
            .expect("active slot holds page");
        self.table_remove_slot(slot, page.hash);
        self.free_slot(slot);
        page
    }

    fn alloc_slot(&mut self) -> Option<u32> {
        let slot = self.free_head;
        if slot == NONE {
            return None;
        }
        self.free_head = self.slots[slot as usize].next;
        self.slots[slot as usize].next = NONE;
        self.slots[slot as usize].prev = NONE;
        Some(slot)
    }

    fn free_slot(&mut self, slot: u32) {
        debug_assert!(self.slots[slot as usize].page.is_none());
        debug_assert_eq!(self.slots[slot as usize].queue, QueueKind::Free);
        self.slots[slot as usize].prev = NONE;
        self.slots[slot as usize].next = self.free_head;
        self.free_head = slot;
    }

    fn push_front(&mut self, queue: QueueKind, slot: u32) {
        let old_head = match queue {
            QueueKind::Small => self.small.head,
            QueueKind::Main => self.main.head,
            QueueKind::Free => unreachable!("cannot push to free queue"),
        };
        self.slots[slot as usize].prev = NONE;
        self.slots[slot as usize].next = old_head;
        self.slots[slot as usize].queue = queue;
        if old_head != NONE {
            self.slots[old_head as usize].prev = slot;
        }
        let list = match queue {
            QueueKind::Small => &mut self.small,
            QueueKind::Main => &mut self.main,
            QueueKind::Free => unreachable!(),
        };
        if old_head == NONE {
            list.tail = slot;
        }
        list.head = slot;
        list.len += 1;
    }

    fn unlink(&mut self, slot: u32) {
        let queue = self.slots[slot as usize].queue;
        let prev = self.slots[slot as usize].prev;
        let next = self.slots[slot as usize].next;
        if prev != NONE {
            self.slots[prev as usize].next = next;
        }
        if next != NONE {
            self.slots[next as usize].prev = prev;
        }
        let list = match queue {
            QueueKind::Small => &mut self.small,
            QueueKind::Main => &mut self.main,
            QueueKind::Free => unreachable!("cannot unlink free slot"),
        };
        if prev == NONE {
            list.head = next;
        }
        if next == NONE {
            list.tail = prev;
        }
        list.len -= 1;
        self.slots[slot as usize].prev = NONE;
        self.slots[slot as usize].next = NONE;
        self.slots[slot as usize].queue = QueueKind::Free;
    }

    fn table_find_slot(&self, address: Address, hash: u64) -> Option<u32> {
        if self.table.is_empty() {
            return None;
        }
        let tag = bucket_tag(hash);
        let mask = self.table.len() - 1;
        let mut pos = (tag as usize) & mask;
        loop {
            let bucket = self.table[pos];
            if bucket.slot == NONE {
                return None;
            }
            if bucket.tag == tag
                && self.slots[bucket.slot as usize]
                    .page
                    .as_ref()
                    .is_some_and(|entry| entry.address == address)
            {
                return Some(bucket.slot);
            }
            pos = (pos + 1) & mask;
        }
    }

    fn table_insert(&mut self, slot: u32, hash: u64) {
        let tag = bucket_tag(hash);
        let mask = self.table.len() - 1;
        let mut pos = (tag as usize) & mask;
        while self.table[pos].slot != NONE {
            pos = (pos + 1) & mask;
        }
        self.table[pos] = Bucket { tag, slot };
    }

    fn table_remove_slot(&mut self, slot: u32, hash: u64) {
        let mask = self.table.len() - 1;
        let mut pos = (bucket_tag(hash) as usize) & mask;
        loop {
            let bucket = self.table[pos];
            debug_assert_ne!(bucket.slot, NONE, "slot missing from shard table");
            if bucket.slot == NONE {
                return;
            }
            if bucket.slot == slot {
                self.table_remove_at(pos);
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn table_remove_at(&mut self, mut hole: usize) {
        let mask = self.table.len() - 1;
        let mut probe = (hole + 1) & mask;
        while self.table[probe].slot != NONE {
            let ideal = (self.table[probe].tag as usize) & mask;
            let dist_probe = probe.wrapping_sub(ideal) & mask;
            let dist_hole = hole.wrapping_sub(ideal) & mask;
            if dist_hole < dist_probe {
                self.table[hole] = self.table[probe];
                hole = probe;
            }
            probe = (probe + 1) & mask;
        }
        self.table[hole] = Bucket::EMPTY;
    }

    pub(super) fn queue_counts(&self) -> (usize, usize, usize) {
        (self.small.len, self.main.len, self.ghost.len)
    }

    #[cfg(test)]
    pub(super) fn counts(&self) -> ShardCounts {
        let mut branches = 0usize;
        let mut regulars = 0usize;
        for slot in &self.slots {
            if let Some(page) = &slot.page {
                if page.is_branch() {
                    branches += 1;
                } else {
                    regulars += 1;
                }
            }
        }
        ShardCounts {
            total: self.small.len + self.main.len,
            small: self.small.len,
            main: self.main.len,
            branches,
            regulars,
            ghost: self.ghost.len,
        }
    }
}
