#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use super::{Bucket, CachedPage, MAX_BRANCH_FREQ, NONE, QueueKind, Shard, bucket_tag, fingerprint};
use crate::Address;

impl Shard {
    pub(super) fn evict_from_small(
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
                .map_or(0, |page| page.freq.load(Ordering::Relaxed));
            if freq > 0 {
                if let Some(page) = self.slots[slot as usize].page.as_ref() {
                    page.freq.store(0, Ordering::Relaxed);
                }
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
                let page = self.evict_unlinked_slot(slot)?;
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

    pub(super) fn evict_from_main(&mut self) -> Option<Arc<CachedPage>> {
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
                .is_some_and(|page| page.decrement_freq());
            if keep {
                self.push_front(QueueKind::Main, slot);
            } else {
                return self.evict_unlinked_slot(slot);
            }
        }
        let slot = self.main.tail;
        self.unlink(slot);
        self.evict_unlinked_slot(slot)
    }

    pub(super) fn evict_unlinked_slot(&mut self, slot: u32) -> Option<Arc<CachedPage>> {
        let page = self.slots[slot as usize].page.take()?;
        self.table_remove_slot(slot, page.hash);
        self.free_slot(slot);
        Some(page)
    }

    pub(super) fn alloc_slot(&mut self) -> Option<u32> {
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

    pub(super) fn push_front(&mut self, queue: QueueKind, slot: u32) {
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

    pub(super) fn unlink(&mut self, slot: u32) {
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

    pub(super) fn table_find_slot(&self, address: Address, hash: u64) -> Option<u32> {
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

    pub(super) fn table_insert(&mut self, slot: u32, hash: u64) {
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
}
