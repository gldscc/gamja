#![forbid(unsafe_code)]

use std::mem::size_of;

use super::NONE;

/// Fixed-capacity FIFO ghost ring with an open-addressed index table for O(1) lookup and
/// tombstone-free backward-shift deletion. Fully accounted up front in `MemoryLease`.
pub(super) struct GhostRing {
    ring: Box<[u64]>,
    table: Box<[u32]>,
    head: usize,
    len: usize,
}

impl GhostRing {
    pub(super) fn metadata_bytes(cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let table_len = (cap * 2).next_power_of_two();
        cap * size_of::<u64>() + table_len * size_of::<u32>()
    }

    pub(super) fn new(cap: usize) -> Self {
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

    pub(super) fn len(&self) -> usize {
        self.len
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

    pub(super) fn contains(&self, fp: u64) -> bool {
        self.find_bucket(fp).is_some()
    }

    pub(super) fn take(&mut self, fp: u64) -> bool {
        let Some(bucket) = self.find_bucket(fp) else {
            return false;
        };
        let ring_idx = self.table[bucket] as usize;
        self.remove_bucket(bucket);
        self.ring[ring_idx] = 0;
        self.len -= 1;
        true
    }

    pub(super) fn insert(&mut self, fp: u64) {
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

    pub(super) fn clear(&mut self) {
        self.ring.fill(0);
        self.table.fill(NONE);
        self.head = 0;
        self.len = 0;
    }
}
