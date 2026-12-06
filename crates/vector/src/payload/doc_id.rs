//! Fail-closed `u32` document ID allocator with free-list reuse under churn.

#![forbid(unsafe_code)]

use super::DocBitset;
use crate::{Error, Result};

/// Fail-closed `u32` document ID allocator with free-list reuse under churn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocIdAllocator {
    next_id: u32,
    max_id: u32,
    exhausted: bool,
    free_list: Vec<u32>,
    live: DocBitset,
}

impl Default for DocIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl DocIdAllocator {
    /// Creates an allocator spanning `0..=u32::MAX`.
    pub fn new() -> Self {
        Self::with_max_id(u32::MAX)
    }

    /// Creates an allocator capped at `max_id` (inclusive).
    pub fn with_max_id(max_id: u32) -> Self {
        Self {
            next_id: 0,
            max_id,
            exhausted: false,
            free_list: Vec::new(),
            live: DocBitset::new(),
        }
    }

    /// Allocates a `u32` document ID, reusing freed IDs before advancing `next_id`,
    /// failing closed with [`Error::ResourceExhausted`] instead of wrapping around.
    pub fn alloc(&mut self) -> Result<u32> {
        if let Some(reused) = self.free_list.pop() {
            self.live.insert(reused);
            return Ok(reused);
        }
        if self.exhausted || self.next_id > self.max_id {
            return Err(Error::ResourceExhausted("doc_id u32 exhausted".into()));
        }
        let id = self.next_id;
        if id == self.max_id {
            self.exhausted = true;
        } else {
            self.next_id += 1;
        }
        self.live.insert(id);
        Ok(id)
    }

    /// Frees a live `doc_id` for immediate reuse; rejects unknown or already-freed IDs.
    pub fn free(&mut self, id: u32) -> Result<()> {
        if !self.live.remove(id) {
            return Err(Error::InvalidArgument(
                "cannot free unallocated or already-freed doc_id".into(),
            ));
        }
        self.free_list.push(id);
        Ok(())
    }

    /// Marks `id` as occupied (used when syncing explicit external `u32` inserts).
    pub(crate) fn mark_used(&mut self, id: u32) {
        if id > self.max_id {
            return;
        }
        if !self.exhausted && id >= self.next_id {
            if id == self.max_id {
                self.exhausted = true;
            } else {
                self.next_id = id + 1;
            }
        }
        if let Some(pos) = self.free_list.iter().position(|&f| f == id) {
            self.free_list.swap_remove(pos);
        }
        self.live.insert(id);
    }

    /// Resets allocator state to dense `[0..live_count)` after compaction.
    pub(crate) fn reset_dense(&mut self, live_count: u32) {
        self.free_list.clear();
        self.free_list.shrink_to_fit();
        self.live = DocBitset::new();
        for id in 0..live_count {
            self.live.insert(id);
        }
        if live_count > self.max_id {
            self.next_id = self.max_id;
            self.exhausted = true;
        } else {
            self.next_id = live_count;
            self.exhausted = false;
        }
    }

    /// Number of currently live allocated `doc_id`s.
    #[inline]
    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    /// Number of freed `doc_id`s queued for reuse.
    #[inline]
    pub fn free_count(&self) -> usize {
        self.free_list.len()
    }

    /// Next unallocated monotonic `doc_id` (or `max_id` when exhausted).
    #[inline]
    pub fn high_water_mark(&self) -> u32 {
        self.next_id
    }
}
