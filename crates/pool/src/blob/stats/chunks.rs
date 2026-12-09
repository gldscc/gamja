use super::NativeBlobStats;
use contracts::slab::{ContentId, ExtentPtr};
use model::{Error, Result};
use std::mem::size_of;
use volume::{Snapshot, budget::MemoryLease};

pub(super) const WINDOW_ENTRIES: usize = 4096;
pub(super) const WINDOW_BYTES: usize = WINDOW_ENTRIES * size_of::<Chunk>();

struct Chunk {
    id: ContentId,
    ordinal: u64,
    raw_len: u32,
    stored_len: u32,
}

/// Keep the lowest IDs above the completed range. When full, deduplicate and
/// retain the lowest half, deferring higher IDs to a fresh pass on the same root.
/// Each overflow pass completes at least half a window of distinct IDs.
pub(super) struct ChunkWindow {
    entries: Vec<Chunk>,
    after: Option<ContentId>,
    cutoff: Option<ContentId>,
    ordinal: u64,
    _memory: MemoryLease,
}

impl ChunkWindow {
    pub(super) fn new(snapshot: &Snapshot) -> Result<Self> {
        let mut memory = snapshot.reserve_memory(WINDOW_BYTES)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(WINDOW_ENTRIES)
            .map_err(|_| Error::ResourceExhausted("native Blob stats allocation failed".into()))?;
        memory.resize(entries.capacity() * size_of::<Chunk>())?;
        Ok(Self {
            entries,
            after: None,
            cutoff: None,
            ordinal: 0,
            _memory: memory,
        })
    }

    pub(super) fn extend(&mut self, ptrs: &[ExtentPtr]) {
        for ptr in ptrs {
            let id = ptr.content_id;
            if self.after.is_some_and(|after| id <= after)
                || self.cutoff.is_some_and(|cutoff| id > cutoff)
            {
                continue;
            }
            if self.entries.len() == WINDOW_ENTRIES {
                self.dedup();
                if self.entries.len() > WINDOW_ENTRIES / 2 {
                    self.entries.truncate(WINDOW_ENTRIES / 2);
                    self.cutoff = self.entries.last().map(|entry| entry.id);
                    if self.cutoff.is_some_and(|cutoff| id > cutoff) {
                        continue;
                    }
                }
            }
            self.entries.push(Chunk {
                id,
                ordinal: self.ordinal,
                raw_len: ptr.raw_len,
                stored_len: ptr.stored_len,
            });
            self.ordinal += 1;
        }
    }

    fn dedup(&mut self) {
        // Match the original metadata-order accounting even if two references
        // for the same ID have different encoded lengths.
        self.entries
            .sort_unstable_by_key(|entry| (entry.id, entry.ordinal));
        self.entries.dedup_by_key(|entry| entry.id);
    }

    pub(super) fn add_totals(&mut self, stats: &mut NativeBlobStats) -> Result<bool> {
        self.dedup();
        stats.unique_chunks += self.entries.len() as u64;
        for entry in self.entries.drain(..) {
            stats.logical_chunk_bytes = stats
                .logical_chunk_bytes
                .checked_add(u64::from(entry.raw_len))
                .ok_or_else(|| Error::corruption("native logical byte count overflow"))?;
            stats.stored_chunk_bytes = stats
                .stored_chunk_bytes
                .checked_add(u64::from(entry.stored_len))
                .ok_or_else(|| Error::corruption("native stored byte count overflow"))?;
        }
        self.ordinal = 0;
        self.after = self.cutoff.take();
        Ok(self.after.is_some())
    }
}
