use super::{NativeBlobStats, scratch};
use contracts::slab::{ContentId, ExtentPtr};
use model::{Error, Result};
use std::{fs::File, io::BufWriter, mem::size_of};
use volume::{Snapshot, budget::MemoryLease};

pub(super) const RUN_ENTRIES: usize = 4096;
pub(super) const RUN_BYTES: usize = RUN_ENTRIES * size_of::<Entry>();

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Chunk {
    pub(super) id: ContentId,
    pub(super) raw_len: u32,
    pub(super) stored_len: u32,
}

struct Entry {
    chunk: Chunk,
    ordinal: usize,
}

/// Orders Manifest references in fixed-size runs. The buffer is reused for the
/// entire scan, and pools fitting in one run only use the in-memory path.
pub(super) struct ChunkRuns {
    entries: Vec<Entry>,
    scratch: Option<BufWriter<File>>,
    spilled: u64,
    memory: MemoryLease,
}

impl ChunkRuns {
    pub(super) fn new(snapshot: &Snapshot) -> Result<Self> {
        let mut memory = snapshot.reserve_memory(RUN_BYTES)?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(RUN_ENTRIES).map_err(|_| {
            Error::ResourceExhausted("native Blob stats run allocation failed".into())
        })?;
        memory.resize(entries.capacity() * size_of::<Entry>())?;
        Ok(Self {
            entries,
            scratch: None,
            spilled: 0,
            memory,
        })
    }

    pub(super) fn extend(&mut self, ptrs: &[ExtentPtr]) -> Result<()> {
        for ptr in ptrs {
            if self.entries.len() == RUN_ENTRIES {
                self.spill()?;
            }
            self.entries.push(Entry {
                chunk: Chunk {
                    id: ptr.content_id,
                    raw_len: ptr.raw_len,
                    stored_len: ptr.stored_len,
                },
                ordinal: self.entries.len(),
            });
        }
        Ok(())
    }

    fn sort(&mut self) {
        // Preserve the first Manifest reference's lengths within each run.
        self.entries
            .sort_unstable_by_key(|e| (e.chunk.id, e.ordinal));
    }

    fn spill(&mut self) -> Result<()> {
        let mut writer = match self.scratch.take() {
            Some(writer) => writer,
            None => {
                self.memory
                    .resize(self.memory.bytes() + scratch::MEMORY_BYTES)?;
                scratch::writer()?
            }
        };
        self.write_run(&mut writer)?;
        self.scratch = Some(writer);
        Ok(())
    }

    fn write_run(&mut self, writer: &mut BufWriter<File>) -> Result<()> {
        self.sort();
        for entry in &self.entries {
            scratch::write_chunk(writer, entry.chunk)?;
        }
        self.spilled += self.entries.len() as u64;
        self.entries.clear();
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        stats: &mut NativeBlobStats,
        check: &mut impl FnMut() -> Result<()>,
    ) -> Result<()> {
        let mut previous = None;
        let mut add = |chunk: Chunk| {
            if previous != Some(chunk.id) {
                add_unique(stats, chunk)?;
                previous = Some(chunk.id);
            }
            Ok(())
        };
        if let Some(mut file) = self.scratch.take() {
            check()?;
            self.write_run(&mut file)?;
            scratch::merge(file, self.spilled, RUN_ENTRIES as u64, check, &mut add)
        } else {
            self.sort();
            self.entries.iter().try_for_each(|entry| add(entry.chunk))
        }
    }
}

fn add_unique(stats: &mut NativeBlobStats, chunk: Chunk) -> Result<()> {
    stats.unique_chunks += 1;
    stats.logical_chunk_bytes = stats
        .logical_chunk_bytes
        .checked_add(u64::from(chunk.raw_len))
        .ok_or_else(|| Error::corruption("native logical byte count overflow"))?;
    stats.stored_chunk_bytes = stats
        .stored_chunk_bytes
        .checked_add(u64::from(chunk.stored_len))
        .ok_or_else(|| Error::corruption("native stored byte count overflow"))?;
    Ok(())
}
