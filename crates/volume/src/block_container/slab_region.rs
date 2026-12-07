//! Region 4 slab shard slot allocator and dual-slot BLAKE3-sealed `SlabSlotIndex` (`GJBIDX01`).
#![forbid(unsafe_code)]

use super::layout::{RegionBounds, SLAB_INDEX_SLOT_BYTES};
pub use super::slab_index::{MAX_SLAB_INDEX_ENTRIES, SlabSlotEntry, SlabSlotIndex};
use crate::{Error, Result, device::IoFile};
use model::binary::checked_u32_len;
use model::time::now_ms;
use parking_lot::{Mutex, RwLock};
use std::{collections::BTreeMap, sync::Arc};

/// One append request for [`BlockSlabRegion::append_batch`].
#[derive(Clone, Copy, Debug)]
pub struct BlockSlabAppendItem<'a> {
    pub slab_id: u64,
    pub shard_index: u8,
    pub segment_header: &'a [u8],
    pub stripe_header: &'a [u8],
    pub data: &'a [u8],
}

struct IndexState {
    generation: u64,
    entries: BTreeMap<(u64, u8), SlabSlotEntry>,
    used_slots: Vec<bool>,
}

/// Region 4 slab shard store backed by preallocated `slab_slot_bytes` slots and dual-slot `SlabSlotIndex`.
pub struct BlockSlabRegion {
    file: Arc<IoFile>,
    slab_region: RegionBounds,
    slab_index_region: RegionBounds,
    slab_slot_bytes: u64,
    slot_count: usize,
    write_lock: Mutex<()>,
    index: RwLock<IndexState>,
}

impl BlockSlabRegion {
    pub(crate) fn format_region(
        file: Arc<IoFile>,
        slab_region: RegionBounds,
        slab_index_region: RegionBounds,
        slab_slot_bytes: u64,
    ) -> Result<Self> {
        let slot_count = validate_geometry(slab_region, slab_index_region, slab_slot_bytes)?;
        let idx = SlabSlotIndex {
            generation: 1,
            entries: BTreeMap::new(),
        };
        let encoded = idx.encode()?;
        let zero_slot = vec![0u8; SLAB_INDEX_SLOT_BYTES as usize];
        file.write_all_at(&encoded, slab_index_region.offset)?;
        file.write_all_at(&zero_slot, slab_index_region.offset + SLAB_INDEX_SLOT_BYTES)?;
        file.sync_data()?;
        Ok(Self {
            file,
            slab_region,
            slab_index_region,
            slab_slot_bytes,
            slot_count,
            write_lock: Mutex::new(()),
            index: RwLock::new(IndexState {
                generation: 1,
                entries: BTreeMap::new(),
                used_slots: vec![false; slot_count],
            }),
        })
    }

    pub(crate) fn open_region(
        file: Arc<IoFile>,
        slab_region: RegionBounds,
        slab_index_region: RegionBounds,
        slab_slot_bytes: u64,
    ) -> Result<Self> {
        let slot_count = validate_geometry(slab_region, slab_index_region, slab_slot_bytes)?;
        let slot_len = SLAB_INDEX_SLOT_BYTES as usize;
        let mut s0 = vec![0u8; slot_len];
        let mut s1 = vec![0u8; slot_len];
        file.read_exact_at(&mut s0, slab_index_region.offset)?;
        file.read_exact_at(&mut s1, slab_index_region.offset + SLAB_INDEX_SLOT_BYTES)?;
        let best = [SlabSlotIndex::decode(&s0), SlabSlotIndex::decode(&s1)]
            .into_iter()
            .flatten()
            .max_by_key(|idx| idx.generation)
            .ok_or_else(|| Error::Corruption("no valid slab slot index found".into()))?;
        let mut used_slots = vec![false; slot_count];
        for entry in best.entries.values() {
            let slot = entry.slot_index as usize;
            if slot >= slot_count || entry.written_bytes > slab_slot_bytes || used_slots[slot] {
                return Err(Error::Corruption(
                    "corrupt slot index entry in block container".into(),
                ));
            }
            used_slots[slot] = true;
        }
        Ok(Self {
            file,
            slab_region,
            slab_index_region,
            slab_slot_bytes,
            slot_count,
            write_lock: Mutex::new(()),
            index: RwLock::new(IndexState {
                generation: best.generation,
                entries: best.entries,
                used_slots,
            }),
        })
    }

    pub fn slot_bytes(&self) -> u64 {
        self.slab_slot_bytes
    }

    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    pub fn slot_written_bytes(&self, slab_id: u64, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| e.written_bytes)
    }

    /// Physical byte offset of `(slab_id, shard_index)`'s slot inside the backing container.
    pub fn slot_physical_offset(&self, slab_id: u64, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| self.slab_region.offset + u64::from(e.slot_index) * self.slab_slot_bytes)
    }

    pub fn append_stripe(
        &self,
        slab_id: u64,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let item = BlockSlabAppendItem {
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        };
        Ok(self.append_batch(std::slice::from_ref(&item))?[0])
    }

    pub fn append_batch(&self, items: &[BlockSlabAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let _write_guard = self.write_lock.lock();
        let (mut staged_entries, mut staged_used, next_gen) = {
            let idx = self.index.read();
            (
                idx.entries.clone(),
                idx.used_slots.clone(),
                idx.generation + 1,
            )
        };

        let mut data_offsets = vec![0u64; items.len()];
        let mut grouped: BTreeMap<(u64, u8), (u32, u64, Vec<u8>)> = BTreeMap::new();
        let modified_ms = now_ms();

        for (i, item) in items.iter().enumerate() {
            let key = (item.slab_id, item.shard_index);
            let seg_len_u32 = checked_u32_len(item.segment_header.len(), "segment_header")?;
            let stripe_len_u32 = checked_u32_len(item.stripe_header.len(), "stripe_header")?;

            let entry = if let Some(existing) = staged_entries.get_mut(&key) {
                existing
            } else {
                let free_slot = staged_used.iter().position(|&used| !used).ok_or_else(|| {
                    Error::ResourceExhausted("block slab region has no free slots".into())
                })?;
                if staged_entries.len() >= MAX_SLAB_INDEX_ENTRIES {
                    return Err(Error::ResourceExhausted(
                        "block slab slot index limit reached".into(),
                    ));
                }
                staged_used[free_slot] = true;
                staged_entries.entry(key).or_insert(SlabSlotEntry {
                    slot_index: free_slot as u32,
                    written_bytes: 0,
                    modified_ms,
                })
            };

            let (_, start_offset, buf) = grouped
                .entry(key)
                .or_insert_with(|| (entry.slot_index, entry.written_bytes, Vec::new()));

            let cur_len = entry.written_bytes;
            let write_seg = cur_len == 0 && !item.segment_header.is_empty();
            let mut prefix_len = 4u64 + item.stripe_header.len() as u64;
            if write_seg {
                prefix_len += 4u64 + item.segment_header.len() as u64;
            }
            let data_offset = cur_len
                .checked_add(prefix_len)
                .ok_or_else(|| Error::InvalidArgument("slab shard offset overflow".into()))?;
            let new_end = data_offset
                .checked_add(item.data.len() as u64)
                .ok_or_else(|| Error::InvalidArgument("slab shard length overflow".into()))?;
            if new_end > self.slab_slot_bytes {
                return Err(Error::ResourceExhausted(
                    "slab shard append exceeds slot capacity".into(),
                ));
            }
            if write_seg {
                buf.extend_from_slice(&seg_len_u32.to_be_bytes());
                buf.extend_from_slice(item.segment_header);
            }
            buf.extend_from_slice(&stripe_len_u32.to_be_bytes());
            buf.extend_from_slice(item.stripe_header);
            buf.extend_from_slice(item.data);

            entry.written_bytes = new_end;
            entry.modified_ms = modified_ms;
            data_offsets[i] = data_offset;
            let _ = start_offset;
        }

        for (slot_index, base_offset, buf) in grouped.into_values() {
            let phys = self.slot_phys_offset(slot_index) + base_offset;
            self.file.write_all_at(&buf, phys)?;
        }
        self.file.sync_data()?;

        self.persist_index(next_gen, &staged_entries)?;
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries = staged_entries;
        idx.used_slots = staged_used;
        Ok(data_offsets)
    }

    pub fn read_range(
        &self,
        slab_id: u64,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let entry = {
            let idx = self.index.read();
            *idx.entries
                .get(&(slab_id, shard_index))
                .ok_or(Error::NotFound)?
        };
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::InvalidArgument("slab read offset overflow".into()))?;
        if end > entry.written_bytes {
            return Err(Error::Corruption(
                "block slab read range exceeds written slot bytes".into(),
            ));
        }
        let mut out = vec![0u8; len];
        if len > 0 {
            self.file
                .read_exact_at(&mut out, self.slot_phys_offset(entry.slot_index) + offset)?;
        }
        Ok(out)
    }

    pub fn read_slot_bytes(
        &self,
        slab_id: u64,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.read_range(slab_id, shard_index, offset, len)
    }

    pub fn repair_range(
        &self,
        slab_id: u64,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let _write_guard = self.write_lock.lock();
        let entry = {
            let idx = self.index.read();
            *idx.entries
                .get(&(slab_id, shard_index))
                .ok_or(Error::NotFound)?
        };
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::InvalidArgument("slab repair offset overflow".into()))?;
        if end > entry.written_bytes {
            return Err(Error::Corruption(
                "block slab repair range exceeds written slot bytes".into(),
            ));
        }
        if !data.is_empty() {
            self.file
                .write_all_at(data, self.slot_phys_offset(entry.slot_index) + offset)?;
            self.file.sync_data()?;
        }
        Ok(())
    }

    pub fn delete_shard(&self, slab_id: u64, shard_index: u8) -> Result<()> {
        let _write_guard = self.write_lock.lock();
        let (mut entries, mut used_slots, next_gen) = {
            let idx = self.index.read();
            if !idx.entries.contains_key(&(slab_id, shard_index)) {
                return Ok(());
            }
            (
                idx.entries.clone(),
                idx.used_slots.clone(),
                idx.generation + 1,
            )
        };
        if let Some(removed) = entries.remove(&(slab_id, shard_index))
            && let Some(flag) = used_slots.get_mut(removed.slot_index as usize)
        {
            *flag = false;
        }
        self.persist_index(next_gen, &entries)?;
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries = entries;
        idx.used_slots = used_slots;
        Ok(())
    }

    pub fn list_shards(&self) -> Vec<(u64, u8, SlabSlotEntry)> {
        self.index
            .read()
            .entries
            .iter()
            .map(|(&(slab_id, shard_index), &entry)| (slab_id, shard_index, entry))
            .collect()
    }

    fn slot_phys_offset(&self, slot_index: u32) -> u64 {
        self.slab_region.offset + u64::from(slot_index) * self.slab_slot_bytes
    }

    fn persist_index(
        &self,
        generation: u64,
        entries: &BTreeMap<(u64, u8), SlabSlotEntry>,
    ) -> Result<()> {
        let encoded = SlabSlotIndex {
            generation,
            entries: entries.clone(),
        }
        .encode()?;
        let slot = (generation % 2) * SLAB_INDEX_SLOT_BYTES;
        self.file
            .write_all_at(&encoded, self.slab_index_region.offset + slot)?;
        self.file.sync_data()?;
        Ok(())
    }
}

fn validate_geometry(
    slab_region: RegionBounds,
    slab_index_region: RegionBounds,
    slab_slot_bytes: u64,
) -> Result<usize> {
    if !slab_region.is_page_aligned()
        || slab_index_region.len < 2 * SLAB_INDEX_SLOT_BYTES
        || slab_slot_bytes == 0
    {
        return Err(Error::InvalidArgument(
            "invalid block slab region geometry".into(),
        ));
    }
    let count = slab_region.len / slab_slot_bytes;
    usize::try_from(count)
        .ok()
        .filter(|&n| n > 0 && n <= u32::MAX as usize)
        .ok_or_else(|| Error::InvalidArgument("invalid block slab slot count".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn slab_region_append_read_repair_reopen_and_delete() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("slab-region.img");
        let index_region = RegionBounds {
            offset: 0,
            len: 2 * SLAB_INDEX_SLOT_BYTES,
        };
        let slab_region = RegionBounds {
            offset: 64 * 1024,
            len: 4 * 1024 * 1024,
        };
        let raw = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        raw.set_len(slab_region.end())?;
        let file = Arc::new(IoFile::new(raw));

        let region = BlockSlabRegion::format_region(
            Arc::clone(&file),
            slab_region,
            index_region,
            1024 * 1024,
        )?;
        let off = region.append_stripe(10, 0, b"seghdr", b"strhdr", b"hello-slab")?;
        assert_eq!(off, 4 + 6 + 4 + 6);
        assert_eq!(region.read_range(10, 0, off, 10)?, b"hello-slab");
        region.repair_range(10, 0, off, b"HELLO-SLAB")?;
        drop(region);

        let reopened = BlockSlabRegion::open_region(file, slab_region, index_region, 1024 * 1024)?;
        assert_eq!(reopened.read_range(10, 0, off, 10)?, b"HELLO-SLAB");
        assert_eq!(reopened.list_shards().len(), 1);
        reopened.delete_shard(10, 0)?;
        assert!(reopened.list_shards().is_empty());
        assert!(matches!(
            reopened.read_range(10, 0, off, 10),
            Err(Error::NotFound)
        ));
        Ok(())
    }
}
