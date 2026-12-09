//! 16-shard thread-safe stripe directory mapping `(SlabId, logical_offset)` -> `Arc<StripeRecord>`.
#![forbid(unsafe_code)]

use super::format::StripeHeader;
use contracts::slab::{SlabId, SlabLoc};
use model::{CachePadded, ChunkId, Error, Result};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, BinaryHeap},
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
};

#[cfg(test)]
mod tests;

const DIR_SHARDS: usize = 16;
const DIR_SHARD_MASK: usize = DIR_SHARDS - 1;

/// Directory metadata for one committed stripe inside a `64 MiB` slab segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeRecord {
    pub header: StripeHeader,
    pub location: Arc<SlabLoc>,
    /// Exact on-disk byte offset in each shard file (`None` if shard missed straggler quorum).
    pub shard_disk_offsets: Vec<Option<u64>>,
    /// BLAKE3 digest of each full shard slice (`0..total_shards`) for fail-closed verification/repair.
    pub shard_digests: Vec<ChunkId>,
}

struct SlabDirEntry {
    location: Arc<SlabLoc>,
    stripes: Vec<Arc<StripeRecord>>,
}

#[inline]
fn dir_shard(slab_id: SlabId) -> usize {
    (slab_id.0 as usize) & DIR_SHARD_MASK
}

/// 16-shard thread-safe stripe directory mapping `(SlabId, logical_offset)` -> `Arc<StripeRecord>`.
#[derive(Default)]
pub struct StripeDir {
    shards: [CachePadded<RwLock<BTreeMap<SlabId, SlabDirEntry>>>; DIR_SHARDS],
}

impl StripeDir {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, record: StripeRecord) -> Arc<StripeRecord> {
        self.insert_arc(Arc::new(record))
    }

    pub fn insert_arc(&self, record: Arc<StripeRecord>) -> Arc<StripeRecord> {
        let slab_id = record.header.slab_id;
        let logical_offset = record.header.logical_offset;
        let mut guard = self.shards[dir_shard(slab_id)].write();
        let entry = guard.entry(slab_id).or_insert_with(|| SlabDirEntry {
            location: Arc::clone(&record.location),
            stripes: Vec::new(),
        });
        let arc_rec = if entry.location != record.location {
            entry.location = Arc::clone(&record.location);
            for existing in &mut entry.stripes {
                let mut cloned = (**existing).clone();
                cloned.location = Arc::clone(&entry.location);
                *existing = Arc::new(cloned);
            }
            record
        } else if Arc::ptr_eq(&entry.location, &record.location) {
            record
        } else {
            let mut owned = Arc::unwrap_or_clone(record);
            owned.location = Arc::clone(&entry.location);
            Arc::new(owned)
        };
        if entry
            .stripes
            .last()
            .is_none_or(|last| last.header.logical_offset < logical_offset)
        {
            entry.stripes.push(Arc::clone(&arc_rec));
        } else {
            let pos = entry
                .stripes
                .partition_point(|s| s.header.logical_offset < logical_offset);
            if entry
                .stripes
                .get(pos)
                .is_some_and(|existing| existing.header.logical_offset == logical_offset)
            {
                entry.stripes[pos] = Arc::clone(&arc_rec);
            } else {
                entry.stripes.insert(pos, Arc::clone(&arc_rec));
            }
        }
        arc_rec
    }

    pub fn lookup_stripe(&self, slab_id: SlabId, byte_offset: u32) -> Result<Arc<StripeRecord>> {
        let guard = self.shards[dir_shard(slab_id)].read();
        let entry = guard.get(&slab_id).ok_or(Error::NotFound)?;
        let idx = entry
            .stripes
            .partition_point(|s| s.header.logical_offset <= byte_offset);
        if idx == 0 {
            return Err(Error::NotFound);
        }
        let rec = &entry.stripes[idx - 1];
        let end = rec
            .header
            .logical_offset
            .saturating_add(rec.header.padded_stripe_bytes);
        if byte_offset >= end {
            return Err(Error::NotFound);
        }
        Ok(Arc::clone(rec))
    }

    pub fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| (*e.location).clone())
    }

    pub fn locate_arc(&self, slab_id: SlabId) -> Option<Arc<SlabLoc>> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| Arc::clone(&e.location))
    }

    pub fn remove_slab(&self, slab_id: SlabId) -> Option<Arc<SlabLoc>> {
        self.shards[dir_shard(slab_id)]
            .write()
            .remove(&slab_id)
            .map(|e| e.location)
    }

    pub fn slab_count(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    /// Return at most `limit` active slab IDs strictly greater than `after` in ascending order.
    pub fn list_slab_ids(&self, after: Option<SlabId>, limit: usize) -> Vec<SlabId> {
        if limit == 0 {
            return Vec::new();
        }
        let start = after.map_or(Unbounded, Excluded);
        let mut ids = BinaryHeap::new();
        for shard in &self.shards {
            let guard = shard.read();
            for (&id, _) in guard.range((start, Unbounded)).take(limit) {
                #[cfg(test)]
                tests::record_candidate();

                if ids.len() < limit {
                    ids.push(id);
                } else if let Some(mut largest) = ids.peek_mut() {
                    // The rest of this shard is ordered after this candidate.
                    if id >= *largest {
                        break;
                    }
                    *largest = id;
                }
            }
        }
        ids.into_sorted_vec()
    }

    /// Snapshot committed stripe records belonging to `slab_id` in offset order.
    pub fn slab_stripes(&self, slab_id: SlabId) -> Vec<Arc<StripeRecord>> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| e.stripes.clone())
            .unwrap_or_default()
    }

    /// Atomically replace `slab_id`'s placement and stripe records after healing/relocation.
    pub fn replace_slab_records(
        &self,
        slab_id: SlabId,
        new_location: Arc<SlabLoc>,
        new_stripes: Vec<Arc<StripeRecord>>,
    ) -> bool {
        let mut guard = self.shards[dir_shard(slab_id)].write();
        let Some(entry) = guard.get_mut(&slab_id) else {
            return false;
        };
        entry.location = new_location;
        entry.stripes = new_stripes;
        true
    }

    /// Snapshot all active stripe records in deterministic `(SlabId, logical_offset)` order.
    pub(super) fn snapshot_all_stripes(&self) -> Vec<Arc<StripeRecord>> {
        let mut by_slab: Vec<(SlabId, Vec<Arc<StripeRecord>>)> = Vec::new();
        for shard in &self.shards {
            let guard = shard.read();
            for (&id, entry) in guard.iter() {
                by_slab.push((id, entry.stripes.clone()));
            }
        }
        by_slab.sort_unstable_by_key(|(id, _)| *id);
        let mut out = Vec::new();
        for (_, stripes) in by_slab {
            out.extend(stripes);
        }
        out
    }
}
