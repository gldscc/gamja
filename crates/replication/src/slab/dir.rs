//! 16-shard thread-safe stripe directory mapping `(SlabId, logical_offset)` -> `Arc<StripeRecord>`.
#![forbid(unsafe_code)]

use super::format::StripeHeader;
use contracts::slab::{SlabId, SlabLoc};
use model::{CachePadded, ChunkId, Error, Result};
use parking_lot::RwLock;
use std::{collections::HashMap, sync::Arc};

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
    shards: [CachePadded<RwLock<HashMap<SlabId, SlabDirEntry>>>; DIR_SHARDS],
}

impl StripeDir {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, mut record: StripeRecord) -> Arc<StripeRecord> {
        let slab_id = record.header.slab_id;
        let logical_offset = record.header.logical_offset;
        let mut guard = self.shards[dir_shard(slab_id)].write();
        let entry = guard.entry(slab_id).or_insert_with(|| SlabDirEntry {
            location: Arc::clone(&record.location),
            stripes: Vec::new(),
        });
        record.location = Arc::clone(&entry.location);
        let arc_rec = Arc::new(record);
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
