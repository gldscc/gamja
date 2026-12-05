//! Tier 2 fail-closed erasure reader:
//! 1. Fast-path direct verified data shard reads (`GetShard`).
//! 2. Degraded `LRC` local-group `k / l` pure-XOR half-bandwidth repair.
//! 3. Global `RS`/`LRC` `plan_reconstruct` + 64 KiB streaming `GetShardRange` recovery
//!    with automatic BLAKE3 corruption detection, shard demotion, and re-planning.

mod buffer;
#[cfg(test)]
mod concurrent_tests;
mod lrc_xor;
mod matrix;
mod range;
mod scratch;
mod tracker;

#[cfg(test)]
#[path = "../reader_test.rs"]
mod tests;

pub(crate) use matrix::is_recoverable;

use super::sealer::Codec;
use buffer::{CountingHashingWriter, HashingWriter, VerifiedShardBuffer};
use contracts::replication::{
    ErasureScheme, ReplicaId, ShardDigest, ShardKey, ShardStore, StripeManifest,
};
use erasure::LocalReconstructionCode;
use model::{ChunkId, Error, Result};
use scratch::{ReaderScratch, ScratchPool};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::Arc,
};
use tracker::{
    PeerFetchStatus, ReportTracker, ShardFetchFailure, acquire_repair_window, fetch_peer_range,
};
use volume::Store;

pub(super) enum StoreMap<'a> {
    Borrowed(&'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>),
    Owned(BTreeMap<ReplicaId, Arc<dyn ShardStore>>),
}

impl StoreMap<'_> {
    pub(super) fn as_map(&self) -> &BTreeMap<ReplicaId, Arc<dyn ShardStore>> {
        match self {
            Self::Borrowed(map) => map,
            Self::Owned(map) => map,
        }
    }
}

/// Operational summary of one Tier 2 read or single-shard repair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadReport {
    /// True if any requested data shard was missing/unreachable or failed BLAKE3 verification.
    pub degraded: bool,
    /// True if every degraded repair used LRC local-group pure-XOR (`k / l` peers only).
    pub local_lrc_repair: bool,
    /// Shard indices detected as BLAKE3-corrupt during fast-path or repair reads (sorted).
    pub corrupted_shards: Vec<u8>,
    /// Shard indices unreachable or `NotFound` during fast-path or repair reads (sorted).
    pub missing_shards: Vec<u8>,
    /// Surviving verified shard indices read from `ShardStore`s (sorted, deduplicated).
    pub shards_read: Vec<u8>,
    /// Total sub-range bytes streamed via `ShardStore::get_shard_range` on direct range reads.
    pub range_bytes_fetched: u64,
}

/// Fail-closed Tier 2 erasure reader backed by content-verified [`ShardStore`] endpoints.
pub struct ErasureReader<'a> {
    store: Arc<Store>,
    stores: StoreMap<'a>,
    scratch: ScratchPool,
}

impl ErasureReader<'static> {
    pub fn new(store: Arc<Store>, stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>) -> Self {
        Self {
            store,
            stores: StoreMap::Owned(stores),
            scratch: ScratchPool::default(),
        }
    }
}

impl<'a> ErasureReader<'a> {
    /// Construct a reader borrowing an existing [`ShardStore`] map without cloning it.
    pub fn borrowed(
        store: Arc<Store>,
        stores: &'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    ) -> Self {
        Self {
            store,
            stores: StoreMap::Borrowed(stores),
            scratch: ScratchPool::default(),
        }
    }

    /// Read and verify the complete immutable segment described by `manifest` into `output`.
    pub fn read_segment(
        &self,
        manifest: &StripeManifest,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        let mut hashing_out = HashingWriter {
            inner: output,
            hasher: blake3::Hasher::new(),
        };
        let report = self.read_range(manifest, 0, manifest.segment_bytes, &mut hashing_out)?;
        let actual = ShardDigest(ChunkId(*hashing_out.hasher.finalize().as_bytes()));
        if actual != manifest.segment_digest {
            return Err(Error::Corruption(
                "reassembled Tier 2 segment failed whole-segment BLAKE3 verification".into(),
            ));
        }
        Ok(report)
    }

    /// Convenience helper reading the complete verified segment into a `MemoryLease`-checked `Vec<u8>`.
    pub fn read_segment_to_vec(&self, manifest: &StripeManifest) -> Result<(Vec<u8>, ReadReport)> {
        manifest.validate()?;
        let len = usize::try_from(manifest.segment_bytes)
            .map_err(|_| Error::InvalidArgument("segment exceeds host address space".into()))?;
        let _mem = self.store.reserve_memory(len)?;
        let mut out = Vec::with_capacity(len);
        let report = self.read_segment(manifest, &mut out)?;
        Ok((out, report))
    }

    /// Reconstruct a single missing or corrupted shard (`0..total_shards`) from surviving
    /// peers, preferring LRC local-group `k / l` pure-XOR repair, verifying BLAKE3 fail-closed
    /// before emitting bytes into `output`.
    pub fn read_shard_repaired(
        &self,
        manifest: &StripeManifest,
        shard_index: u8,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        self.read_shard_repaired_excluding(manifest, shard_index, &BTreeSet::new(), output)
    }

    /// Variant of [`Self::read_shard_repaired`] allowing callers (such as [`crate::SelfHealer`])
    /// to pre-exclude known unhealthy/corrupted shard indices so zero wasted reads hit them.
    pub fn read_shard_repaired_excluding(
        &self,
        manifest: &StripeManifest,
        shard_index: u8,
        excluded_shards: &BTreeSet<u8>,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        if usize::from(shard_index) >= manifest.scheme.total_shards() {
            return Err(Error::InvalidArgument(
                "repair target shard_index out of bounds".into(),
            ));
        }
        let mut tracker = ReportTracker::new(manifest.scheme.total_shards());
        tracker.degraded = true;
        tracker.known_bad[usize::from(shard_index)] = true;
        for &idx in excluded_shards {
            if usize::from(idx) < tracker.known_bad.len() {
                tracker.known_bad[usize::from(idx)] = true;
            }
        }
        let mut scratch_guard = self.scratch.acquire();
        let scratch = scratch_guard.get_mut();
        let mut repaired =
            self.reconstruct_one_shard(manifest, shard_index, &mut tracker, scratch)?;
        repaired.copy_range(0, manifest.shard_bytes, output, &self.store, scratch)?;
        Ok(tracker.finish())
    }

    fn fetch_verified_shard(
        &self,
        manifest: &StripeManifest,
        shard_index: u8,
    ) -> std::result::Result<VerifiedShardBuffer, ShardFetchFailure> {
        run_verified_shard_fetch(self.build_verified_shard_job(manifest, shard_index))
    }

    fn build_verified_shard_job(
        &self,
        manifest: &StripeManifest,
        shard_index: u8,
    ) -> VerifiedShardFetchJob {
        let placement = &manifest.shards[usize::from(shard_index)];
        VerifiedShardFetchJob {
            store: Arc::clone(&self.store),
            client: self.stores.as_map().get(&placement.replica).cloned(),
            key: ShardKey {
                segment: manifest.segment,
                shard_index,
            },
            shard_bytes: manifest.shard_bytes,
            expected_digest: placement.digest,
        }
    }

    fn reconstruct_one_shard(
        &self,
        manifest: &StripeManifest,
        target_shard: u8,
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
    ) -> Result<VerifiedShardBuffer> {
        tracker.degraded = true;
        let target_idx = usize::from(target_shard);
        tracker.known_bad[target_idx] = true;
        let stores = self.stores.as_map();

        // Fast degraded path: LRC local-group pure-XOR repair reading ONLY `k / l` local peers!
        if let ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } = manifest.scheme
        {
            let lrc = LocalReconstructionCode::new(
                usize::from(data_shards),
                usize::from(local_parities),
                usize::from(global_parities),
            )?;
            if lrc.local_group(target_idx).is_some() {
                let peers = lrc.local_repair_inputs(target_idx)?;
                if peers.iter().all(|&p| {
                    !tracker.known_bad[p] && stores.contains_key(&manifest.shards[p].replica)
                }) {
                    match self.try_lrc_local_repair(
                        &lrc, manifest, target_idx, &peers, tracker, scratch,
                    )? {
                        Some(buf) => {
                            tracker.record_local_repair();
                            for p in peers {
                                tracker.shards_read.insert(p as u8);
                            }
                            return Ok(buf);
                        }
                        None => {
                            // A local peer was missing or corrupt; escalate transparently to global recovery.
                        }
                    }
                }
            }
        }

        // Global fallback: RS or multi-shard LRC with auto-demotion of corrupt shards.
        tracker.record_global_repair();
        let codec = Codec::from_scheme(manifest.scheme)?;
        self.global_reconstruct_one(&codec, manifest, target_idx, tracker, scratch)
    }
}

struct VerifiedShardFetchJob {
    store: Arc<Store>,
    client: Option<Arc<dyn ShardStore>>,
    key: ShardKey,
    shard_bytes: u64,
    expected_digest: ShardDigest,
}

fn run_verified_shard_fetch(
    job: VerifiedShardFetchJob,
) -> std::result::Result<VerifiedShardBuffer, ShardFetchFailure> {
    let Some(client) = job.client else {
        return Err(ShardFetchFailure::Missing);
    };
    let mut sink =
        VerifiedShardBuffer::new(&job.store, job.shard_bytes).map_err(ShardFetchFailure::Fatal)?;
    let mut writer = HashingWriter {
        inner: &mut sink,
        hasher: blake3::Hasher::new(),
    };
    let meta = match client.get_shard(job.key, &mut writer) {
        Ok(meta) => meta,
        Err(Error::Corruption(_)) => return Err(ShardFetchFailure::Corrupt),
        Err(_) => return Err(ShardFetchFailure::Missing),
    };
    let actual = ShardDigest(ChunkId(*writer.hasher.finalize().as_bytes()));
    if meta.len != job.shard_bytes
        || meta.digest != job.expected_digest
        || actual != job.expected_digest
        || sink.written() != job.shard_bytes
    {
        return Err(ShardFetchFailure::Corrupt);
    }
    Ok(sink)
}
