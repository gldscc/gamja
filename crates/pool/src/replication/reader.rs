//! Tier 2 fail-closed erasure reader:
//! 1. Fast-path direct verified data shard reads (`GetShard`).
//! 2. Degraded `LRC` local-group `k / l` pure-XOR half-bandwidth repair.
//! 3. Global `RS`/`LRC` `plan_reconstruct` + 64 KiB streaming `GetShardRange` recovery
//!    with automatic BLAKE3 corruption detection, shard demotion, and re-planning.

use super::sealer::Codec;
use contracts::replication::{
    ErasureScheme, ReplicaId, STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, ShardStore, StripeManifest,
};
use erasure::{LocalReconstructionCode, ShardHasher};
use model::{ChunkId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use volume::{Store, budget::MemoryLease};

const MAX_IN_MEMORY_SHARD_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default)]
struct ReaderScratch {
    shard_bufs: Vec<Vec<u8>>,
    chunk_buf: Vec<u8>,
}

impl ReaderScratch {
    fn ensure_shard_bufs(&mut self, count: usize) -> &mut [Vec<u8>] {
        while self.shard_bufs.len() < count {
            self.shard_bufs.push(Vec::with_capacity(STRIPE_CHUNK_BYTES));
        }
        for buf in &mut self.shard_bufs[..count] {
            if buf.capacity() < STRIPE_CHUNK_BYTES {
                buf.reserve(STRIPE_CHUNK_BYTES - buf.capacity());
            }
        }
        &mut self.shard_bufs[..count]
    }

    fn ensure_chunk_buf(&mut self) -> &mut [u8] {
        if self.chunk_buf.len() < STRIPE_CHUNK_BYTES {
            self.chunk_buf.resize(STRIPE_CHUNK_BYTES, 0);
        }
        &mut self.chunk_buf[..STRIPE_CHUNK_BYTES]
    }

    fn split_for_repair(&mut self, shard_count: usize) -> (&mut [Vec<u8>], &mut [u8]) {
        self.ensure_shard_bufs(shard_count);
        self.ensure_chunk_buf();
        (
            &mut self.shard_bufs[..shard_count],
            &mut self.chunk_buf[..STRIPE_CHUNK_BYTES],
        )
    }
}

struct ScratchGuard<'a> {
    slot: &'a Mutex<ReaderScratch>,
    scratch: Option<ReaderScratch>,
}

impl<'a> ScratchGuard<'a> {
    fn acquire(slot: &'a Mutex<ReaderScratch>) -> Self {
        let scratch = slot
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        Self {
            slot,
            scratch: Some(scratch),
        }
    }

    fn get_mut(&mut self) -> &mut ReaderScratch {
        self.scratch.as_mut().expect("scratch guard active")
    }
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        if let Some(scratch) = self.scratch.take()
            && let Ok(mut guard) = self.slot.lock()
        {
            *guard = scratch;
        }
    }
}

enum StoreMap<'a> {
    Borrowed(&'a BTreeMap<ReplicaId, Arc<dyn ShardStore>>),
    Owned(BTreeMap<ReplicaId, Arc<dyn ShardStore>>),
}

impl StoreMap<'_> {
    fn as_map(&self) -> &BTreeMap<ReplicaId, Arc<dyn ShardStore>> {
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
    scratch: Mutex<ReaderScratch>,
}

impl ErasureReader<'static> {
    pub fn new(store: Arc<Store>, stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>) -> Self {
        Self {
            store,
            stores: StoreMap::Owned(stores),
            scratch: Mutex::new(ReaderScratch::default()),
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
            scratch: Mutex::new(ReaderScratch::default()),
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
            .map_err(|_| Error::InvalidArgument("segment exceeds host address space"))?;
        let _mem = self.store.reserve_memory(len)?;
        let mut out = Vec::with_capacity(len);
        let report = self.read_segment(manifest, &mut out)?;
        Ok((out, report))
    }

    /// Read and verify `[offset .. offset + length)` from the immutable segment into `output`.
    /// Never writes unverified bytes to `output`.
    pub fn read_range(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= manifest.segment_bytes)
            .ok_or(Error::InvalidArgument(
                "Tier 2 read range exceeds segment_bytes",
            ))?;
        if length == 0 {
            return Ok(ReadReport::default());
        }

        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;

        let mut tracker = ReportTracker::new(manifest.scheme.total_shards());
        let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
        let scratch = scratch_guard.get_mut();

        for shard_idx in first_shard..=last_shard {
            let shard_start = (shard_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start);
            let local_end = (end - shard_start).min(shard_bytes);
            let local_len = local_end - local_start;

            match self.fetch_verified_shard(manifest, shard_idx as u8) {
                Ok(mut buf) => {
                    tracker.shards_read.insert(shard_idx as u8);
                    buf.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Corrupt) => {
                    tracker.mark_corrupt(shard_idx as u8);
                    let mut repaired = self.reconstruct_one_shard(
                        manifest,
                        shard_idx as u8,
                        &mut tracker,
                        scratch,
                    )?;
                    repaired.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Missing) => {
                    tracker.mark_missing(shard_idx as u8);
                    let mut repaired = self.reconstruct_one_shard(
                        manifest,
                        shard_idx as u8,
                        &mut tracker,
                        scratch,
                    )?;
                    repaired.copy_range(local_start, local_len, output, &self.store, scratch)?;
                }
                Err(ShardFetchFailure::Fatal(error)) => return Err(error),
            }
        }

        Ok(tracker.finish())
    }

    /// Stream only overlapping data-shard byte slices via `ShardStore::get_shard_range`,
    /// verify `expected_digest` (if supplied) via BLAKE3 before writing anything to `output`,
    /// and fall back transparently to `read_range` (including LRC local-group XOR repair)
    /// when any overlapping shard is missing, fails, or fails BLAKE3 verification.
    pub fn read_range_direct(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        expected_digest: Option<[u8; 32]>,
        output: &mut dyn Write,
    ) -> Result<ReadReport> {
        manifest.validate()?;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= manifest.segment_bytes)
            .ok_or(Error::InvalidArgument(
                "Tier 2 read range exceeds segment_bytes",
            ))?;
        if length == 0 {
            if let Some(expected) = expected_digest
                && *blake3::hash(&[]).as_bytes() != expected
            {
                return Err(Error::Corruption(
                    "Tier 2 empty range failed BLAKE3 verification".into(),
                ));
            }
            return Ok(ReadReport::default());
        }

        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;
        let stores = self.stores.as_map();

        let mut direct_buf = VerifiedShardBuffer::new(&self.store, length)?;
        let mut range_bytes_fetched = 0u64;
        let mut direct_shards = BTreeSet::new();
        let mut direct_ok = true;
        let mut hasher = blake3::Hasher::new();

        for shard_idx in first_shard..=last_shard {
            let shard_start = (shard_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start);
            let local_end = (end - shard_start).min(shard_bytes);
            let local_len = local_end - local_start;
            let placement = &manifest.shards[shard_idx];
            let Some(client) = stores.get(&placement.replica) else {
                direct_ok = false;
                break;
            };
            let key = ShardKey {
                segment: manifest.segment,
                shard_index: shard_idx as u8,
            };
            let mut writer = CountingHashingWriter {
                inner: &mut direct_buf,
                hasher: &mut hasher,
                written: 0,
            };
            let res = client.get_shard_range(key, local_start, local_len, &mut writer);
            let fetched = writer.written;
            range_bytes_fetched = range_bytes_fetched.saturating_add(fetched);
            match res {
                Ok(meta)
                    if meta.len == shard_bytes
                        && meta.digest == placement.digest
                        && fetched == local_len =>
                {
                    direct_shards.insert(shard_idx as u8);
                }
                Ok(_) | Err(_) => {
                    direct_ok = false;
                    break;
                }
            }
        }

        if direct_ok {
            let digest_matches =
                expected_digest.is_none_or(|expected| *hasher.finalize().as_bytes() == expected);
            if digest_matches {
                let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
                let scratch = scratch_guard.get_mut();
                direct_buf.copy_range(0, length, output, &self.store, scratch)?;
                return Ok(ReadReport {
                    degraded: false,
                    local_lrc_repair: false,
                    corrupted_shards: Vec::new(),
                    missing_shards: Vec::new(),
                    shards_read: direct_shards.into_iter().collect(),
                    range_bytes_fetched,
                });
            }
        }

        drop(direct_buf);

        let mut fallback_buf = VerifiedShardBuffer::new(&self.store, length)?;
        let mut fallback_writer = HashingWriter {
            inner: &mut fallback_buf,
            hasher: blake3::Hasher::new(),
        };
        let mut report = self.read_range(manifest, offset, length, &mut fallback_writer)?;
        let actual = *fallback_writer.hasher.finalize().as_bytes();
        drop(fallback_writer);
        if let Some(expected) = expected_digest
            && actual != expected
        {
            return Err(Error::Corruption(
                "Tier 2 range failed BLAKE3 verification after erasure recovery".into(),
            ));
        }
        report.range_bytes_fetched = range_bytes_fetched;
        let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
        let scratch = scratch_guard.get_mut();
        fallback_buf.copy_range(0, length, output, &self.store, scratch)?;
        Ok(report)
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

    /// Variant of [`Self::read_shard_repaired`] allowing callers (such as [`super::SelfHealer`])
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
                "repair target shard_index out of bounds",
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
        let mut scratch_guard = ScratchGuard::acquire(&self.scratch);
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
        let placement = &manifest.shards[usize::from(shard_index)];
        let Some(client) = self.stores.as_map().get(&placement.replica) else {
            return Err(ShardFetchFailure::Missing);
        };
        let key = ShardKey {
            segment: manifest.segment,
            shard_index,
        };
        let mut sink = VerifiedShardBuffer::new(&self.store, manifest.shard_bytes)
            .map_err(ShardFetchFailure::Fatal)?;
        let mut writer = HashingWriter {
            inner: &mut sink,
            hasher: blake3::Hasher::new(),
        };
        let meta = match client.get_shard(key, &mut writer) {
            Ok(meta) => meta,
            Err(Error::Corruption(_)) => return Err(ShardFetchFailure::Corrupt),
            Err(_) => return Err(ShardFetchFailure::Missing),
        };
        let actual = ShardDigest(ChunkId(*writer.hasher.finalize().as_bytes()));
        if meta.len != manifest.shard_bytes
            || meta.digest != placement.digest
            || actual != placement.digest
            || sink.written() != manifest.shard_bytes
        {
            return Err(ShardFetchFailure::Corrupt);
        }
        Ok(sink)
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

    fn try_lrc_local_repair(
        &self,
        lrc: &LocalReconstructionCode,
        manifest: &StripeManifest,
        target_idx: usize,
        peers: &[usize],
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let shard_bytes = manifest.shard_bytes;
        let _mem = self
            .store
            .reserve_memory((peers.len() + 1) * STRIPE_CHUNK_BYTES)?;
        let stores = self.stores.as_map();
        let (peer_bufs, dst_chunk) = scratch.split_for_repair(peers.len());
        let mut peer_hashers: Vec<blake3::Hasher> =
            (0..peers.len()).map(|_| blake3::Hasher::new()).collect();
        let mut target_hasher = blake3::Hasher::new();
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let chunk_len = (shard_bytes - offset).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for (slot, &peer_idx) in peers.iter().enumerate() {
                let placement = &manifest.shards[peer_idx];
                let Some(client) = stores.get(&placement.replica) else {
                    tracker.mark_missing(peer_idx as u8);
                    return Ok(None);
                };
                peer_bufs[slot].clear();
                let key = ShardKey {
                    segment: manifest.segment,
                    shard_index: peer_idx as u8,
                };
                match client.get_shard_range(key, offset, chunk_len as u64, &mut peer_bufs[slot]) {
                    Ok(meta)
                        if meta.len == shard_bytes
                            && meta.digest == placement.digest
                            && peer_bufs[slot].len() == chunk_len =>
                    {
                        peer_hashers[slot].update(&peer_bufs[slot]);
                    }
                    Ok(_) | Err(Error::Corruption(_)) => {
                        tracker.mark_corrupt(peer_idx as u8);
                        return Ok(None);
                    }
                    Err(_) => {
                        tracker.mark_missing(peer_idx as u8);
                        return Ok(None);
                    }
                }
            }

            lrc.reconstruct_local(target_idx, peer_bufs, &mut dst_chunk[..chunk_len])?;
            target_hasher.update(&dst_chunk[..chunk_len]);
            sink.write_all(&dst_chunk[..chunk_len])?;
            offset += chunk_len as u64;
        }

        // Verify BLAKE3 of EVERY local peer BEFORE trusting reconstructed bytes.
        let mut any_peer_corrupt = false;
        for (&peer_idx, hasher) in peers.iter().zip(peer_hashers.iter()) {
            let actual = ShardDigest(ChunkId(*hasher.finalize().as_bytes()));
            if actual != manifest.shards[peer_idx].digest {
                tracker.mark_corrupt(peer_idx as u8);
                any_peer_corrupt = true;
            }
        }
        if any_peer_corrupt {
            return Ok(None);
        }

        let actual_target = ShardDigest(ChunkId(*target_hasher.finalize().as_bytes()));
        if actual_target != manifest.shards[target_idx].digest {
            return Ok(None);
        }
        Ok(Some(sink))
    }

    fn global_reconstruct_one(
        &self,
        codec: &Codec,
        manifest: &StripeManifest,
        target_idx: usize,
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
    ) -> Result<VerifiedShardBuffer> {
        let total = manifest.scheme.total_shards();
        let expected_hashes: Vec<ChunkId> = manifest
            .shards
            .iter()
            .map(|p| p.digest.as_chunk_id())
            .collect();
        let stores = self.stores.as_map();

        let mut present: Vec<bool> = (0..total)
            .map(|i| {
                i != target_idx
                    && !tracker.known_bad[i]
                    && stores.contains_key(&manifest.shards[i].replica)
            })
            .collect();

        for _ in 0..=total {
            match codec {
                Codec::Rs(rs) => {
                    let plan = rs.plan_reconstruct(&present)?;
                    let read_indices = plan.shards_read().to_vec();
                    match self.run_global_plan_streaming(
                        manifest,
                        target_idx,
                        &read_indices,
                        &expected_hashes,
                        &mut present,
                        tracker,
                        scratch,
                        |bufs| rs.reconstruct_with_plan(&plan, bufs),
                    )? {
                        Some(buf) => {
                            for idx in read_indices {
                                tracker.shards_read.insert(idx as u8);
                            }
                            return Ok(buf);
                        }
                        None => continue,
                    }
                }
                Codec::Lrc(lrc) => {
                    let plan = lrc.plan_reconstruct(&present)?;
                    let read_indices = plan.shards_read().to_vec();
                    match self.run_global_plan_streaming(
                        manifest,
                        target_idx,
                        &read_indices,
                        &expected_hashes,
                        &mut present,
                        tracker,
                        scratch,
                        |bufs| lrc.reconstruct_with_plan(&plan, bufs),
                    )? {
                        Some(buf) => {
                            for idx in read_indices {
                                tracker.shards_read.insert(idx as u8);
                            }
                            return Ok(buf);
                        }
                        None => continue,
                    }
                }
            }
        }

        Err(Error::Corruption(format!(
            "Tier 2 segment {} shard {target_idx} is unrecoverable",
            manifest.segment
        )))
    }

    #[allow(clippy::too_many_arguments)]
    fn run_global_plan_streaming(
        &self,
        manifest: &StripeManifest,
        target_idx: usize,
        read_indices: &[usize],
        expected_hashes: &[ChunkId],
        present: &mut [bool],
        tracker: &mut ReportTracker,
        scratch: &mut ReaderScratch,
        reconstruct_chunk: impl Fn(&mut [Vec<u8>]) -> Result<()>,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let total = manifest.scheme.total_shards();
        let shard_bytes = manifest.shard_bytes;
        let _mem = self.store.reserve_memory(total * STRIPE_CHUNK_BYTES)?;
        let stores = self.stores.as_map();
        let shard_bufs = scratch.ensure_shard_bufs(total);
        let mut hasher = ShardHasher::new(total)?;
        let mut read_bitmap = vec![false; total];
        for &idx in read_indices {
            read_bitmap[idx] = true;
        }
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let chunk_len = (shard_bytes - offset).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for &idx in read_indices {
                let placement = &manifest.shards[idx];
                let Some(client) = stores.get(&placement.replica) else {
                    present[idx] = false;
                    tracker.mark_missing(idx as u8);
                    return Ok(None);
                };
                shard_bufs[idx].clear();
                let key = ShardKey {
                    segment: manifest.segment,
                    shard_index: idx as u8,
                };
                match client.get_shard_range(key, offset, chunk_len as u64, &mut shard_bufs[idx]) {
                    Ok(meta)
                        if meta.len == shard_bytes
                            && meta.digest == placement.digest
                            && shard_bufs[idx].len() == chunk_len =>
                    {
                        hasher.update_shard(idx, &shard_bufs[idx])?;
                    }
                    Ok(_) | Err(Error::Corruption(_)) => {
                        present[idx] = false;
                        tracker.mark_corrupt(idx as u8);
                        return Ok(None);
                    }
                    Err(_) => {
                        present[idx] = false;
                        tracker.mark_missing(idx as u8);
                        return Ok(None);
                    }
                }
            }

            for (idx, buf) in shard_bufs.iter_mut().enumerate() {
                if !read_bitmap[idx] {
                    buf.resize(chunk_len, 0);
                }
            }
            reconstruct_chunk(shard_bufs)?;
            hasher.update_shard(target_idx, &shard_bufs[target_idx])?;
            sink.write_all(&shard_bufs[target_idx])?;
            offset += chunk_len as u64;
        }

        // Auto-demote any newly discovered silently bit-rotted peer shards and re-plan!
        let newly_corrupt = hasher.detect_corrupted(expected_hashes, &read_bitmap)?;
        if !newly_corrupt.is_empty() {
            for idx in newly_corrupt {
                present[idx] = false;
                tracker.mark_corrupt(idx as u8);
            }
            return Ok(None);
        }

        // Fail closed if reconstructed target shard disagrees with authoritative BLAKE3 digest.
        hasher.verify_subset(expected_hashes, &[target_idx])?;
        Ok(Some(sink))
    }
}

/// Helper to check whether a stripe is still recoverable given a surviving bitmap.
pub(crate) fn is_recoverable(scheme: ErasureScheme, present: &[bool]) -> Result<bool> {
    match Codec::from_scheme(scheme)? {
        Codec::Rs(rs) => Ok(rs.plan_reconstruct(present).is_ok()),
        Codec::Lrc(lrc) => Ok(lrc.plan_reconstruct(present).is_ok()),
    }
}

enum ShardFetchFailure {
    Corrupt,
    Missing,
    Fatal(Error),
}

struct ReportTracker {
    degraded: bool,
    any_local: bool,
    any_global: bool,
    known_bad: Vec<bool>,
    corrupted: BTreeSet<u8>,
    missing: BTreeSet<u8>,
    shards_read: BTreeSet<u8>,
}

impl ReportTracker {
    fn new(total_shards: usize) -> Self {
        Self {
            degraded: false,
            any_local: false,
            any_global: false,
            known_bad: vec![false; total_shards],
            corrupted: BTreeSet::new(),
            missing: BTreeSet::new(),
            shards_read: BTreeSet::new(),
        }
    }

    fn mark_corrupt(&mut self, idx: u8) {
        self.degraded = true;
        self.known_bad[usize::from(idx)] = true;
        self.corrupted.insert(idx);
    }

    fn mark_missing(&mut self, idx: u8) {
        self.degraded = true;
        self.known_bad[usize::from(idx)] = true;
        self.missing.insert(idx);
    }

    fn record_local_repair(&mut self) {
        self.any_local = true;
    }

    fn record_global_repair(&mut self) {
        self.any_global = true;
    }

    fn finish(self) -> ReadReport {
        ReadReport {
            degraded: self.degraded,
            local_lrc_repair: self.any_local && !self.any_global,
            corrupted_shards: self.corrupted.into_iter().collect(),
            missing_shards: self.missing.into_iter().collect(),
            shards_read: self.shards_read.into_iter().collect(),
            range_bytes_fetched: 0,
        }
    }
}

struct CountingHashingWriter<'a, W> {
    inner: &'a mut W,
    hasher: &'a mut blake3::Hasher,
    written: u64,
}

impl<W: Write> Write for CountingHashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

enum VerifiedShardBuffer {
    Memory {
        bytes: Vec<u8>,
        _lease: MemoryLease,
    },
    TempFile {
        file: File,
        path: PathBuf,
        written: u64,
    },
}

impl VerifiedShardBuffer {
    fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_SHARD_BYTES
            && let Ok(lease) = store.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = std::env::temp_dir().join(format!(
            "gamja-tier2-read-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self::TempFile {
            file,
            path,
            written: 0,
        })
    }

    fn written(&self) -> u64 {
        match self {
            Self::Memory { bytes, .. } => bytes.len() as u64,
            Self::TempFile { written, .. } => *written,
        }
    }

    fn copy_range(
        &mut self,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        store: &Store,
        scratch: &mut ReaderScratch,
    ) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        match self {
            Self::Memory { bytes, .. } => {
                let start = offset as usize;
                let end = (offset + length) as usize;
                output.write_all(&bytes[start..end])?;
                Ok(())
            }
            Self::TempFile { file, .. } => {
                let _mem = store.reserve_memory(STRIPE_CHUNK_BYTES)?;
                let buf = scratch.ensure_chunk_buf();
                file.seek(SeekFrom::Start(offset))?;
                let mut remaining = length;
                while remaining > 0 {
                    let to_read = remaining.min(STRIPE_CHUNK_BYTES as u64) as usize;
                    file.read_exact(&mut buf[..to_read])?;
                    output.write_all(&buf[..to_read])?;
                    remaining -= to_read as u64;
                }
                Ok(())
            }
        }
    }
}

impl Write for VerifiedShardBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Memory { bytes, .. } => {
                bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            Self::TempFile { file, written, .. } => {
                let n = file.write(buf)?;
                *written += n as u64;
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile { file, .. } => file.flush(),
        }
    }
}

impl Drop for VerifiedShardBuffer {
    fn drop(&mut self) {
        if let Self::TempFile { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
#[path = "reader_test.rs"]
mod tests;
