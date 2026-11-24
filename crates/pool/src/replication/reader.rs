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
    sync::Arc,
};
use volume::{Store, budget::MemoryLease};

const MAX_IN_MEMORY_SHARD_BYTES: u64 = 2 * 1024 * 1024;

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
}

/// Fail-closed Tier 2 erasure reader backed by content-verified [`ShardStore`] endpoints.
pub struct ErasureReader {
    store: Arc<Store>,
    stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
}

impl ErasureReader {
    pub fn new(store: Arc<Store>, stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>) -> Self {
        Self { store, stores }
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

        for shard_idx in first_shard..=last_shard {
            let shard_start = (shard_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start);
            let local_end = (end - shard_start).min(shard_bytes);
            let local_len = local_end - local_start;

            match self.fetch_verified_shard(manifest, shard_idx as u8) {
                Ok(mut buf) => {
                    tracker.shards_read.insert(shard_idx as u8);
                    buf.copy_range(local_start, local_len, output, &self.store)?;
                }
                Err(ShardFetchFailure::Corrupt) => {
                    tracker.mark_corrupt(shard_idx as u8);
                    let mut repaired =
                        self.reconstruct_one_shard(manifest, shard_idx as u8, &mut tracker)?;
                    repaired.copy_range(local_start, local_len, output, &self.store)?;
                }
                Err(ShardFetchFailure::Missing) => {
                    tracker.mark_missing(shard_idx as u8);
                    let mut repaired =
                        self.reconstruct_one_shard(manifest, shard_idx as u8, &mut tracker)?;
                    repaired.copy_range(local_start, local_len, output, &self.store)?;
                }
                Err(ShardFetchFailure::Fatal(error)) => return Err(error),
            }
        }

        Ok(tracker.finish())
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
        let mut repaired = self.reconstruct_one_shard(manifest, shard_index, &mut tracker)?;
        repaired.copy_range(0, manifest.shard_bytes, output, &self.store)?;
        Ok(tracker.finish())
    }

    fn fetch_verified_shard(
        &self,
        manifest: &StripeManifest,
        shard_index: u8,
    ) -> std::result::Result<VerifiedShardBuffer, ShardFetchFailure> {
        let placement = &manifest.shards[usize::from(shard_index)];
        let Some(client) = self.stores.get(&placement.replica) else {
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
    ) -> Result<VerifiedShardBuffer> {
        tracker.degraded = true;
        let target_idx = usize::from(target_shard);
        tracker.known_bad[target_idx] = true;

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
                    !tracker.known_bad[p] && self.stores.contains_key(&manifest.shards[p].replica)
                }) {
                    match self.try_lrc_local_repair(&lrc, manifest, target_idx, &peers, tracker)? {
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
        self.global_reconstruct_one(&codec, manifest, target_idx, tracker)
    }

    fn try_lrc_local_repair(
        &self,
        lrc: &LocalReconstructionCode,
        manifest: &StripeManifest,
        target_idx: usize,
        peers: &[usize],
        tracker: &mut ReportTracker,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let shard_bytes = manifest.shard_bytes;
        let _mem = self
            .store
            .reserve_memory((peers.len() + 1) * STRIPE_CHUNK_BYTES)?;
        let mut peer_bufs: Vec<Vec<u8>> = (0..peers.len())
            .map(|_| Vec::with_capacity(STRIPE_CHUNK_BYTES))
            .collect();
        let mut dst_chunk = vec![0u8; STRIPE_CHUNK_BYTES];
        let mut peer_hashers: Vec<blake3::Hasher> =
            (0..peers.len()).map(|_| blake3::Hasher::new()).collect();
        let mut target_hasher = blake3::Hasher::new();
        let mut sink = VerifiedShardBuffer::new(&self.store, shard_bytes)?;

        let mut offset = 0u64;
        while offset < shard_bytes {
            let chunk_len = (shard_bytes - offset).min(STRIPE_CHUNK_BYTES as u64) as usize;
            for (slot, &peer_idx) in peers.iter().enumerate() {
                let placement = &manifest.shards[peer_idx];
                let Some(client) = self.stores.get(&placement.replica) else {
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

            let peer_slices: Vec<&[u8]> = peer_bufs.iter().map(|b| &b[..chunk_len]).collect();
            lrc.reconstruct_local(target_idx, &peer_slices, &mut dst_chunk[..chunk_len])?;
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
    ) -> Result<VerifiedShardBuffer> {
        let total = manifest.scheme.total_shards();
        let expected_hashes: Vec<ChunkId> = manifest
            .shards
            .iter()
            .map(|p| p.digest.as_chunk_id())
            .collect();

        let mut present: Vec<bool> = (0..total)
            .map(|i| {
                i != target_idx
                    && !tracker.known_bad[i]
                    && self.stores.contains_key(&manifest.shards[i].replica)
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
        reconstruct_chunk: impl Fn(&mut [&mut [u8]]) -> Result<()>,
    ) -> Result<Option<VerifiedShardBuffer>> {
        let total = manifest.scheme.total_shards();
        let shard_bytes = manifest.shard_bytes;
        let _mem = self.store.reserve_memory(total * STRIPE_CHUNK_BYTES)?;
        let mut shard_bufs: Vec<Vec<u8>> =
            (0..total).map(|_| vec![0u8; STRIPE_CHUNK_BYTES]).collect();
        let mut scratch = Vec::with_capacity(STRIPE_CHUNK_BYTES);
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
                let Some(client) = self.stores.get(&placement.replica) else {
                    present[idx] = false;
                    tracker.mark_missing(idx as u8);
                    return Ok(None);
                };
                scratch.clear();
                let key = ShardKey {
                    segment: manifest.segment,
                    shard_index: idx as u8,
                };
                match client.get_shard_range(key, offset, chunk_len as u64, &mut scratch) {
                    Ok(meta)
                        if meta.len == shard_bytes
                            && meta.digest == placement.digest
                            && scratch.len() == chunk_len =>
                    {
                        shard_bufs[idx][..chunk_len].copy_from_slice(&scratch);
                        hasher.update_shard(idx, &shard_bufs[idx][..chunk_len])?;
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

            {
                let mut slices: Vec<&mut [u8]> =
                    shard_bufs.iter_mut().map(|b| &mut b[..chunk_len]).collect();
                reconstruct_chunk(&mut slices)?;
            }
            hasher.update_shard(target_idx, &shard_bufs[target_idx][..chunk_len])?;
            sink.write_all(&shard_bufs[target_idx][..chunk_len])?;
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
        }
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
                let mut buf = vec![0u8; STRIPE_CHUNK_BYTES];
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
