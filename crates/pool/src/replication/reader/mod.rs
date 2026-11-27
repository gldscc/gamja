//! Tier 2 fail-closed erasure reader:
//! 1. Fast-path direct verified data shard reads (`GetShard`).
//! 2. Degraded `LRC` local-group `k / l` pure-XOR half-bandwidth repair.
//! 3. Global `RS`/`LRC` `plan_reconstruct` + 64 KiB streaming `GetShardRange` recovery
//!    with automatic BLAKE3 corruption detection, shard demotion, and re-planning.

mod lrc_xor;
mod matrix;
mod range;

#[cfg(test)]
#[path = "../reader_test.rs"]
mod tests;

pub(crate) use matrix::is_recoverable;

use super::sealer::Codec;
use contracts::replication::{
    ErasureScheme, ReplicaId, STRIPE_CHUNK_BYTES, ShardDigest, ShardKey, ShardStore, StripeManifest,
};
use erasure::LocalReconstructionCode;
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
pub(super) struct ReaderScratch {
    shard_bufs: Vec<Vec<u8>>,
    chunk_buf: Vec<u8>,
}

impl ReaderScratch {
    pub(super) fn ensure_shard_bufs(&mut self, count: usize) -> &mut [Vec<u8>] {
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

    pub(super) fn split_for_repair(&mut self, shard_count: usize) -> (&mut [Vec<u8>], &mut [u8]) {
        self.ensure_shard_bufs(shard_count);
        self.ensure_chunk_buf();
        (
            &mut self.shard_bufs[..shard_count],
            &mut self.chunk_buf[..STRIPE_CHUNK_BYTES],
        )
    }
}

pub(super) struct ScratchGuard<'a> {
    slot: &'a Mutex<ReaderScratch>,
    scratch: ReaderScratch,
}

impl<'a> ScratchGuard<'a> {
    pub(super) fn acquire(slot: &'a Mutex<ReaderScratch>) -> Self {
        let scratch = slot
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        Self { slot, scratch }
    }

    pub(super) fn get_mut(&mut self) -> &mut ReaderScratch {
        &mut self.scratch
    }
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        let scratch = std::mem::take(&mut self.scratch);
        if let Ok(mut guard) = self.slot.lock() {
            *guard = scratch;
        }
    }
}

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
    pub(super) store: Arc<Store>,
    pub(super) stores: StoreMap<'a>,
    pub(super) scratch: Mutex<ReaderScratch>,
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

    /// Variant of [`Self::read_shard_repaired`] allowing callers (such as [`crate::replication::SelfHealer`])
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

    pub(super) fn fetch_verified_shard(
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

    pub(super) fn reconstruct_one_shard(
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

pub(super) enum ShardFetchFailure {
    Corrupt,
    Missing,
    Fatal(Error),
}

pub(super) struct ReportTracker {
    pub(super) degraded: bool,
    any_local: bool,
    any_global: bool,
    pub(super) known_bad: Vec<bool>,
    corrupted: BTreeSet<u8>,
    missing: BTreeSet<u8>,
    pub(super) shards_read: BTreeSet<u8>,
}

impl ReportTracker {
    pub(super) fn new(total_shards: usize) -> Self {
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

    pub(super) fn mark_corrupt(&mut self, idx: u8) {
        self.degraded = true;
        self.known_bad[usize::from(idx)] = true;
        self.corrupted.insert(idx);
    }

    pub(super) fn mark_missing(&mut self, idx: u8) {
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

    pub(super) fn finish(self) -> ReadReport {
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

pub(super) struct CountingHashingWriter<'a, W> {
    pub(super) inner: &'a mut W,
    pub(super) hasher: &'a mut blake3::Hasher,
    pub(super) written: u64,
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

pub(super) struct HashingWriter<W> {
    pub(super) inner: W,
    pub(super) hasher: blake3::Hasher,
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

pub(super) enum VerifiedShardBuffer {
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
    pub(super) fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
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

    pub(super) fn copy_range(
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
