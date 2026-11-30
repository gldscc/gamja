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
const MAX_SCRATCH_POOL_ENTRIES: usize = 32;
pub(super) const REPAIR_WINDOW_CHUNKS: usize = 8;

#[derive(Default)]
pub(super) struct ReaderScratch {
    shard_bufs: Vec<Vec<u8>>,
    chunk_buf: Vec<u8>,
}

impl ReaderScratch {
    pub(super) fn ensure_shard_bufs(&mut self, count: usize, cap: usize) -> &mut [Vec<u8>] {
        while self.shard_bufs.len() < count {
            self.shard_bufs.push(Vec::with_capacity(cap));
        }
        for buf in &mut self.shard_bufs[..count] {
            buf.clear();
            buf.reserve(cap);
        }
        &mut self.shard_bufs[..count]
    }

    fn ensure_chunk_buf(&mut self, len: usize) -> &mut [u8] {
        if self.chunk_buf.len() < len {
            self.chunk_buf.resize(len, 0);
        }
        &mut self.chunk_buf[..len]
    }

    pub(super) fn split_for_repair(
        &mut self,
        shard_count: usize,
        window_len: usize,
    ) -> (&mut [Vec<u8>], &mut [u8]) {
        self.ensure_shard_bufs(shard_count, window_len);
        self.ensure_chunk_buf(window_len);
        (
            &mut self.shard_bufs[..shard_count],
            &mut self.chunk_buf[..window_len],
        )
    }
}

/// Bounded lock-minimal pool of reusable [`ReaderScratch`] workspaces.
///
/// Only the brief `Vec::pop` / `Vec::push` (~10 ns) acquires the mutex; network
/// RPCs and erasure math execute without holding any pool lock.
pub(super) struct ScratchPool {
    entries: Mutex<Vec<ReaderScratch>>,
    max_entries: usize,
}

impl Default for ScratchPool {
    fn default() -> Self {
        Self::new(MAX_SCRATCH_POOL_ENTRIES)
    }
}

impl ScratchPool {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            max_entries,
        }
    }

    pub(super) fn acquire(&self) -> ScratchGuard<'_> {
        let scratch = self
            .entries
            .lock()
            .ok()
            .and_then(|mut pool| pool.pop())
            .unwrap_or_default();
        ScratchGuard {
            pool: self,
            scratch,
        }
    }

    #[cfg(test)]
    pub(super) fn lock(&self) -> std::result::Result<TestScratchGuard<'_>, ()> {
        let guard = self.entries.lock().map_err(|_| ())?;
        if guard.is_empty() {
            return Err(());
        }
        Ok(TestScratchGuard(guard))
    }

    #[cfg(test)]
    pub(super) fn pooled_len(&self) -> usize {
        self.entries.lock().map(|pool| pool.len()).unwrap_or(0)
    }
}

#[cfg(test)]
pub(super) struct TestScratchGuard<'a>(std::sync::MutexGuard<'a, Vec<ReaderScratch>>);

#[cfg(test)]
impl std::ops::Deref for TestScratchGuard<'_> {
    type Target = ReaderScratch;

    fn deref(&self) -> &Self::Target {
        &self.0[self.0.len() - 1]
    }
}

pub(super) struct ScratchGuard<'a> {
    pool: &'a ScratchPool,
    scratch: ReaderScratch,
}

impl<'a> ScratchGuard<'a> {
    pub(super) fn get_mut(&mut self) -> &mut ReaderScratch {
        &mut self.scratch
    }
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        let scratch = std::mem::take(&mut self.scratch);
        if let Ok(mut pool) = self.pool.entries.lock()
            && pool.len() < self.pool.max_entries
        {
            pool.push(scratch);
        }
    }
}

pub(super) enum PeerFetchStatus {
    Ok,
    Corrupt,
    Missing,
}

/// Reserves the largest bounded repair window (up to [`REPAIR_WINDOW_CHUNKS`] × 64 KiB)
/// permitted by `store`'s memory budget, gracefully stepping down to 1 chunk (`STRIPE_CHUNK_BYTES`).
pub(super) fn acquire_repair_window(
    store: &Store,
    buffer_count: usize,
    shard_bytes: u64,
) -> Result<(usize, MemoryLease)> {
    let max_chunks = usize::try_from(shard_bytes.div_ceil(STRIPE_CHUNK_BYTES as u64))
        .unwrap_or(REPAIR_WINDOW_CHUNKS)
        .clamp(1, REPAIR_WINDOW_CHUNKS);
    let mut chunks = max_chunks;
    while chunks > 1 {
        let window_bytes = chunks * STRIPE_CHUNK_BYTES;
        if let Ok(lease) = store.reserve_memory(buffer_count * window_bytes) {
            return Ok((window_bytes, lease));
        }
        chunks /= 2;
    }
    let lease = store.reserve_memory(buffer_count * STRIPE_CHUNK_BYTES)?;
    Ok((STRIPE_CHUNK_BYTES, lease))
}

pub(super) fn fetch_peer_range(
    client: Option<&dyn ShardStore>,
    key: ShardKey,
    offset: u64,
    expected_len: usize,
    shard_bytes: u64,
    expected_digest: ShardDigest,
    buf: &mut Vec<u8>,
) -> PeerFetchStatus {
    buf.clear();
    let Some(client) = client else {
        return PeerFetchStatus::Missing;
    };
    match client.get_shard_range(key, offset, expected_len as u64, buf) {
        Ok(meta)
            if meta.len == shard_bytes
                && meta.digest == expected_digest
                && buf.len() == expected_len =>
        {
            PeerFetchStatus::Ok
        }
        Ok(_) | Err(Error::Corruption(_)) => PeerFetchStatus::Corrupt,
        Err(_) => PeerFetchStatus::Missing,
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
    pub(super) scratch: ScratchPool,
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
        let mut scratch_guard = self.scratch.acquire();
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
                let buf = scratch.ensure_chunk_buf(STRIPE_CHUNK_BYTES);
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
mod concurrent_tests {
    use super::*;
    use crate::Pool;
    use crate::replication::{LocalShardStore, ReplState, SealRequest, SegmentSealer};
    use contracts::replication::{ReplicaGroupId, ShardMeta};
    use placement::replication::{MediaClass, ReplicaTarget, TierRole};
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use volume::Limits;

    fn rep(n: u8) -> ReplicaId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaId(b)
    }

    fn grp(n: u8) -> ReplicaGroupId {
        let mut b = [0u8; 16];
        b[15] = n;
        ReplicaGroupId(b)
    }

    fn seg(n: u8) -> contracts::replication::SegmentId {
        let mut b = [0u8; 16];
        b[15] = n;
        contracts::replication::SegmentId(b)
    }

    #[derive(Default)]
    struct GateState {
        in_flight: usize,
        max_in_flight: usize,
        target_reached: bool,
    }

    struct ConcurrencyGate {
        state: Mutex<GateState>,
        cv: Condvar,
        expected_concurrent: usize,
    }

    impl ConcurrencyGate {
        fn new(expected_concurrent: usize) -> Self {
            Self {
                state: Mutex::new(GateState::default()),
                cv: Condvar::new(),
                expected_concurrent,
            }
        }

        fn reset(&self) {
            let mut guard = self.state.lock().unwrap();
            *guard = GateState::default();
        }

        fn max_in_flight(&self) -> usize {
            self.state.lock().unwrap().max_in_flight
        }

        fn enter_and_wait(&self) {
            let mut guard = self.state.lock().unwrap();
            guard.in_flight += 1;
            if guard.in_flight > guard.max_in_flight {
                guard.max_in_flight = guard.in_flight;
            }
            if guard.in_flight >= self.expected_concurrent {
                guard.target_reached = true;
                self.cv.notify_all();
            } else {
                let (updated, _) = self
                    .cv
                    .wait_timeout_while(guard, Duration::from_secs(5), |s| !s.target_reached)
                    .unwrap();
                guard = updated;
            }
            guard.in_flight -= 1;
        }
    }

    struct ProbeShardStore {
        inner: Arc<LocalShardStore>,
        gate: Arc<ConcurrencyGate>,
        gate_enabled: AtomicBool,
    }

    impl ShardStore for ProbeShardStore {
        fn replica_id(&self) -> ReplicaId {
            self.inner.replica_id()
        }

        fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
            self.inner.put_shard(meta, input)
        }

        fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
            if self.gate_enabled.load(Ordering::Acquire) {
                self.gate.enter_and_wait();
            }
            self.inner.get_shard(key, output)
        }

        fn get_shard_range(
            &self,
            key: ShardKey,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<ShardMeta> {
            if self.gate_enabled.load(Ordering::Acquire) {
                self.gate.enter_and_wait();
            }
            self.inner.get_shard_range(key, offset, length, output)
        }

        fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
            self.inner.head_shard(key, verify_checksum)
        }

        fn delete_shard(&self, key: ShardKey) -> Result<()> {
            self.inner.delete_shard(key)
        }
    }

    struct TestCluster {
        targets: Vec<ReplicaTarget>,
        raw_stores: BTreeMap<ReplicaId, Arc<LocalShardStore>>,
        probe_stores: BTreeMap<ReplicaId, Arc<ProbeShardStore>>,
        stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    }

    fn make_cluster(
        dir: &std::path::Path,
        pool: &Pool,
        count: u8,
        gate: Option<&Arc<ConcurrencyGate>>,
    ) -> Result<TestCluster> {
        let mut targets = Vec::new();
        let mut raw_stores = BTreeMap::new();
        let mut probe_stores = BTreeMap::new();
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        let shared_gate = gate
            .cloned()
            .unwrap_or_else(|| Arc::new(ConcurrencyGate::new(1)));
        for idx in 1..=count {
            let id = rep(idx);
            targets.push(ReplicaTarget {
                replica: id,
                pool: format!("{idx:032x}"),
                node: format!("node-{idx}"),
                zone: None,
                rack: None,
                backing_devices: vec![format!("nvme-{idx:02}")],
                capacity_bytes: 100 << 30,
                unavailable_bytes: 0,
                weight: 1,
                media_class: MediaClass::Ssd,
                tier_role: TierRole::Hybrid,
                labels: BTreeMap::new(),
                primary_affinity: 100,
                unhealthy: false,
                draining: false,
            });
            let local = Arc::new(LocalShardStore::open(
                id,
                dir.join(format!("shards-{idx}")),
                pool.raw_store(),
            )?);
            let probe = Arc::new(ProbeShardStore {
                inner: local.clone(),
                gate: shared_gate.clone(),
                gate_enabled: AtomicBool::new(false),
            });
            raw_stores.insert(id, local);
            probe_stores.insert(id, probe.clone());
            stores.insert(id, probe);
        }
        Ok(TestCluster {
            targets,
            raw_stores,
            probe_stores,
            stores,
        })
    }

    #[test]
    fn scratch_pool_bounds_retained_entries_under_concurrency() {
        let pool = ScratchPool::new(2);
        let g1 = pool.acquire();
        let g2 = pool.acquire();
        let g3 = pool.acquire();
        let g4 = pool.acquire();
        assert_eq!(pool.pooled_len(), 0);
        drop((g1, g2, g3, g4));
        assert_eq!(pool.pooled_len(), 2);
    }

    #[test]
    fn concurrent_reads_do_not_serialize_on_scratch_pool() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("concurrent.img");
        drop(Pool::create_image(&img, 64 << 20, Limits::default())?);
        let pool = Pool::open(&[img], Limits::default())?;
        let repl_state = ReplState::new(pool.raw_store());

        let gate = Arc::new(ConcurrencyGate::new(2));
        let scheme = ErasureScheme::Lrc {
            data_shards: 4,
            local_parities: 2,
            global_parities: 1,
        };
        let TestCluster {
            targets,
            raw_stores: _raw,
            probe_stores,
            stores,
        } = make_cluster(dir.path(), &pool, scheme.total_shards() as u8, Some(&gate))?;

        let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
        let payload: Vec<u8> = (0..(4 * 80 * 1024))
            .map(|i| ((i * 11 + (i >> 6)) % 251) as u8)
            .collect();
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp(10),
                segment: seg(10),
                scheme,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &stores,
                manifests: &repl_state,
            },
        )?;

        let reader = ErasureReader::borrowed(pool.raw_store(), &stores);
        for probe in probe_stores.values() {
            probe.gate_enabled.store(true, Ordering::Release);
        }

        // 1. Concurrent healthy reads (`read_segment_to_vec` + `read_range_direct`) overlap in RPC I/O.
        let expected_slice = &payload[0..1024];
        let expected_digest = *blake3::hash(expected_slice).as_bytes();
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for worker in 0..4 {
                let reader = &reader;
                let manifest = &manifest;
                let payload = &payload;
                handles.push(scope.spawn(move || -> Result<()> {
                    if worker % 2 == 0 {
                        let (got, rep) = reader.read_segment_to_vec(manifest)?;
                        assert_eq!(got, *payload);
                        assert!(!rep.degraded);
                    } else {
                        let mut out = Vec::new();
                        let rep = reader.read_range_direct(
                            manifest,
                            0,
                            1024,
                            Some(expected_digest),
                            &mut out,
                        )?;
                        assert_eq!(out, expected_slice);
                        assert!(!rep.degraded);
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert!(gate.max_in_flight() >= 2);

        // 2. Concurrent degraded reads (LRC local-group pure-XOR repair) overlap without serializing.
        gate.reset();
        stores[&manifest.shards[0].replica].delete_shard(ShardKey {
            segment: manifest.segment,
            shard_index: 0,
        })?;
        let expected_shard0 = &payload[0..manifest.shard_bytes as usize];
        std::thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for worker in 0..4 {
                let reader = &reader;
                let manifest = &manifest;
                let payload = &payload;
                handles.push(scope.spawn(move || -> Result<()> {
                    if worker % 2 == 0 {
                        let (got, rep) = reader.read_segment_to_vec(manifest)?;
                        assert_eq!(got, *payload);
                        assert!(rep.degraded);
                        assert!(rep.local_lrc_repair);
                        assert_eq!(rep.missing_shards, vec![0]);
                    } else {
                        let mut shard_out = Vec::new();
                        let rep = reader.read_shard_repaired(manifest, 0, &mut shard_out)?;
                        assert_eq!(shard_out, expected_shard0);
                        assert!(rep.degraded);
                        assert!(rep.local_lrc_repair);
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert!(gate.max_in_flight() >= 2);
        assert!(reader.scratch.pooled_len() <= MAX_SCRATCH_POOL_ENTRIES);
        Ok(())
    }

    #[test]
    fn parallel_multi_shard_read_range_and_direct_preserve_order_and_recover_multi_failure()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("multi-batch.img");
        drop(Pool::create_image(&img, 64 << 20, Limits::default())?);
        let pool = Pool::open(&[img], Limits::default())?;
        let repl_state = ReplState::new(pool.raw_store());

        // 6 data shards => multi-shard range reads span 2 bounded batches (4 + 2).
        let scheme = ErasureScheme::Lrc {
            data_shards: 6,
            local_parities: 2,
            global_parities: 2,
        };
        let TestCluster {
            targets,
            raw_stores,
            probe_stores: _probes,
            stores,
        } = make_cluster(dir.path(), &pool, scheme.total_shards() as u8, None)?;

        let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
        let shard_len = 80 * 1024usize;
        let payload: Vec<u8> = (0..(6 * shard_len))
            .map(|i| ((i * 13 + (i >> 5)) % 251) as u8)
            .collect();
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp(11),
                segment: seg(11),
                scheme,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &stores,
                manifests: &repl_state,
            },
        )?;

        let offset = 1000u64;
        let length = manifest.segment_bytes - 2000;
        let expected_slice = &payload[offset as usize..(offset + length) as usize];
        let expected_digest = *blake3::hash(expected_slice).as_bytes();
        let reader = ErasureReader::borrowed(pool.raw_store(), &stores);

        // 1. Healthy multi-batch read_range & read_range_direct.
        let mut out_range = Vec::new();
        let rep_range = reader.read_range(&manifest, offset, length, &mut out_range)?;
        assert_eq!(out_range, expected_slice);
        assert!(!rep_range.degraded);
        assert_eq!(rep_range.shards_read, vec![0, 1, 2, 3, 4, 5]);

        let mut out_direct = Vec::new();
        let rep_direct = reader.read_range_direct(
            &manifest,
            offset,
            length,
            Some(expected_digest),
            &mut out_direct,
        )?;
        assert_eq!(out_direct, expected_slice);
        assert!(!rep_direct.degraded);
        assert_eq!(rep_direct.shards_read, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(rep_direct.range_bytes_fetched, length);

        // 2. Corrupt shard 1 (group 0, batch 1) + delete shard 4 (group 1, batch 2) =>
        //    both recover independently via LRC local-group pure-XOR!
        let key1 = ShardKey {
            segment: manifest.segment,
            shard_index: 1,
        };
        let path1 = raw_stores[&manifest.shards[1].replica].shard_path(key1);
        {
            let mut file = OpenOptions::new().read(true).write(true).open(&path1)?;
            file.seek(SeekFrom::Start(4096 + 1024))?;
            file.write_all(&[0x5A; 32])?;
            file.sync_all()?;
        }
        stores[&manifest.shards[4].replica].delete_shard(ShardKey {
            segment: manifest.segment,
            shard_index: 4,
        })?;

        let mut out_recovered = Vec::new();
        let rep_recovered = reader.read_range_direct(
            &manifest,
            offset,
            length,
            Some(expected_digest),
            &mut out_recovered,
        )?;
        assert_eq!(out_recovered, expected_slice);
        assert!(rep_recovered.degraded);
        assert!(rep_recovered.local_lrc_repair);
        assert_eq!(rep_recovered.corrupted_shards, vec![1]);
        assert_eq!(rep_recovered.missing_shards, vec![4]);

        // 3. Also delete shard 0 (same local group 0 as corrupt shard 1) => escalates to global matrix recovery.
        stores[&manifest.shards[0].replica].delete_shard(ShardKey {
            segment: manifest.segment,
            shard_index: 0,
        })?;
        let mut out_global = Vec::new();
        let rep_global = reader.read_range_direct(
            &manifest,
            offset,
            length,
            Some(expected_digest),
            &mut out_global,
        )?;
        assert_eq!(out_global, expected_slice);
        assert!(rep_global.degraded);
        assert!(!rep_global.local_lrc_repair);
        assert_eq!(rep_global.corrupted_shards, vec![1]);
        assert_eq!(rep_global.missing_shards, vec![0, 4]);

        // 4. Wrong digest fails closed with 0 bytes emitted to output.
        let mut bad_digest = expected_digest;
        bad_digest[0] ^= 0xFF;
        let mut bad_out = Vec::new();
        assert!(matches!(
            reader.read_range_direct(&manifest, offset, length, Some(bad_digest), &mut bad_out),
            Err(Error::Corruption(_))
        ));
        assert!(bad_out.is_empty());
        Ok(())
    }
}
