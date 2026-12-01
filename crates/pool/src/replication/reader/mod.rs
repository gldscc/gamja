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
    use crate::test_support::{
        create_image, grp_id, make_target_ex, pattern_bytes, rep_id, seg_id,
    };
    use contracts::replication::ShardMeta;
    use placement::replication::{MediaClass, ReplicaTarget, TierRole};
    use std::sync::{
        Condvar,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;
    use volume::Limits;

    #[derive(Default)]
    struct GateState {
        in_flight: usize,
        max_in_flight: usize,
        target_reached: bool,
    }

    struct ConcurrencyGate {
        state: Mutex<GateState>,
        cv: Condvar,
        expected: usize,
    }

    impl ConcurrencyGate {
        fn new(expected: usize) -> Self {
            Self {
                state: Mutex::new(GateState::default()),
                cv: Condvar::new(),
                expected,
            }
        }
        fn reset(&self) {
            *self.state.lock().unwrap() = GateState::default();
        }
        fn max_in_flight(&self) -> usize {
            self.state.lock().unwrap().max_in_flight
        }
        fn enter_and_wait(&self) {
            let mut g = self.state.lock().unwrap();
            g.in_flight += 1;
            g.max_in_flight = g.max_in_flight.max(g.in_flight);
            if g.in_flight >= self.expected {
                g.target_reached = true;
                self.cv.notify_all();
            } else {
                g = self
                    .cv
                    .wait_timeout_while(g, Duration::from_secs(5), |s| !s.target_reached)
                    .unwrap()
                    .0;
            }
            g.in_flight -= 1;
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
        fn put_shard(&self, m: ShardMeta, i: &mut dyn Read) -> Result<()> {
            self.inner.put_shard(m, i)
        }
        fn get_shard(&self, k: ShardKey, o: &mut dyn Write) -> Result<ShardMeta> {
            if self.gate_enabled.load(Ordering::Acquire) {
                self.gate.enter_and_wait();
            }
            self.inner.get_shard(k, o)
        }
        fn get_shard_range(
            &self,
            k: ShardKey,
            off: u64,
            len: u64,
            o: &mut dyn Write,
        ) -> Result<ShardMeta> {
            if self.gate_enabled.load(Ordering::Acquire) {
                self.gate.enter_and_wait();
            }
            self.inner.get_shard_range(k, off, len, o)
        }
        fn head_shard(&self, k: ShardKey, v: bool) -> Result<ShardMeta> {
            self.inner.head_shard(k, v)
        }
        fn delete_shard(&self, k: ShardKey) -> Result<()> {
            self.inner.delete_shard(k)
        }
    }

    #[allow(clippy::type_complexity)]
    fn make_cluster(
        dir: &std::path::Path,
        pool: &Pool,
        count: u8,
        gate: Option<&Arc<ConcurrencyGate>>,
    ) -> Result<(
        Vec<ReplicaTarget>,
        BTreeMap<ReplicaId, Arc<LocalShardStore>>,
        BTreeMap<ReplicaId, Arc<ProbeShardStore>>,
        BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    )> {
        let (mut targets, mut raw, mut probes, mut stores) = (
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let shared_gate = gate
            .cloned()
            .unwrap_or_else(|| Arc::new(ConcurrencyGate::new(1)));
        for idx in 1..=count {
            let id = rep_id(idx);
            targets.push(make_target_ex(
                idx,
                &format!("node-{idx}"),
                None,
                &[&format!("nvme-{idx:02}")],
                MediaClass::Ssd,
                TierRole::Hybrid,
            ));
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
            raw.insert(id, local);
            probes.insert(id, probe.clone());
            stores.insert(id, probe as Arc<dyn ShardStore>);
        }
        Ok((targets, raw, probes, stores))
    }

    #[test]
    fn scratch_pool_bounds_retained_entries_under_concurrency() {
        let pool = ScratchPool::new(2);
        let guards = [
            pool.acquire(),
            pool.acquire(),
            pool.acquire(),
            pool.acquire(),
        ];
        assert_eq!(pool.pooled_len(), 0);
        drop(guards);
        assert_eq!(pool.pooled_len(), 2);
    }

    #[test]
    fn concurrent_reads_do_not_serialize_on_scratch_pool() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = create_image(dir.path(), "concurrent.img", 64 << 20, Limits::default())?;
        let pool = Pool::open(&[img], Limits::default())?;
        let repl_state = ReplState::new(pool.raw_store());
        let gate = Arc::new(ConcurrencyGate::new(2));
        let scheme = ErasureScheme::Lrc {
            data_shards: 4,
            local_parities: 2,
            global_parities: 1,
        };
        let (targets, _raw, probes, stores) =
            make_cluster(dir.path(), &pool, scheme.total_shards() as u8, Some(&gate))?;
        let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
        let payload = pattern_bytes(4 * 80 * 1024, 11);
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp_id(10),
                segment: seg_id(10),
                scheme,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &stores,
                manifests: &repl_state,
            },
        )?;

        let reader = ErasureReader::borrowed(pool.raw_store(), &stores);
        probes
            .values()
            .for_each(|p| p.gate_enabled.store(true, Ordering::Release));
        let expected_slice = &payload[0..1024];
        let expected_digest = *blake3::hash(expected_slice).as_bytes();

        std::thread::scope(|scope| -> Result<()> {
            let hs: Vec<_> = (0..4)
                .map(|w| {
                    scope.spawn({
                        let (reader, manifest, payload) = (&reader, &manifest, &payload);
                        move || -> Result<()> {
                            if w % 2 == 0 {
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
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        assert!(gate.max_in_flight() >= 2);

        gate.reset();
        stores[&manifest.shards[0].replica].delete_shard(ShardKey {
            segment: manifest.segment,
            shard_index: 0,
        })?;
        let expected_shard0 = &payload[0..manifest.shard_bytes as usize];
        std::thread::scope(|scope| -> Result<()> {
            let hs: Vec<_> = (0..4)
                .map(|w| {
                    scope.spawn({
                        let (reader, manifest, payload) = (&reader, &manifest, &payload);
                        move || -> Result<()> {
                            if w % 2 == 0 {
                                let (got, rep) = reader.read_segment_to_vec(manifest)?;
                                assert_eq!(got, *payload);
                                assert!(
                                    rep.degraded
                                        && rep.local_lrc_repair
                                        && rep.missing_shards == vec![0]
                                );
                            } else {
                                let mut shard_out = Vec::new();
                                let rep =
                                    reader.read_shard_repaired(manifest, 0, &mut shard_out)?;
                                assert_eq!(shard_out, expected_shard0);
                                assert!(rep.degraded && rep.local_lrc_repair);
                            }
                            Ok(())
                        }
                    })
                })
                .collect();
            for h in hs {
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
        let img = create_image(dir.path(), "multi-batch.img", 64 << 20, Limits::default())?;
        let pool = Pool::open(&[img], Limits::default())?;
        let repl_state = ReplState::new(pool.raw_store());
        let scheme = ErasureScheme::Lrc {
            data_shards: 6,
            local_parities: 2,
            global_parities: 2,
        };
        let (targets, raw, _probes, stores) =
            make_cluster(dir.path(), &pool, scheme.total_shards() as u8, None)?;
        let sealer = SegmentSealer::new(pool.raw_store(), dir.path().join("seal-tmp"))?;
        let payload = pattern_bytes(6 * 80 * 1024, 13);
        let manifest = sealer.seal_bytes(
            &payload,
            SealRequest {
                group: grp_id(11),
                segment: seg_id(11),
                scheme,
                targets: &targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &stores,
                manifests: &repl_state,
            },
        )?;

        let (offset, length) = (1000u64, manifest.segment_bytes - 2000);
        let expected_slice = &payload[offset as usize..(offset + length) as usize];
        let expected_digest = *blake3::hash(expected_slice).as_bytes();
        let reader = ErasureReader::borrowed(pool.raw_store(), &stores);

        let mut out_range = Vec::new();
        let rep_range = reader.read_range(&manifest, offset, length, &mut out_range)?;
        assert_eq!(out_range, expected_slice);
        assert!(!rep_range.degraded && rep_range.shards_read == vec![0, 1, 2, 3, 4, 5]);

        let mut out_direct = Vec::new();
        let rep_direct = reader.read_range_direct(
            &manifest,
            offset,
            length,
            Some(expected_digest),
            &mut out_direct,
        )?;
        assert_eq!(out_direct, expected_slice);
        assert!(
            !rep_direct.degraded
                && rep_direct.shards_read == vec![0, 1, 2, 3, 4, 5]
                && rep_direct.range_bytes_fetched == length
        );

        let path1 = raw[&manifest.shards[1].replica].shard_path(ShardKey {
            segment: manifest.segment,
            shard_index: 1,
        });
        let mut f = OpenOptions::new().read(true).write(true).open(&path1)?;
        f.seek(SeekFrom::Start(4096 + 1024))?;
        f.write_all(&[0x5A; 32])?;
        f.sync_all()?;
        stores[&manifest.shards[4].replica].delete_shard(ShardKey {
            segment: manifest.segment,
            shard_index: 4,
        })?;

        let mut out_rec = Vec::new();
        let rep_rec = reader.read_range_direct(
            &manifest,
            offset,
            length,
            Some(expected_digest),
            &mut out_rec,
        )?;
        assert_eq!(out_rec, expected_slice);
        assert!(
            rep_rec.degraded
                && rep_rec.local_lrc_repair
                && rep_rec.corrupted_shards == vec![1]
                && rep_rec.missing_shards == vec![4]
        );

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
        assert!(
            rep_global.degraded
                && !rep_global.local_lrc_repair
                && rep_global.corrupted_shards == vec![1]
                && rep_global.missing_shards == vec![0, 4]
        );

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
