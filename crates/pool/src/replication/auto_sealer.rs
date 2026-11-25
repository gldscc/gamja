//! Tier 2 asynchronous auto-sealing engine for closed immutable 64 MiB data segments.
//!
//! Scans closed non-free physical segments (`Snapshot::allocated_closed_segments`), maps each
//! `(ReplicaGroupId, SegmentRef)` deterministically to a [`SegmentId`], idempotently skips
//! already-committed manifests, skips cleanly with zero errors whenever healthy
//! failure-domain-disjoint peers are insufficient (e.g. single-node or degraded clusters),
//! streams through [`SegmentSealer`] under `io::Class::Background` with token-bucket bandwidth
//! throttling, commits the [`StripeManifest`] atomically to Tier 1 (`RPL1`), and reclaims
//! redundant local copies while retaining only this replica's assigned shard (if any).

use super::{
    Clock, ClusterSnapshot, LocalShardStore, ManifestStore, SealRequest, SegmentSealer, SystemClock,
};
use contracts::replication::{
    AutoSealStats, ErasureScheme, ReplicaGroupId, ReplicaId, STRIPE_CHUNK_BYTES, SegmentId,
    ShardStore, StripeManifest,
};
use model::{Error, Result, io};
use placement::replication::plan_erasure_stripe;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use volume::{Address, PAGE_BYTES, SegmentRef, Snapshot, Store};

const DEFAULT_MAX_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_SEGMENTS_PER_SWEEP: usize = 4;
const MAX_BANDWIDTH_BYTES_PER_SEC: u64 = 16 * 1024 * 1024 * 1024;
const MAX_SEGMENTS_PER_SWEEP: usize = 64;

/// Deterministically map `(group, SegmentRef)` to a nonzero Tier 2 [`SegmentId`].
///
/// Includes `(device, segment, generation)` so repeated scans of the same closed segment
/// yield the exact same `SegmentId` (idempotent manifest check), while a recycled segment
/// slot at a strictly higher `generation` derives a fresh `SegmentId`.
pub fn segment_id_for_ref(group: ReplicaGroupId, seg: SegmentRef) -> SegmentId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/repl/tier2-segref/v1");
    hasher.update(&group.0);
    hasher.update(&seg.device.to_be_bytes());
    hasher.update(&seg.segment.to_be_bytes());
    hasher.update(&seg.generation.to_be_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    SegmentId(bytes)
}

/// Configuration for [`AutoSealer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoSealerConfig {
    pub group: ReplicaGroupId,
    pub local_replica: ReplicaId,
    pub scheme: ErasureScheme,
    /// Background sealing bandwidth ceiling in bytes/sec (token-bucket throttled).
    pub max_bytes_per_sec: u64,
    /// Maximum unsealed closed segments processed per sweep tick.
    pub max_segments_per_sweep: usize,
    /// When true (production), sleeps in interruptible slices while waiting for bandwidth tokens;
    /// when false (deterministic `ManualClock` tests), yields cleanly without wall-clock sleep.
    pub sleep_on_throttle: bool,
}

impl AutoSealerConfig {
    pub fn new(group: ReplicaGroupId, local_replica: ReplicaId, scheme: ErasureScheme) -> Self {
        Self {
            group,
            local_replica,
            scheme,
            max_bytes_per_sec: DEFAULT_MAX_BYTES_PER_SEC,
            max_segments_per_sweep: DEFAULT_MAX_SEGMENTS_PER_SWEEP,
            sleep_on_throttle: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.local_replica.validate()?;
        self.scheme.validate()?;
        if self.max_bytes_per_sec < STRIPE_CHUNK_BYTES as u64
            || self.max_bytes_per_sec > MAX_BANDWIDTH_BYTES_PER_SEC
            || self.max_segments_per_sweep == 0
            || self.max_segments_per_sweep > MAX_SEGMENTS_PER_SWEEP
        {
            return Err(Error::InvalidArgument(
                "invalid Tier 2 auto-sealer configuration bounds",
            ));
        }
        Ok(())
    }
}

/// Summary returned by one bounded [`AutoSealer`] sweep tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoSealReport {
    pub segments_inspected: u64,
    pub segments_already_sealed: u64,
    pub segments_sealed: u64,
    pub bytes_sealed: u64,
    pub local_copies_reclaimed: u64,
    pub skipped_insufficient_domains: u64,
    pub throttled: bool,
    pub errors: u64,
    pub sealed_manifests: Vec<StripeManifest>,
}

struct ThrottleState {
    tokens_bytes: u64,
    last_refill_ms: u64,
}

/// Bounded Tier 2 asynchronous auto-sealer for closed immutable segments.
pub struct AutoSealer {
    store: Arc<Store>,
    sealer: Arc<SegmentSealer>,
    scratch_root: PathBuf,
    config: AutoSealerConfig,
    clock: Arc<dyn Clock>,
    stop: AtomicBool,
    throttle: Mutex<ThrottleState>,
    sealed_segments_total: AtomicU64,
    sealed_bytes_total: AtomicU64,
    skipped_insufficient_domains_total: AtomicU64,
    errors_total: AtomicU64,
    last_seal_unix_ms: AtomicU64,
}

impl AutoSealer {
    pub fn new(
        store: Arc<Store>,
        sealer: Arc<SegmentSealer>,
        scratch_root: PathBuf,
        config: AutoSealerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        config.validate()?;
        let tmp_root = scratch_root.join(".auto-seal-tmp");
        ensure_dir(&tmp_root)?;
        let now_ms = clock.now_ms();
        Ok(Self {
            store,
            sealer,
            scratch_root: tmp_root,
            throttle: Mutex::new(ThrottleState {
                tokens_bytes: config.max_bytes_per_sec,
                last_refill_ms: now_ms,
            }),
            config,
            clock,
            stop: AtomicBool::new(false),
            sealed_segments_total: AtomicU64::new(0),
            sealed_bytes_total: AtomicU64::new(0),
            skipped_insufficient_domains_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            last_seal_unix_ms: AtomicU64::new(0),
        })
    }

    pub fn with_system_clock(
        store: Arc<Store>,
        sealer: Arc<SegmentSealer>,
        scratch_root: PathBuf,
        config: AutoSealerConfig,
    ) -> Result<Self> {
        Self::new(
            store,
            sealer,
            scratch_root,
            config,
            Arc::new(SystemClock::new()),
        )
    }

    pub fn config(&self) -> &AutoSealerConfig {
        &self.config
    }

    /// Signal any in-progress throttled sweep to stop promptly during clean SIGTERM drain.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Lock-free cumulative auto-sealer telemetry snapshot.
    pub fn stats(&self) -> AutoSealStats {
        AutoSealStats {
            sealed_segments_total: self.sealed_segments_total.load(Ordering::Relaxed),
            sealed_bytes_total: self.sealed_bytes_total.load(Ordering::Relaxed),
            skipped_insufficient_domains_total: self
                .skipped_insufficient_domains_total
                .load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            last_seal_unix_ms: self.last_seal_unix_ms.load(Ordering::Relaxed),
        }
    }

    /// Inspect closed immutable data segments in `Store` and auto-seal up to
    /// `config.max_segments_per_sweep` unsealed segments into Tier 2 erasure stripes.
    pub fn sweep_store(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
    ) -> Result<AutoSealReport> {
        self.sweep_store_with_options(manifests, cluster, local_shards, None, None, false)
    }

    /// Filtered / dry-run variant backing both periodic background ticks and `/v1/agent/admin`
    /// `seal_segment` RPCs.
    pub fn sweep_store_with_options(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
        segment_filter: Option<SegmentId>,
        scheme_override: Option<ErasureScheme>,
        dry_run: bool,
    ) -> Result<AutoSealReport> {
        if let Some(seg) = segment_filter {
            seg.validate()?;
        }
        let scheme = scheme_override.unwrap_or(self.config.scheme);
        scheme.validate()?;

        io::with_class(io::Class::Background, || {
            self.sweep_store_inner(
                manifests,
                cluster,
                local_shards,
                segment_filter,
                scheme,
                dry_run,
            )
        })
    }

    fn sweep_store_inner(
        &self,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
        segment_filter: Option<SegmentId>,
        scheme: ErasureScheme,
        dry_run: bool,
    ) -> Result<AutoSealReport> {
        let mut report = AutoSealReport::default();
        if self.stop.load(Ordering::Acquire) || self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        // Phase 1: enumerate closed immutable segments from a short-lived COW snapshot, then drop
        // the snapshot immediately so auto-sealing never pins Online GC epochs.
        let candidates = {
            let snap = self.store.snapshot()?;
            let mut closed = snap.allocated_closed_segments(snap.generation().saturating_add(1))?;
            closed.sort_unstable();
            closed.dedup();
            let mut list = Vec::new();
            for seg in closed {
                let seg_id = segment_id_for_ref(self.config.group, seg);
                if segment_filter.is_some_and(|want| want != seg_id) {
                    continue;
                }
                let payload_len = match snap.closed_segment_payload_len(seg) {
                    Ok(len) if len > 0 => len,
                    Ok(_) | Err(Error::NotFound) | Err(Error::Conflict(_)) => continue,
                    Err(err) => return Err(err),
                };
                list.push((seg, seg_id, payload_len));
            }
            list
        };

        report.segments_inspected = candidates.len() as u64;
        if candidates.is_empty() {
            return Ok(report);
        }

        // Phase 2: filter out already-sealed segments idempotently via Tier 1 ManifestStore.
        let mut unsealed = Vec::new();
        for (seg, seg_id, payload_len) in candidates {
            if manifests.get_manifest(seg_id)?.is_some() {
                report.segments_already_sealed += 1;
                continue;
            }
            unsealed.push((seg, seg_id, payload_len));
        }

        if unsealed.is_empty() {
            return Ok(report);
        }

        // Phase 3: check failure-domain disjointness BEFORE reading any segment bytes.
        // Cleanly skip with ZERO errors on single-node clusters or when healthy disjoint domains
        // are insufficient for the configured EC scheme!
        let (_, probe_seg_id, probe_len) = unsealed[0];
        let probe_shard_bytes = scheme.shard_bytes_for(probe_len)?;
        if !has_sufficient_domains(probe_seg_id, scheme, probe_shard_bytes, cluster) {
            report.skipped_insufficient_domains = unsealed.len() as u64;
            if !dry_run {
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(report);
        }

        if dry_run {
            return Ok(report);
        }

        // Phase 4: stream, encode, push shards, commit RPL1 manifest, and reclaim redundant local
        // copies for up to `max_segments_per_sweep` closed segments.
        let exclude = BTreeSet::new();
        for (seg, seg_id, payload_len) in unsealed
            .into_iter()
            .take(self.config.max_segments_per_sweep)
        {
            if self.stop.load(Ordering::Acquire)
                || self.store.is_fenced()
                || self.store.is_draining()
            {
                break;
            }
            if manifests.get_manifest(seg_id)?.is_some() {
                report.segments_already_sealed += 1;
                continue;
            }

            let shard_bytes = scheme.shard_bytes_for(payload_len)?;
            if !has_sufficient_domains(seg_id, scheme, shard_bytes, cluster) {
                report.skipped_insufficient_domains += 1;
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // In non-sleep deterministic mode, enforce token bucket before reading segment bytes.
            if !self.config.sleep_on_throttle && !self.try_reserve_nonblocking(payload_len)? {
                report.throttled = true;
                break;
            }

            // Spool closed segment payload in 64 KiB throttled chunks and immediately drop snapshot.
            let work = match TempDirGuard::create(&self.scratch_root, seg_id) {
                Ok(dir) => dir,
                Err(_) => {
                    report.errors += 1;
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let spool_path = work.path().join("closed.seg");
            match self.spool_closed_segment(seg, payload_len, &spool_path) {
                Ok(true) => {}
                Ok(false) => {
                    // Stopped or segment vanished/reclaimed concurrently.
                    if self.stop.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    report.errors += 1;
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            let seal_res = self.sealer.seal_file(
                &spool_path,
                SealRequest {
                    group: self.config.group,
                    segment: seg_id,
                    scheme,
                    targets: &cluster.targets,
                    exclude_replicas: &exclude,
                    stores: &cluster.stores,
                    manifests,
                },
            );
            // Always drop spool temp file immediately once sealing completes or fails.
            drop(work);

            match seal_res {
                Ok(manifest) => {
                    let mut reclaimed = 1u64; // Temp spool copy reclaimed
                    if let Some(local) = local_shards {
                        reclaimed = reclaimed.saturating_add(reclaim_redundant_local_shards(
                            local,
                            &manifest,
                            self.config.local_replica,
                        ));
                    }
                    self.record_sealed(manifest.segment_bytes);
                    report.segments_sealed += 1;
                    report.bytes_sealed =
                        report.bytes_sealed.saturating_add(manifest.segment_bytes);
                    report.local_copies_reclaimed =
                        report.local_copies_reclaimed.saturating_add(reclaimed);
                    report.sealed_manifests.push(manifest);
                }
                Err(Error::Conflict(_)) if manifests.get_manifest(seg_id)?.is_some() => {
                    report.segments_already_sealed += 1;
                }
                Err(Error::ResourceExhausted(_))
                    if !has_sufficient_domains(seg_id, scheme, shard_bytes, cluster) =>
                {
                    report.skipped_insufficient_domains += 1;
                    self.skipped_insufficient_domains_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    report.errors += 1;
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        Ok(report)
    }

    /// Seal a staged closed immutable segment file on disk under `io::Class::Background`,
    /// atomically committing its Tier 1 [`StripeManifest`] and reclaiming the redundant local
    /// full-segment file once committed (retaining only the assigned local shard, if any).
    ///
    /// Returns `Ok(None)` cleanly (0 errors) if already sealed or if healthy disjoint failure
    /// domains are insufficient.
    pub fn seal_staged_file(
        &self,
        segment: SegmentId,
        source_path: &Path,
        manifests: &dyn ManifestStore,
        cluster: &ClusterSnapshot,
        local_shards: Option<&LocalShardStore>,
    ) -> Result<Option<StripeManifest>> {
        segment.validate()?;
        io::with_class(io::Class::Background, || {
            if let Some(existing) = manifests.get_manifest(segment)? {
                if existing.hot_local_released {
                    let _ = fs::remove_file(source_path);
                    if let Some(local) = local_shards {
                        let _ = reclaim_redundant_local_shards(
                            local,
                            &existing,
                            self.config.local_replica,
                        );
                    }
                }
                return Ok(None);
            }
            let meta = fs::metadata(source_path)?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(Error::InvalidArgument(
                    "staged segment file must be a non-empty regular file",
                ));
            }
            let segment_bytes = meta.len();
            let shard_bytes = self.config.scheme.shard_bytes_for(segment_bytes)?;
            if !has_sufficient_domains(segment, self.config.scheme, shard_bytes, cluster) {
                self.skipped_insufficient_domains_total
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            if !self.acquire_bandwidth(segment_bytes)? {
                return Ok(None);
            }
            let exclude = BTreeSet::new();
            let manifest = match self.sealer.seal_file(
                source_path,
                SealRequest {
                    group: self.config.group,
                    segment,
                    scheme: self.config.scheme,
                    targets: &cluster.targets,
                    exclude_replicas: &exclude,
                    stores: &cluster.stores,
                    manifests,
                },
            ) {
                Ok(manifest) => manifest,
                Err(Error::Conflict(_)) if manifests.get_manifest(segment)?.is_some() => {
                    let _ = fs::remove_file(source_path);
                    return Ok(None);
                }
                Err(err) => {
                    self.errors_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            };
            // Reclaim redundant full local copy once committed; local ShardStore keeps ONLY
            // the shard assigned to `self.config.local_replica` (if present in stripe).
            if let Err(err) = fs::remove_file(source_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(err.into());
            }
            if let Some(local) = local_shards {
                let _ = reclaim_redundant_local_shards(local, &manifest, self.config.local_replica);
            }
            self.record_sealed(manifest.segment_bytes);
            Ok(Some(manifest))
        })
    }

    fn spool_closed_segment(
        &self,
        seg: SegmentRef,
        expected_len: u64,
        dst_path: &Path,
    ) -> Result<bool> {
        let snap = self.store.snapshot()?;
        let actual_len = match snap.closed_segment_payload_len(seg) {
            Ok(len) if len == expected_len && len > 0 => len,
            Ok(_) | Err(Error::NotFound) | Err(Error::Conflict(_)) => return Ok(false),
            Err(err) => return Err(err),
        };
        let chunk_cap = STRIPE_CHUNK_BYTES.min(self.store.limits().max_transfer_bytes);
        let _mem = self.store.reserve_memory(chunk_cap)?;
        let mut buf = vec![0u8; chunk_cap];
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(dst_path)?;

        let mut copied = 0u64;
        while copied < actual_len {
            if self.stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let step = (actual_len - copied).min(chunk_cap as u64) as usize;
            if self.config.sleep_on_throttle && !self.acquire_bandwidth(step as u64)? {
                return Ok(false);
            }
            let addr = Address {
                device: seg.device,
                segment: seg.segment,
                generation: seg.generation,
                offset: (PAGE_BYTES as u64 + copied) as u32,
            };
            snap.read_bytes(addr, &mut buf[..step])?;
            out.write_all(&buf[..step])?;
            copied += step as u64;
        }
        out.flush()?;
        Ok(true)
    }

    fn try_reserve_nonblocking(&self, needed_bytes: u64) -> Result<bool> {
        let now_ms = self.clock.now_ms();
        let mut state = self.throttle.lock().map_err(|_| poisoned())?;
        refill_tokens(&mut state, now_ms, self.config.max_bytes_per_sec);
        let allowed = state.tokens_bytes >= needed_bytes
            || (needed_bytes > self.config.max_bytes_per_sec
                && state.tokens_bytes >= self.config.max_bytes_per_sec);
        if !allowed {
            return Ok(false);
        }
        spend_tokens(&mut state, needed_bytes, self.config.max_bytes_per_sec);
        Ok(true)
    }

    fn acquire_bandwidth(&self, bytes: u64) -> Result<bool> {
        if bytes == 0 {
            return Ok(true);
        }
        if !self.config.sleep_on_throttle {
            return self.try_reserve_nonblocking(bytes);
        }
        let mut remaining = bytes;
        let burst = self.config.max_bytes_per_sec;
        while remaining > 0 {
            if self.stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let step = remaining.min(burst);
            let wait_ms = {
                let now_ms = self.clock.now_ms();
                let mut state = self.throttle.lock().map_err(|_| poisoned())?;
                refill_tokens(&mut state, now_ms, self.config.max_bytes_per_sec);
                if state.tokens_bytes >= step {
                    state.tokens_bytes -= step;
                    remaining -= step;
                    0
                } else {
                    let deficit = step - state.tokens_bytes;
                    let ms = ((u128::from(deficit) * 1000)
                        .div_ceil(u128::from(self.config.max_bytes_per_sec).max(1)))
                        as u64;
                    ms.clamp(1, 20)
                }
            };
            if wait_ms > 0 {
                thread::sleep(Duration::from_millis(wait_ms));
            }
        }
        Ok(true)
    }

    fn record_sealed(&self, bytes: u64) {
        self.sealed_segments_total.fetch_add(1, Ordering::Relaxed);
        self.sealed_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        let now_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        self.last_seal_unix_ms
            .fetch_max(now_unix_ms, Ordering::Relaxed);
    }
}

/// Read the complete exact payload of a closed physical `SegmentRef` from `snap`.
/// Useful for verification and integration tests checking exact byte parity against `ErasureReader`.
pub fn read_closed_segment_bytes(snap: &Snapshot, seg: SegmentRef) -> Result<Vec<u8>> {
    let payload_len = snap.closed_segment_payload_len(seg)?;
    let len = usize::try_from(payload_len)
        .map_err(|_| Error::InvalidArgument("closed segment exceeds host address space"))?;
    let mut out = vec![0u8; len];
    let mut copied = 0usize;
    while copied < len {
        let step = (len - copied).min(STRIPE_CHUNK_BYTES);
        let addr = Address {
            device: seg.device,
            segment: seg.segment,
            generation: seg.generation,
            offset: (PAGE_BYTES + copied) as u32,
        };
        snap.read_bytes(addr, &mut out[copied..copied + step])?;
        copied += step;
    }
    Ok(out)
}

/// Check whether `cluster` currently has enough healthy failure-domain-disjoint targets AND
/// reachable `ShardStore` handles to place a complete stripe for `scheme`.
pub fn has_sufficient_domains(
    segment: SegmentId,
    scheme: ErasureScheme,
    shard_bytes: u64,
    cluster: &ClusterSnapshot,
) -> bool {
    if cluster.targets.is_empty() {
        return false;
    }
    let exclude = BTreeSet::new();
    match plan_erasure_stripe(segment, scheme, shard_bytes, &cluster.targets, &exclude) {
        Ok(plan) => plan
            .placements
            .iter()
            .all(|planned| cluster.stores.contains_key(&planned.target.replica)),
        Err(_) => false,
    }
}

/// Remove any stray local shard files for `manifest.segment` whose `shard_index` is NOT assigned
/// to `local_replica` in `manifest`, retaining only this replica's assigned shard (if any).
fn reclaim_redundant_local_shards(
    local_shards: &LocalShardStore,
    manifest: &StripeManifest,
    local_replica: ReplicaId,
) -> u64 {
    let Ok(entries) = local_shards.list_local_shards() else {
        return 0;
    };
    let assigned_idx = manifest
        .shards
        .iter()
        .find(|p| p.replica == local_replica)
        .map(|p| p.shard_index);
    let mut removed = 0u64;
    for entry in entries {
        if entry.key.segment != manifest.segment {
            continue;
        }
        if Some(entry.key.shard_index) != assigned_idx
            && local_shards.delete_shard(entry.key).is_ok()
        {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

fn refill_tokens(state: &mut ThrottleState, now_ms: u64, rate_bytes_per_sec: u64) {
    if now_ms <= state.last_refill_ms {
        return;
    }
    let elapsed_ms = now_ms - state.last_refill_ms;
    let added = ((u128::from(elapsed_ms) * u128::from(rate_bytes_per_sec)) / 1000) as u64;
    state.tokens_bytes = state
        .tokens_bytes
        .saturating_add(added)
        .min(rate_bytes_per_sec);
    state.last_refill_ms = now_ms;
}

fn spend_tokens(state: &mut ThrottleState, spent: u64, rate_bytes_per_sec: u64) {
    if spent <= state.tokens_bytes {
        state.tokens_bytes -= spent;
    } else {
        let deficit = spent - state.tokens_bytes;
        state.tokens_bytes = 0;
        let debt_ms = ((u128::from(deficit) * 1000) / u128::from(rate_bytes_per_sec).max(1)) as u64;
        state.last_refill_ms = state.last_refill_ms.saturating_add(debt_ms);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(root: &Path, segment: SegmentId) -> Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = root.join(format!(
            "{}-{:016x}",
            segment.to_hex(),
            u64::from_be_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ensure_dir(dir: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("Tier 2 auto-sealer throttle mutex poisoned".into())
}
