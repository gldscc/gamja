//! 3-phase non-blocking epoch-guarded online background GC engine.
//!
//! - **Phase 1 (Non-blocking Mark, `io::Class::Background`)**: Captures an ordinary read
//!   `Snapshot(G_mark)` and computes exact per-segment live/dead byte counts using the disk-backed
//!   exact fixed-page mark table (`OnlineMarks`: 25B keys + BLAKE3 per page, `O(1)` RAM).
//! - **Phase 2 (CAS Micro-Batch Compaction, `io::Class::Background`)**: Copies surviving chunks
//!   out of candidate closed mixed segments (selected by adaptive disk-pressure threshold) in
//!   small bounded batches with token-bucket bandwidth throttling (`max_bytes_per_sec`), swapping
//!   locators via normal `Store` write transactions with CAS (skipping concurrently modified or
//!   deleted keys) -> **0ms read/write pause**.
//! - **Phase 3 (Epoch-Deferred Reclamation)**: Conservatively retains all segments allocated
//!   at/after `G_mark` and all active write cursors; verifies zero remaining tree/payload
//!   references in a fresh snapshot `G_retire`, enqueues unreachable closed segments into
//!   `Store::retire_closed_segments(..., G_retire)`, expires zombie snapshot pins under pressure,
//!   and releases eligible segments via `Store::reclaim_eligible_segments` only once
//!   `min_active_reader_gen > G_retire`.

use super::{
    add, corrupt,
    mark::{self, OnlineMarks},
    native,
};
use crate::{
    Pool,
    approval::Runtime,
    blob::NativeBlob,
    roots::{RootReason, RootReference},
};
use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::{DatasetId, Error, OperationId, Result, io};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::{
    Address, DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_SNAPSHOT_PIN_TTL, HIGH_PRESSURE_DISK_USAGE_PCT,
    PAGE_BYTES, SEGMENT_BYTES, SegmentRef, Snapshot, SnapshotPinPolicy, Store, tree::Tree,
};

const DEFAULT_MAX_BYTES_PER_SEC: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_BATCH_CHUNKS: usize = 16;
const DEFAULT_MAX_BATCH_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_SEGMENTS_PER_RUN: usize = 4;
const DEFAULT_MAX_MARK_PAGES: u64 = 262_144;
const DEFAULT_MAX_PROBES: u64 = 4096;
const DEFAULT_TX_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PRUNE_CAS_RETRIES: usize = 3;
const MAX_CHECKPOINT_SETTLE_ROUNDS: usize = 8;

/// Adaptive live-ratio compaction threshold tier driven by live disk occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdaptiveThresholdTier {
    /// Disk usage `< 75%`: compact mixed segments with live `< 50%` at low background rate.
    #[default]
    Normal,
    /// Disk usage `75%..85%`: raise threshold to live `< 70%`.
    Elevated,
    /// Disk usage `>= 85%`: raise threshold to live `< 85%` (still bandwidth-throttled).
    High,
}

impl AdaptiveThresholdTier {
    /// Classify disk usage percentage (`0..=100`) into its adaptive compaction tier.
    pub const fn for_disk_usage_pct(disk_usage_pct: u8) -> Self {
        if disk_usage_pct >= 85 {
            Self::High
        } else if disk_usage_pct >= 75 {
            Self::Elevated
        } else {
            Self::Normal
        }
    }

    /// Closed segments with live byte percentage strictly below this value qualify for compaction.
    pub const fn live_ratio_threshold_pct(self) -> u8 {
        match self {
            Self::Normal => 50,
            Self::Elevated => 70,
            Self::High => 85,
        }
    }

    /// Background bandwidth scaling factor applied to `OnlineGcConfig::max_bytes_per_sec`.
    pub const fn bandwidth_scale_pct(self) -> u64 {
        match self {
            Self::Normal => 50,
            Self::Elevated => 75,
            Self::High => 100,
        }
    }

    /// Effective token-bucket rate in bytes/sec for this pressure tier.
    pub const fn effective_bandwidth_bytes_per_sec(self, configured_max_bytes_per_sec: u64) -> u64 {
        let scaled = configured_max_bytes_per_sec.saturating_mul(self.bandwidth_scale_pct()) / 100;
        if scaled == 0 { 1 } else { scaled }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::High => "high",
        }
    }
}

/// Configuration for [`OnlineGcEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineGcConfig {
    /// Maximum background compaction I/O bandwidth ceiling in bytes/sec.
    pub max_bytes_per_sec: u64,
    /// Maximum live chunks relocated in a single CAS write micro-batch.
    pub max_batch_chunks: usize,
    /// Maximum encoded payload bytes relocated in a single CAS write micro-batch.
    pub max_batch_bytes: usize,
    /// Maximum candidate closed mixed segments compacted per online GC run.
    pub max_segments_per_run: usize,
    /// Maximum 4 KiB pages allowed for the on-disk exact mark table (`OnlineMarks`).
    pub max_mark_pages: u64,
    /// Maximum linear-probing steps per lookup in `OnlineMarks`.
    pub max_probes: u64,
    /// Snapshot pin TTL under normal disk pressure (`< 90%`).
    pub snapshot_pin_ttl: Duration,
    /// Tightened snapshot pin TTL under high disk pressure (`>= 90%`).
    pub high_pressure_pin_ttl: Duration,
    /// Optional directory for unlinked exact-mark scratch files (defaults to OS temp dir).
    pub scratch_dir: Option<PathBuf>,
    /// Writer admission wait timeout for background CAS micro-batches.
    pub tx_wait_timeout: Duration,
}

impl Default for OnlineGcConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_sec: DEFAULT_MAX_BYTES_PER_SEC,
            max_batch_chunks: DEFAULT_MAX_BATCH_CHUNKS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_segments_per_run: DEFAULT_MAX_SEGMENTS_PER_RUN,
            max_mark_pages: DEFAULT_MAX_MARK_PAGES,
            max_probes: DEFAULT_MAX_PROBES,
            snapshot_pin_ttl: DEFAULT_SNAPSHOT_PIN_TTL,
            high_pressure_pin_ttl: DEFAULT_HIGH_PRESSURE_PIN_TTL,
            scratch_dir: None,
            tx_wait_timeout: DEFAULT_TX_WAIT_TIMEOUT,
        }
    }
}

impl OnlineGcConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_bytes_per_sec == 0
            || self.max_batch_chunks == 0
            || self.max_batch_bytes == 0
            || self.max_segments_per_run == 0
            || self.max_mark_pages == 0
            || self.max_probes == 0
            || self.tx_wait_timeout.is_zero()
        {
            return Err(Error::InvalidArgument("invalid online GC configuration"));
        }
        self.pin_policy().validate()
    }

    pub const fn pin_policy(&self) -> SnapshotPinPolicy {
        SnapshotPinPolicy {
            snapshot_pin_ttl: self.snapshot_pin_ttl,
            high_pressure_pin_ttl: self.high_pressure_pin_ttl,
            high_pressure_disk_usage_pct: HIGH_PRESSURE_DISK_USAGE_PCT,
        }
    }
}

/// Live observability snapshot of [`OnlineGcEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlineGcSnapshot {
    pub adaptive_threshold_tier: AdaptiveThresholdTier,
    pub disk_usage_pct: u8,
    pub runs_total: u64,
    pub reclaimed_bytes_total: u64,
    pub compacted_bytes_total: u64,
    pub compacted_chunks_total: u64,
    pub pending_free_segments: u64,
    pub oldest_pinned_snapshot_age_secs: u64,
    pub expired_pins_total: u64,
    pub last_report: Option<OnlineGcReport>,
}

/// Deterministic token-bucket throttler keeping background compaction bandwidth bounded.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub(crate) fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let rate = rate_bytes_per_sec.max(1);
        let burst = burst_bytes.max(1);
        Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            tokens: burst as f64,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if elapsed.is_zero() {
            return;
        }
        let added = elapsed.as_secs_f64() * self.rate_bytes_per_sec as f64;
        self.tokens = (self.tokens + added).min(self.burst_bytes as f64);
        self.last_refill = now;
    }

    /// Consume `bytes` tokens, sleeping in bounded interruptible slices if needed.
    /// Returns the total time spent sleeping for throttling observability/tests.
    pub(crate) fn acquire(
        &mut self,
        bytes: u64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<Duration> {
        let mut remaining = bytes;
        let mut slept = Duration::ZERO;
        while remaining > 0 {
            let step = remaining.min(self.burst_bytes);
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted(
                        "online GC stopped during compaction throttle".into(),
                    ));
                }
                let now = Instant::now();
                self.refill(now);
                if self.tokens >= step as f64 {
                    self.tokens -= step as f64;
                    remaining -= step;
                    break;
                }
                if now >= deadline {
                    return Err(Error::ResourceExhausted(
                        "online GC deadline exceeded during compaction throttle".into(),
                    ));
                }
                let deficit = step as f64 - self.tokens;
                let needed_secs = deficit / self.rate_bytes_per_sec as f64;
                let wait = Duration::from_secs_f64(needed_secs.max(0.0005))
                    .min(Duration::from_millis(20))
                    .min(deadline.saturating_duration_since(now));
                if wait.is_zero() {
                    return Err(Error::ResourceExhausted(
                        "online GC deadline exceeded during compaction throttle".into(),
                    ));
                }
                let before = Instant::now();
                thread::sleep(wait);
                slept = slept.saturating_add(before.elapsed());
            }
        }
        Ok(slept)
    }
}

#[derive(Default)]
struct EngineState {
    adaptive_threshold_tier: AdaptiveThresholdTier,
    disk_usage_pct: u8,
    last_report: Option<OnlineGcReport>,
}

/// Non-blocking 3-phase online background garbage collection engine.
pub struct OnlineGcEngine {
    store: Arc<Store>,
    blob: Option<Arc<NativeBlob>>,
    runtime: Option<Arc<Runtime>>,
    config: OnlineGcConfig,
    run_lock: Mutex<()>,
    stop: AtomicBool,
    runs_total: AtomicU64,
    reclaimed_bytes_total: AtomicU64,
    compacted_bytes_total: AtomicU64,
    compacted_chunks_total: AtomicU64,
    expired_pins_total: AtomicU64,
    state: Mutex<EngineState>,
}

impl OnlineGcEngine {
    /// Create a standalone engine attached directly to a raw `volume::Store`.
    pub fn new(store: Arc<Store>, config: OnlineGcConfig) -> Result<Self> {
        Self::build(store, None, None, config)
    }

    /// Create an engine attached to an embedded `Pool`.
    pub fn for_pool(pool: &Pool, config: OnlineGcConfig) -> Result<Self> {
        Self::build(pool.raw_store(), Some(pool.blob()), None, config)
    }

    /// Create an engine attached to a live serving shared-approval `Runtime` (e.g. `gamja-agent`).
    pub fn for_runtime(runtime: Arc<Runtime>, config: OnlineGcConfig) -> Result<Self> {
        let store = runtime.pool().raw_store();
        let blob = runtime.pool().blob();
        Self::build(store, Some(blob), Some(runtime), config)
    }

    fn build(
        store: Arc<Store>,
        blob: Option<Arc<NativeBlob>>,
        runtime: Option<Arc<Runtime>>,
        config: OnlineGcConfig,
    ) -> Result<Self> {
        config.validate()?;
        store.set_snapshot_pin_policy(config.pin_policy())?;
        let initial_pct = compute_store_disk_usage_pct(&store);
        let initial_tier = AdaptiveThresholdTier::for_disk_usage_pct(initial_pct);
        Ok(Self {
            store,
            blob,
            runtime,
            config,
            run_lock: Mutex::new(()),
            stop: AtomicBool::new(false),
            runs_total: AtomicU64::new(0),
            reclaimed_bytes_total: AtomicU64::new(0),
            compacted_bytes_total: AtomicU64::new(0),
            compacted_chunks_total: AtomicU64::new(0),
            expired_pins_total: AtomicU64::new(0),
            state: Mutex::new(EngineState {
                adaptive_threshold_tier: initial_tier,
                disk_usage_pct: initial_pct,
                last_report: None,
            }),
        })
    }

    /// Signal any in-progress run to abort promptly (used during clean SIGTERM shutdown drain).
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn config(&self) -> &OnlineGcConfig {
        &self.config
    }

    /// Live telemetry snapshot (never blocks on an active GC run or writer lock).
    pub fn snapshot(&self) -> OnlineGcSnapshot {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        OnlineGcSnapshot {
            adaptive_threshold_tier: state.adaptive_threshold_tier,
            disk_usage_pct: state.disk_usage_pct,
            runs_total: self.runs_total.load(Ordering::Relaxed),
            reclaimed_bytes_total: self.reclaimed_bytes_total.load(Ordering::Relaxed),
            compacted_bytes_total: self.compacted_bytes_total.load(Ordering::Relaxed),
            compacted_chunks_total: self.compacted_chunks_total.load(Ordering::Relaxed),
            pending_free_segments: self.store.pending_free_segments(),
            oldest_pinned_snapshot_age_secs: self.store.oldest_pinned_snapshot_age_secs(),
            expired_pins_total: self.expired_pins_total.load(Ordering::Relaxed),
            last_report: state.last_report.clone(),
        }
    }

    /// Execute one bounded 3-phase online GC cycle (blocking if another cycle is already running).
    pub fn run_once(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.run_once_with_usage_override(request, None)
    }

    /// Non-overlapping periodic-worker entry point: skips cleanly if another run is active.
    pub fn try_run_once(&self, request: OnlineGcRequest) -> Result<Option<OnlineGcReport>> {
        request.validate()?;
        let Ok(_guard) = self.run_lock.try_lock() else {
            return Ok(None);
        };
        if self.stop.load(Ordering::Acquire) || self.store.is_fenced() || self.store.is_draining() {
            return Ok(None);
        }
        io::with_class(io::Class::Background, || {
            self.run_locked(request, None).map(Some)
        })
    }

    /// Execute one bounded cycle with an optional simulated disk-usage percentage override
    /// (for deterministic testing of Elevated 75% / High 85% / Starvation 90% pressure tiers).
    pub fn run_once_with_usage_override(
        &self,
        request: OnlineGcRequest,
        disk_usage_override: Option<u8>,
    ) -> Result<OnlineGcReport> {
        request.validate()?;
        if let Some(pct) = disk_usage_override
            && pct > 100
        {
            return Err(Error::InvalidArgument(
                "disk_usage_override must be within 0..=100",
            ));
        }
        let _guard = self
            .run_lock
            .lock()
            .map_err(|_| Error::ResourceExhausted("online GC lock poisoned".into()))?;
        if self.stop.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("online GC is stopping".into()));
        }
        if self.store.is_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        if self.store.is_draining() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        io::with_class(io::Class::Background, || {
            self.run_locked(request, disk_usage_override)
        })
    }

    fn run_locked(
        &self,
        request: OnlineGcRequest,
        disk_usage_override: Option<u8>,
    ) -> Result<OnlineGcReport> {
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(request.mark_timeout_ms))
            .ok_or(Error::InvalidArgument("online GC deadline overflow"))?;
        let check = || -> Result<()> {
            if self.stop.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("online GC stopped".into()));
            }
            if Instant::now() >= deadline {
                return Err(Error::ResourceExhausted(
                    "online GC mark/compaction deadline exceeded".into(),
                ));
            }
            Ok(())
        };

        // Pre-mark disk usage check & snapshot pin starvation guard (only when not dry_run).
        let mut disk_usage_pct =
            disk_usage_override.unwrap_or_else(|| compute_store_disk_usage_pct(&self.store));
        let mut tier = AdaptiveThresholdTier::for_disk_usage_pct(disk_usage_pct);
        self.update_pressure_state(disk_usage_pct, tier);

        let mut reclaimed_segments_total = 0u64;
        let mut reclaimed_bytes_total = 0u64;
        let mut expired_this_run = 0u64;

        if !request.dry_run {
            let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
            if expired > 0 {
                expired_this_run = expired_this_run.saturating_add(expired);
                self.expired_pins_total
                    .fetch_add(expired, Ordering::Relaxed);
            }
            // Opportunistically reclaim any previously deferred segments whose readers dropped.
            let pre_reclaim = self
                .store
                .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
            reclaimed_segments_total =
                reclaimed_segments_total.saturating_add(pre_reclaim.reclaimed_segments);
            reclaimed_bytes_total =
                reclaimed_bytes_total.saturating_add(pre_reclaim.reclaimed_bytes);
        }

        // ------------------------------------------------------------------
        // Phase 1: Non-Blocking Mark (normal Snapshot(G_mark) + OnlineMarks)
        // ------------------------------------------------------------------
        check()?;
        let snap_mark = self.store.snapshot()?;
        let g_mark = snap_mark.generation();
        let active_cursors = snap_mark.active_cursor_segments();
        if disk_usage_override.is_none()
            && let Ok(space) = snap_mark.space_stats()
        {
            disk_usage_pct = compute_space_usage_pct(space);
            tier = AdaptiveThresholdTier::for_disk_usage_pct(disk_usage_pct);
            self.update_pressure_state(disk_usage_pct, tier);
        }
        let threshold_pct = tier.live_ratio_threshold_pct();

        let survey = survey_online(&snap_mark, &check)?;
        let maximum = survey
            .locators
            .checked_mul(4)
            .and_then(|c| c.checked_add(survey.stages))
            .and_then(|c| c.checked_add(survey.shared_manifests))
            .and_then(|c| c.checked_add(survey.block_references))
            .and_then(|c| c.checked_add(128))
            .ok_or(Error::InvalidArgument("online GC mark bound overflow"))?;
        let pages = mark::Marks::pages_for(maximum)?;
        if pages > self.config.max_mark_pages {
            return Err(Error::ResourceExhausted(
                "online GC exact mark scratch limit exceeded".into(),
            ));
        }

        let mut marks = OnlineMarks::create(
            &self.store,
            pages,
            self.config.max_probes,
            self.config.scratch_dir.as_deref(),
        )?;

        // Mark all B+Tree pages reachable from G_mark.
        Tree::new(snap_mark.root()).visit_pages(&snap_mark, &mut |address| {
            check()?;
            marks.insert(&mark::tree_segment(address), 1)?;
            Ok(())
        })?;

        // Mark total indexed bytes per segment + all live roots / pending / prepared stages.
        mark_roots_online(&snap_mark, &mut marks, survey.block_references != 0, &check)?;

        // Select up to `max_segments_per_run` candidate closed segments strictly below threshold.
        let candidates = select_candidates(
            &snap_mark,
            &mut marks,
            g_mark,
            &active_cursors,
            threshold_pct,
            survey.block_references != 0,
            self.config.max_segments_per_run,
            &check,
        )?;

        if request.dry_run {
            let closed = snap_mark.allocated_closed_segments(g_mark)?;
            let mut retained = active_cursors.len() as u64;
            for seg in &closed {
                let addr = Address {
                    device: seg.device,
                    segment: seg.segment,
                    generation: seg.generation,
                    offset: PAGE_BYTES as u32,
                };
                if marks.get(&mark::tree_segment(addr))?.is_some()
                    || marks.get(&mark::segment(addr))?.is_some()
                {
                    retained = retained.saturating_add(1);
                }
            }
            drop(marks);
            drop(snap_mark);
            return Ok(OnlineGcReport {
                ran: false,
                generation: g_mark,
                free_segments: self.store.pending_free_segments(),
                retained_segments: retained,
                reclaimed_bytes: 0,
                detail: format!(
                    "dry_run: tier={} usage={}% threshold={}% candidates={}",
                    tier.as_str(),
                    disk_usage_pct,
                    threshold_pct,
                    candidates.len(),
                ),
            });
        }

        // ------------------------------------------------------------------
        // Phase 2: CAS Micro-Batch Compaction + Safe Dead-Metadata Pruning
        // ------------------------------------------------------------------
        let mut compacted_chunks = 0u64;
        let mut compacted_bytes = 0u64;
        let mut pruned_locators = 0u64;
        let mut cas_skipped = 0u64;

        let effective_bw = tier.effective_bandwidth_bytes_per_sec(self.config.max_bytes_per_sec);
        let max_batch_bytes = self
            .config
            .max_batch_bytes
            .min(self.store.limits().max_write_bytes / 4)
            .min(self.store.limits().max_transfer_bytes)
            .max(PAGE_BYTES);
        let burst_bytes = (effective_bw / 4)
            .max(max_batch_bytes as u64)
            .min(effective_bw);
        let mut bucket = TokenBucket::new(effective_bw, burst_bytes);

        let candidate_set: BTreeSet<SegmentRef> = candidates.iter().map(|c| c.segment).collect();

        if !candidate_set.is_empty() {
            // Phase 2A: Relocate surviving live chunks from candidate mixed segments in small
            // bounded CAS micro-batches with token-bucket throttling (0ms read/write pause).
            let mut live_batch: Vec<(DatasetId, u64, native::Locator, Vec<u8>)> =
                Vec::with_capacity(self.config.max_batch_chunks);
            let mut live_batch_bytes = 0usize;

            let prefix = native::kind_prefix(native::LOCATOR);
            let mut rows = snap_mark.try_clone()?.export(Some(&prefix))?;
            while let Some(row) = rows.next_row()? {
                check()?;
                if !row.key().starts_with(&prefix) {
                    break;
                }
                let (dataset, handle) = native::decode_locator(row.key())?;
                let loc = native::Locator::decode(dataset, handle, row.value())?;
                if volume::journal::is_segment_address(loc.address) {
                    continue;
                }
                let seg = SegmentRef::from_address(loc.address);
                if !candidate_set.contains(&seg) {
                    continue;
                }
                if marks.get(&mark::chunk(dataset, handle))?.is_none() {
                    continue;
                }
                let encoded = native::encoded_chunk(&snap_mark, loc)?;
                let len = encoded.len();
                if !live_batch.is_empty()
                    && (live_batch.len() >= self.config.max_batch_chunks
                        || live_batch_bytes.saturating_add(len) > max_batch_bytes)
                {
                    bucket.acquire(live_batch_bytes as u64, deadline, &self.stop)?;
                    let (moved, bytes, skipped) = self.commit_relocate_batch(&live_batch)?;
                    compacted_chunks = compacted_chunks.saturating_add(moved);
                    compacted_bytes = compacted_bytes.saturating_add(bytes);
                    cas_skipped = cas_skipped.saturating_add(skipped);
                    live_batch.clear();
                    live_batch_bytes = 0;
                }
                live_batch_bytes = live_batch_bytes.saturating_add(len);
                live_batch.push((dataset, handle, loc, encoded));
            }
            drop(rows);
            if !live_batch.is_empty() {
                bucket.acquire(live_batch_bytes as u64, deadline, &self.stop)?;
                let (moved, bytes, skipped) = self.commit_relocate_batch(&live_batch)?;
                compacted_chunks = compacted_chunks.saturating_add(moved);
                compacted_bytes = compacted_bytes.saturating_add(bytes);
                cas_skipped = cas_skipped.saturating_add(skipped);
            }

            // Phase 2B: Safely prune dead operations/manifests and dead candidate-segment locators
            // using O(delta) `visit_prefix_changes` resurrection checks + exact-generation CAS.
            let prune_stats = self.prune_dead_metadata(
                &snap_mark,
                &mut marks,
                &candidate_set,
                &mut bucket,
                deadline,
                &check,
            )?;
            pruned_locators = prune_stats.pruned_locators;
            compacted_chunks = compacted_chunks.saturating_add(prune_stats.relocated_resurrected);
            compacted_bytes = compacted_bytes.saturating_add(prune_stats.relocated_bytes);
            cas_skipped = cas_skipped.saturating_add(prune_stats.cas_skipped);
        }

        // CRITICAL: Drop `snap_mark` and `marks` BEFORE Phase 3 so our own mark snapshot never
        // pins `min_active_reader_gen` and blocks reclaiming the segments we just retired!
        drop(marks);
        drop(snap_mark);

        // ------------------------------------------------------------------
        // Phase 3: Epoch-Deferred Reclamation
        // ------------------------------------------------------------------
        check()?;
        let snap_verify = self.store.snapshot()?;
        let g_retire = snap_verify.generation();
        let verify_cursors = snap_verify.active_cursor_segments();
        // Conservatively retain ALL segments allocated at/after G_mark AND all active cursors.
        let mut closed = snap_verify.allocated_closed_segments(g_mark)?;
        closed.sort_unstable();
        closed.dedup();

        let (unreachable, retained_segments) = if closed.is_empty() {
            (Vec::new(), verify_cursors.len() as u64)
        } else {
            let mut live_flags = vec![false; closed.len()];
            Tree::new(snap_verify.root()).visit_pages(&snap_verify, &mut |addr| {
                check()?;
                if let Ok(idx) = closed.binary_search(&SegmentRef::from_address(addr)) {
                    live_flags[idx] = true;
                }
                Ok(())
            })?;
            crate::blob::references::visit_checked(
                &snap_verify,
                snap_verify.root(),
                &check,
                &mut |addr, _| {
                    if !volume::journal::is_segment_address(addr)
                        && let Ok(idx) = closed.binary_search(&SegmentRef::from_address(addr))
                    {
                        live_flags[idx] = true;
                    }
                    Ok(())
                },
            )?;
            let mut unreachable = Vec::new();
            let mut retained = verify_cursors.len() as u64;
            for (seg, is_live) in closed.into_iter().zip(live_flags) {
                if is_live {
                    retained = retained.saturating_add(1);
                } else {
                    unreachable.push(seg);
                }
            }
            (unreachable, retained)
        };
        // Drop `snap_verify` BEFORE retiring & reclaiming so `snap_verify` never self-pins!
        drop(snap_verify);

        let newly_retired = if !unreachable.is_empty() {
            self.store.retire_closed_segments(&unreachable, g_retire)?
        } else {
            0
        };

        // Re-check high-pressure pin expiration before attempting final reclamation.
        if disk_usage_pct >= HIGH_PRESSURE_DISK_USAGE_PCT {
            let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
            if expired > 0 {
                expired_this_run = expired_this_run.saturating_add(expired);
                self.expired_pins_total
                    .fetch_add(expired, Ordering::Relaxed);
            }
        }

        let post_reclaim = self
            .store
            .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
        reclaimed_segments_total =
            reclaimed_segments_total.saturating_add(post_reclaim.reclaimed_segments);
        reclaimed_bytes_total = reclaimed_bytes_total.saturating_add(post_reclaim.reclaimed_bytes);

        let final_gen = if post_reclaim.generation != 0 {
            post_reclaim.generation
        } else {
            self.store.generation()?
        };
        let free_segments = self.store.pending_free_segments();

        // Refresh disk pressure telemetry after reclamation.
        if disk_usage_override.is_none() {
            let refreshed = compute_store_disk_usage_pct(&self.store);
            let refreshed_tier = AdaptiveThresholdTier::for_disk_usage_pct(refreshed);
            self.update_pressure_state(refreshed, refreshed_tier);
        }

        self.runs_total.fetch_add(1, Ordering::Relaxed);
        self.reclaimed_bytes_total
            .fetch_add(reclaimed_bytes_total, Ordering::Relaxed);
        self.compacted_bytes_total
            .fetch_add(compacted_bytes, Ordering::Relaxed);
        self.compacted_chunks_total
            .fetch_add(compacted_chunks, Ordering::Relaxed);

        let report = OnlineGcReport {
            ran: true,
            generation: final_gen,
            free_segments,
            retained_segments,
            reclaimed_bytes: reclaimed_bytes_total,
            detail: format!(
                "online GC tier={} usage={}% threshold={}% compacted_chunks={} compacted_bytes={} pruned_locators={} retired={} reclaimed_segments={} reclaimed_bytes={} cas_skipped={} expired_pins={}",
                tier.as_str(),
                disk_usage_pct,
                threshold_pct,
                compacted_chunks,
                compacted_bytes,
                pruned_locators,
                newly_retired,
                reclaimed_segments_total,
                reclaimed_bytes_total,
                cas_skipped,
                expired_this_run,
            ),
        };
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_report = Some(report.clone());
        Ok(report)
    }

    fn update_pressure_state(&self, disk_usage_pct: u8, tier: AdaptiveThresholdTier) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.disk_usage_pct = disk_usage_pct;
        state.adaptive_threshold_tier = tier;
    }

    /// Relocate a bounded micro-batch of surviving chunks with CAS on each `LOCATOR` key.
    fn commit_relocate_batch(
        &self,
        batch: &[(DatasetId, u64, native::Locator, Vec<u8>)],
    ) -> Result<(u64, u64, u64)> {
        let mut tx = self.store.begin_write_wait(self.config.tx_wait_timeout)?;
        let mut moved = 0u64;
        let mut bytes = 0u64;
        let mut skipped = 0u64;
        for (dataset, handle, old_loc, encoded) in batch {
            let key = native::locator(*dataset, *handle);
            let old_bytes = old_loc.encode();
            match tx.get(&key)? {
                Some(current) if current.as_ref() == old_bytes.as_slice() => {
                    let new_addr = tx.append_bytes(encoded)?;
                    let mut new_loc = *old_loc;
                    new_loc.address = new_addr;
                    tx.put(&key, &new_loc.encode())?;
                    moved += 1;
                    bytes = bytes.saturating_add(encoded.len() as u64);
                }
                _ => {
                    skipped += 1;
                }
            }
        }
        tx.commit()?;
        Ok((moved, bytes, skipped))
    }

    /// Prune dead stages/manifests and dead candidate-segment `(INDEX, LOCATOR)` pairs safely
    /// under concurrent writers using `O(delta)` `visit_prefix_changes` + exact-generation CAS.
    fn prune_dead_metadata(
        &self,
        snap_mark: &Snapshot,
        marks: &mut OnlineMarks,
        candidate_set: &BTreeSet<SegmentRef>,
        bucket: &mut TokenBucket,
        deadline: Instant,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<PruneStats> {
        let mut stats = PruneStats::default();

        // If a shared approval Runtime is attached, settle pending approvals first and ensure no
        // in-flight journal dedup frame holds a reference to an INDEX we might prune.
        if let Some(runtime) = &self.runtime {
            let batch_limit = runtime.checkpoint_batch_limit();
            for _ in 0..MAX_CHECKPOINT_SETTLE_ROUNDS {
                check()?;
                if runtime.pending_status()?.total == 0 {
                    break;
                }
                match runtime.checkpoint(batch_limit) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(Error::ResourceExhausted(_)) => break,
                    Err(err) => return Err(err),
                }
            }
            if runtime.pending_status()?.total > 0 {
                return Ok(stats);
            }
        }
        if self
            .blob
            .as_ref()
            .is_some_and(|b| b.active_journal_reuses() > 0)
        {
            return Ok(stats);
        }

        // Step 1: Retire dead committed stages & prune their manifest blocks in bounded batches
        // so stale receipts fail cleanly with NotFound rather than missing-locator corruption.
        let stage_prefix = native::kind_prefix(native::STAGE);
        let mut dead_stages: Vec<(DatasetId, OperationId, native::Stage)> = Vec::new();
        let mut stages_export = snap_mark.try_clone()?.export(Some(&stage_prefix))?;
        while let Some(row) = stages_export.next_row()? {
            check()?;
            if !row.key().starts_with(&stage_prefix) {
                break;
            }
            let (dataset, op) = native::decode_stage(row.key())?;
            let stage = native::Stage::decode(row.value())?;
            if stage.kind != native::StageKind::Committed
                || marks.get(&mark::operation(dataset, op))?.is_some()
                || native::retired(snap_mark, dataset, op)?.is_some()
            {
                continue;
            }
            dead_stages.push((dataset, op, stage));
            if dead_stages.len() >= self.config.max_batch_chunks {
                self.retire_dead_stage_batch(snap_mark, marks, &dead_stages, &mut stats)?;
                dead_stages.clear();
            }
        }
        drop(stages_export);
        if !dead_stages.is_empty() {
            self.retire_dead_stage_batch(snap_mark, marks, &dead_stages, &mut stats)?;
        }

        // Step 2: Prune dead `(INDEX, LOCATOR)` pairs pointing into candidate segments so those
        // closed segments drop to zero KV references and become reclaimable in Phase 3.
        let loc_prefix = native::kind_prefix(native::LOCATOR);
        let mut dead_locators: Vec<(DatasetId, u64, native::Locator)> =
            Vec::with_capacity(self.config.max_batch_chunks);
        let mut loc_export = snap_mark.try_clone()?.export(Some(&loc_prefix))?;
        while let Some(row) = loc_export.next_row()? {
            check()?;
            if !row.key().starts_with(&loc_prefix) {
                break;
            }
            let (dataset, handle) = native::decode_locator(row.key())?;
            let loc = native::Locator::decode(dataset, handle, row.value())?;
            if volume::journal::is_segment_address(loc.address) {
                continue;
            }
            let seg = SegmentRef::from_address(loc.address);
            if !candidate_set.contains(&seg) {
                continue;
            }
            if marks.get(&mark::chunk(dataset, handle))?.is_some() {
                continue;
            }
            dead_locators.push((dataset, handle, loc));
            if dead_locators.len() >= self.config.max_batch_chunks {
                self.prune_dead_locator_batch(
                    snap_mark,
                    &dead_locators,
                    bucket,
                    deadline,
                    &mut stats,
                )?;
                dead_locators.clear();
            }
        }
        drop(loc_export);
        if !dead_locators.is_empty() {
            self.prune_dead_locator_batch(snap_mark, &dead_locators, bucket, deadline, &mut stats)?;
        }

        Ok(stats)
    }

    fn retire_dead_stage_batch(
        &self,
        snap_mark: &Snapshot,
        marks: &mut OnlineMarks,
        batch: &[(DatasetId, OperationId, native::Stage)],
        stats: &mut PruneStats,
    ) -> Result<()> {
        for _ in 0..MAX_PRUNE_CAS_RETRIES {
            let snap_check = self.store.snapshot()?;
            let g_check = snap_check.generation();
            let resurrected_ops = collect_resurrected_operations(snap_mark, &snap_check, batch)?;
            // Collect manifest keys to prune (only for non-resurrected unshared/dead-shared bodies).
            let mut ops_to_retire = Vec::new();
            let mut keys_to_delete = Vec::new();
            for (dataset, op, stage) in batch {
                if resurrected_ops.contains(&(*dataset, *op)) {
                    stats.cas_skipped += 1;
                    continue;
                }
                let receipt = stage.receipt(*dataset, *op)?;
                ops_to_retire.push((*dataset, *op, receipt));
                let body = stage.manifest_id(*op);
                let body_still_live = if stage.shared.is_some() {
                    marks.get(&mark::manifest(*dataset, body))?.is_some()
                        || resurrected_ops.contains(&(*dataset, OperationId(body.0)))
                } else {
                    false
                };
                if !body_still_live {
                    if stage.shared.is_some() {
                        keys_to_delete.push(native::shared_manifest(*dataset, body).to_vec());
                    }
                    let prefix = native::manifest_prefix(*dataset, body);
                    let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
                    while let Some(row) = export.next_row()? {
                        if !row.key().starts_with(&prefix) {
                            break;
                        }
                        keys_to_delete.push(row.key().to_vec());
                        // Keep each micro-batch strictly bounded below max_write_operations.
                        if keys_to_delete.len() + ops_to_retire.len()
                            >= self.store.limits().max_write_operations / 2
                        {
                            break;
                        }
                    }
                }
            }
            drop(snap_check);
            if ops_to_retire.is_empty() && keys_to_delete.is_empty() {
                return Ok(());
            }
            let mut tx = self.store.begin_write_wait(self.config.tx_wait_timeout)?;
            if tx.generation() != g_check {
                tx.abort()?;
                continue;
            }
            for (dataset, op, receipt) in &ops_to_retire {
                let stage_key = native::stage(*dataset, *op);
                if tx.get(&stage_key)?.is_some() {
                    tx.put(
                        &native::retired_key(*dataset, *op),
                        &native::encode_retired(receipt),
                    )?;
                }
            }
            for key in &keys_to_delete {
                tx.delete(key)?;
            }
            tx.commit()?;
            return Ok(());
        }
        stats.cas_skipped += batch.len() as u64;
        Ok(())
    }

    fn prune_dead_locator_batch(
        &self,
        snap_mark: &Snapshot,
        batch: &[(DatasetId, u64, native::Locator)],
        bucket: &mut TokenBucket,
        deadline: Instant,
        stats: &mut PruneStats,
    ) -> Result<()> {
        let mut to_relocate: Vec<(DatasetId, u64, native::Locator, Vec<u8>)> = Vec::new();
        let mut committed_prune = false;

        for _ in 0..MAX_PRUNE_CAS_RETRIES {
            if let Some(rt) = &self.runtime
                && rt.pending_status()?.total > 0
            {
                stats.cas_skipped += batch.len() as u64;
                return Ok(());
            }
            if self
                .blob
                .as_ref()
                .is_some_and(|b| b.active_journal_reuses() > 0)
            {
                stats.cas_skipped += batch.len() as u64;
                return Ok(());
            }

            let snap_check = self.store.snapshot()?;
            let g_check = snap_check.generation();
            let resurrected_handles = collect_resurrected_handles(snap_mark, &snap_check)?;
            drop(snap_check);

            let mut prune_candidates = Vec::new();
            to_relocate.clear();
            for &(dataset, handle, loc) in batch {
                if resurrected_handles.contains(&(dataset, handle)) {
                    let encoded = native::encoded_chunk(snap_mark, loc)?;
                    to_relocate.push((dataset, handle, loc, encoded));
                } else {
                    prune_candidates.push((dataset, handle, loc));
                }
            }

            if prune_candidates.is_empty() {
                committed_prune = true;
                break;
            }

            let mut tx = self.store.begin_write_wait(self.config.tx_wait_timeout)?;
            if tx.generation() != g_check {
                tx.abort()?;
                continue;
            }
            if self
                .blob
                .as_ref()
                .is_some_and(|b| b.active_journal_reuses() > 0)
            {
                tx.abort()?;
                stats.cas_skipped += prune_candidates.len() as u64;
                return Ok(());
            }

            let mut pruned_here = 0u64;
            for &(dataset, handle, old_loc) in &prune_candidates {
                let loc_key = native::locator(dataset, handle);
                let old_bytes = old_loc.encode();
                match tx.get(&loc_key)? {
                    Some(cur) if cur.as_ref() == old_bytes.as_slice() => {
                        let idx_key = native::index(dataset, old_loc.hash);
                        if let Some(idx_val) = tx.get(&idx_key)?
                            && idx_val.as_ref() == handle.to_be_bytes().as_slice()
                        {
                            tx.delete(&idx_key)?;
                        }
                        tx.delete(&loc_key)?;
                        pruned_here += 1;
                    }
                    _ => {
                        stats.cas_skipped += 1;
                    }
                }
            }
            tx.commit()?;
            stats.pruned_locators = stats.pruned_locators.saturating_add(pruned_here);
            committed_prune = true;
            break;
        }

        if !committed_prune {
            stats.cas_skipped += batch.len() as u64;
        }

        // Any handle resurrected concurrently between G_mark and G_check is safely relocated
        // instead of deleted so the candidate segment can still drain cleanly.
        if !to_relocate.is_empty() {
            let total_bytes: u64 = to_relocate.iter().map(|(_, _, _, e)| e.len() as u64).sum();
            bucket.acquire(total_bytes, deadline, &self.stop)?;
            let (moved, bytes, skipped) = self.commit_relocate_batch(&to_relocate)?;
            stats.relocated_resurrected = stats.relocated_resurrected.saturating_add(moved);
            stats.relocated_bytes = stats.relocated_bytes.saturating_add(bytes);
            stats.cas_skipped = stats.cas_skipped.saturating_add(skipped);
        }
        Ok(())
    }
}

#[derive(Default)]
struct PruneStats {
    pruned_locators: u64,
    relocated_resurrected: u64,
    relocated_bytes: u64,
    cas_skipped: u64,
}

#[derive(Default)]
struct OnlineSurvey {
    stages: u64,
    shared_manifests: u64,
    locators: u64,
    block_references: u64,
}

#[derive(Clone, Copy, Debug)]
struct CandidateSegment {
    segment: SegmentRef,
    live_bytes: u64,
    total_bytes: u64,
}

impl CandidateSegment {
    fn live_ratio_key(&self) -> (u128, SegmentRef) {
        // Order by exact rational `live / total` ascending (most garbage first), tie-breaking by SegmentRef.
        let scaled = if self.total_bytes == 0 {
            u128::MAX
        } else {
            (u128::from(self.live_bytes) * 1_000_000) / u128::from(self.total_bytes)
        };
        (scaled, self.segment)
    }
}

fn survey_online(source: &Snapshot, check: &dyn Fn() -> Result<()>) -> Result<OnlineSurvey> {
    let mut survey = OnlineSurvey::default();
    let mut rows = source.try_clone()?.export(None)?;
    let mut seen = 0u64;
    while let Some(row) = rows.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        {
            match kind {
                native::SHARED_MANIFEST => add(&mut survey.shared_manifests, 1)?,
                native::STAGE => add(&mut survey.stages, 1)?,
                native::LOCATOR => add(&mut survey.locators, 1)?,
                _ => {}
            }
        }
    }
    Ok(survey)
}

fn mark_roots_online(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    has_block_references: bool,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    // 1. Accumulate total indexed payload bytes per segment across all locators.
    let locator_prefix = native::kind_prefix(native::LOCATOR);
    let mut locators = source.try_clone()?.export(Some(&locator_prefix))?;
    let mut seen = 0u64;
    while let Some(row) = locators.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if !row.key().starts_with(&locator_prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let location = native::Locator::decode(dataset, handle, row.value())?;
        let key = mark::segment_total(location.address);
        if volume::journal::is_segment_address(location.address) {
            if marks.get(&key)?.is_none() {
                let size = source.journal_segment_bytes(location.address)?;
                marks.add(&key, size)?;
            }
        } else {
            let total = marks.add(&key, u64::from(location.stored_bytes))?;
            if total > SEGMENT_BYTES - PAGE_BYTES as u64 {
                return Err(corrupt("indexed payload bytes exceed segment capacity"));
            }
        }
    }
    drop(locators);

    // 2. Trace all authoritative live receipts (Objects, Files, Protocol state).
    crate::roots::visit_live_receipts(source, &mut |root| {
        check()?;
        mark_root_receipt(source, marks, root, check)
    })?;

    // 3. Retain in-flight Pending & Prepared blob stages.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = stages.next_row()? {
        check()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, id) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if matches!(
            stage.kind,
            native::StageKind::Pending | native::StageKind::Prepared
        ) {
            if native::retired(source, dataset, id)?.is_some() {
                return Err(corrupt("pending/prepared operation is retired"));
            }
            mark_operation_online(source, marks, dataset, id, &stage, check)?;
        }
    }
    drop(stages);

    // 4. Trace checkpointed block sector journal pins if present.
    if has_block_references {
        let prefix = crate::block::approval::ROOT_PREFIX;
        let mut sectors = source.try_clone()?.export(Some(prefix))?;
        while let Some(row) = sectors.next_row()? {
            check()?;
            if !row.key().starts_with(prefix) {
                break;
            }
            if let Some(address) =
                crate::block::approval::checkpointed_reference(row.key(), row.value())?
            {
                let key = mark::pinned_block_segment(address);
                if marks.get(&key)?.is_none() {
                    let bytes = source.journal_segment_bytes(address)?;
                    marks.insert(&key, bytes)?;
                }
            }
        }
    }
    Ok(())
}

fn mark_root_receipt(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    root: RootReference,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let receipt = root.receipt;
    let dataset = receipt.dataset_id;
    let id = receipt.operation_id;
    if let Some(retired) = native::retired(source, dataset, id)? {
        if retired != receipt {
            return Err(corrupt("retired replay receipt differs"));
        }
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references collected body"))
        };
    }
    let Some(stage_bytes) = source.get(&native::stage(dataset, id))? else {
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references missing native operation"))
        };
    };
    let stage = native::Stage::decode(&stage_bytes)?;
    if stage.kind == native::StageKind::Aborted {
        return if root.reason == RootReason::DecisionReplay {
            Ok(())
        } else {
            Err(corrupt("live root references aborted operation"))
        };
    }
    if stage.kind == native::StageKind::Pending || stage.receipt(dataset, id)? != receipt {
        return Err(corrupt(
            "root receipt differs from native prepared identity",
        ));
    }
    if root.reason == RootReason::DecisionReplay {
        return Ok(());
    }
    mark_operation_online(source, marks, dataset, id, &stage, check)
}

fn mark_operation_online(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    if !marks.insert(&mark::operation(dataset, id), 1)? {
        return Ok(());
    }
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        shared.check_stage(stage)?;
        if !marks.insert(&mark::manifest(dataset, body), 1)? {
            return Ok(());
        }
    } else if stage.shared.is_some() {
        return Err(corrupt("live shared Manifest has no independent header"));
    }
    let prefix = native::manifest_prefix(dataset, body);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut offset = 0u64;
    let mut chunks = 0u64;
    while let Some(row) = rows.next_row()? {
        check()?;
        if !row.key().starts_with(&prefix) {
            break;
        }
        if native::offset(row.key(), &prefix)? != offset {
            return Err(corrupt("native Manifest continuity mismatch"));
        }
        let block = native::Block::decode(row.value())?;
        for item in &block.entries[..block.count] {
            let location = native::read_locator(source, dataset, item.handle)?;
            if location.logical_bytes != item.length {
                return Err(corrupt("Manifest item and locator length differ"));
            }
            if marks.insert(&mark::chunk(dataset, item.handle), 1)? {
                let live = marks.add(
                    &mark::segment(location.address),
                    u64::from(location.stored_bytes),
                )?;
                if live > SEGMENT_BYTES - PAGE_BYTES as u64 {
                    return Err(corrupt("live chunk bytes exceed segment capacity"));
                }
            }
            add(&mut offset, u64::from(item.length))?;
            add(&mut chunks, 1)?;
        }
    }
    if offset != stage.logical || chunks != stage.chunks {
        return Err(corrupt("native Manifest extent differs from stage"));
    }
    Ok(())
}

/// Select up to `limit` closed payload segments strictly below `threshold_pct` live ratio,
/// ranked lowest live ratio first in bounded `O(limit)` memory.
#[allow(clippy::too_many_arguments)]
fn select_candidates(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    g_mark: u64,
    active_cursors: &[SegmentRef],
    threshold_pct: u8,
    has_block_references: bool,
    limit: usize,
    check: &dyn Fn() -> Result<()>,
) -> Result<Vec<CandidateSegment>> {
    if threshold_pct == 0 || limit == 0 {
        return Ok(Vec::new());
    }
    let mut best: BTreeMap<SegmentRef, CandidateSegment> = BTreeMap::new();
    let prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&prefix))?;
    let mut seen = 0u64;
    while let Some(row) = rows.next_row()? {
        if seen.is_multiple_of(256) {
            check()?;
        }
        seen += 1;
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let loc = native::Locator::decode(dataset, handle, row.value())?;
        if volume::journal::is_segment_address(loc.address) {
            continue;
        }
        let seg = SegmentRef::from_address(loc.address);
        // Conservatively retain segments allocated at/after G_mark and active write cursors.
        if seg.generation >= g_mark
            || active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
        {
            continue;
        }
        if best.contains_key(&seg) {
            continue;
        }
        // Skip segments holding live B+Tree pages or block-pinned journal segments.
        if marks.get(&mark::tree_segment(loc.address))?.is_some() {
            continue;
        }
        if has_block_references
            && marks
                .get(&mark::pinned_block_segment(loc.address))?
                .is_some()
        {
            continue;
        }
        let total = marks.get(&mark::segment_total(loc.address))?.unwrap_or(0);
        if total == 0 {
            continue;
        }
        let live = marks.get(&mark::segment(loc.address))?.unwrap_or(0);
        if live >= total || live * 100 >= total * u64::from(threshold_pct) {
            continue;
        }
        let candidate = CandidateSegment {
            segment: seg,
            live_bytes: live,
            total_bytes: total,
        };
        if best.len() < limit {
            best.insert(seg, candidate);
        } else if let Some((&worst_seg, worst)) =
            best.iter().max_by_key(|(_, entry)| entry.live_ratio_key())
            && candidate.live_ratio_key() < worst.live_ratio_key()
        {
            best.remove(&worst_seg);
            best.insert(seg, candidate);
        }
    }
    let mut ranked: Vec<CandidateSegment> = best.into_values().collect();
    ranked.sort_by_key(CandidateSegment::live_ratio_key);
    Ok(ranked)
}

/// Detect any `(DatasetId, chunk handle)` referenced by newly added/modified `MANIFEST` or
/// `STAGE` rows between `snap_mark` and `snap_check` in `O(delta)` time.
fn collect_resurrected_handles(
    snap_mark: &Snapshot,
    snap_check: &Snapshot,
) -> Result<BTreeSet<(DatasetId, u64)>> {
    let mut resurrected = BTreeSet::new();
    if snap_check.generation() == snap_mark.generation() {
        return Ok(resurrected);
    }
    // 1. Any new or updated MANIFEST blocks directly expose referenced chunk handles.
    let manifest_prefix = native::kind_prefix(native::MANIFEST);
    snap_check.visit_prefix_changes(snap_mark, &manifest_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, _, _) = native::decode_manifest_key(key)?;
            let block = native::Block::decode(bytes)?;
            for item in &block.entries[..block.count] {
                resurrected.insert((dataset, item.handle));
            }
        }
        Ok(())
    })?;

    // 2. Any newly added/updated non-aborted STAGE (e.g. a shared-manifest clone) pins all
    //    handles in its target manifest body.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut touched_bodies = Vec::new();
    snap_check.visit_prefix_changes(snap_mark, &stage_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, op) = native::decode_stage(key)?;
            let stage = native::Stage::decode(bytes)?;
            if stage.kind != native::StageKind::Aborted {
                touched_bodies.push((dataset, stage.manifest_id(op)));
            }
        }
        Ok(())
    })?;
    for (dataset, body) in touched_bodies {
        let prefix = native::manifest_prefix(dataset, body);
        let mut export = snap_check.try_clone()?.export(Some(&prefix))?;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(&prefix) {
                break;
            }
            let block = native::Block::decode(row.value())?;
            for item in &block.entries[..block.count] {
                resurrected.insert((dataset, item.handle));
            }
        }
    }
    Ok(resurrected)
}

/// Detect any stage/body from `batch` that was touched or cloned between `snap_mark` and `snap_check`.
fn collect_resurrected_operations(
    snap_mark: &Snapshot,
    snap_check: &Snapshot,
    batch: &[(DatasetId, OperationId, native::Stage)],
) -> Result<BTreeSet<(DatasetId, OperationId)>> {
    let mut resurrected = BTreeSet::new();
    if snap_check.generation() == snap_mark.generation() {
        return Ok(resurrected);
    }
    let stage_prefix = native::kind_prefix(native::STAGE);
    snap_check.visit_prefix_changes(snap_mark, &stage_prefix, |key, value| {
        if let Some(bytes) = value {
            let (dataset, op) = native::decode_stage(key)?;
            let stage = native::Stage::decode(bytes)?;
            resurrected.insert((dataset, op));
            if let Some(shared) = stage.shared {
                resurrected.insert((dataset, OperationId(shared.0)));
            }
        }
        Ok(())
    })?;
    let shared_prefix = native::kind_prefix(native::SHARED_MANIFEST);
    snap_check.visit_prefix_changes(snap_mark, &shared_prefix, |key, _| {
        let (dataset, id) = native::decode_shared_manifest_key(key)?;
        resurrected.insert((dataset, OperationId(id.0)));
        Ok(())
    })?;
    // Also guard against any stage whose namespace/metadata row changed concurrently.
    for (dataset, op, stage) in batch {
        if let Some(cur_bytes) = snap_check.get(&native::stage(*dataset, *op))? {
            if cur_bytes.as_ref() != stage.encode().as_ref() {
                resurrected.insert((*dataset, *op));
            }
        } else {
            resurrected.insert((*dataset, *op));
        }
    }
    Ok(resurrected)
}

fn compute_space_usage_pct(space: volume::device::SpaceStats) -> u8 {
    let usable = space
        .allocated_extent_bytes
        .saturating_add(space.reusable_extent_bytes)
        .saturating_add(space.unallocated_extent_bytes);
    if usable == 0 {
        return 0;
    }
    let pct = (u128::from(space.allocated_extent_bytes) * 100) / u128::from(usable);
    pct.min(100) as u8
}

fn compute_store_disk_usage_pct(store: &Store) -> u8 {
    let Ok(stats) = store.stats() else {
        return 0;
    };
    let mut usable = 0u64;
    let mut tail_allocated = 0u64;
    for d in &stats.devices {
        let dev_usable = d.capacity.saturating_sub(volume::format::DATA_START);
        let dev_high =
            (d.committed_tail.saturating_sub(volume::format::DATA_START)).div_ceil(SEGMENT_BYTES);
        let dev_alloc = (dev_high.saturating_mul(SEGMENT_BYTES)).min(dev_usable);
        usable = usable.saturating_add(dev_usable);
        tail_allocated = tail_allocated.saturating_add(dev_alloc);
    }
    if usable == 0 {
        return 0;
    }
    let reusable = store
        .reusable_free_segments()
        .saturating_mul(SEGMENT_BYTES)
        .min(tail_allocated);
    let active_allocated = tail_allocated.saturating_sub(reusable);
    let pct = (u128::from(active_allocated) * 100) / u128::from(usable);
    pct.min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_threshold_tiers_and_bandwidth_scaling_match_pressure_bands() {
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(0),
            AdaptiveThresholdTier::Normal
        );
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(74),
            AdaptiveThresholdTier::Normal
        );
        assert_eq!(AdaptiveThresholdTier::Normal.live_ratio_threshold_pct(), 50);
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(75),
            AdaptiveThresholdTier::Elevated
        );
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(84),
            AdaptiveThresholdTier::Elevated
        );
        assert_eq!(
            AdaptiveThresholdTier::Elevated.live_ratio_threshold_pct(),
            70
        );
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(85),
            AdaptiveThresholdTier::High
        );
        assert_eq!(
            AdaptiveThresholdTier::for_disk_usage_pct(100),
            AdaptiveThresholdTier::High
        );
        assert_eq!(AdaptiveThresholdTier::High.live_ratio_threshold_pct(), 85);

        // Normal uses lower background rate than Elevated/High while still throttled.
        let max_bw = 64 * 1024 * 1024;
        let normal_bw = AdaptiveThresholdTier::Normal.effective_bandwidth_bytes_per_sec(max_bw);
        let elevated_bw = AdaptiveThresholdTier::Elevated.effective_bandwidth_bytes_per_sec(max_bw);
        let high_bw = AdaptiveThresholdTier::High.effective_bandwidth_bytes_per_sec(max_bw);
        assert!(normal_bw < elevated_bw && elevated_bw < high_bw);
        assert_eq!(high_bw, max_bw);
    }

    #[test]
    fn token_bucket_enforces_bandwidth_ceiling_and_respects_stop() -> Result<()> {
        let stop = AtomicBool::new(false);
        // 1 MiB/s rate with 64 KiB burst: consuming 192 KiB (burst + 128 KiB) must sleep >= 80ms.
        let mut bucket = TokenBucket::new(1024 * 1024, 64 * 1024);
        let deadline = Instant::now() + Duration::from_secs(5);
        let burst_sleep = bucket.acquire(64 * 1024, deadline, &stop)?;
        assert_eq!(burst_sleep, Duration::ZERO);
        let throttled_sleep = bucket.acquire(128 * 1024, deadline, &stop)?;
        assert!(
            throttled_sleep >= Duration::from_millis(80),
            "expected throttle sleep >= 80ms for 128 KiB @ 1 MiB/s, got {throttled_sleep:?}"
        );

        stop.store(true, Ordering::Release);
        assert!(matches!(
            bucket.acquire(4096, deadline, &stop),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }
}
