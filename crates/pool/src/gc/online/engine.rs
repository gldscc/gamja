//! Online GC engine orchestration across Phase 1 mark, Phase 2 compaction/prune, and Phase 3 reclamation.

use super::{
    AdaptiveThresholdTier, OnlineGcConfig, OnlineGcSnapshot,
    compact::{RelocateRequest, TokenBucket, relocate_candidates},
    plan::{
        CandidateSegment, CandidateSelectRequest, mark_roots_online, select_candidates,
        survey_online,
    },
    prune::prune_dead_metadata,
};
use crate::{
    Pool,
    approval::Runtime,
    blob::NativeBlob,
    gc::mark::{self, OnlineMarks},
};
use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::{Error, MutexExt, Result, io};
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use volume::{
    Address, HIGH_PRESSURE_DISK_USAGE_PCT, PAGE_BYTES, SEGMENT_BYTES, SegmentRef, Store, tree::Tree,
};

#[derive(Default)]
struct EngineState {
    adaptive_threshold_tier: AdaptiveThresholdTier,
    disk_usage_pct: u8,
    last_report: Option<OnlineGcReport>,
}

/// Non-blocking 3-phase online background garbage collection engine.
pub struct OnlineGcEngine {
    pub(super) store: Arc<Store>,
    pub(super) blob: Option<Arc<NativeBlob>>,
    pub(super) runtime: Option<Arc<Runtime>>,
    pub(super) config: OnlineGcConfig,
    run_lock: Mutex<()>,
    pub(super) stop: AtomicBool,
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
        let state = self.state.lock_or_recover();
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

        let initial_usage =
            disk_usage_override.unwrap_or_else(|| compute_store_disk_usage_pct(&self.store));
        let mut tier = AdaptiveThresholdTier::for_disk_usage_pct(initial_usage);
        self.update_pressure_state(initial_usage, tier);

        let (mut reclaimed_segments_total, mut reclaimed_bytes_total, mut expired_this_run) =
            self.pre_mark_reclaim(request.dry_run, initial_usage)?;

        // Phase 1: Non-Blocking Mark (normal Snapshot(G_mark) + OnlineMarks).
        check()?;
        let snap_mark = self.store.snapshot()?;
        let g_mark = snap_mark.generation();
        let active_cursors = snap_mark.active_cursor_segments();
        let mut disk_usage_pct = initial_usage;
        if disk_usage_override.is_none()
            && let Ok(space) = snap_mark.space_stats()
        {
            disk_usage_pct = compute_space_usage_pct(space);
            tier = AdaptiveThresholdTier::for_disk_usage_pct(disk_usage_pct);
            self.update_pressure_state(disk_usage_pct, tier);
        }
        let threshold_pct = tier.live_ratio_threshold_pct();
        let (mut marks, candidates) =
            self.run_mark_phase(&snap_mark, g_mark, &active_cursors, threshold_pct, &check)?;

        if request.dry_run {
            let report = self.build_dry_run_report(
                &snap_mark,
                &mut marks,
                DryRunParams {
                    g_mark,
                    active_cursors: &active_cursors,
                    tier,
                    disk_usage_pct,
                    threshold_pct,
                    candidate_count: candidates.len(),
                },
            )?;
            drop(marks);
            drop(snap_mark);
            return Ok(report);
        }

        // Phase 2: CAS Micro-Batch Compaction + Safe Dead-Metadata Pruning.
        let compact_summary =
            self.run_compaction_phase(&snap_mark, &mut marks, &candidates, tier, deadline, &check)?;

        // CRITICAL: Drop `snap_mark` and `marks` BEFORE Phase 3 so our own mark snapshot never
        // pins `min_active_reader_gen` and blocks reclaiming the segments we just retired!
        drop(marks);
        drop(snap_mark);

        // Phase 3: Epoch-Deferred Reclamation.
        let reclaim_summary = self.reclaim_unreachable_segments(g_mark, disk_usage_pct, &check)?;
        expired_this_run = expired_this_run.saturating_add(reclaim_summary.expired_pins);
        reclaimed_segments_total =
            reclaimed_segments_total.saturating_add(reclaim_summary.reclaimed_segments);
        reclaimed_bytes_total =
            reclaimed_bytes_total.saturating_add(reclaim_summary.reclaimed_bytes);

        if disk_usage_override.is_none() {
            let refreshed = compute_store_disk_usage_pct(&self.store);
            let refreshed_tier = AdaptiveThresholdTier::for_disk_usage_pct(refreshed);
            self.update_pressure_state(refreshed, refreshed_tier);
        }

        self.runs_total.fetch_add(1, Ordering::Relaxed);
        self.reclaimed_bytes_total
            .fetch_add(reclaimed_bytes_total, Ordering::Relaxed);
        self.compacted_bytes_total
            .fetch_add(compact_summary.compacted_bytes, Ordering::Relaxed);
        self.compacted_chunks_total
            .fetch_add(compact_summary.compacted_chunks, Ordering::Relaxed);

        let report = OnlineGcReport {
            ran: true,
            generation: reclaim_summary.final_gen,
            free_segments: self.store.pending_free_segments(),
            retained_segments: reclaim_summary.retained_segments,
            reclaimed_bytes: reclaimed_bytes_total,
            detail: format!(
                "online GC tier={} usage={}% threshold={}% compacted_chunks={} compacted_bytes={} pruned_locators={} retired={} reclaimed_segments={} reclaimed_bytes={} cas_skipped={} expired_pins={}",
                tier.as_str(),
                disk_usage_pct,
                threshold_pct,
                compact_summary.compacted_chunks,
                compact_summary.compacted_bytes,
                compact_summary.pruned_locators,
                reclaim_summary.newly_retired,
                reclaimed_segments_total,
                reclaimed_bytes_total,
                compact_summary.cas_skipped,
                expired_this_run,
            ),
        };
        self.state.lock_or_recover().last_report = Some(report.clone());
        Ok(report)
    }

    fn pre_mark_reclaim(&self, dry_run: bool, disk_usage_pct: u8) -> Result<(u64, u64, u64)> {
        if dry_run {
            return Ok((0, 0, 0));
        }
        let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
        if expired > 0 {
            self.expired_pins_total
                .fetch_add(expired, Ordering::Relaxed);
        }
        // Opportunistically reclaim any previously deferred segments whose readers dropped.
        let pre_reclaim = self
            .store
            .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
        Ok((
            pre_reclaim.reclaimed_segments,
            pre_reclaim.reclaimed_bytes,
            expired,
        ))
    }

    fn run_mark_phase(
        &self,
        snap_mark: &volume::Snapshot,
        g_mark: u64,
        active_cursors: &[SegmentRef],
        threshold_pct: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<(OnlineMarks, Vec<CandidateSegment>)> {
        let survey = survey_online(snap_mark, check)?;
        let maximum = survey
            .locators
            .checked_mul(4)
            .and_then(|c| c.checked_add(survey.stages))
            .and_then(|c| c.checked_add(survey.shared_manifests))
            .and_then(|c| c.checked_add(survey.block_references))
            .and_then(|c| c.checked_add(survey.extent_refs.saturating_mul(2)))
            .and_then(|c| c.checked_add(survey.branch_pins))
            .and_then(|c| c.checked_add(survey.branch_extents.saturating_mul(2)))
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
        Tree::new(snap_mark.root()).visit_pages(snap_mark, &mut |address| {
            check()?;
            marks.insert(&mark::tree_segment(address), 1)?;
            Ok(())
        })?;

        // Mark total indexed bytes per segment + all live roots / pending / prepared stages.
        mark_roots_online(snap_mark, &mut marks, survey.block_references != 0, check)?;

        let candidates = select_candidates(
            snap_mark,
            &mut marks,
            CandidateSelectRequest {
                g_mark,
                active_cursors,
                threshold_pct,
                has_block_references: survey.block_references != 0,
                limit: self.config.max_segments_per_run,
                check,
            },
        )?;
        Ok((marks, candidates))
    }

    fn build_dry_run_report(
        &self,
        snap_mark: &volume::Snapshot,
        marks: &mut OnlineMarks,
        params: DryRunParams<'_>,
    ) -> Result<OnlineGcReport> {
        let branch_pin = crate::branch::max_active_pin_generation(snap_mark)?;
        let worm_pin = crate::backup::max_worm_pin_generation(snap_mark)?;
        let max_branch_pin = match (branch_pin, worm_pin) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let closed = snap_mark.allocated_closed_segments(params.g_mark)?;
        let mut retained = params.active_cursors.len() as u64;
        for seg in &closed {
            let addr = Address {
                device: seg.device,
                segment: seg.segment,
                generation: seg.generation,
                offset: PAGE_BYTES as u32,
            };
            if max_branch_pin.is_some_and(|pin| seg.generation <= pin)
                || marks.get(&mark::tree_segment(addr))?.is_some()
                || marks.get(&mark::segment(addr))?.is_some()
            {
                retained = retained.saturating_add(1);
            }
        }
        Ok(OnlineGcReport {
            ran: false,
            generation: params.g_mark,
            free_segments: self.store.pending_free_segments(),
            retained_segments: retained,
            reclaimed_bytes: 0,
            detail: format!(
                "dry_run: tier={} usage={}% threshold={}% candidates={}",
                params.tier.as_str(),
                params.disk_usage_pct,
                params.threshold_pct,
                params.candidate_count,
            ),
        })
    }

    fn run_compaction_phase(
        &self,
        snap_mark: &volume::Snapshot,
        marks: &mut OnlineMarks,
        candidates: &[CandidateSegment],
        tier: AdaptiveThresholdTier,
        deadline: Instant,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<CompactionSummary> {
        let mut summary = CompactionSummary::default();
        let candidate_set: BTreeSet<SegmentRef> = candidates.iter().map(|c| c.segment).collect();
        if candidate_set.is_empty() {
            return Ok(summary);
        }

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

        let compact_stats = relocate_candidates(
            self,
            snap_mark,
            marks,
            &mut bucket,
            RelocateRequest {
                candidate_set: &candidate_set,
                max_batch_bytes,
                deadline,
                check,
            },
        )?;
        summary.compacted_chunks = compact_stats.moved;
        summary.compacted_bytes = compact_stats.bytes;
        summary.cas_skipped = compact_stats.skipped;

        let prune_stats = prune_dead_metadata(
            self,
            snap_mark,
            marks,
            &candidate_set,
            &mut bucket,
            deadline,
            check,
        )?;
        summary.pruned_locators = prune_stats.pruned_locators;
        summary.compacted_chunks = summary
            .compacted_chunks
            .saturating_add(prune_stats.relocated_resurrected);
        summary.compacted_bytes = summary
            .compacted_bytes
            .saturating_add(prune_stats.relocated_bytes);
        summary.cas_skipped = summary.cas_skipped.saturating_add(prune_stats.cas_skipped);
        Ok(summary)
    }

    fn reclaim_unreachable_segments(
        &self,
        g_mark: u64,
        disk_usage_pct: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<ReclaimSummary> {
        check()?;
        let snap_verify = self.store.snapshot()?;
        let g_retire = snap_verify.generation();
        let verify_cursors = snap_verify.active_cursor_segments();
        let mut closed = snap_verify.allocated_closed_segments(g_mark)?;
        closed.sort_unstable();
        closed.dedup();

        let (unreachable, retained_segments) =
            find_unreachable_segments(&snap_verify, closed, &verify_cursors, check)?;
        // Drop `snap_verify` BEFORE retiring & reclaiming so `snap_verify` never self-pins!
        drop(snap_verify);

        let newly_retired = if !unreachable.is_empty() {
            self.store.retire_closed_segments(&unreachable, g_retire)?
        } else {
            0
        };

        let mut expired_pins = 0u64;
        if disk_usage_pct >= HIGH_PRESSURE_DISK_USAGE_PCT {
            let expired = self.store.expire_stale_snapshot_pins(disk_usage_pct);
            if expired > 0 {
                expired_pins = expired;
                self.expired_pins_total
                    .fetch_add(expired, Ordering::Relaxed);
            }
        }

        let post_reclaim = self
            .store
            .reclaim_eligible_segments_wait(self.config.tx_wait_timeout)?;
        let final_gen = if post_reclaim.generation != 0 {
            post_reclaim.generation
        } else {
            self.store.generation()?
        };
        Ok(ReclaimSummary {
            newly_retired,
            retained_segments,
            reclaimed_segments: post_reclaim.reclaimed_segments,
            reclaimed_bytes: post_reclaim.reclaimed_bytes,
            expired_pins,
            final_gen,
        })
    }

    fn update_pressure_state(&self, disk_usage_pct: u8, tier: AdaptiveThresholdTier) {
        let mut state = self.state.lock_or_recover();
        state.disk_usage_pct = disk_usage_pct;
        state.adaptive_threshold_tier = tier;
    }
}

struct DryRunParams<'a> {
    g_mark: u64,
    active_cursors: &'a [SegmentRef],
    tier: AdaptiveThresholdTier,
    disk_usage_pct: u8,
    threshold_pct: u8,
    candidate_count: usize,
}

#[derive(Default)]
struct CompactionSummary {
    compacted_chunks: u64,
    compacted_bytes: u64,
    pruned_locators: u64,
    cas_skipped: u64,
}

struct ReclaimSummary {
    newly_retired: usize,
    retained_segments: u64,
    reclaimed_segments: u64,
    reclaimed_bytes: u64,
    expired_pins: u64,
    final_gen: u64,
}

fn find_unreachable_segments(
    snap_verify: &volume::Snapshot,
    closed: Vec<SegmentRef>,
    verify_cursors: &[SegmentRef],
    check: &dyn Fn() -> Result<()>,
) -> Result<(Vec<SegmentRef>, u64)> {
    if closed.is_empty() {
        return Ok((Vec::new(), verify_cursors.len() as u64));
    }
    let mut live_flags = vec![false; closed.len()];
    let branch_pin = crate::branch::max_active_pin_generation(snap_verify)?;
    let worm_pin = crate::backup::max_worm_pin_generation(snap_verify)?;
    let max_pin = match (branch_pin, worm_pin) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    if let Some(max_branch_pin) = max_pin {
        for (idx, seg) in closed.iter().enumerate() {
            if seg.generation <= max_branch_pin {
                live_flags[idx] = true;
            }
        }
    }
    Tree::new(snap_verify.root()).visit_pages(snap_verify, &mut |addr| {
        check()?;
        if let Ok(idx) = closed.binary_search(&SegmentRef::from_address(addr)) {
            live_flags[idx] = true;
        }
        Ok(())
    })?;
    crate::gc::visit_group_payloads_checked(
        snap_verify,
        snap_verify.root(),
        check,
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
    Ok((unreachable, retained))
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
