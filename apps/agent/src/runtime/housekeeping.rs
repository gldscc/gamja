//! Multi-disk node housekeeping running [`pool::gc::OnlineGcEngine`] and [`pool::BitRotScrubber`]
//! across the primary store and every mounted [`pool::MicroStoreShard`].
#![forbid(unsafe_code)]

use arc_swap::ArcSwapOption;
use contracts::agent::{OnlineGcReport, OnlineGcRequest};
use model::Result;
use parking_lot::Mutex;
use pool::{
    BitRotScrubber, MicroStoreRouter, MicroStoreShard, ScrubConfig, ScrubReport,
    gc::{OnlineGcConfig, OnlineGcEngine, OnlineGcSnapshot},
};
use replication::SlabFabric;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicU32},
};

/// Construction parameters for [`NodeHousekeeping`].
pub struct NodeHousekeepingParams {
    pub primary_store_id: [u8; 16],
    pub primary_gc: Arc<OnlineGcEngine>,
    pub primary_scrubber: Arc<BitRotScrubber>,
    pub router: Arc<ArcSwapOption<MicroStoreRouter>>,
    pub gc_config: OnlineGcConfig,
    pub scrub_config: ScrubConfig,
    pub scrub_iops_limit: Arc<AtomicU32>,
}

/// Coordinates online GC and bit-rot scrubbing across Disk 0 and every [`MicroStoreShard`].
pub struct NodeHousekeeping {
    primary_store_id: [u8; 16],
    primary_gc: Arc<OnlineGcEngine>,
    primary_scrubber: Arc<BitRotScrubber>,
    router: Arc<ArcSwapOption<MicroStoreRouter>>,
    gc_config: OnlineGcConfig,
    scrub_config: ScrubConfig,
    scrub_iops_limit: Arc<AtomicU32>,
    shard_gcs: Mutex<HashMap<u32, Arc<OnlineGcEngine>>>,
    shard_scrubbers: Mutex<HashMap<u32, Arc<BitRotScrubber>>>,
}

impl NodeHousekeeping {
    pub fn new(params: NodeHousekeepingParams) -> Self {
        Self {
            primary_store_id: params.primary_store_id,
            primary_gc: params.primary_gc,
            primary_scrubber: params.primary_scrubber,
            router: params.router,
            gc_config: params.gc_config,
            scrub_config: params.scrub_config,
            scrub_iops_limit: params.scrub_iops_limit,
            shard_gcs: Mutex::new(HashMap::new()),
            shard_scrubbers: Mutex::new(HashMap::new()),
        }
    }

    fn extra_shards(&self) -> Vec<Arc<MicroStoreShard>> {
        let Some(router) = self.router.load_full() else {
            return Vec::new();
        };
        router
            .healthy_shards()
            .into_iter()
            .filter(|s| s.store.id() != self.primary_store_id)
            .collect()
    }

    fn gc_for_shard(&self, shard: &MicroStoreShard) -> Result<Arc<OnlineGcEngine>> {
        let mut guard = self.shard_gcs.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let engine = Arc::new(OnlineGcEngine::for_pool(
            shard.pool.as_ref(),
            self.gc_config.clone(),
        )?);
        guard.insert(shard.shard_id, Arc::clone(&engine));
        Ok(engine)
    }

    fn scrubber_for_shard(&self, shard: &MicroStoreShard) -> Result<Arc<BitRotScrubber>> {
        let mut guard = self.shard_scrubbers.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let mut cfg = self.scrub_config.clone();
        cfg.source = format!("{}/shard-{}", self.scrub_config.source, shard.shard_id);
        let scrubber = Arc::new(
            BitRotScrubber::with_config(Arc::clone(&shard.store), cfg)?
                .with_dynamic_iops_limit(Arc::clone(&self.scrub_iops_limit)),
        );
        guard.insert(shard.shard_id, Arc::clone(&scrubber));
        Ok(scrubber)
    }

    /// Execute one non-blocking background online GC tick across primary and all healthy shards.
    pub fn try_run_gc_once(&self, request: OnlineGcRequest) -> Result<Option<OnlineGcReport>> {
        let mut combined = self.primary_gc.try_run_once(request)?;
        for shard in self.extra_shards() {
            let engine = self.gc_for_shard(&shard)?;
            if let Some(report) = engine.try_run_once(request)? {
                match &mut combined {
                    Some(dst) => merge_gc_report(dst, report),
                    None => combined = Some(report),
                }
            }
        }
        Ok(combined)
    }

    /// Execute an explicit operator-triggered online GC pass across primary and all healthy shards.
    pub fn run_gc_once(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        let mut report = self.primary_gc.run_once(request)?;
        for shard in self.extra_shards() {
            let engine = self.gc_for_shard(&shard)?;
            merge_gc_report(&mut report, engine.run_once(request)?);
        }
        Ok(report)
    }

    /// Signal all online GC engines (primary + every shard) to stop promptly on drain.
    pub fn request_gc_stop(&self) {
        self.primary_gc.request_stop();
        let guard = self.shard_gcs.lock();
        for engine in guard.values() {
            engine.request_stop();
        }
    }

    /// Aggregate online GC snapshot telemetry across primary and every active shard engine.
    pub fn online_gc_snapshot(&self) -> OnlineGcSnapshot {
        let mut snap = self.primary_gc.snapshot();
        let guard = self.shard_gcs.lock();
        for engine in guard.values() {
            let s = engine.snapshot();
            snap.disk_usage_pct = snap.disk_usage_pct.max(s.disk_usage_pct);
            snap.runs_total = snap.runs_total.saturating_add(s.runs_total);
            snap.reclaimed_bytes_total = snap
                .reclaimed_bytes_total
                .saturating_add(s.reclaimed_bytes_total);
            snap.compacted_bytes_total = snap
                .compacted_bytes_total
                .saturating_add(s.compacted_bytes_total);
            snap.compacted_chunks_total = snap
                .compacted_chunks_total
                .saturating_add(s.compacted_chunks_total);
            snap.pending_free_segments = snap
                .pending_free_segments
                .saturating_add(s.pending_free_segments);
            snap.oldest_pinned_snapshot_age_secs = snap
                .oldest_pinned_snapshot_age_secs
                .max(s.oldest_pinned_snapshot_age_secs);
            snap.expired_pins_total = snap.expired_pins_total.saturating_add(s.expired_pins_total);
        }
        snap
    }

    /// Execute one bounded bit-rot scrub tick across primary local extents, node-wide Tier 2
    /// `SlabFabric` stripes, and local extents of every healthy [`MicroStoreShard`].
    pub fn scrub_once(&self, fabric: Option<&SlabFabric>) -> Result<ScrubReport> {
        let mut report = self.primary_scrubber.scrub_once(fabric)?;
        for shard in self.extra_shards() {
            let scrubber = self.scrubber_for_shard(&shard)?;
            merge_scrub_report(&mut report, scrubber.scrub_extents()?);
        }
        Ok(report)
    }
}

fn merge_gc_report(dst: &mut OnlineGcReport, src: OnlineGcReport) {
    dst.ran |= src.ran;
    dst.generation = dst.generation.max(src.generation);
    dst.free_segments = dst.free_segments.saturating_add(src.free_segments);
    dst.retained_segments = dst.retained_segments.saturating_add(src.retained_segments);
    dst.reclaimed_bytes = dst.reclaimed_bytes.saturating_add(src.reclaimed_bytes);
    if !src.detail.is_empty() {
        if !dst.detail.is_empty() {
            dst.detail.push_str("; ");
        }
        dst.detail.push_str(&src.detail);
    }
}

fn merge_scrub_report(dst: &mut ScrubReport, src: ScrubReport) {
    dst.extents_checked = dst.extents_checked.saturating_add(src.extents_checked);
    dst.shards_checked = dst.shards_checked.saturating_add(src.shards_checked);
    dst.corruptions_detected = dst
        .corruptions_detected
        .saturating_add(src.corruptions_detected);
    dst.corruptions_repaired = dst
        .corruptions_repaired
        .saturating_add(src.corruptions_repaired);
    dst.findings.extend(src.findings);
    dst.events.extend(src.events);
}
