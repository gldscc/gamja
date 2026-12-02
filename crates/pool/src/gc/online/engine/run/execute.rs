//! Phase 1 mark, Phase 2 compaction/pruning, and Phase 3 epoch-deferred reclamation execution.

use super::{CompactionSummary, ReclaimSummary};
use crate::gc::{
    Stats,
    mark::{self, OnlineMarks},
    online::{
        AdaptiveThresholdTier,
        compact::{RelocateRequest, TokenBucket, relocate_candidates},
        engine::OnlineGcEngine,
        plan::{
            CandidateSegment, CandidateSelectRequest, find_unreachable_segments, select_candidates,
        },
        prune::prune_dead_metadata,
    },
    trace::{self, SurveyMode, TracePolicy},
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::atomic::Ordering, time::Instant};
use volume::{HIGH_PRESSURE_DISK_USAGE_PCT, PAGE_BYTES, SegmentRef, tree::Tree};

impl OnlineGcEngine {
    pub(super) fn pre_mark_reclaim(
        &self,
        dry_run: bool,
        disk_usage_pct: u8,
    ) -> Result<(u64, u64, u64)> {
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

    pub(super) fn run_mark_phase(
        &self,
        snap_mark: &volume::Snapshot,
        g_mark: u64,
        active_cursors: &[SegmentRef],
        threshold_pct: u8,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<(OnlineMarks, Vec<CandidateSegment>)> {
        let survey = trace::survey_snapshot(snap_mark, SurveyMode::FastOnline, check)?;
        let maximum = survey.mark_bound(128)?;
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
        let mut mark_stats = Stats {
            source_generation: g_mark,
            input_rows: survey.rows,
            scratch_pages: pages,
            ..Default::default()
        };
        let trace_outcome = trace::live_set(
            snap_mark,
            &mut marks,
            TracePolicy {
                verify_payloads: false,
                has_block_references: survey.block_references != 0,
                check_every: 256,
                check,
            },
            &mut mark_stats,
        )?;

        let candidates = select_candidates(
            snap_mark,
            &mut marks,
            CandidateSelectRequest {
                g_mark,
                active_cursors,
                threshold_pct,
                has_block_pins: trace_outcome.has_block_pins,
                limit: self.config.max_segments_per_run,
                check,
            },
        )?;
        Ok((marks, candidates))
    }

    pub(super) fn run_compaction_phase(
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
        summary.compacted_chunks = compact_stats.gc.copied_chunks;
        summary.compacted_bytes = compact_stats.gc.copied_bytes;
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
        summary.pruned_locators = prune_stats.gc.pruned_locators;
        summary.compacted_chunks = summary
            .compacted_chunks
            .saturating_add(prune_stats.gc.copied_chunks);
        summary.compacted_bytes = summary
            .compacted_bytes
            .saturating_add(prune_stats.gc.copied_bytes);
        summary.cas_skipped = summary.cas_skipped.saturating_add(prune_stats.cas_skipped);
        Ok(summary)
    }

    pub(super) fn reclaim_unreachable_segments(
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
}
