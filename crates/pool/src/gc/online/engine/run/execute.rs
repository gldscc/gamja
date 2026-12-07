//! Phase 1 mark, Phase 2 pruning/compaction, and Phase 3 epoch-deferred reclamation execution.

use super::{CompactionSummary, ReclaimSummary};
use crate::gc::{
    Stats,
    mark::{self, OnlineMarks},
    online::{engine::OnlineGcEngine, plan::find_unreachable_segments, prune::prune_dead_metadata},
    trace::{self, SurveyMode, TracePolicy},
};
use model::{Error, Result};
use std::sync::atomic::Ordering;
use volume::{HIGH_PRESSURE_DISK_USAGE_PCT, tree::Tree};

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
        check: &dyn Fn() -> Result<()>,
    ) -> Result<OnlineMarks> {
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
        let extra_visitors = self.extent_visitors.snapshot();
        let _trace_outcome = trace::live_set(
            snap_mark,
            &mut marks,
            TracePolicy {
                has_block_references: survey.block_references != 0,
                verify_manifests: false,
                extent_visitors: &extra_visitors,
                check,
            },
            &mut mark_stats,
        )?;

        Ok(marks)
    }

    pub(super) fn run_compaction_phase(
        &self,
        snap_mark: &volume::Snapshot,
        marks: &mut OnlineMarks,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<CompactionSummary> {
        let prune_stats = prune_dead_metadata(self, snap_mark, marks, check)?;
        let mut summary = CompactionSummary {
            pruned_manifest_blocks: prune_stats.gc.pruned_manifest_blocks,
            released_slab_extents: prune_stats.gc.released_slab_extents,
            cas_skipped: prune_stats.cas_skipped,
            ..CompactionSummary::default()
        };

        check()?;
        if let Some(blob) = &self.blob {
            let report = blob.slab().compact()?;
            summary.compacted_slabs = report.compacted_slabs as u64;
            summary.relocated_extents = report.relocated_extents as u64;
            summary.slab_reclaimed_bytes = report.reclaimed_bytes;
        }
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
