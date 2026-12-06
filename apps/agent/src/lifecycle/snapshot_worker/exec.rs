#![forbid(unsafe_code)]
//! Zero-copy scheduled snapshot sealing and metadata capture for [`AgentSnapshotRuntime`].

use super::{AgentSnapshotRuntime, ScheduleEvalContext};
use crate::lifecycle::dataset::{SCHEDULED_SNAPSHOT_SEALED_BY, bounded_reason, bounded_scope};
use contracts::security_shield::{WormLockRecord, WormLockTarget};
use model::{DatasetId, Error, Result};
use pool::{
    SealWormSnapshotReq, WormLockStore, WormObjectInput, quota_ilm::is_internal_system_key,
};

/// Bounded per-snapshot object manifest count limit (zero payload bytes read into RAM).
const MAX_SNAPSHOT_OBJECTS: usize = 65_536;
const LIST_PAGE_LIMIT: usize = contracts::MAX_OBJECT_BATCH;

/// Parameterized dataset capture limits so tests can deterministically exercise exact boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SnapshotCaptureLimits {
    pub(super) max_objects: usize,
    pub(super) page_limit: usize,
}

pub(super) const DEFAULT_CAPTURE_LIMITS: SnapshotCaptureLimits = SnapshotCaptureLimits {
    max_objects: MAX_SNAPSHOT_OBJECTS,
    page_limit: LIST_PAGE_LIMIT,
};

fn exceeds_objects_err(dataset: DatasetId, max_objects: usize) -> Error {
    Error::ResourceExhausted(
        format!(
            "scheduled WORM snapshot for dataset {} exceeds MAX_SNAPSHOT_OBJECTS ({})",
            dataset.0, max_objects
        )
        .into(),
    )
}

impl AgentSnapshotRuntime {
    pub(super) fn create_scheduled_snapshot_with_limits(
        &self,
        ctx: &ScheduleEvalContext<'_>,
        snap_id: &str,
        principal: &str,
        limits: SnapshotCaptureLimits,
    ) -> Result<Option<WormLockRecord>> {
        // Wait for or drive pending shared approval journal checkpoints to native blob stages so
        // snapshots pin zero-copy receipts; attach SlabPort for inline fallback if contended.
        let _ = self
            .pool_runtime
            .settle_pending(|| Ok(!self.pool_runtime.pending_status()?.is_empty()));
        let worm = WormLockStore::with_slab(
            std::sync::Arc::clone(&self.storage),
            std::sync::Arc::clone(self.pool_runtime.pool().blob().slab()),
        );
        let base_generation = worm.capture_baseline_snapshot()?;
        let objects =
            self.collect_dataset_objects_with_limits(&worm, ctx.target.dataset_id, limits)?;
        let req = SealWormSnapshotReq {
            lock_id: snap_id.to_owned(),
            target: WormLockTarget {
                scope: bounded_scope(ctx.target),
                snapshot_id: snap_id.to_owned(),
                branch_id: None,
                base_generation,
                principal_id: principal.to_owned(),
                reason: bounded_reason(&ctx.schedule.schedule_id),
            },
            sealed_at_ms: ctx.now_ms,
            // Minimum valid retention (1s) so retention pruning (`keep_last` / `max_age_secs`)
            // can cleanly expire superseded snapshots once a newer interval arrives.
            retain_secs: 1,
            sealed_by: SCHEDULED_SNAPSHOT_SEALED_BY.to_owned(),
            objects,
            pinned_receipts: Vec::new(),
        };
        match worm.seal_worm_snapshot(&req) {
            Ok(record) => {
                model::log::info(
                    "gamja-agent",
                    "scheduled snapshot created",
                    &[
                        model::log::Field::str("schedule_id", &ctx.schedule.schedule_id),
                        model::log::Field::str("snapshot_id", &record.lock_id),
                        model::log::Field::str("dataset", &ctx.target.name),
                        model::log::Field::u64("dataset_id", ctx.target.dataset_id.0),
                        model::log::Field::u64("generation", record.target.base_generation),
                        model::log::Field::u64("sealed_at_ms", record.sealed_at_ms),
                    ],
                );
                Ok(Some(record))
            }
            Err(Error::Conflict(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub(super) fn collect_dataset_objects_with_limits(
        &self,
        worm: &WormLockStore,
        dataset: DatasetId,
        limits: SnapshotCaptureLimits,
    ) -> Result<Vec<WormObjectInput>> {
        let snap = worm.snapshot()?;
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        let page_limit = limits.page_limit.clamp(1, LIST_PAGE_LIMIT);

        loop {
            let page = match self
                .objects
                .list_objects(dataset, "", after.as_deref(), page_limit)
            {
                Ok(page) => page,
                Err(Error::NotFound) => break,
                Err(err) => return Err(err),
            };
            if page.objects.is_empty() {
                break;
            }
            for obj in &page.objects {
                if is_internal_system_key(obj.key.as_bytes()) {
                    continue;
                }
                if out.len() >= limits.max_objects {
                    return Err(exceeds_objects_err(dataset, limits.max_objects));
                }
                out.push(worm.capture_object_input(&snap, self.objects.as_ref(), obj)?);
            }
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        Ok(out)
    }
}
