#![forbid(unsafe_code)]
//! Scheduled snapshot sealing and bounded dataset object capture for [`AgentSnapshotRuntime`].

use super::{AgentSnapshotRuntime, ScheduleEvalContext};
use crate::lifecycle::dataset::{SCHEDULED_SNAPSHOT_SEALED_BY, bounded_reason, bounded_scope};
use contracts::security_shield::{WormLockRecord, WormLockTarget};
use model::{DatasetId, Error, Result};
use pool::{BackupObjectInput, SealWormSnapshotReq, quota_ilm::is_internal_system_key};

/// Bounded per-snapshot object payload capture limits to protect data-plane memory.
const MAX_SNAPSHOT_OBJECTS: usize = 4096;
const MAX_SNAPSHOT_BYTES: u64 = 32 * 1024 * 1024;
const LIST_PAGE_LIMIT: usize = contracts::MAX_OBJECT_BATCH;

impl AgentSnapshotRuntime {
    pub(super) fn create_scheduled_snapshot(
        &self,
        ctx: &ScheduleEvalContext<'_>,
        snap_id: &str,
        principal: &str,
    ) -> Result<Option<WormLockRecord>> {
        let base_generation = ctx.worm.capture_baseline_snapshot()?;
        let objects = self.collect_dataset_objects(ctx.target.dataset_id)?;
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
        match ctx.worm.seal_worm_snapshot(&req) {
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

    fn collect_dataset_objects(&self, dataset: DatasetId) -> Result<Vec<BackupObjectInput>> {
        let mut out = Vec::new();
        let mut total_bytes = 0u64;
        let mut after: Option<String> = None;

        while out.len() < MAX_SNAPSHOT_OBJECTS {
            let page =
                match self
                    .objects
                    .list_objects(dataset, "", after.as_deref(), LIST_PAGE_LIMIT)
                {
                    Ok(page) => page,
                    Err(Error::NotFound) => break,
                    Err(err) => return Err(err),
                };
            if page.objects.is_empty() {
                break;
            }
            for obj in &page.objects {
                if out.len() >= MAX_SNAPSHOT_OBJECTS {
                    break;
                }
                if is_internal_system_key(obj.key.as_bytes()) {
                    continue;
                }
                if total_bytes.saturating_add(obj.size) > MAX_SNAPSHOT_BYTES {
                    return Ok(out);
                }
                let mut payload = Vec::with_capacity(obj.size as usize);
                match self.objects.get_range(obj, 0, obj.size, &mut payload) {
                    Ok(()) => {
                        total_bytes = total_bytes.saturating_add(payload.len() as u64);
                        out.push(BackupObjectInput {
                            dataset_id: obj.dataset_id.0,
                            key: obj.key.clone(),
                            generation: obj.generation,
                            payload,
                        });
                    }
                    Err(Error::NotFound) => continue,
                    Err(err) => return Err(err),
                }
            }
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        Ok(out)
    }
}
