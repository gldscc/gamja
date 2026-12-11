#![forbid(unsafe_code)]
//! Snapshot-atomic durable per-dataset byte accounting reads combining persisted
//! `QUOTA_DATASET_BYTES` counters with uncheckpointed S3 and Files approval projections.

use super::Runtime;
use contracts::ops::{
    QUOTA_DATASET_BYTES_PREFIX, apply_signed_usage_delta, decode_quota_dataset_bytes_key,
    quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use volume::Snapshot;

const MAX_SNAPSHOT_ALIGN_RETRIES: usize = 32;

fn decode_u64_be(bytes: &[u8]) -> Result<u64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("corrupt durable quota dataset counter length".into()))?;
    Ok(u64::from_be_bytes(raw))
}

struct PendingUsageSnapshot {
    snapshot: Snapshot,
    obj_deltas: BTreeMap<DatasetId, i64>,
    files_deltas: BTreeMap<DatasetId, i64>,
    seen: BTreeSet<DatasetId>,
}

impl Runtime {
    fn capture_aligned_pending_deltas(
        &self,
        only_dataset: Option<DatasetId>,
    ) -> Result<PendingUsageSnapshot> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        for _ in 0..MAX_SNAPSHOT_ALIGN_RETRIES {
            let (obj_snap, obj_deltas, obj_seen) = shared
                .objects
                .capture_pending_dataset_deltas(pool, only_dataset)?;
            let (files_snap, files_deltas, files_seen) = shared
                .files
                .capture_pending_dataset_deltas(pool, only_dataset)?;
            if obj_snap.generation() == files_snap.generation() {
                let mut seen = obj_seen;
                seen.extend(files_seen);
                return Ok(PendingUsageSnapshot {
                    snapshot: obj_snap,
                    obj_deltas,
                    files_deltas,
                    seen,
                });
            }
        }
        Err(Error::Conflict(
            "failed to align durable quota snapshot across concurrent commits".into(),
        ))
    }

    /// Return the exact durable logical byte usage for `dataset` on this shard, combining
    /// the persisted `QUOTA_DATASET_BYTES` counter with any uncheckpointed S3/Files journal
    /// mutations at the same `Store` snapshot. Returns `Ok(None)` when neither a persisted
    /// counter key nor any pending journal entries exist for `dataset`.
    pub fn durable_dataset_bytes(&self, dataset: DatasetId) -> Result<Option<u64>> {
        self.require_healthy()?;
        let PendingUsageSnapshot {
            snapshot,
            obj_deltas,
            files_deltas,
            seen,
        } = self.capture_aligned_pending_deltas(Some(dataset))?;
        let key = quota_dataset_bytes_key(dataset);
        let committed = snapshot.get_with(&key, decode_u64_be)?;
        let pending_delta = obj_deltas
            .get(&dataset)
            .copied()
            .unwrap_or(0)
            .saturating_add(files_deltas.get(&dataset).copied().unwrap_or(0));
        match (committed, seen.contains(&dataset)) {
            (Some(base), _) => Ok(Some(apply_signed_usage_delta(base, pending_delta))),
            (None, true) => Ok(Some(apply_signed_usage_delta(0, pending_delta))),
            (None, false) => Ok(None),
        }
    }

    /// Return the exact durable logical byte usage for every dataset tracked on this shard
    /// (persisted `QUOTA_DATASET_BYTES` counters merged with uncheckpointed S3/Files entries
    /// at a single consistent `Store` snapshot).
    pub fn durable_dataset_bytes_all(&self) -> Result<BTreeMap<DatasetId, u64>> {
        self.require_healthy()?;
        let PendingUsageSnapshot {
            snapshot,
            obj_deltas,
            files_deltas,
            seen,
        } = self.capture_aligned_pending_deltas(None)?;
        let mut totals = BTreeMap::new();
        crate::scan::scan_prefix_paged(&snapshot, QUOTA_DATASET_BYTES_PREFIX).visit(
            |key, value| {
                if let Some(dataset) = decode_quota_dataset_bytes_key(key) {
                    totals.insert(dataset, decode_u64_be(value)?);
                }
                Ok(())
            },
        )?;
        for dataset in seen {
            let base = totals.get(&dataset).copied().unwrap_or(0);
            let pending_delta = obj_deltas
                .get(&dataset)
                .copied()
                .unwrap_or(0)
                .saturating_add(files_deltas.get(&dataset).copied().unwrap_or(0));
            totals.insert(dataset, apply_signed_usage_delta(base, pending_delta));
        }
        Ok(totals)
    }

    /// Delete the durable `QUOTA_DATASET_BYTES` counter key for `dataset` through this shard's
    /// replicated [`contracts::storage::KvDurabilityPort`].
    pub fn delete_dataset_quota_counter(&self, dataset: DatasetId) -> Result<()> {
        let key = quota_dataset_bytes_key(dataset);
        contracts::storage::KvDurabilityPort::commit_replicated_batch(
            self,
            dataset.0,
            &[contracts::storage::KvBatchOp::Delete(&key)],
            64,
        )
    }
}
