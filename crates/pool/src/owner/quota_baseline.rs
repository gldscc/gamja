//! One-time durable `QUOTA_DATASET_BYTES` baseline initialization at Pool open.
//!
//! Invariant: a dataset's counter is either present, or absent with
//! [`contracts::ops::QUOTA_BASELINE_READY_KEY`] present (a valid zero baseline). Counter staging
//! fails closed otherwise. A store written before per-dataset accounting has checkpointed bytes
//! but no counters, and may hold uncheckpointed approval-journal records. Before journal
//! recovery or any accounted mutation can run, this module writes each dataset's baseline from
//! the checkpointed metadata snapshot (which excludes those pending records), then the marker.
//! Pending records later add exactly their own deltas at checkpoint, so nothing is counted twice.
use super::Pool;
use contracts::ops::{QUOTA_BASELINE_READY_KEY, quota_dataset_bytes_key};
use model::{DatasetId, Result};
use std::{collections::BTreeMap, time::Duration};
use volume::KvOp;

const BASELINE_COMMIT_WAIT: Duration = Duration::from_secs(5);
const BASELINE_BATCH: usize = 16;

/// Checkpointed logical bytes per dataset: user metadata object receipts plus the visible files
/// of every registered filesystem, matching exactly what the owning crates stage per mutation.
/// The one owned read view is threaded through every namespace read (stores may admit a
/// single read view) and returned for the caller's counter checks at the same root.
fn checkpointed_dataset_bytes(
    snapshot: volume::Snapshot,
) -> Result<(BTreeMap<DatasetId, u64>, volume::Snapshot)> {
    let mut totals = BTreeMap::<DatasetId, u64>::new();
    let mut add = |dataset: DatasetId, bytes: u64| {
        let total = totals.entry(dataset).or_default();
        *total = total.saturating_add(bytes);
    };
    let tx = kv::Database::read_from_snapshot(snapshot, b"metadata")?;
    metadata::visit_snapshot_receipts(&tx, &mut |receipt| {
        if receipt.dataset_id != DatasetId::SYSTEM {
            add(receipt.dataset_id, receipt.logical_bytes);
        }
        Ok(())
    })?;
    let mut snapshot = tx.into_snapshot()?;
    let mut filesystems = Vec::new();
    crate::roots::visit_filesystem_catalogue(&snapshot, &mut |dataset| {
        filesystems.push(dataset);
        Ok(())
    })?;
    for dataset in filesystems {
        let tx =
            kv::Database::read_from_snapshot(snapshot, &crate::filesystem::namespace(dataset))?;
        add(
            dataset,
            filesystem::roots::snapshot_visible_file_bytes(&tx)?,
        );
        snapshot = tx.into_snapshot()?;
    }
    Ok((totals, snapshot))
}

impl Pool {
    /// Establish every missing per-dataset counter baseline once, then publish the ready marker.
    /// Idempotent: an interrupted run resumes because no checkpoint can stage a counter before
    /// the marker exists, so already-written baselines still describe the same snapshot state.
    pub(crate) fn initialize_quota_baselines(&self) -> Result<()> {
        let snapshot = self.store.snapshot()?;
        if snapshot.get(QUOTA_BASELINE_READY_KEY)?.is_some() {
            return Ok(());
        }
        let mut pending = Vec::new();
        let (totals, snapshot) = checkpointed_dataset_bytes(snapshot)?;
        for (dataset, bytes) in totals {
            let key = quota_dataset_bytes_key(dataset);
            if bytes > 0 && snapshot.get(&key)?.is_none() {
                pending.push((key, bytes.to_be_bytes()));
            }
        }
        drop(snapshot);
        for chunk in pending.chunks(BASELINE_BATCH) {
            let ops: Vec<KvOp<'_>> = chunk
                .iter()
                .map(|(key, value)| KvOp::Put(key.as_slice(), value.as_slice()))
                .collect();
            self.store.commit_kv_ops(&ops, BASELINE_COMMIT_WAIT)?;
        }
        self.store.commit_kv_ops(
            &[KvOp::Put(QUOTA_BASELINE_READY_KEY, &[1])],
            BASELINE_COMMIT_WAIT,
        )
    }
}
