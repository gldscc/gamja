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
use model::{DatasetId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use volume::{KvGuard, KvOp, Snapshot, Store};

const BASELINE_COMMIT_WAIT: Duration = Duration::from_secs(5);
const BASELINE_BATCH: usize = 10;

/// Checkpointed logical bytes per dataset: user metadata object receipts plus the visible files
/// of every registered filesystem, matching exactly what the owning crates stage per mutation.
/// The one owned read view is threaded through every namespace read (stores may admit a
/// single read view) and returned for the caller's counter checks at the same root.
fn checkpointed_dataset_bytes(
    snapshot: volume::Snapshot,
    retiring: &BTreeSet<DatasetId>,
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
        // A fenced retiring filesystem may have dangling directory entries, or may already have
        // had its namespace tables removed. No live write can enter that share.
        if retiring.contains(&dataset) {
            continue;
        }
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

/// The catalog's retirement fence is durable before any inode or namespace removal.
fn retiring_datasets(snapshot: &Snapshot) -> Result<BTreeSet<DatasetId>> {
    let prefix = [
        contracts::storage::CATALOG_PROTOCOL_KV_PREFIX,
        contracts::containers::RETIRE_RECORD_PREFIX.as_bytes(),
    ]
    .concat();
    let mut retiring = BTreeSet::new();
    crate::scan::scan_prefix_paged(snapshot, &prefix).visit(|key, _| {
        let relative = key
            .strip_prefix(contracts::storage::CATALOG_PROTOCOL_KV_PREFIX)
            .ok_or_else(|| Error::corruption("invalid retirement key prefix"))?;
        let key = std::str::from_utf8(relative)
            .map_err(|_| Error::corruption("invalid retirement dataset key"))?;
        retiring.insert(contracts::containers::RetireKind::decode_record_key(key)?);
        Ok(())
    })?;
    Ok(retiring)
}

impl Pool {
    /// Establish every missing per-dataset counter baseline once, then publish the ready marker.
    /// Idempotent: an interrupted run resumes because no checkpoint can stage a counter before
    /// the marker exists, so already-written baselines still describe the same snapshot state.
    pub(crate) fn initialize_quota_baselines(&self) -> Result<()> {
        Self::initialize_quota_baselines_on_store(&self.store, None)
    }

    /// Called under exclusive owner open, before journal recovery. In a multi-store node the
    /// primary catalog shard carries the durable retirement fences for all owning shards.
    pub(crate) fn initialize_quota_baselines_on_store(
        store: &Store,
        catalog: Option<&Store>,
    ) -> Result<()> {
        if store.get(QUOTA_BASELINE_READY_KEY)?.is_some() {
            return Ok(());
        }
        // Shards may share a budget admitting a single read view. Release the
        // primary catalogue snapshot before admitting the owning shard snapshot.
        let catalog_retirements = catalog
            .map(|catalog| retiring_datasets(&catalog.snapshot()?))
            .transpose()?;
        let snapshot = store.snapshot()?;
        let retiring = match catalog_retirements {
            Some(retiring) => retiring,
            None => retiring_datasets(&snapshot)?,
        };
        let mut pending = Vec::new();
        let (totals, snapshot) = checkpointed_dataset_bytes(snapshot, &retiring)?;
        for (dataset, bytes) in totals {
            let key = quota_dataset_bytes_key(dataset);
            if bytes == 0 {
                continue;
            }
            match snapshot.get(&key)? {
                None => pending.push((key, bytes.to_be_bytes())),
                Some(existing) if existing.as_slice() == bytes.to_be_bytes() => {}
                Some(_) => return Err(Error::corruption("inconsistent quota baseline")),
            }
        }
        drop(snapshot);
        for chunk in pending.chunks(BASELINE_BATCH) {
            let ops: Vec<KvOp<'_>> = chunk
                .iter()
                .map(|(key, value)| KvOp::Put(key.as_slice(), value.as_slice()))
                .collect();
            let mut guards = vec![KvGuard::Absent(QUOTA_BASELINE_READY_KEY)];
            guards.extend(chunk.iter().map(|(key, _)| KvGuard::Absent(key)));
            if !store.commit_kv_ops_checked(&guards, &ops, BASELINE_COMMIT_WAIT)? {
                return Err(Error::Conflict(
                    "quota baseline changed during owner open".into(),
                ));
            }
        }
        if !store.commit_kv_ops_checked(
            &[KvGuard::Absent(QUOTA_BASELINE_READY_KEY)],
            &[KvOp::Put(QUOTA_BASELINE_READY_KEY, &[1])],
            BASELINE_COMMIT_WAIT,
        )? {
            return Err(Error::Conflict(
                "quota baseline marker changed during owner open".into(),
            ));
        }
        Ok(())
    }
}
