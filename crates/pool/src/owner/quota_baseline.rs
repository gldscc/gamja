//! One-time durable `QUOTA_DATASET_BYTES` baseline migration at Pool open.
//!
//! Invariant: a dataset's counter is either present, or absent with
//! [`contracts::ops::QUOTA_BASELINE_READY_KEY`] present (a valid zero baseline). Counter staging
//! fails closed otherwise. A store written before atomic per-dataset accounting either has no
//! counters or holds legacy absolute-write counters that may disagree with the checkpointed
//! metadata snapshot (including reflecting approved-but-not-yet-checkpointed mutations or leaving
//! nonzero keys for zero-byte datasets). Before journal recovery or any accounted mutation can
//! run, this module reconciles every counter to the checkpointed metadata snapshot (which excludes
//! pending journal records), then publishes the marker. Pending records later add exactly their
//! own deltas at checkpoint, so nothing is counted twice.
use super::Pool;
use contracts::ops::{
    QUOTA_BASELINE_READY_KEY, QUOTA_DATASET_BYTES_KEY_LEN, QUOTA_DATASET_BYTES_PREFIX,
    decode_quota_dataset_bytes_key, quota_dataset_bytes_key,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use volume::{KvGuard, KvOp, Snapshot, Store};

const BASELINE_COMMIT_WAIT: Duration = Duration::from_secs(5);
const BASELINE_BATCH: usize = 10;

enum BaselineOp {
    Put {
        key: [u8; QUOTA_DATASET_BYTES_KEY_LEN],
        expected: Option<[u8; 8]>,
        value: [u8; 8],
    },
    Delete {
        key: [u8; QUOTA_DATASET_BYTES_KEY_LEN],
        expected: [u8; 8],
    },
}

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
        let (totals, snapshot) = checkpointed_dataset_bytes(snapshot, &retiring)?;
        let mut existing = BTreeMap::<DatasetId, [u8; 8]>::new();
        crate::scan::scan_prefix_paged(&snapshot, QUOTA_DATASET_BYTES_PREFIX).visit(
            |key, value| {
                let dataset = decode_quota_dataset_bytes_key(key)
                    .ok_or_else(|| Error::corruption("invalid quota dataset key"))?;
                let raw: [u8; 8] = value.try_into().map_err(|_| {
                    Error::corruption("corrupt durable quota dataset counter length")
                })?;
                existing.insert(dataset, raw);
                Ok(())
            },
        )?;
        let mut pending = Vec::new();
        for (dataset, bytes) in totals {
            if bytes == 0 {
                continue;
            }
            let key = quota_dataset_bytes_key(dataset);
            let value = bytes.to_be_bytes();
            match existing.remove(&dataset) {
                None => pending.push(BaselineOp::Put {
                    key,
                    expected: None,
                    value,
                }),
                Some(prev) if prev == value => {}
                Some(prev) => pending.push(BaselineOp::Put {
                    key,
                    expected: Some(prev),
                    value,
                }),
            }
        }
        // Reconcile any legacy counter key whose checkpointed total is zero (including datasets
        // absent from `totals` or fenced for retirement) so publishing the ready marker never
        // leaves a stale nonzero baseline behind.
        for (dataset, expected) in existing {
            pending.push(BaselineOp::Delete {
                key: quota_dataset_bytes_key(dataset),
                expected,
            });
        }
        drop(snapshot);
        for chunk in pending.chunks(BASELINE_BATCH) {
            let mut ops = Vec::with_capacity(chunk.len());
            let mut guards = Vec::with_capacity(chunk.len() + 1);
            guards.push(KvGuard::Absent(QUOTA_BASELINE_READY_KEY));
            for op in chunk {
                match op {
                    BaselineOp::Put {
                        key,
                        expected: None,
                        value,
                    } => {
                        guards.push(KvGuard::Absent(key.as_slice()));
                        ops.push(KvOp::Put(key.as_slice(), value.as_slice()));
                    }
                    BaselineOp::Put {
                        key,
                        expected: Some(prev),
                        value,
                    } => {
                        guards.push(KvGuard::Equal(key.as_slice(), prev.as_slice()));
                        ops.push(KvOp::Put(key.as_slice(), value.as_slice()));
                    }
                    BaselineOp::Delete { key, expected } => {
                        guards.push(KvGuard::Equal(key.as_slice(), expected.as_slice()));
                        ops.push(KvOp::Delete(key.as_slice()));
                    }
                }
            }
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
