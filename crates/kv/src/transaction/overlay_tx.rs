//! Bounded WAL-backed write overlay over an immutable `volume::Snapshot`.

use crate::{Error, Result};
use std::{collections::BTreeMap, ops::Bound, sync::Arc, time::Duration};
use volume::{
    CommitGuard, CommitGuards, KvCommitFailure, KvOp, Snapshot, Store, Value, budget::WriteCost,
    transaction::OverlayWriteGuard, tree,
};

const COMMIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared, leased Volume scan page backing Range and AccessGuard.
#[derive(Clone)]
pub(crate) struct ScanBatch(Arc<volume::Scan>);

impl From<volume::Scan> for ScanBatch {
    fn from(scan: volume::Scan) -> Self {
        Self(Arc::new(scan))
    }
}

impl ScanBatch {
    pub fn entries(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.0.entries
    }

    pub fn is_exhausted(&self, batch_limit: usize) -> bool {
        self.0.entries.len() < batch_limit || self.0.next_cursor.is_none()
    }
}

/// Bounded local write overlay committed atomically via `OverlayWriteGuard::commit_kv_ops`.
pub(crate) struct OverlayWriter<'db> {
    snapshot: Option<Snapshot>,
    store_id: [u8; 16],
    snapshot_generation: u64,
    /// Must drop before `overlay_guard` so staged buffers are freed before releasing their lease.
    staged: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    overlay_guard: OverlayWriteGuard<'db>,
    operations: usize,
    logical_bytes: usize,
    write_limit: WriteCost,
    failed: bool,
    /// Must remain the last field so rollback guards drop after `snapshot` and `overlay_guard`.
    commit_guards: CommitGuards,
}

impl<'db> OverlayWriter<'db> {
    pub fn new(store: &Store, snapshot: Snapshot, overlay_guard: OverlayWriteGuard<'db>) -> Self {
        let limits = store.limits();
        let write_limit = limits.write_limit();
        let store_id = snapshot.id();
        let snapshot_generation = snapshot.generation();
        Self {
            snapshot: Some(snapshot),
            store_id,
            snapshot_generation,
            staged: BTreeMap::new(),
            overlay_guard,
            operations: 0,
            logical_bytes: 0,
            write_limit,
            failed: false,
            commit_guards: CommitGuards::new(),
        }
    }

    pub fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        self.commit_guards.push(guard);
    }

    pub fn id(&self) -> [u8; 16] {
        self.store_id
    }

    pub fn generation(&self) -> u64 {
        self.snapshot_generation
    }

    fn snapshot_ref(&self) -> Result<&Snapshot> {
        self.snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("overlay read view already released".into()))
    }

    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations,
            bytes: self.logical_bytes,
        }
    }

    pub fn write_limit(&self) -> WriteCost {
        self.write_limit
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.snapshot_ref()?.retain_bytes(bytes)
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            let snap = writer.snapshot_ref()?;
            match writer.staged.get(key) {
                Some(Some(value)) => Ok(Some(snap.retain_bytes(value)?)),
                Some(None) => Ok(None),
                None => snap.get(key),
            }
        })
    }

    pub fn get_with<R>(
        &mut self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            match writer.staged.get(key) {
                Some(Some(value)) => f(value).map(Some),
                Some(None) => Ok(None),
                None => writer.snapshot_ref()?.get_with(key, f),
            }
        })
    }

    pub fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let mut sum = 0i128;
        let mut keys = Vec::new();
        {
            let snap = self.snapshot_ref()?;
            snap.scan_prefix_iter(delta_prefix, crate::database::WRITE_SHARDS)
                .visit(|key, val| {
                    if !self.staged.contains_key(key) {
                        sum += crate::encoding::decode_shard_delta(val)? as i128;
                        keys.push(key.to_vec());
                    }
                    Ok(())
                })?;
        }
        let end = crate::encoding::successor(delta_prefix)?;
        for (key, value) in self.staged.range::<[u8], _>((
            Bound::Included(delta_prefix),
            Bound::Excluded(end.as_slice()),
        )) {
            if let Some(bytes) = value {
                sum += crate::encoding::decode_shard_delta(bytes)? as i128;
                keys.push(key.clone());
            }
        }
        Ok((sum, keys))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or_else(|| Error::InvalidArgument("raw mutation length overflow".into()))?;
        self.run(bytes, |writer| {
            validate_kv_bounds(key, Some(value))?;
            writer.stage_mutation(key, Some(value))
        })
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.run(key.len(), |writer| {
            validate_kv_bounds(key, None)?;
            writer.stage_mutation(key, None)
        })
    }

    fn stage_mutation(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        let new_charge = OverlayWriteGuard::staging_entry_bytes(key.len(), value.map(<[u8]>::len))?;
        let old_charge = match self.staged.get(key) {
            Some(prev) => {
                OverlayWriteGuard::staging_entry_bytes(key.len(), prev.as_ref().map(Vec::len))?
            }
            None => 0,
        };
        let current = self.overlay_guard.staging_bytes();
        let next_staged = current
            .checked_sub(old_charge)
            .and_then(|base| base.checked_add(new_charge))
            .ok_or_else(|| {
                Error::ResourceExhausted("overlay staging memory budget overflow".into())
            })?;

        if next_staged > current {
            self.overlay_guard.resize_staging_lease(next_staged)?;
        }

        if let Some(slot) = self.staged.get_mut(key) {
            *slot = value.map(<[u8]>::to_vec);
        } else {
            self.staged.insert(key.to_vec(), value.map(<[u8]>::to_vec));
        }

        if next_staged < current {
            self.overlay_guard.resize_staging_lease(next_staged)?;
        }
        Ok(())
    }

    pub fn scan(
        &mut self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<volume::Scan> {
        self.run(cursor.map_or(0, <[u8]>::len), |writer| {
            writer.snapshot_ref()?.scan_with_staged(
                &writer.staged,
                prefix,
                cursor,
                opposite,
                reverse,
                limit,
            )
        })
    }

    /// Commit staged KV mutations atomically via `OverlayWriteGuard::commit_kv_ops`.
    /// Returns `Ok(true)` if at least one mutation was committed.
    pub fn commit(self) -> Result<bool> {
        let Self {
            snapshot,
            overlay_guard,
            staged,
            failed,
            mut commit_guards,
            ..
        } = self;
        // Release the read view pin and memory lease before acquiring WAL commit resources.
        drop(snapshot);
        if failed {
            drop(staged);
            drop(overlay_guard);
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        if staged.is_empty() {
            drop(staged);
            drop(overlay_guard);
            commit_guards.disarm_all();
            return Ok(false);
        }
        let ops: Vec<KvOp<'_>> = staged
            .iter()
            .map(|(key, value)| match value {
                Some(bytes) => KvOp::Put(key.as_slice(), bytes.as_slice()),
                None => KvOp::Delete(key.as_slice()),
            })
            .collect();
        let result = overlay_guard.commit_kv_ops(&ops, COMMIT_TIMEOUT);
        drop(ops);
        drop(staged);
        match result {
            Ok(()) => {
                commit_guards.disarm_all();
                Ok(true)
            }
            Err(KvCommitFailure::MayBeDurable(error)) => {
                commit_guards.disarm_all();
                Err(error)
            }
            Err(KvCommitFailure::RejectedBeforeDurability(error)) => Err(error),
        }
    }

    fn run<T>(
        &mut self,
        bytes: usize,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let next_ops = self.operations.checked_add(1).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds operation limit".into())
        })?;
        let next_bytes = self.logical_bytes.checked_add(bytes).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds byte limit".into())
        })?;
        if next_ops > self.write_limit.operations {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds operation limit".into(),
            ));
        }
        if next_bytes > self.write_limit.bytes {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds byte limit".into(),
            ));
        }
        self.operations = next_ops;
        self.logical_bytes = next_bytes;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

fn validate_kv_bounds(key: &[u8], value: Option<&[u8]>) -> Result<()> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
    }
    if value.is_some_and(|v| v.len() > tree::MAX_VALUE_BYTES) {
        return Err(Error::InvalidArgument(
            "raw value exceeds tree limit".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "overlay_tx_tests.rs"]
mod tests;
