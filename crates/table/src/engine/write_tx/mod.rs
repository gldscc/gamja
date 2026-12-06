//! Staged key-value write overlay (`TKV1`) for atomic `TableEngine` mutations.

mod child;
mod codec;
pub(crate) mod combiner;
mod exec;

#[cfg(test)]
mod tests;

use self::codec::{
    entry_wire_len, entry_wire_len_parts, validate_auto_rag_delete_key, validate_auto_rag_key,
    validate_branch_key, validate_extent_key, validate_extent_payload, validate_table_key,
    validate_table_or_extent_key,
};
use crate::engine::StagedMutation;
#[cfg(test)]
use crate::engine::TableEngine;
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::{TableConflict, TableId},
};
use model::{Error, Result};
#[cfg(test)]
use std::time::Duration;
use std::{collections::BTreeMap, sync::Arc};
use volume::{
    Address, Snapshot,
    extent::{EXTENT_REF_PREFIX, ExtentRef},
    tree::MAX_VALUE_BYTES,
};
#[cfg(test)]
use volume::{Store, extent::EXTENT_REF_ENCODED_BYTES};

#[derive(Clone, Debug)]
pub(super) enum StagedValue {
    Put(Vec<u8>),
    ExtentPut { payload: Vec<u8>, flags: u32 },
    Delete,
}

impl StagedValue {
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Put(v) => Some(v.as_slice()),
            Self::ExtentPut { payload, .. } => Some(payload.as_slice()),
            Self::Delete => None,
        }
    }

    fn tx_ops(&self) -> usize {
        match self {
            Self::Put(_) | Self::Delete => 1,
            Self::ExtentPut { .. } => 2,
        }
    }
}

/// Loads and verifies a 1-hop `ExtentRef` from `snap` at `key` if present,
/// returning `Ok(None)` when the key does not exist.
pub fn try_load_extent_snap(snap: &Snapshot, key: &[u8]) -> Result<Option<(ExtentRef, Vec<u8>)>> {
    snap.get_with(key, |raw| {
        let ext = ExtentRef::decode(raw)?;
        let mut buf = vec![0u8; ext.byte_len as usize];
        snap.read_bytes(ext.address, &mut buf)?;
        Ok((ext, buf))
    })
}

/// Loads and verifies a 1-hop `ExtentRef` from `snap` at `key`, returning `(ExtentRef, payload)`.
pub fn load_extent_snap(snap: &Snapshot, key: &[u8]) -> Result<(ExtentRef, Vec<u8>)> {
    try_load_extent_snap(snap, key)?.ok_or(Error::NotFound)
}

/// In-transaction KV overlay reading from an immutable `volume::Snapshot` and staging
/// `\x82tbl/` puts, `\x82ext/` 1-hop extent puts, and deletes for atomic commit via
/// `DurabilityBridge::commit_kv_ops` or `Store::transaction_wait`.
pub struct TableWriteTx {
    snapshot: Option<Snapshot>,
    slab_port: Arc<dyn SlabPort>,
    pub(super) staged: BTreeMap<Vec<u8>, StagedValue>,
    pub(super) estimated_bytes: usize,
    tx_ops: usize,
    hybrid_extent_added: u64,
    hybrid_extent_removed: u64,
    touched_vec_deltas: Vec<(TableId, u32)>,
    pending_slab_commits: Vec<ExtentPtr>,
    pending_slab_releases: Vec<ExtentPtr>,
    savepoints: Vec<child::SavepointUndo>,
}

impl Drop for TableWriteTx {
    fn drop(&mut self) {
        for ptr in self.pending_slab_commits.drain(..) {
            let _ = self.slab_port.release_extent(&ptr);
        }
    }
}

impl TableWriteTx {
    pub fn new(snapshot: Snapshot, slab_port: Arc<dyn SlabPort>) -> Self {
        Self {
            snapshot: Some(snapshot),
            slab_port,
            staged: BTreeMap::new(),
            estimated_bytes: 8,
            tx_ops: 0,
            hybrid_extent_added: 0,
            hybrid_extent_removed: 0,
            touched_vec_deltas: Vec::new(),
            pending_slab_commits: Vec::new(),
            pending_slab_releases: Vec::new(),
            savepoints: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn slab_port(&self) -> &dyn SlabPort {
        self.slab_port.as_ref()
    }

    #[inline]
    pub(crate) fn slab_port_arc(&self) -> &Arc<dyn SlabPort> {
        &self.slab_port
    }

    pub(crate) fn slab_put_chunk(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut ptrs = self.slab_put_chunks(&[raw])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put_chunks returned empty result"))
    }

    pub(crate) fn slab_put_chunks(&mut self, slices: &[&[u8]]) -> Result<Vec<ExtentPtr>> {
        if slices.is_empty() {
            return Ok(Vec::new());
        }
        let batch: Vec<(&[u8], model::cdc::SuperFeatureSketch)> = slices
            .iter()
            .map(|&s| (s, model::cdc::GearTable::DEFAULT.sketch(s)))
            .collect();
        let ptrs = self.slab_port.put_chunks(&batch)?;
        self.pending_slab_commits.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    pub(crate) fn schedule_slab_release(&mut self, ptr: ExtentPtr) {
        self.pending_slab_releases.push(ptr);
    }

    pub(crate) fn commit_slab_actions(&mut self) -> Vec<ExtentPtr> {
        self.pending_slab_commits.clear();
        std::mem::take(&mut self.pending_slab_releases)
    }

    pub(crate) fn snapshot_ref(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    pub(crate) fn record_vec_delta_touch(&mut self, table_id: TableId, vidx_id: u32) {
        let pair = (table_id, vidx_id);
        if !self.touched_vec_deltas.contains(&pair) {
            self.touched_vec_deltas.push(pair);
        }
    }

    pub(crate) fn take_touched_vec_deltas(&mut self) -> Vec<(TableId, u32)> {
        std::mem::take(&mut self.touched_vec_deltas)
    }

    pub(crate) fn record_hybrid_extent_delta(&mut self, added: u64, removed: u64) {
        self.hybrid_extent_added = self.hybrid_extent_added.saturating_add(added);
        self.hybrid_extent_removed = self.hybrid_extent_removed.saturating_add(removed);
    }

    pub(crate) fn take_hybrid_extent_delta(&mut self) -> (u64, u64) {
        let res = (self.hybrid_extent_added, self.hybrid_extent_removed);
        self.hybrid_extent_added = 0;
        self.hybrid_extent_removed = 0;
        res
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.as_slice().map(<[u8]>::to_vec));
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        snap.get_with(key, |raw| {
            if key.starts_with(EXTENT_REF_PREFIX) {
                let ext = ExtentRef::decode(raw)?;
                let mut buf = vec![0u8; ext.byte_len as usize];
                snap.read_bytes(ext.address, &mut buf)?;
                return Ok(buf);
            }
            Ok(raw.to_vec())
        })
    }

    /// Borrows the current value for `key` (staged or snapshot) without heap-copying inline bytes.
    pub(crate) fn with_value<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        if let Some(entry) = self.staged.get(key) {
            return match entry.as_slice() {
                Some(bytes) => Ok(Some(f(bytes)?)),
                None => Ok(None),
            };
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        snap.get_with(key, |raw| {
            if key.starts_with(EXTENT_REF_PREFIX) {
                let ext = ExtentRef::decode(raw)?;
                let mut buf = vec![0u8; ext.byte_len as usize];
                snap.read_bytes(ext.address, &mut buf)?;
                return f(&buf);
            }
            f(raw)
        })
    }

    /// Checks whether `key` currently has a live value (staged or snapshot) without copying it.
    pub(crate) fn contains_key(&self, key: &[u8]) -> Result<bool> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.as_slice().is_some());
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        Ok(snap.get_with(key, |_| Ok(()))?.is_some())
    }

    /// Compares the current live value at `key` against `expected` without cloning inline bytes.
    pub(crate) fn value_equals(&self, key: &[u8], expected: &[u8]) -> Result<bool> {
        Ok(self
            .with_value(key, |v| Ok(v == expected))?
            .unwrap_or(false))
    }

    /// Returns the logical payload byte length of an existing `\x82ext/` key without reading
    /// the physical extent payload from disk.
    pub fn extent_byte_len(&self, key: &[u8]) -> Result<Option<u64>> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(match entry {
                StagedValue::Put(v) => Some(v.len() as u64),
                StagedValue::ExtentPut { payload, .. } => Some(payload.len() as u64),
                StagedValue::Delete => None,
            });
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        snap.get_with(key, |raw| Ok(u64::from(ExtentRef::decode(raw)?.byte_len)))
    }

    fn stage_validated_put(
        &mut self,
        key: &[u8],
        value: &[u8],
        validate_key: fn(&[u8]) -> Result<()>,
    ) -> Result<()> {
        validate_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes".into(),
            ));
        }
        self.stage_entry(key, StagedValue::Put(value.to_vec()));
        Ok(())
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_validated_put(key, value, validate_table_key)
    }

    pub(crate) fn put_branch_kv(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_validated_put(key, value, validate_branch_key)
    }

    pub(crate) fn put_auto_rag_kv(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.stage_validated_put(key, value, validate_auto_rag_key)
    }

    pub(crate) fn delete_auto_rag_kv(&mut self, key: &[u8]) -> Result<()> {
        validate_auto_rag_delete_key(key)?;
        self.stage_entry(key, StagedValue::Delete);
        Ok(())
    }

    /// Stages an owned `(key, value)` put without copying either buffer.
    pub(crate) fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        validate_table_key(&key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes".into(),
            ));
        }
        self.stage_entry_owned(key, StagedValue::Put(value));
        Ok(())
    }

    /// Stages an owned value put for a borrowed key without copying the value buffer.
    pub(crate) fn put_value_owned(&mut self, key: &[u8], value: Vec<u8>) -> Result<()> {
        validate_table_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes".into(),
            ));
        }
        self.stage_entry(key, StagedValue::Put(value));
        Ok(())
    }

    pub fn put_extent(&mut self, key: &[u8], payload: &[u8], flags: u32) -> Result<()> {
        validate_extent_key(key)?;
        validate_extent_payload(payload)?;
        self.stage_entry(
            key,
            StagedValue::ExtentPut {
                payload: payload.to_vec(),
                flags,
            },
        );
        Ok(())
    }

    /// Stages an owned `(key, payload)` 1-hop extent put without copying either buffer.
    pub(crate) fn put_extent_owned(
        &mut self,
        key: Vec<u8>,
        payload: Vec<u8>,
        flags: u32,
    ) -> Result<()> {
        validate_extent_key(&key)?;
        validate_extent_payload(&payload)?;
        self.stage_entry_owned(key, StagedValue::ExtentPut { payload, flags });
        Ok(())
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        validate_table_or_extent_key(key)?;
        self.stage_entry(key, StagedValue::Delete);
        Ok(())
    }

    /// Stages an owned key deletion without cloning the key buffer.
    pub(crate) fn delete_owned(&mut self, key: Vec<u8>) -> Result<()> {
        validate_table_or_extent_key(&key)?;
        self.stage_entry_owned(key, StagedValue::Delete);
        Ok(())
    }

    pub fn delete_extent(&mut self, key: &[u8]) -> Result<()> {
        validate_extent_key(key)?;
        self.stage_entry(key, StagedValue::Delete);
        Ok(())
    }

    fn stage_entry(&mut self, key: &[u8], next: StagedValue) {
        let next_cost = entry_wire_len(key, &next);
        let next_ops = next.tx_ops();
        if let Some(old) = self.staged.get_mut(key) {
            let prev_cost = entry_wire_len(key, old);
            let prev_ops = old.tx_ops();
            let prev = std::mem::replace(old, next);
            if let Some(sp) = self.savepoints.last_mut() {
                sp.record(key.to_vec(), Some(prev));
            }
            self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
            self.tx_ops = self.tx_ops - prev_ops + next_ops;
        } else {
            if let Some(sp) = self.savepoints.last_mut() {
                sp.record(key.to_vec(), None);
            }
            self.staged.insert(key.to_vec(), next);
            self.estimated_bytes += next_cost;
            self.tx_ops += next_ops;
        }
    }

    fn stage_entry_owned(&mut self, key: Vec<u8>, next: StagedValue) {
        let key_len = key.len();
        let next_cost = entry_wire_len_parts(key_len, &next);
        let next_ops = next.tx_ops();
        let undo_key = (!self.savepoints.is_empty()).then(|| key.clone());
        let prev = self.staged.insert(key, next);
        let (prev_cost, prev_ops) = prev.as_ref().map_or((0, 0), |old| {
            (entry_wire_len_parts(key_len, old), old.tx_ops())
        });
        if let Some(uk) = undo_key
            && let Some(sp) = self.savepoints.last_mut()
        {
            sp.record(uk, prev);
        }
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        self.tx_ops = self.tx_ops - prev_ops + next_ops;
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        snap.read_bytes(address, output)
    }

    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    pub fn staged_len(&self) -> usize {
        self.staged.len()
    }

    pub fn staged_tx_ops(&self) -> usize {
        self.tx_ops
    }

    pub fn estimated_tkv1_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub fn drop_snapshot(&mut self) {
        self.snapshot.take();
    }

    pub fn staged_mutations(&self) -> Vec<StagedMutation<'_>> {
        self.staged
            .iter()
            .map(|(key, val)| StagedMutation {
                key: key.as_slice(),
                value: val.as_slice(),
            })
            .collect()
    }
}

#[cfg(test)]
mod slab_batch_tests {
    use super::*;
    use crate::engine::local_slab::shared_arc_for_store;
    use tempfile::TempDir;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn slab_put_chunks_tracks_pending_commits_and_releases_on_abort() -> Result<()> {
        let dir = TempDir::new()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("wtx.img"), 64 << 20)?,
            Limits::default(),
        )?);
        let slab = shared_arc_for_store(&store);
        let snap = store.snapshot()?;
        let mut tx = TableWriteTx::new(snap, slab.clone());
        let ptrs = tx.slab_put_chunks(&[b"row-slice-a", b"row-slice-b"])?;
        assert_eq!(ptrs.len(), 2);
        assert_eq!(tx.pending_slab_commits.len(), 2);
        drop(tx);
        assert!(matches!(slab.get_extent(&ptrs[0]), Err(Error::NotFound)));
        Ok(())
    }
}
