//! Staged key-value write overlay (`TKV1`) for atomic `TableEngine` mutations.

#[cfg(test)]
mod tests;

use crate::{
    engine::{StagedMutation, TableEngine, WriteContext, vector_tiering::ColdVectorTierPort},
    keys,
};
use contracts::table::TableId;
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use volume::{
    Address, PAGE_BYTES, SEGMENT_BYTES, Snapshot, Store,
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
};

const TKV1_MAGIC: &[u8; 4] = b"TKV1";
const TKV1_OP_PUT: u8 = 1;
const TKV1_OP_DELETE: u8 = 2;
const TKV1_OP_EXTENT_PUT: u8 = 3;

#[derive(Clone, Debug)]
enum StagedValue {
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
    let Some(raw) = snap.get(key)? else {
        return Ok(None);
    };
    let ext = ExtentRef::decode(&raw)?;
    let mut buf = vec![0u8; ext.byte_len as usize];
    snap.read_bytes(ext.address, &mut buf)?;
    Ok(Some((ext, buf)))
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
    cold_tier: Option<Arc<dyn ColdVectorTierPort>>,
    staged: BTreeMap<Vec<u8>, StagedValue>,
    estimated_bytes: usize,
    tx_ops: usize,
    hybrid_extent_added: u64,
    hybrid_extent_removed: u64,
    touched_vec_deltas: Vec<(TableId, u32)>,
}

impl TableWriteTx {
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
            cold_tier: None,
            staged: BTreeMap::new(),
            estimated_bytes: 8,
            tx_ops: 0,
            hybrid_extent_added: 0,
            hybrid_extent_removed: 0,
            touched_vec_deltas: Vec::new(),
        }
    }

    pub(crate) fn with_cold_tier(mut self, cold_tier: Option<Arc<dyn ColdVectorTierPort>>) -> Self {
        self.cold_tier = cold_tier;
        self
    }

    pub(crate) fn cold_tier(&self) -> Option<&dyn ColdVectorTierPort> {
        self.cold_tier.as_deref()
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
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        let Some(raw) = snap.get(key)? else {
            return Ok(None);
        };
        if key.starts_with(EXTENT_REF_PREFIX) {
            let ext = ExtentRef::decode(&raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            return Ok(Some(buf));
        }
        Ok(Some(raw.to_vec()))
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
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        let Some(raw) = snap.get(key)? else {
            return Ok(None);
        };
        if key.starts_with(EXTENT_REF_PREFIX) {
            let ext = ExtentRef::decode(&raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            return Ok(Some(f(&buf)?));
        }
        Ok(Some(f(&raw)?))
    }

    /// Checks whether `key` currently has a live value (staged or snapshot) without copying it.
    pub(crate) fn contains_key(&self, key: &[u8]) -> Result<bool> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.as_slice().is_some());
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        Ok(snap.get(key)?.is_some())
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
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        let Some(raw) = snap.get(key)? else {
            return Ok(None);
        };
        let ext = ExtentRef::decode(&raw)?;
        Ok(Some(u64::from(ext.byte_len)))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        validate_table_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes",
            ));
        }
        self.stage_entry(key, StagedValue::Put(value.to_vec()));
        Ok(())
    }

    /// Stages an owned `(key, value)` put without copying either buffer.
    pub(crate) fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        validate_table_key(&key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes",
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
                "table value exceeds volume max value bytes",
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
            *old = next;
            self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
            self.tx_ops = self.tx_ops - prev_ops + next_ops;
        } else {
            self.staged.insert(key.to_vec(), next);
            self.estimated_bytes += next_cost;
            self.tx_ops += next_ops;
        }
    }

    fn stage_entry_owned(&mut self, key: Vec<u8>, next: StagedValue) {
        let key_len = key.len();
        let next_cost = entry_wire_len_parts(key_len, &next);
        let next_ops = next.tx_ops();
        let (prev_cost, prev_ops) = self.staged.insert(key, next).map_or((0, 0), |old| {
            (entry_wire_len_parts(key_len, &old), old.tx_ops())
        });
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        self.tx_ops = self.tx_ops - prev_ops + next_ops;
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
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

    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.staged.len())
            .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32"))?;
        let mut out = Vec::with_capacity(self.estimated_bytes);
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());
        for (key, val) in &self.staged {
            let klen = u32::try_from(key.len())
                .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32"))?;
            match val {
                StagedValue::Put(bytes) => {
                    out.push(TKV1_OP_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let vlen = u32::try_from(bytes.len())
                        .map_err(|_| Error::InvalidArgument("TKV1 value length exceeds u32"))?;
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                StagedValue::ExtentPut { payload, flags } => {
                    out.push(TKV1_OP_EXTENT_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let plen = u32::try_from(payload.len())
                        .map_err(|_| Error::InvalidArgument("TKV1 extent length exceeds u32"))?;
                    out.extend_from_slice(&flags.to_be_bytes());
                    out.extend_from_slice(&plen.to_be_bytes());
                    out.extend_from_slice(payload);
                }
                StagedValue::Delete => {
                    out.push(TKV1_OP_DELETE);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                }
            }
        }
        Ok(out)
    }

    pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        store.transaction_wait(timeout, |tx| {
            for (key, val) in &self.staged {
                match val {
                    StagedValue::Put(bytes) => tx.put(key, bytes)?,
                    StagedValue::ExtentPut { payload, flags } => {
                        let addr = tx.append_bytes(payload)?;
                        let ext = ExtentRef {
                            address: addr,
                            byte_len: payload.len() as u32,
                            flags: *flags,
                        };
                        tx.put(key, &ext.encode())?;
                    }
                    StagedValue::Delete => tx.delete(key)?,
                }
            }
            Ok(())
        })
    }
}

fn validate_table_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(keys::TABLE_KEY_PREFIX) {
        return Err(Error::InvalidArgument(
            "table write key must start with \\x82tbl/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn validate_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table extent key must start with \\x82ext/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table extent key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn validate_table_or_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(keys::TABLE_KEY_PREFIX) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table delete key must start with \\x82tbl/ or \\x82ext/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn validate_extent_payload(payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::InvalidArgument(
            "table extent payload must be non-empty",
        ));
    }
    if (payload.len() as u64) > SEGMENT_BYTES - PAGE_BYTES as u64
        || u32::try_from(payload.len()).is_err()
    {
        return Err(Error::InvalidArgument(
            "table extent payload exceeds segment capacity",
        ));
    }
    Ok(())
}

fn entry_wire_len(key: &[u8], value: &StagedValue) -> usize {
    entry_wire_len_parts(key.len(), value)
}

fn entry_wire_len_parts(key_len: usize, value: &StagedValue) -> usize {
    match value {
        StagedValue::Put(v) => 1 + 4 + key_len + 4 + v.len(),
        StagedValue::ExtentPut { payload, .. } => {
            1 + 4 + key_len + 4 + 4 + payload.len() + EXTENT_REF_ENCODED_BYTES
        }
        StagedValue::Delete => 1 + 4 + key_len,
    }
}

impl TableEngine {
    pub(crate) fn execute_write_tx<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.lock_write_shard(table_id);
        self.run_write_tx_locked(table_id, ctx, f)
    }

    pub(crate) fn execute_write_tx_multi<T>(
        &self,
        table_ids: &[TableId],
        primary_tid: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let _guards = self.lock_write_shards(table_ids);
        self.run_write_tx_locked(primary_tid, ctx, f)
    }

    fn run_write_tx_locked<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let snap = self.store.snapshot()?;
        let mut wtx = TableWriteTx::new(snap).with_cold_tier(self.cold_runtime.cold_tier_cloned());
        let out = f(&mut wtx)?;
        self.commit_write_tx_locked(table_id, ctx, wtx)?;
        Ok(out)
    }

    pub(crate) fn commit_write_tx_locked(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        mut wtx: TableWriteTx,
    ) -> Result<()> {
        if wtx.is_empty() {
            return Ok(());
        }
        let (hybrid_added, hybrid_removed) = wtx.take_hybrid_extent_delta();
        let touched_deltas = wtx.take_touched_vec_deltas();
        let mut delta_guard = VecDeltaWriteGuard::enter(self, &touched_deltas);
        let mutations = wtx.staged_mutations();
        self.bridge.on_tx_staged(ctx, &mutations)?;
        let pre_gen = wtx.snapshot_ref().map(|s| s.generation());
        if let Some(snap) = wtx.snapshot_ref() {
            self.record_main_preimages_if_branched(snap, &mutations)?;
        }
        drop(mutations);
        let encoded = wtx.encode_tkv1()?;
        wtx.drop_snapshot();
        if !self.bridge.commit_kv_ops(table_id, &encoded)? {
            wtx.apply_to_store(&self.store, self.write_timeout)?;
        }
        self.note_local_write_commit(ctx, pre_gen);
        delta_guard.finish(self.store.generation().unwrap_or(0));
        if hybrid_added > 0 || hybrid_removed > 0 {
            self.cold_runtime
                .perf()
                .adjust_hot_extent_bytes(hybrid_added, hybrid_removed);
        }
        Ok(())
    }
}

struct VecDeltaWriteGuard {
    trackers: Vec<Arc<crate::engine::vector_search::VecDeltaTracker>>,
    finished: bool,
}

impl VecDeltaWriteGuard {
    fn enter(engine: &TableEngine, touched: &[(TableId, u32)]) -> Self {
        let mut trackers = Vec::with_capacity(touched.len());
        for &(tid, vidx_id) in touched {
            let tracker = engine.vec_delta_tracker(tid, vidx_id);
            tracker.begin_write();
            trackers.push(tracker);
        }
        Self {
            trackers,
            finished: false,
        }
    }

    fn finish(&mut self, store_gen: u64) {
        if self.finished {
            return;
        }
        self.finished = true;
        for tracker in &self.trackers {
            tracker.end_write(store_gen);
        }
    }
}

impl Drop for VecDeltaWriteGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(0);
        }
    }
}
