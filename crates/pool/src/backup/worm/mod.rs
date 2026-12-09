#![forbid(unsafe_code)]
//! Fail-closed immutable WORM COW Snapshots and checksum-verified restoration.

mod codec;
mod restore;
pub mod roots;

pub use roots::{
    WORM_PIN_PREFIX, WORM_RCPT_PREFIX, is_branch_worm_locked, max_worm_pin_generation,
    visit_worm_live_receipts, worm_pin_count,
};

use self::{
    codec::{
        append_manifest_and_pin_writes, build_and_validate_lock_record, decode_worm_lock,
        decode_worm_object_entry, encode_worm_lock, encode_worm_objects, resolve_worm_lock_replay,
        sort_and_validate_objects,
    },
    roots::{
        encode_receipt, list_worm_locks_from_snapshot, worm_lock_key, worm_obj_prefix,
        worm_pin_key, worm_rcpt_key, worm_rcpt_prefix, worm_snap_key,
    },
};
use super::RestoredObject;
use crate::{SCAN_PAGE, WRITE_WAIT, roots::RootReason};
use contracts::{
    ObjectService,
    security_shield::{WormLockRecord, WormLockTarget},
    slab::{CompactReport, ExtentPtr, SlabPort},
    storage::{KvBatchOp, KvDurabilityPort, NoopKvDurabilityPort, encode_tkv1_ops},
};
use model::{ChunkId, Error, ObjectInfo, ObjectReference, PreparedReceipt, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::Arc,
};
use volume::{KvOp, Snapshot, Store};

/// Zero-copy object reference and metadata entry passed to [`SealWormSnapshotReq`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WormObjectInput {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub size: u64,
    pub content_hash: Option<ChunkId>,
    pub receipt: Option<PreparedReceipt>,
    pub application_metadata: Vec<u8>,
    /// Optional inline payload for standalone tests without an `ObjectService` put beforehand.
    /// Written to `SlabFabric` (`0` 3-copy `worm_blk/` rows in `volume::Store`).
    pub inline_payload: Option<Vec<u8>>,
}

impl WormObjectInput {
    /// Construct a zero-copy WORM object input directly from an [`ObjectInfo`] listing entry.
    pub fn from_object_info(info: &ObjectInfo) -> Self {
        let receipt = match &info.reference {
            ObjectReference::Blob(receipt) => Some(receipt.clone()),
            ObjectReference::File(_) => None,
        };
        Self {
            dataset_id: info.dataset_id.0,
            key: info.key.clone(),
            generation: info.generation,
            size: info.size,
            content_hash: info.content_hash,
            receipt,
            application_metadata: info.application_metadata.clone(),
            inline_payload: None,
        }
    }

    /// Construct a test input from raw payload bytes (stored via `SlabFabric`, never `worm_blk/`).
    pub fn inline(
        dataset_id: u64,
        key: impl Into<String>,
        generation: u64,
        payload: Vec<u8>,
        application_metadata: Vec<u8>,
    ) -> Self {
        Self {
            dataset_id,
            key: key.into(),
            generation,
            size: payload.len() as u64,
            content_hash: None,
            receipt: None,
            application_metadata,
            inline_payload: Some(payload),
        }
    }
}

/// Request to seal a fail-closed immutable WORM snapshot lock.
#[derive(Clone, Debug)]
pub struct SealWormSnapshotReq {
    pub lock_id: String,
    pub target: WormLockTarget,
    pub sealed_at_ms: u64,
    pub retain_secs: u64,
    pub sealed_by: String,
    pub objects: Vec<WormObjectInput>,
    pub pinned_receipts: Vec<PreparedReceipt>,
}

/// Result returned by [`WormLockStore::restore_from_worm_lock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredWormSnapshot {
    pub lock: WormLockRecord,
    pub objects: Vec<RestoredObject>,
    pub verified_objects: usize,
    pub verified_bytes: u64,
    pub manifest_blake3_hex: String,
}

struct UnwiredWormSlab;

impl UnwiredWormSlab {
    fn err() -> Error {
        Error::InvalidArgument("WormLockStore restore requires SlabPort".into())
    }
}

impl SlabPort for UnwiredWormSlab {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        Err(Self::err())
    }

    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        Err(Self::err())
    }

    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        Err(Self::err())
    }

    fn get(&self, _: &ExtentPtr) -> Result<bytes::Bytes> {
        Err(Self::err())
    }

    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        Err(Self::err())
    }

    fn release(&self, _: &ExtentPtr) -> Result<()> {
        Err(Self::err())
    }

    fn compact(&self) -> Result<CompactReport> {
        Err(Self::err())
    }
}

/// Persistent fail-closed WORM lock manager backed by a shard's `volume::Store`.
pub struct WormLockStore {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    durability: Arc<dyn KvDurabilityPort>,
    /// Temporary pre-infection `Snapshot` handles captured before sealing and released on seal.
    pinned_snapshots: Mutex<BTreeMap<u64, Arc<Snapshot>>>,
    /// Serializes seal/expire mutations in-process to prevent concurrent staging races.
    seal_mutex: Mutex<()>,
}

impl WormLockStore {
    /// Attach a metadata/lock-only WORM lock store (failing closed on payload assembly/restore).
    pub fn new(store: Arc<Store>) -> Self {
        Self::with_slab(store, Arc::new(UnwiredWormSlab))
    }

    /// Attach a WORM lock store with a mandatory [`SlabPort`] for full snapshot seal/restore.
    pub fn with_slab(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self {
            store,
            slab,
            durability: Arc::new(NoopKvDurabilityPort),
            pinned_snapshots: Mutex::new(BTreeMap::new()),
            seal_mutex: Mutex::new(()),
        }
    }

    /// Attach a shard-scoped replicated [`KvDurabilityPort`] for Tier-1 fencing and replication.
    pub fn with_durability(mut self, durability: Arc<dyn KvDurabilityPort>) -> Self {
        self.durability = durability;
        self
    }

    fn commit_kv_ops_replicated(&self, ops: &[KvOp<'_>]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        self.durability.before_write(0)?;
        let encoded = encode_tkv1_ops(
            ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => KvBatchOp::Put(k, v),
                KvOp::Delete(k) => KvBatchOp::Delete(k),
            }),
            ops.len().saturating_mul(64),
        )?;
        if !self.durability.commit_kv_ops(0, &encoded)? {
            self.store.commit_kv_ops(ops, WRITE_WAIT)?;
        }
        self.durability.after_commit(0, self.store.generation()?)
    }

    /// Clone the underlying `volume::Store` handle.
    pub fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    /// Open a read `Snapshot` of the underlying volume `Store`.
    pub fn snapshot(&self) -> Result<Snapshot> {
        self.store.snapshot()
    }

    /// Capture a [`WormObjectInput`] zero-copy when the native blob stage exists in `snap`,
    /// falling back to a bounded `ObjectService::get_range` read into `SlabFabric` only for
    /// uncheckpointed hot-journal small objects or file-backed entries.
    pub fn capture_object_input(
        &self,
        snap: &Snapshot,
        objects: &dyn ObjectService,
        info: &ObjectInfo,
    ) -> Result<WormObjectInput> {
        if let ObjectReference::Blob(ref receipt) = info.reference
            && snap
                .get(&crate::blob::keys::stage(
                    receipt.dataset_id,
                    receipt.operation_id,
                ))?
                .is_some()
        {
            return Ok(WormObjectInput::from_object_info(info));
        }
        let mut payload = Vec::new();
        if info.size > 0 {
            let cap = usize::try_from(info.size).map_err(|_| {
                Error::InvalidArgument(
                    "uncheckpointed WORM object size exceeds memory bounds".into(),
                )
            })?;
            payload.reserve(cap);
            objects.get_range(info, 0, info.size, &mut payload)?;
        }
        Ok(WormObjectInput {
            dataset_id: info.dataset_id.0,
            key: info.key.clone(),
            generation: info.generation,
            size: info.size,
            content_hash: info.content_hash,
            receipt: None,
            application_metadata: info.application_metadata.clone(),
            inline_payload: Some(payload),
        })
    }

    /// Capture and pin a clean baseline `Snapshot` at its current generation in memory.
    pub fn capture_baseline_snapshot(&self) -> Result<u64> {
        let snap = Arc::new(self.store.snapshot()?);
        let gen_num = snap.generation();
        self.pinned_snapshots.lock().insert(gen_num, snap);
        Ok(gen_num)
    }

    /// Seal an immutable WORM snapshot lock over `req.base_generation` and optional payloads/receipts.
    pub fn seal_worm_snapshot(&self, req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
        let _seal_guard = self.seal_mutex.lock();
        let record = build_and_validate_lock_record(req)?;
        // Serialize branch-scoped WORM seals with branch deletion fences (`lock_catalog` ->
        // `lock_overlay`) so a branch can never transition to both WORM-locked and `Deleted`.
        let _branch_guards = if let Some(raw_branch_id) = record.target.branch_id.as_deref() {
            let branch_id = contracts::branch::BranchId::parse(raw_branch_id)?;
            let catalog_guard = crate::branch::lock_catalog();
            let overlay_guard = crate::branch::lock_overlay(&branch_id);
            let meta_key = ::branch::keys::branch_meta_key(&branch_id);
            let snap_check = self.store.snapshot()?;
            match snap_check.get_with(&meta_key, ::branch::codec::decode_ref)? {
                None => return Err(Error::NotFound),
                Some(meta) if meta.status == contracts::branch::BranchStatus::Deleted => {
                    return Err(Error::Conflict(
                        format!(
                            "cannot seal WORM lock on branch '{branch_id}' with pending deletion fence"
                        )
                        .into(),
                    ));
                }
                Some(meta) if meta.status != contracts::branch::BranchStatus::Active => {
                    return Err(Error::Conflict(
                        format!(
                            "cannot seal WORM lock on non-active branch '{branch_id}' (status={:?})",
                            meta.status
                        )
                        .into(),
                    ));
                }
                Some(_) => {}
            }
            drop(snap_check);
            Some((catalog_guard, overlay_guard))
        } else {
            None
        };
        let lock_key = worm_lock_key(&record.lock_id);
        if let Some(raw) = self.store.get(&lock_key)? {
            let existing = decode_worm_lock(raw.as_slice())?;
            if let Some((updated, entries)) = resolve_worm_lock_replay(&existing, &record)? {
                self.commit_kv_ops_replicated(&[
                    KvOp::Put(&entries[0].0, &entries[0].1),
                    KvOp::Put(&entries[1].0, &entries[1].1),
                ])?;
                return Ok(updated);
            }
            return Ok(existing);
        }

        let sorted_objects = sort_and_validate_objects(&req.objects)?;
        let snap = self.store.snapshot()?;
        let mut staging_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut pinned_receipts = self.collect_worm_receipts(req, record.target.base_generation)?;
        let mut staged_extents: Vec<ExtentPtr> = Vec::new();
        let (object_count, total_bytes, manifest_blake3) = match encode_worm_objects(
            &snap,
            &record.lock_id,
            &*self.slab,
            &sorted_objects,
            &mut staging_writes,
            &mut pinned_receipts,
            &mut staged_extents,
        ) {
            Ok(result) => result,
            Err(err) => {
                self.release_staged_extents(&staged_extents);
                return Err(err);
            }
        };
        drop(snap);

        let mut seen_receipts = BTreeSet::new();
        for rcpt in &pinned_receipts {
            if seen_receipts.insert((rcpt.dataset_id, rcpt.operation_id)) {
                staging_writes.push((
                    worm_rcpt_key(&record.lock_id, rcpt),
                    encode_receipt(rcpt).to_vec(),
                ));
            }
        }

        let mut seal_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(3);
        if let Err(err) = append_manifest_and_pin_writes(
            &record,
            object_count,
            total_bytes,
            manifest_blake3,
            &mut seal_writes,
        ) {
            self.release_staged_extents(&staged_extents);
            return Err(err);
        }
        let encoded_lock = match encode_worm_lock(&record) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.release_staged_extents(&staged_extents);
                return Err(err);
            }
        };
        seal_writes.push((lock_key.clone(), encoded_lock));

        // Purge any unsealed staging leftovers for `lock_id` from an interrupted earlier attempt
        // before either fast-path single-batch commit or multi-batch staging.
        if let Err(err) = self.cleanup_unsealed_staging(&record.lock_id) {
            self.release_staged_extents(&staged_extents);
            return Err(err);
        }

        // Fast-path: when all staging + retention metadata fit one store transaction, commit
        // the entire WORM snapshot and lock atomically in one `write_tx_wait`.
        if self.fits_single_batch(&staging_writes, &seal_writes) {
            staging_writes.extend(seal_writes);
            if let Err(err) =
                self.commit_worm_seal_atomically(&lock_key, &record.lock_id, &staging_writes)
            {
                self.release_staged_extents(&staged_extents);
                return Err(err);
            }
            return Ok(record);
        }

        if let Err(err) = self.write_kv_batches(&staging_writes) {
            let _ = self.cleanup_unsealed_staging(&record.lock_id);
            self.release_staged_extents(&staged_extents);
            return Err(err);
        }
        if let Err(err) = self.commit_worm_seal_atomically(&lock_key, &record.lock_id, &seal_writes)
        {
            if self.store.get(&lock_key).ok().flatten().is_none() {
                let _ = self.cleanup_unsealed_staging(&record.lock_id);
                self.release_staged_extents(&staged_extents);
            }
            return Err(err);
        }
        Ok(record)
    }

    fn release_staged_extents(&self, extents: &[ExtentPtr]) {
        if !extents.is_empty() {
            let _ = self.slab.release_batch(extents);
        }
    }

    fn fits_single_batch(
        &self,
        staging: &[(Vec<u8>, Vec<u8>)],
        seal: &[(Vec<u8>, Vec<u8>)],
    ) -> bool {
        let limits = self.store.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);
        let total_ops = staging.len().saturating_add(seal.len());
        if total_ops > max_ops {
            return false;
        }
        let total_bytes: usize = staging
            .iter()
            .chain(seal.iter())
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        total_bytes <= max_bytes
    }

    fn cleanup_unsealed_staging(&self, lock_id: &str) -> Result<()> {
        for prefix in [worm_rcpt_prefix(lock_id), worm_obj_prefix(lock_id)] {
            self.delete_prefix_batches(&prefix)?;
        }
        Ok(())
    }

    fn collect_worm_receipts(
        &self,
        req: &SealWormSnapshotReq,
        base_generation: u64,
    ) -> Result<Vec<PreparedReceipt>> {
        let mut receipts = req.pinned_receipts.clone();
        let baseline = self.pinned_snapshots.lock().remove(&base_generation);
        if receipts.is_empty()
            && let Some(snap) = baseline
        {
            crate::roots::visit_live_receipts(&snap, &mut |root| {
                if root.reason == RootReason::Live {
                    receipts.push(root.receipt);
                }
                Ok(())
            })?;
        }
        Ok(receipts)
    }

    fn commit_worm_seal_atomically(
        &self,
        lock_key: &[u8],
        lock_id: &str,
        seal_entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<()> {
        if self.store.get(lock_key)?.is_some() {
            return Err(Error::Conflict(
                format!("WORM lock '{lock_id}' already exists and is immutable").into(),
            ));
        }
        let ops: Vec<KvOp<'_>> = seal_entries
            .iter()
            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
            .collect();
        self.commit_kv_ops_replicated(&ops)
    }

    /// Fetch a persisted [`WormLockRecord`] by `lock_id`.
    pub fn get_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        let key = worm_lock_key(lock_id);
        let Some(raw) = self.store.get(&key)? else {
            return Err(Error::NotFound);
        };
        decode_worm_lock(raw.as_slice())
    }

    /// List all persisted WORM locks sorted by `lock_id`.
    pub fn list_worm_locks(&self) -> Result<Vec<WormLockRecord>> {
        let snap = self.store.snapshot()?;
        list_worm_locks_from_snapshot(&snap)
    }

    /// Delete/expire a WORM lock ONLY when `now_ms >= retain_until_ms`.
    ///
    /// Fails closed with [`Error::Unauthorized`] whenever `now_ms < retain_until_ms`.
    pub fn delete_or_expire_worm_lock(&self, lock_id: &str, now_ms: u64) -> Result<WormLockRecord> {
        let _seal_guard = self.seal_mutex.lock();
        let record = self.get_worm_lock(lock_id)?;
        if !record.can_expire_at(now_ms) {
            return Err(Error::Unauthorized);
        }

        let inline_extents_to_release = self.collect_inline_extents_for_lock(lock_id)?;
        let lock_key = worm_lock_key(lock_id);
        let pin_key = worm_pin_key(record.target.base_generation, lock_id);
        let snap_key = worm_snap_key(lock_id);
        self.commit_kv_ops_replicated(&[
            KvOp::Delete(&lock_key),
            KvOp::Delete(&pin_key),
            KvOp::Delete(&snap_key),
        ])?;

        for prefix in [worm_rcpt_prefix(lock_id), worm_obj_prefix(lock_id)] {
            self.delete_prefix_batches(&prefix)?;
        }
        self.release_staged_extents(&inline_extents_to_release);

        let remaining = self.list_worm_locks()?;
        if !remaining
            .iter()
            .any(|other| other.target.base_generation == record.target.base_generation)
        {
            self.pinned_snapshots
                .lock()
                .remove(&record.target.base_generation);
        }

        Ok(record)
    }

    fn collect_inline_extents_for_lock(&self, lock_id: &str) -> Result<Vec<ExtentPtr>> {
        let prefix = worm_obj_prefix(lock_id);
        let snap = self.store.snapshot()?;
        if !snap.may_contain_prefix(&prefix) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        crate::scan_prefix_paged(&snap, &prefix).visit(|_, value| {
            if let Ok(entry) = decode_worm_object_entry(value)
                && entry.receipt.is_none()
            {
                out.extend(entry.extents);
            }
            Ok(())
        })?;
        Ok(out)
    }

    fn write_kv_batches(&self, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let limits = self.store.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);

        let mut start = 0usize;
        while start < entries.len() {
            let mut end = start;
            let mut batch_bytes = 0usize;
            while end < entries.len() && (end - start) < max_ops {
                let row_bytes = entries[end].0.len().saturating_add(entries[end].1.len());
                if end > start && batch_bytes.saturating_add(row_bytes) > max_bytes {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(row_bytes);
                end += 1;
            }
            let ops: Vec<KvOp<'_>> = entries[start..end]
                .iter()
                .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            self.commit_kv_ops_replicated(&ops)?;
            start = end;
        }
        Ok(())
    }

    fn delete_prefix_batches(&self, prefix: &[u8]) -> Result<()> {
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        if !self.store.snapshot()?.may_contain_prefix(prefix) {
            return Ok(());
        }
        let mut pages = crate::PageCursorIter::from_fetcher(
            prefix,
            batch_limit,
            |after: Option<&[u8]>, limit: usize| {
                self.store.snapshot()?.scan_prefix(prefix, after, limit)
            },
        );
        while let Some(page) = pages.next_page()? {
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            drop(page);
            let ops: Vec<KvOp<'_>> = keys_to_del
                .iter()
                .map(|k| KvOp::Delete(k.as_slice()))
                .collect();
            self.commit_kv_ops_replicated(&ops)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::roots::worm_obj_key;
    use super::*;
    use crate::Pool;
    use contracts::security_shield::WormLockTarget;
    use model::{DatasetId, ObjectCondition, OperationId};
    use volume::Limits;

    #[test]
    fn seal_worm_snapshot_is_atomic_and_ignores_unsealed_crash_staging() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("worm-atomic.img");
        let pool = Arc::new(Pool::create_image(&img, 64 << 20, Limits::default())?);
        let store = pool.raw_store();
        let worm = pool.worm_lock_store();

        // Simulate crash leftovers from an interrupted multi-batch staging before seal commit:
        // orphaned `worm_rcpt/`, `worm_obj/` without `worm_lock/` or `worm_pin/`.
        let stale_rcpt = PreparedReceipt {
            dataset_id: DatasetId(9),
            operation_id: OperationId(909),
            content_hash: model::ChunkId([0x77; 32]),
            logical_bytes: 4096,
        };
        store.transaction_wait(WRITE_WAIT, |tx| {
            tx.put(
                &worm_rcpt_key("worm-crash-1", &stale_rcpt),
                &encode_receipt(&stale_rcpt),
            )?;
            tx.put(&worm_obj_key("worm-crash-1", 0), b"stale-obj")?;
            Ok(())
        })?;

        // Unsealed staging receipts must NEVER leak GC pins or appear in lock listings.
        let snap = store.snapshot()?;
        let mut pinned = Vec::new();
        visit_worm_live_receipts(&snap, &mut |r| {
            pinned.push(r.receipt);
            Ok(())
        })?;
        assert!(pinned.is_empty());
        assert!(worm.list_worm_locks()?.is_empty());
        assert_eq!(max_worm_pin_generation(&snap)?, None);

        // Subsequent seal with the same `lock_id` atomically commits metadata, pin, and lock.
        let live_rcpt = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(101),
            content_hash: model::ChunkId([0x44; 32]),
            logical_bytes: 1024,
        };
        let objects: Vec<_> = (0..12)
            .map(|i| {
                WormObjectInput::inline(
                    1,
                    format!("obj/{i:03}"),
                    1,
                    vec![(i as u8) + 1; 64 * 1024],
                    format!("meta-{i}").into_bytes(),
                )
            })
            .collect();
        let base_gen = worm.capture_baseline_snapshot()?;
        let record = worm.seal_worm_snapshot(&SealWormSnapshotReq {
            lock_id: "worm-crash-1".into(),
            target: WormLockTarget {
                scope: "bucket:b1".into(),
                snapshot_id: "snap-1".into(),
                branch_id: None,
                base_generation: base_gen,
                reason: "atomic seal test".into(),
                principal_id: "user:alice".into(),
            },
            sealed_at_ms: 1_000,
            retain_secs: 600,
            sealed_by: "shield".into(),
            objects,
            pinned_receipts: vec![live_rcpt.clone()],
        })?;

        assert_eq!(worm.list_worm_locks()?, vec![record]);
        let snap_after = store.snapshot()?;
        assert_eq!(max_worm_pin_generation(&snap_after)?, Some(base_gen));
        assert!(
            snap_after
                .scan_prefix(b"\x82worm_blk/", None, 4)?
                .entries
                .is_empty(),
            "zero-copy WORM snapshots must never write 3-copy worm_blk/ rows"
        );
        let mut pinned_after = Vec::new();
        visit_worm_live_receipts(&snap_after, &mut |r| {
            pinned_after.push(r.receipt);
            Ok(())
        })?;
        assert_eq!(pinned_after, vec![live_rcpt]);
        let restored = worm.restore_from_worm_lock("worm-crash-1")?;
        assert_eq!(restored.verified_objects, 12);
        assert_eq!(restored.objects[0].application_metadata, b"meta-0");
        Ok(())
    }

    #[test]
    fn zero_copy_worm_preserves_application_metadata_and_handles_large_objects_above_32mib()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("worm-large.img");
        let pool = Arc::new(Pool::create_image(&img, 128 << 20, Limits::default())?);
        let objects = pool.user_objects();
        let worm = pool.worm_lock_store();

        // Write a > 32 MiB object (34 MiB) with rich application_metadata via ObjectService.
        let large_len = 34 * 1024 * 1024;
        let large_meta = b"Content-Type: application/octet-stream\nX-Custom: keep-me".to_vec();
        let mut large_payload = Vec::with_capacity(large_len);
        for chunk_idx in 0..(large_len / 4096) {
            let mut block = [(chunk_idx % 251) as u8; 4096];
            block[..8].copy_from_slice(&(chunk_idx as u64).to_le_bytes());
            large_payload.extend_from_slice(&block);
        }
        let info = objects.put_object_bytes(
            DatasetId(1),
            "datasets/big.parquet",
            &large_payload,
            ObjectCondition::Missing,
            &large_meta,
        )?;
        let base_gen = worm.capture_baseline_snapshot()?;

        worm.seal_worm_snapshot(&SealWormSnapshotReq {
            lock_id: "worm-large-1".into(),
            target: WormLockTarget {
                scope: "bucket:b1".into(),
                snapshot_id: "snap-large-1".into(),
                branch_id: None,
                base_generation: base_gen,
                principal_id: "user:alice".into(),
                reason: "large object round-trip".into(),
            },
            sealed_at_ms: 10_000,
            retain_secs: 3600,
            sealed_by: "shield".into(),
            objects: vec![WormObjectInput::from_object_info(&info)],
            pinned_receipts: Vec::new(),
        })?;

        // Zero worm_blk/ rows must exist in volume::Store.
        assert!(
            pool.raw_store()
                .snapshot()?
                .scan_prefix(b"\x82worm_blk/", None, 4)?
                .entries
                .is_empty()
        );

        // Overwrite with ransomware garbage and wiped metadata.
        objects.put_object_bytes(
            DatasetId(1),
            "datasets/big.parquet",
            b"ransomware-encrypted",
            ObjectCondition::Any,
            b"wiped",
        )?;

        // Restore via O(1) ObjectCloning and verify both bytes and full application_metadata!
        let restored = worm.restore_into_object_service("worm-large-1", objects.as_ref())?;
        assert_eq!(restored.verified_objects, 1);
        assert_eq!(restored.verified_bytes, large_len as u64);
        let head = objects.head_object(DatasetId(1), "datasets/big.parquet")?;
        assert_eq!(head.size, large_len as u64);
        assert_eq!(head.application_metadata, large_meta);
        let mut read_back = Vec::with_capacity(large_len);
        objects.get_range(&head, 0, head.size, &mut read_back)?;
        assert_eq!(read_back, large_payload);
        Ok(())
    }

    #[test]
    fn seal_worm_snapshot_replays_idempotently_and_rejects_conflicting_lock_id() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("worm-idem.img");
        let pool = crate::Pool::create_image(&img, 16 << 20, volume::Limits::default())?;
        let worm = WormLockStore::new(pool.raw_store());
        let base_gen = 1;
        let req = SealWormSnapshotReq {
            lock_id: "worm-idem-1".into(),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-idem-1".into(),
                branch_id: None,
                base_generation: base_gen,
                principal_id: "user:alice".into(),
                reason: "ransomware freeze".into(),
            },
            sealed_at_ms: 10_000,
            retain_secs: 3600,
            sealed_by: "controller".into(),
            objects: Vec::new(),
            pinned_receipts: Vec::new(),
        };
        let first = worm.seal_worm_snapshot(&req)?;

        // Exact replay returns the existing immutable lock record.
        let exact_replay = worm.seal_worm_snapshot(&req)?;
        assert_eq!(exact_replay, first);

        // Delayed retry with controller-regenerated later timestamp preserving the same retention
        // duration monotonically extends and persists the stored lock + pin deadline so all agents
        // and the controller share the exact same effective `retain_until_ms`.
        let mut shifted_retry = req.clone();
        shifted_retry.sealed_at_ms = 12_500;
        let shifted_replay = worm.seal_worm_snapshot(&shifted_retry)?;
        assert_eq!(shifted_replay.sealed_at_ms, 12_500);
        assert_eq!(shifted_replay.retain_until_ms, 3_612_500);
        assert_eq!(worm.get_worm_lock("worm-idem-1")?, shifted_replay);
        let pin_raw = pool
            .raw_store()
            .get(&worm_pin_key(base_gen, "worm-idem-1"))?
            .expect("updated worm pin must remain persisted");
        assert_eq!(&pin_raw[..8], &12_500u64.to_be_bytes());
        assert_eq!(&pin_raw[8..], &3_612_500u64.to_be_bytes());
        // Cannot expire early at the original `t0 + duration` deadline.
        assert!(matches!(
            worm.delete_or_expire_worm_lock("worm-idem-1", first.retain_until_ms),
            Err(Error::Unauthorized)
        ));

        // A further delayed same-duration retry continues extending monotonically.
        let mut second_shifted = req.clone();
        second_shifted.sealed_at_ms = 15_000;
        let second_replay = worm.seal_worm_snapshot(&second_shifted)?;
        assert_eq!(second_replay.retain_until_ms, 3_615_000);
        assert_eq!(worm.get_worm_lock("worm-idem-1")?, second_replay);

        // Replaying an earlier/shorter deadline (even with the same duration) MUST fail closed
        // with Conflict and never shorten the existing lock.
        assert!(matches!(
            worm.seal_worm_snapshot(&req),
            Err(Error::Conflict(_))
        ));
        assert_eq!(worm.get_worm_lock("worm-idem-1")?, second_replay);

        // Conflicting retention, target, or sealed_by reusing the same lock_id must fail closed.
        let mut diff_retain = second_shifted.clone();
        diff_retain.retain_secs = 7200;
        assert!(matches!(
            worm.seal_worm_snapshot(&diff_retain),
            Err(Error::Conflict(_))
        ));

        let mut shorter_retain = second_shifted.clone();
        shorter_retain.retain_secs = 1800;
        assert!(matches!(
            worm.seal_worm_snapshot(&shorter_retain),
            Err(Error::Conflict(_))
        ));

        let mut diff_target = second_shifted.clone();
        diff_target.target.reason = "different incident".into();
        assert!(matches!(
            worm.seal_worm_snapshot(&diff_target),
            Err(Error::Conflict(_))
        ));

        let mut diff_actor = second_shifted;
        diff_actor.sealed_by = "other-actor".into();
        assert!(matches!(
            worm.seal_worm_snapshot(&diff_actor),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }
}
