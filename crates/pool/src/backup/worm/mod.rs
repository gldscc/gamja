#![forbid(unsafe_code)]
//! Fail-closed immutable WORM COW Snapshots and checksum-verified restoration.

mod codec;
pub mod roots;

pub use roots::{
    WORM_PIN_PREFIX, WORM_RCPT_PREFIX, is_branch_worm_locked, max_worm_pin_generation,
    visit_worm_live_receipts, worm_pin_count,
};

use self::{
    codec::{
        WORM_BLOCK_BYTES, append_manifest_and_pin_writes, build_and_validate_lock_record,
        decode_worm_lock, decode_worm_object_entry, decode_worm_snapshot_header, encode_worm_lock,
        encode_worm_objects, sort_and_validate_objects, verify_and_assemble_object,
    },
    roots::{
        encode_receipt, list_worm_locks_from_snapshot, worm_blk_prefix, worm_lock_key,
        worm_obj_key, worm_obj_prefix, worm_pin_key, worm_rcpt_key, worm_rcpt_prefix,
        worm_snap_key,
    },
};
use super::RestoredObject;
use crate::{IntoPoolStorageAccess, PoolStorageAccess, roots::RootReason};
use contracts::{ObjectService, security_shield::WormLockRecord};
use model::{DatasetId, Error, MutexExt, ObjectCondition, PreparedReceipt, Result};
use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{Arc, Mutex},
    time::Duration,
};
use volume::{Snapshot, Store};

const WRITE_WAIT: Duration = Duration::from_secs(2);
const SCAN_PAGE: usize = volume::tree::MAX_SCAN;

/// Request to seal a fail-closed immutable WORM snapshot lock.
#[derive(Clone, Debug)]
pub struct SealWormSnapshotReq {
    pub lock_id: String,
    pub scope: String,
    pub snapshot_id: String,
    pub branch_id: Option<String>,
    pub base_generation: u64,
    pub sealed_at_ms: u64,
    pub retain_secs: u64,
    pub reason: String,
    pub principal_id: String,
    pub sealed_by: String,
    pub objects: Vec<super::BackupObjectInput>,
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

/// Persistent fail-closed WORM lock manager decoupled behind [`PoolStorageAccess`].
pub struct WormLockStore {
    storage: Arc<dyn PoolStorageAccess>,
    /// Temporary pre-infection `Snapshot` handles captured before sealing and released on seal.
    pinned_snapshots: Mutex<BTreeMap<u64, Arc<Snapshot>>>,
}

impl WormLockStore {
    /// Attach a WORM lock store to any [`PoolStorageAccess`] implementation (such as `Arc<Pool>` or `Arc<Store>`).
    pub fn new(storage: impl IntoPoolStorageAccess) -> Self {
        Self {
            storage: storage.into_storage_access(),
            pinned_snapshots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Borrow the underlying [`PoolStorageAccess`] port.
    pub fn storage(&self) -> &Arc<dyn PoolStorageAccess> {
        &self.storage
    }

    /// Clone the underlying `volume::Store` handle via [`PoolStorageAccess::raw_volume_store`].
    pub fn store(&self) -> Arc<Store> {
        self.storage.raw_volume_store()
    }

    /// Capture and pin a clean baseline `Snapshot` at its current generation in memory.
    pub fn capture_baseline_snapshot(&self) -> Result<u64> {
        let snap = Arc::new(self.storage.snapshot()?);
        let gen_num = snap.generation();
        self.pinned_snapshots
            .lock_or_recover()
            .insert(gen_num, snap);
        Ok(gen_num)
    }

    /// Seal an immutable WORM snapshot lock over `req.base_generation` and optional payloads/receipts.
    pub fn seal_worm_snapshot(&self, req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
        let record = build_and_validate_lock_record(req)?;
        let lock_key = worm_lock_key(&record.lock_id);
        if self.storage.get(&lock_key)?.is_some() {
            return Err(Error::Conflict(format!(
                "WORM lock '{}' already exists and is immutable",
                record.lock_id
            )));
        }

        let sorted_objects = sort_and_validate_objects(&req.objects)?;
        let mut kv_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let (object_count, total_bytes, manifest_blake3) =
            encode_worm_objects(&record.lock_id, &sorted_objects, &mut kv_writes)?;

        let receipts = self.collect_worm_receipts(req, record.base_generation)?;
        for rcpt in &receipts {
            kv_writes.push((
                worm_rcpt_key(&record.lock_id, rcpt),
                encode_receipt(rcpt).to_vec(),
            ));
        }

        append_manifest_and_pin_writes(
            &record,
            object_count,
            total_bytes,
            manifest_blake3,
            &mut kv_writes,
        )?;

        self.write_kv_batches(&kv_writes)?;
        self.commit_worm_lock_record(&lock_key, &record)?;
        Ok(record)
    }

    fn collect_worm_receipts(
        &self,
        req: &SealWormSnapshotReq,
        base_generation: u64,
    ) -> Result<Vec<PreparedReceipt>> {
        let mut receipts = req.pinned_receipts.clone();
        let baseline = self
            .pinned_snapshots
            .lock_or_recover()
            .remove(&base_generation);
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

    fn commit_worm_lock_record(&self, lock_key: &[u8], record: &WormLockRecord) -> Result<()> {
        let encoded_lock = encode_worm_lock(record)?;
        self.storage.write_tx_wait(WRITE_WAIT, &mut |tx| {
            if tx.get(lock_key)?.is_some() {
                return Err(Error::Conflict(format!(
                    "WORM lock '{}' already exists and is immutable",
                    record.lock_id
                )));
            }
            tx.put(lock_key, &encoded_lock)
        })
    }

    /// Fetch a persisted [`WormLockRecord`] by `lock_id`.
    pub fn get_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        let key = worm_lock_key(lock_id);
        let Some(raw) = self.storage.get(&key)? else {
            return Err(Error::NotFound);
        };
        decode_worm_lock(&raw)
    }

    /// List all persisted WORM locks sorted by `lock_id`.
    pub fn list_worm_locks(&self) -> Result<Vec<WormLockRecord>> {
        let snap = self.storage.snapshot()?;
        list_worm_locks_from_snapshot(&snap)
    }

    /// Delete/expire a WORM lock ONLY when `now_ms >= retain_until_ms`.
    ///
    /// Fails closed with [`Error::Unauthorized`] whenever `now_ms < retain_until_ms`.
    pub fn delete_or_expire_worm_lock(&self, lock_id: &str, now_ms: u64) -> Result<WormLockRecord> {
        let record = self.get_worm_lock(lock_id)?;
        if !record.can_expire_at(now_ms) {
            return Err(Error::Unauthorized);
        }

        self.storage.write_tx_wait(WRITE_WAIT, &mut |tx| {
            let lock_key = worm_lock_key(lock_id);
            let Some(raw) = tx.get(&lock_key)? else {
                return Err(Error::NotFound);
            };
            let current = decode_worm_lock(&raw)?;
            if !current.can_expire_at(now_ms) {
                return Err(Error::Unauthorized);
            }
            tx.delete(&lock_key)?;
            tx.delete(&worm_pin_key(current.base_generation, lock_id))?;
            tx.delete(&worm_snap_key(lock_id))?;
            Ok(())
        })?;

        for prefix in [
            worm_rcpt_prefix(lock_id),
            worm_obj_prefix(lock_id),
            worm_blk_prefix(lock_id),
        ] {
            self.delete_prefix_batches(&prefix)?;
        }

        let remaining = self.list_worm_locks()?;
        if !remaining
            .iter()
            .any(|other| other.base_generation == record.base_generation)
        {
            self.pinned_snapshots
                .lock_or_recover()
                .remove(&record.base_generation);
        }

        Ok(record)
    }

    /// Verify every manifest, block BLAKE3 hash, and object digest under `lock_id`,
    /// failing closed with [`Error::Corruption`] on any tampering or missing data.
    pub fn restore_from_worm_lock(&self, lock_id: &str) -> Result<RestoredWormSnapshot> {
        let lock = self.get_worm_lock(lock_id)?;
        let snap = self.storage.snapshot()?;
        let header_raw = snap
            .get(&worm_snap_key(lock_id))?
            .ok_or_else(|| Error::Corruption("missing WORM snapshot manifest header".into()))?;
        let header = decode_worm_snapshot_header(&header_raw)?;
        if header.lock_id != lock.lock_id || header.snapshot_id != lock.snapshot_id {
            return Err(Error::Corruption(
                "WORM snapshot manifest header mismatch".into(),
            ));
        }

        let mut restored_objects = Vec::with_capacity(header.object_count as usize);
        let mut manifest_hasher = blake3::Hasher::new();
        let mut verified_bytes = 0u64;

        for idx in 0..header.object_count {
            let entry_raw = snap
                .get(&worm_obj_key(lock_id, idx))?
                .ok_or_else(|| Error::Corruption("missing WORM object entry".into()))?;
            manifest_hasher.update(&idx.to_be_bytes());
            manifest_hasher.update(&entry_raw);

            let entry = decode_worm_object_entry(&entry_raw)?;
            let buf = verify_and_assemble_object(&snap, lock_id, &entry)?;
            verified_bytes = verified_bytes.saturating_add(entry.total_bytes);
            restored_objects.push(RestoredObject {
                dataset_id: entry.dataset_id,
                key: entry.key,
                generation: entry.generation,
                payload: buf,
            });
        }

        if manifest_hasher.finalize().as_bytes() != &header.manifest_blake3
            || verified_bytes != header.total_bytes
        {
            return Err(Error::Corruption(
                "WORM snapshot manifest checksum or byte total mismatch".into(),
            ));
        }

        Ok(RestoredWormSnapshot {
            lock,
            verified_objects: restored_objects.len(),
            verified_bytes,
            manifest_blake3_hex: header.manifest_blake3_hex(),
            objects: restored_objects,
        })
    }

    /// Verify checksums and restore all pre-infection objects losslessly into `object_service`.
    pub fn restore_into_object_service(
        &self,
        lock_id: &str,
        object_service: &dyn ObjectService,
    ) -> Result<RestoredWormSnapshot> {
        let restored = self.restore_from_worm_lock(lock_id)?;
        for obj in &restored.objects {
            let mut cursor = Cursor::new(obj.payload.as_slice());
            object_service.put_object(
                DatasetId(obj.dataset_id),
                &obj.key,
                &mut cursor,
                ObjectCondition::Any,
                &[],
            )?;
        }
        Ok(restored)
    }

    fn write_kv_batches(&self, entries: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let limits = self.storage.limits();
        let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
        let max_bytes = (limits.max_write_bytes / 2).max(WORM_BLOCK_BYTES + 1024);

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
            let slice = &entries[start..end];
            self.storage.write_tx_wait(WRITE_WAIT, &mut |tx| {
                for (k, v) in slice {
                    tx.put(k, v)?;
                }
                Ok(())
            })?;
            start = end;
        }
        Ok(())
    }

    fn delete_prefix_batches(&self, prefix: &[u8]) -> Result<()> {
        let batch_limit = self
            .storage
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.storage.snapshot()?;
            if !snap.may_contain_prefix(prefix) {
                break;
            }
            let page = snap.scan_prefix(prefix, cursor.as_deref(), batch_limit)?;
            if page.entries.is_empty() {
                break;
            }
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            if let Some(last) = keys_to_del.last() {
                cursor = Some(last.clone());
            }
            self.storage.write_tx_wait(WRITE_WAIT, &mut |tx| {
                for key in &keys_to_del {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            if page.next_cursor.is_none() {
                break;
            }
        }
        Ok(())
    }
}
