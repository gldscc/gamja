#![forbid(unsafe_code)]
//! Fail-closed immutable WORM COW Snapshots and checksum-verified restoration.

use super::{
    BlockExtent, RestoredObject, validate_snapshot_id,
    worm_roots::{
        encode_receipt, list_worm_locks_from_snapshot, worm_blk_key, worm_blk_prefix,
        worm_lock_key, worm_obj_key, worm_obj_prefix, worm_pin_key, worm_rcpt_key,
        worm_rcpt_prefix, worm_snap_key,
    },
};
use crate::roots::RootReason;
use contracts::{ObjectService, security_shield::WormLockRecord};
use model::{DatasetId, Error, ObjectCondition, PreparedReceipt, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
    sync::{Arc, Mutex},
    time::Duration,
};
use volume::{Snapshot, Store};

const WORM_BLOCK_BYTES: usize = 32 * 1024;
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WormSnapshotHeader {
    version: u32,
    lock_id: String,
    snapshot_id: String,
    object_count: u64,
    total_bytes: u64,
    manifest_blake3_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WormObjectEntry {
    dataset_id: u64,
    key: String,
    generation: u64,
    total_bytes: u64,
    content_blake3_hex: String,
    extents: Vec<BlockExtent>,
}

/// Persistent fail-closed WORM lock manager backed by `volume::Store`.
pub struct WormLockStore {
    store: Arc<Store>,
    /// Temporary pre-infection `Snapshot` handles captured before sealing and released on seal.
    pinned_snapshots: Mutex<BTreeMap<u64, Arc<Snapshot>>>,
}

impl WormLockStore {
    /// Attach a WORM lock store to an existing `volume::Store`.
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            pinned_snapshots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Capture and pin a clean baseline `Snapshot` at its current generation in memory.
    pub fn capture_baseline_snapshot(&self) -> Result<u64> {
        let snap = Arc::new(self.store.snapshot()?);
        let gen_num = snap.generation();
        self.pinned_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(gen_num, snap);
        Ok(gen_num)
    }

    /// Pin an already-captured `Snapshot` at its generation.
    pub fn pin_baseline_snapshot(&self, snapshot: Arc<Snapshot>) -> u64 {
        let gen_num = snapshot.generation();
        self.pinned_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(gen_num, snapshot);
        gen_num
    }

    /// Seal an immutable WORM snapshot lock over `req.base_generation` and optional payloads/receipts.
    pub fn seal_worm_snapshot(&self, req: &SealWormSnapshotReq) -> Result<WormLockRecord> {
        if req.retain_secs == 0 {
            return Err(Error::InvalidArgument("worm retain_secs must be >= 1"));
        }
        validate_snapshot_id(&req.snapshot_id)?;
        let retain_until_ms = req
            .sealed_at_ms
            .checked_add(req.retain_secs.saturating_mul(1000))
            .ok_or(Error::InvalidArgument("worm retain_until_ms overflow"))?;
        let record = WormLockRecord {
            lock_id: req.lock_id.clone(),
            scope: req.scope.clone(),
            snapshot_id: req.snapshot_id.clone(),
            branch_id: req.branch_id.clone(),
            base_generation: req.base_generation,
            retain_until_ms,
            sealed_at_ms: req.sealed_at_ms,
            reason: req.reason.clone(),
            principal_id: req.principal_id.clone(),
            sealed_by: req.sealed_by.clone(),
        };
        record.validate()?;

        let lock_key = worm_lock_key(&record.lock_id);
        if self.store.get(&lock_key)?.is_some() {
            return Err(Error::Conflict(format!(
                "WORM lock '{}' already exists and is immutable",
                record.lock_id
            )));
        }

        let mut sorted_objects: Vec<&super::BackupObjectInput> = req.objects.iter().collect();
        sorted_objects.sort_by(|a, b| {
            a.dataset_id
                .cmp(&b.dataset_id)
                .then_with(|| a.key.cmp(&b.key))
        });
        for pair in sorted_objects.windows(2) {
            if pair[0].dataset_id == pair[1].dataset_id && pair[0].key == pair[1].key {
                return Err(Error::InvalidArgument(
                    "duplicate (dataset_id, key) in WORM snapshot input",
                ));
            }
        }

        let mut kv_writes: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut seen_blocks: BTreeSet<String> = BTreeSet::new();
        let mut obj_entries = Vec::with_capacity(sorted_objects.len());
        let mut total_bytes = 0u64;
        let mut manifest_hasher = blake3::Hasher::new();

        for (idx, obj) in sorted_objects.iter().enumerate() {
            let content_hash = blake3::hash(&obj.payload).to_hex().to_string();
            let mut extents = Vec::new();
            let mut offset = 0u64;
            for block in obj.payload.chunks(WORM_BLOCK_BYTES) {
                let hash = blake3::hash(block);
                let hex = hash.to_hex().to_string();
                let len = block.len() as u32;
                extents.push(BlockExtent {
                    offset,
                    len,
                    blake3_hex: hex.clone(),
                });
                offset += u64::from(len);
                if seen_blocks.insert(hex.clone()) {
                    kv_writes.push((worm_blk_key(&record.lock_id, &hex), block.to_vec()));
                }
            }
            let entry = WormObjectEntry {
                dataset_id: obj.dataset_id,
                key: obj.key.clone(),
                generation: obj.generation,
                total_bytes: obj.payload.len() as u64,
                content_blake3_hex: content_hash,
                extents,
            };
            let encoded_entry =
                serde_json::to_vec(&entry).map_err(|e| Error::Backend(Box::new(e)))?;
            manifest_hasher.update(&(idx as u64).to_be_bytes());
            manifest_hasher.update(&encoded_entry);
            kv_writes.push((worm_obj_key(&record.lock_id, idx as u64), encoded_entry));
            total_bytes = total_bytes.saturating_add(entry.total_bytes);
            obj_entries.push(entry);
        }

        let mut receipts = req.pinned_receipts.clone();
        let baseline = self
            .pinned_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&record.base_generation);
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
        for rcpt in &receipts {
            kv_writes.push((
                worm_rcpt_key(&record.lock_id, rcpt),
                encode_receipt(rcpt).to_vec(),
            ));
        }

        let header = WormSnapshotHeader {
            version: 1,
            lock_id: record.lock_id.clone(),
            snapshot_id: record.snapshot_id.clone(),
            object_count: obj_entries.len() as u64,
            total_bytes,
            manifest_blake3_hex: manifest_hasher.finalize().to_hex().to_string(),
        };
        let encoded_header =
            serde_json::to_vec(&header).map_err(|e| Error::Backend(Box::new(e)))?;
        kv_writes.push((worm_snap_key(&record.lock_id), encoded_header));

        let mut pin_payload = [0u8; 16];
        pin_payload[..8].copy_from_slice(&record.sealed_at_ms.to_be_bytes());
        pin_payload[8..].copy_from_slice(&record.retain_until_ms.to_be_bytes());
        kv_writes.push((
            worm_pin_key(record.base_generation, &record.lock_id),
            pin_payload.to_vec(),
        ));

        self.write_kv_batches(&kv_writes)?;

        let encoded_lock = serde_json::to_vec(&record).map_err(|e| Error::Backend(Box::new(e)))?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            if tx.get(&lock_key)?.is_some() {
                return Err(Error::Conflict(format!(
                    "WORM lock '{}' already exists and is immutable",
                    record.lock_id
                )));
            }
            tx.put(&lock_key, &encoded_lock)
        })?;

        Ok(record)
    }

    /// Fetch a persisted [`WormLockRecord`] by `lock_id`.
    pub fn get_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        let key = worm_lock_key(lock_id);
        let Some(raw) = self.store.get(&key)? else {
            return Err(Error::NotFound);
        };
        let record: WormLockRecord = serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt WORM lock record".into()))?;
        record.validate()?;
        Ok(record)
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
        let record = self.get_worm_lock(lock_id)?;
        if !record.can_expire_at(now_ms) {
            return Err(Error::Unauthorized);
        }

        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let lock_key = worm_lock_key(lock_id);
            let Some(raw) = tx.get(&lock_key)? else {
                return Err(Error::NotFound);
            };
            let current: WormLockRecord = serde_json::from_slice(&raw)
                .map_err(|_| Error::Corruption("corrupt WORM lock record".into()))?;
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
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&record.base_generation);
        }

        Ok(record)
    }

    /// Verify every manifest, block BLAKE3 hash, and object digest under `lock_id`,
    /// failing closed with [`Error::Corruption`] on any tampering or missing data.
    pub fn restore_from_worm_lock(&self, lock_id: &str) -> Result<RestoredWormSnapshot> {
        let lock = self.get_worm_lock(lock_id)?;
        let snap = self.store.snapshot()?;
        let header_raw = snap
            .get(&worm_snap_key(lock_id))?
            .ok_or_else(|| Error::Corruption("missing WORM snapshot manifest header".into()))?;
        let header: WormSnapshotHeader = serde_json::from_slice(&header_raw)
            .map_err(|_| Error::Corruption("corrupt WORM snapshot manifest header".into()))?;
        if header.version != 1 || header.lock_id != lock.lock_id {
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

            let entry: WormObjectEntry = serde_json::from_slice(&entry_raw)
                .map_err(|_| Error::Corruption("corrupt WORM object entry".into()))?;
            let buf = verify_and_assemble_object(&snap, lock_id, &entry)?;
            verified_bytes = verified_bytes.saturating_add(entry.total_bytes);
            restored_objects.push(RestoredObject {
                dataset_id: entry.dataset_id,
                key: entry.key,
                generation: entry.generation,
                payload: buf,
            });
        }

        let actual_manifest_hex = manifest_hasher.finalize().to_hex().to_string();
        if actual_manifest_hex != header.manifest_blake3_hex || verified_bytes != header.total_bytes
        {
            return Err(Error::Corruption(
                "WORM snapshot manifest checksum or byte total mismatch".into(),
            ));
        }

        Ok(RestoredWormSnapshot {
            lock,
            verified_objects: restored_objects.len(),
            verified_bytes,
            manifest_blake3_hex: header.manifest_blake3_hex,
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
        let max_ops = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .max(1);
        let max_bytes = (self.store.limits().max_write_bytes / 2).max(WORM_BLOCK_BYTES + 1024);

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
            self.store.transaction_wait(WRITE_WAIT, |tx| {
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
            .store
            .limits()
            .max_write_operations
            .saturating_sub(2)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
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
            self.store.transaction_wait(WRITE_WAIT, |tx| {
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

fn verify_and_assemble_object(
    snap: &Snapshot,
    lock_id: &str,
    entry: &WormObjectEntry,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(entry.total_bytes as usize);
    let mut expected_offset = 0u64;
    for ext in &entry.extents {
        if ext.offset != expected_offset {
            return Err(Error::Corruption(format!(
                "non-contiguous WORM extent offset in '{}'",
                entry.key
            )));
        }
        let blk_raw = snap
            .get(&worm_blk_key(lock_id, &ext.blake3_hex))?
            .ok_or_else(|| {
                Error::Corruption(format!(
                    "missing WORM chunk {} for '{}'",
                    ext.blake3_hex, entry.key
                ))
            })?;
        if blk_raw.len() != ext.len as usize {
            return Err(Error::Corruption(format!(
                "WORM chunk length mismatch for '{}'",
                entry.key
            )));
        }
        let actual_blk_hex = blake3::hash(&blk_raw).to_hex().to_string();
        if actual_blk_hex != ext.blake3_hex {
            return Err(Error::Corruption(format!(
                "WORM chunk BLAKE3 mismatch for '{}'",
                entry.key
            )));
        }
        buf.extend_from_slice(&blk_raw);
        expected_offset += u64::from(ext.len);
    }
    if buf.len() as u64 != entry.total_bytes {
        return Err(Error::Corruption(format!(
            "WORM restored object '{}' byte length mismatch",
            entry.key
        )));
    }
    let actual_obj_hex = blake3::hash(&buf).to_hex().to_string();
    if actual_obj_hex != entry.content_blake3_hex {
        return Err(Error::Corruption(format!(
            "WORM restored object '{}' content BLAKE3 mismatch",
            entry.key
        )));
    }
    Ok(buf)
}
