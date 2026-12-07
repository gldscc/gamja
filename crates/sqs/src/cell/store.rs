//! Durable KV + `SlabPort` persistence adapter over `volume::Store::commit_kv_ops` and
//! `volume::Snapshot::get_with` for sharded SQS queue cells.

use super::codec::{
    CellKvRecord, PayloadStorage, StoredDedupRecord, StoredMessageRecord, decode_cell_record,
    encode_cell_record,
};
use crate::extended::SLAB_SPILL_THRESHOLD_BYTES;
use contracts::{
    slab::SlabPort,
    sqs::{SqsError, SqsResult},
};
use std::{sync::Arc, time::Duration};
use volume::{KvOp, Store};

const SQS_KEY_PREFIX: &[u8] = b"SQS1\0";
const KV_COMMIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Compute deterministic 8-byte queue hash used as the prefix for all KV entries of `queue_pk`.
pub fn queue_hash(queue_pk: &str) -> [u8; 8] {
    let digest = blake3::hash(queue_pk.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

pub(crate) type ScannedQueueRecords = (Vec<StoredMessageRecord>, Vec<(Vec<u8>, StoredDedupRecord)>);

pub fn msg_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"m\0");
    k.extend_from_slice(qhash);
    k
}

pub fn msg_key(qhash: &[u8; 8], cell: u16, seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"m\0");
    k.extend_from_slice(qhash);
    k.extend_from_slice(&cell.to_be_bytes());
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

pub fn dedup_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"d\0");
    k.extend_from_slice(qhash);
    k
}

pub fn dedup_key(qhash: &[u8; 8], scope_key: &str, dedup_id: &str) -> Vec<u8> {
    let scope_hash = blake3::hash(scope_key.as_bytes());
    let dedup_hash = blake3::hash(dedup_id.as_bytes());
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + 32);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"d\0");
    k.extend_from_slice(qhash);
    k.extend_from_slice(&scope_hash.as_bytes()[..16]);
    k.extend_from_slice(&dedup_hash.as_bytes()[..16]);
    k
}

/// Pluggable multi-disk store router for SQS queue cell durability (mirroring `RdbStoreRouter`).
pub trait SqsStoreRouter: Send + Sync {
    /// Resolve the durable [`volume::Store`] owning the SQS queue identified by `shard_key`.
    fn store_for_queue(&self, shard_key: &[u8]) -> model::Result<Arc<Store>>;
}

/// Single-store [`SqsStoreRouter`] adapter for standalone tests and single-store callers.
pub struct SingleSqsStoreRouter {
    store: Arc<Store>,
}

impl SingleSqsStoreRouter {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

impl SqsStoreRouter for SingleSqsStoreRouter {
    fn store_for_queue(&self, _shard_key: &[u8]) -> model::Result<Arc<Store>> {
        Ok(Arc::clone(&self.store))
    }
}

/// Durable KV + `SlabPort` backend shared across all sharded SQS queue cells on an agent.
#[derive(Clone)]
pub struct CellDurableStore {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
}

impl CellDurableStore {
    pub fn new(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self { store, slab }
    }

    pub fn store_payload(&self, body: &str) -> SqsResult<PayloadStorage> {
        let bytes = body.as_bytes();
        if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES {
            Ok(PayloadStorage::Inline(bytes.to_vec()))
        } else {
            let ptr = self.slab.put(bytes).map_err(SqsError::from_model_error)?;
            Ok(PayloadStorage::Slab(ptr))
        }
    }

    pub fn load_payload(&self, storage: &PayloadStorage) -> SqsResult<String> {
        match storage {
            PayloadStorage::Inline(bytes) => String::from_utf8(bytes.clone())
                .map_err(|_| SqsError::internal("corrupt UTF-8 inline SQS payload")),
            PayloadStorage::Slab(ptr) => {
                let bytes = self.slab.get(ptr).map_err(SqsError::from_model_error)?;
                String::from_utf8(bytes.to_vec())
                    .map_err(|_| SqsError::internal("corrupt UTF-8 SlabPort SQS payload"))
            }
        }
    }

    pub fn release_payload(&self, storage: &PayloadStorage) {
        if let PayloadStorage::Slab(ptr) = storage {
            let _ = self.slab.release(ptr);
        }
    }

    pub fn put_message(
        &self,
        qhash: &[u8; 8],
        msg: &StoredMessageRecord,
        dedup: Option<(&[u8], &StoredDedupRecord)>,
    ) -> SqsResult<()> {
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record(&CellKvRecord::Message(Box::new(msg.clone())))
            .map_err(SqsError::from_model_error)?;
        if let Some((dkey, drec)) = dedup {
            let dval = encode_cell_record(&CellKvRecord::Dedup(drec.clone()))
                .map_err(SqsError::from_model_error)?;
            self.store
                .commit_kv_ops(
                    &[KvOp::Put(&mkey, &mval), KvOp::Put(dkey, &dval)],
                    KV_COMMIT_TIMEOUT,
                )
                .map_err(SqsError::from_model_error)
        } else {
            self.store
                .commit_kv_ops(&[KvOp::Put(&mkey, &mval)], KV_COMMIT_TIMEOUT)
                .map_err(SqsError::from_model_error)
        }
    }

    pub fn update_message(&self, qhash: &[u8; 8], msg: &StoredMessageRecord) -> SqsResult<()> {
        self.put_message(qhash, msg, None)
    }

    pub fn delete_message(&self, qhash: &[u8; 8], cell: u16, seq: u64) -> SqsResult<()> {
        let mkey = msg_key(qhash, cell, seq);
        self.store
            .commit_kv_ops(&[KvOp::Delete(&mkey)], KV_COMMIT_TIMEOUT)
            .map_err(SqsError::from_model_error)
    }

    pub fn get_message(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        seq: u64,
    ) -> SqsResult<Option<StoredMessageRecord>> {
        let mkey = msg_key(qhash, cell, seq);
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let out = snap
            .get_with(&mkey, |slice| match decode_cell_record(slice)? {
                CellKvRecord::Message(m) => Ok(*m),
                CellKvRecord::Dedup(_) => {
                    Err(model::Error::corruption("expected SQS message record"))
                }
            })
            .map_err(SqsError::from_model_error)?;
        Ok(out)
    }

    pub fn get_dedup(&self, dkey: &[u8]) -> SqsResult<Option<StoredDedupRecord>> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let out = snap
            .get_with(dkey, |slice| match decode_cell_record(slice)? {
                CellKvRecord::Dedup(d) => Ok(d),
                CellKvRecord::Message(_) => {
                    Err(model::Error::corruption("expected SQS dedup record"))
                }
            })
            .map_err(SqsError::from_model_error)?;
        Ok(out)
    }

    pub fn delete_keys_batch(&self, keys: &[Vec<u8>]) -> SqsResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        for chunk in keys.chunks(256) {
            let ops: Vec<KvOp<'_>> = chunk.iter().map(|k| KvOp::Delete(k.as_slice())).collect();
            self.store
                .commit_kv_ops(&ops, KV_COMMIT_TIMEOUT)
                .map_err(SqsError::from_model_error)?;
        }
        Ok(())
    }

    pub fn scan_queue_records(&self, qhash: &[u8; 8]) -> SqsResult<ScannedQueueRecords> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let mut msgs = Vec::new();
        let mpref = msg_prefix(qhash);
        let mut after: Option<Vec<u8>> = None;
        loop {
            let scan = snap
                .scan_prefix(&mpref, after.as_deref(), 128)
                .map_err(SqsError::from_model_error)?;
            let mut last_k = None;
            let count = scan.entries.len();
            for (key, value) in &scan.entries {
                last_k = Some(key.clone());
                if let CellKvRecord::Message(m) =
                    decode_cell_record(value).map_err(SqsError::from_model_error)?
                {
                    msgs.push(*m);
                }
            }
            if count < 128 {
                break;
            }
            after = last_k;
        }

        let mut dedups = Vec::new();
        let dpref = dedup_prefix(qhash);
        let mut after_d: Option<Vec<u8>> = None;
        loop {
            let scan = snap
                .scan_prefix(&dpref, after_d.as_deref(), 128)
                .map_err(SqsError::from_model_error)?;
            let mut last_k = None;
            let count = scan.entries.len();
            for (key, value) in &scan.entries {
                let key_vec = key.clone();
                last_k = Some(key_vec.clone());
                if let CellKvRecord::Dedup(d) =
                    decode_cell_record(value).map_err(SqsError::from_model_error)?
                {
                    dedups.push((key_vec, d));
                }
            }
            if count < 128 {
                break;
            }
            after_d = last_k;
        }
        Ok((msgs, dedups))
    }
}
