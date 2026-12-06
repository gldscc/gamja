//! `TKV1` binary wire encoding, direct store application, and key/payload validation for [`TableWriteTx`].

use super::{StagedValue, TableWriteTx};
use branch::keys as br_keys;
use contracts::table::{TABLE_KEY_PREFIX, TableKvOp, encode_tkv1_ops, is_auto_rag_kv_key};
use model::{Error, Result};
use std::time::Duration;
use volume::{
    KvOp, PAGE_BYTES, SEGMENT_BYTES, Store,
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
    tree::MAX_KEY_BYTES,
};

impl TableWriteTx {
    /// Encodes all staged puts, 1-hop extent puts, and deletes into a `TKV1` batch payload.
    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let ops = self.staged.iter().map(|(key, val)| match val {
            StagedValue::Put(bytes) => TableKvOp::Put(key.as_slice(), bytes.as_slice()),
            StagedValue::ExtentPut { payload, flags } => TableKvOp::ExtentPut {
                key: key.as_slice(),
                flags: *flags,
                payload: payload.as_slice(),
            },
            StagedValue::Delete => TableKvOp::Delete(key.as_slice()),
        });
        encode_tkv1_ops(ops, self.estimated_bytes)
    }

    /// Applies all staged mutations atomically to `store` within `timeout`.
    ///
    /// Pure KV batches commit via [`Store::commit_kv_ops`] (RPO=0 delta overlay WAL);
    /// batches containing [`StagedValue::ExtentPut`] delegate to [`Self::apply_to_store_cow`].
    pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let needs_cow = self.staged.iter().any(|(key, val)| match val {
            StagedValue::ExtentPut { .. } => true,
            StagedValue::Put(_) | StagedValue::Delete => is_cow_gen_key(key),
        });
        if !needs_cow {
            let mut ops = Vec::with_capacity(self.staged.len());
            for (key, val) in &self.staged {
                match val {
                    StagedValue::Put(bytes) => ops.push(KvOp::Put(key, bytes)),
                    StagedValue::Delete => ops.push(KvOp::Delete(key)),
                    StagedValue::ExtentPut { .. } => unreachable!(),
                }
            }
            return store.commit_kv_ops(&ops, timeout);
        }
        self.apply_to_store_cow(store, timeout)
    }

    /// Applies all staged mutations via [`Store::transaction_wait`] (CoW B+Tree commit).
    ///
    /// Reserved for batches containing physical extents (`ExtentPut`) and DDL mutations
    /// (`CreateTable`, `DeleteTable`) that must advance `store.generation()`.
    pub fn apply_to_store_cow(&self, store: &Store, timeout: Duration) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        store.transaction_wait(timeout, |tx| {
            for (key, val) in &self.staged {
                match val {
                    StagedValue::Put(bytes) => tx.put(key, bytes)?,
                    StagedValue::ExtentPut { payload, flags } => {
                        let byte_len =
                            model::binary::checked_u32_len(payload.len(), "table extent payload")?;
                        let addr = tx.append_bytes(payload)?;
                        let ext = ExtentRef {
                            address: addr,
                            byte_len,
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

pub(super) fn is_cow_gen_key(key: &[u8]) -> bool {
    key.starts_with(br_keys::HIST) || key.starts_with(br_keys::PIN) || key == br_keys::MAIN_LAST_GEN
}

fn check_key_len(key: &[u8], label: &str) -> Result<()> {
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            format!("{label} exceeds volume max key bytes").into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_table_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(TABLE_KEY_PREFIX) {
        return Err(Error::InvalidArgument(
            "table write key must start with \\x82tbl/ prefix".into(),
        ));
    }
    check_key_len(key, "table write key")
}

pub(super) fn validate_branch_key(key: &[u8]) -> Result<()> {
    if !br_keys::is_internal_branch_key(key) {
        return Err(Error::InvalidArgument(
            "branch write key must belong to internal branch keyspace".into(),
        ));
    }
    check_key_len(key, "branch write key")
}

pub(super) fn validate_auto_rag_key(key: &[u8]) -> Result<()> {
    if !is_auto_rag_kv_key(key) {
        return Err(Error::InvalidArgument(
            "Auto-RAG write key must belong to \\x82rag_* namespace".into(),
        ));
    }
    check_key_len(key, "Auto-RAG write key")
}

pub(super) fn validate_auto_rag_delete_key(key: &[u8]) -> Result<()> {
    if !is_auto_rag_kv_key(key) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "Auto-RAG delete key must belong to \\x82rag_* or \\x82ext/ namespace".into(),
        ));
    }
    check_key_len(key, "Auto-RAG delete key")
}

pub(super) fn validate_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table extent key must start with \\x82ext/ prefix".into(),
        ));
    }
    check_key_len(key, "table extent key")
}

pub(super) fn validate_table_or_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(TABLE_KEY_PREFIX) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table delete key must start with \\x82tbl/ or \\x82ext/ prefix".into(),
        ));
    }
    check_key_len(key, "table write key")
}

pub(super) fn validate_extent_payload(payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(Error::InvalidArgument(
            "table extent payload must be non-empty".into(),
        ));
    }
    if (payload.len() as u64) > SEGMENT_BYTES - PAGE_BYTES as u64
        || u32::try_from(payload.len()).is_err()
    {
        return Err(Error::InvalidArgument(
            "table extent payload exceeds segment capacity".into(),
        ));
    }
    Ok(())
}

pub(super) fn entry_wire_len(key: &[u8], value: &StagedValue) -> usize {
    entry_wire_len_parts(key.len(), value)
}

pub(super) fn entry_wire_len_parts(key_len: usize, value: &StagedValue) -> usize {
    match value {
        StagedValue::Put(v) => 1 + 4 + key_len + 4 + v.len(),
        StagedValue::ExtentPut { payload, .. } => {
            1 + 4 + key_len + 4 + 4 + payload.len() + EXTENT_REF_ENCODED_BYTES
        }
        StagedValue::Delete => 1 + 4 + key_len,
    }
}
