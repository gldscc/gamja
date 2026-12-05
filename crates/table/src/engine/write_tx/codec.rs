//! `TKV1` binary wire encoding, direct store application, and key/payload validation for [`TableWriteTx`].

use super::{StagedValue, TableWriteTx};
use contracts::table::{TABLE_KEY_PREFIX, TKV1_MAGIC};
use model::{Error, Result};
use std::time::Duration;
use volume::{
    KvOp, PAGE_BYTES, SEGMENT_BYTES, Store,
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
    tree::MAX_KEY_BYTES,
};

const TKV1_OP_PUT: u8 = 1;
const TKV1_OP_DELETE: u8 = 2;
const TKV1_OP_EXTENT_PUT: u8 = 3;

impl TableWriteTx {
    /// Encodes all staged puts, 1-hop extent puts, and deletes into a `TKV1` batch payload.
    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.staged.len())
            .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32".into()))?;
        let mut out = Vec::with_capacity(self.estimated_bytes);
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());
        for (key, val) in &self.staged {
            let klen = u32::try_from(key.len())
                .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32".into()))?;
            match val {
                StagedValue::Put(bytes) => {
                    out.push(TKV1_OP_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let vlen = u32::try_from(bytes.len()).map_err(|_| {
                        Error::InvalidArgument("TKV1 value length exceeds u32".into())
                    })?;
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                StagedValue::ExtentPut { payload, flags } => {
                    out.push(TKV1_OP_EXTENT_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let plen = u32::try_from(payload.len()).map_err(|_| {
                        Error::InvalidArgument("TKV1 extent length exceeds u32".into())
                    })?;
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

    /// Applies all staged mutations atomically to `store` within `timeout`.
    ///
    /// Pure KV batches commit via [`Store::commit_kv_ops`] (RPO=0 delta overlay WAL);
    /// batches containing [`StagedValue::ExtentPut`] delegate to [`Self::apply_to_store_cow`].
    pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let has_extent = self
            .staged
            .values()
            .any(|v| matches!(v, StagedValue::ExtentPut { .. }));
        if !has_extent {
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

pub(super) fn validate_table_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(TABLE_KEY_PREFIX) {
        return Err(Error::InvalidArgument(
            "table write key must start with \\x82tbl/ prefix".into(),
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table extent key must start with \\x82ext/ prefix".into(),
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table extent key exceeds volume max key bytes".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_table_or_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(TABLE_KEY_PREFIX) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table delete key must start with \\x82tbl/ or \\x82ext/ prefix".into(),
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes".into(),
        ));
    }
    Ok(())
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
