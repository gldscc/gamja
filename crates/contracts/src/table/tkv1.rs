//! Canonical `TKV1` binary batch codec (`Put` / `Delete`) for Tier 1 Approval
//! Journal table, Auto-RAG, and COW branch mutations.

use crate::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
};
use model::{
    Error, Result,
    binary::{BinaryReader, checked_u32_len},
};

/// Wire operation tag for `TKV1` KV put.
pub const TKV1_OP_PUT: u8 = 1;
/// Wire operation tag for `TKV1` KV delete.
pub const TKV1_OP_DELETE: u8 = 2;

/// Borrowed `TKV1` mutation operation decoded from or encoded into a `TKV1` batch frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKvOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

/// Owned `TKV1` mutation operation for standalone codec round-trip proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedTableKvOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl OwnedTableKvOp {
    pub fn as_borrowed(&self) -> TableKvOp<'_> {
        match self {
            Self::Put(k, v) => TableKvOp::Put(k, v),
            Self::Delete(k) => TableKvOp::Delete(k),
        }
    }
}

/// Storage-agnostic bounds enforced when decoding and validating a `TKV1` batch frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tkv1Limits {
    pub max_transfer_bytes: usize,
    pub max_ops: usize,
    pub max_write_bytes: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
}

impl Default for Tkv1Limits {
    fn default() -> Self {
        Self {
            max_transfer_bytes: 16 * 1024 * 1024,
            max_ops: 65_536,
            max_write_bytes: 16 * 1024 * 1024,
            max_key_bytes: 8192,
            max_value_bytes: 65_536,
        }
    }
}

/// Returns `true` when `key` belongs to one of the Auto-RAG metadata/index/DLQ keyspaces.
pub fn is_auto_rag_kv_key(key: &[u8]) -> bool {
    key.starts_with(AUTO_RAG_POLICY_PREFIX)
        || key.starts_with(AUTO_RAG_STATS_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
}

/// Encode `ops` into the canonical `TKV1` binary batch format.
pub fn encode_tkv1_ops<'a, I>(ops: I, capacity_hint: usize) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = TableKvOp<'a>>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = ops.into_iter();
    let count = u32::try_from(iter.len())
        .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(capacity_hint.max(8));
    out.extend_from_slice(super::TKV1_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for op in iter {
        match op {
            TableKvOp::Put(key, value) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                let vlen = checked_u32_len(value.len(), "TKV1 value")?;
                out.push(TKV1_OP_PUT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(value);
            }
            TableKvOp::Delete(key) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                out.push(TKV1_OP_DELETE);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
            }
        }
    }
    Ok(out)
}

/// Encode owned operations via [`encode_tkv1_ops`].
pub fn encode_tkv1_owned(ops: &[OwnedTableKvOp]) -> Result<Vec<u8>> {
    encode_tkv1_ops(ops.iter().map(OwnedTableKvOp::as_borrowed), 64)
}

/// Single-pass `TKV1` decoder mapping directly into caller-owned operation values (`SF-73`).
pub fn decode_tkv1_with<'a, T>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
    mut on_op: impl FnMut(&'a [u8], Option<&'a [u8]>) -> T,
) -> Result<Vec<T>> {
    if bytes.len() > limits.max_transfer_bytes {
        return Err(Error::InvalidArgument(
            "TKV1 batch exceeds store transfer limit".into(),
        ));
    }
    let mut reader = BinaryReader::new(bytes, "TKV1 batch");
    reader.expect_magic(super::TKV1_MAGIC)?;
    let count = reader.read_u32_be()? as usize;
    if count > limits.max_ops {
        return Err(Error::InvalidArgument(
            "TKV1 batch operation count exceeds store write limit".into(),
        ));
    }

    let mut ops = Vec::with_capacity(count.min(256));
    let mut write_ops = 0usize;
    let mut write_bytes = 0usize;

    for _ in 0..count {
        let tag = reader.read_u8()?;
        let klen = reader.read_u32_be()? as usize;
        if klen > limits.max_key_bytes {
            return Err(Error::InvalidArgument(
                "TKV1 key exceeds max key bytes".into(),
            ));
        }
        let key = reader.read_slice(klen)?;
        if !is_allowed_kv_key(key) {
            return Err(Error::InvalidArgument(
                "TKV1 key must belong to \\x82tbl/, \\x82rag_*, or branch namespace".into(),
            ));
        }
        write_bytes = write_bytes.saturating_add(key.len());

        let mapped = match tag {
            TKV1_OP_PUT => {
                let vlen = reader.read_u32_be()? as usize;
                if vlen > limits.max_value_bytes {
                    return Err(Error::InvalidArgument(
                        "TKV1 value exceeds max value bytes".into(),
                    ));
                }
                let val = reader.read_slice(vlen)?;
                write_ops = write_ops.saturating_add(1);
                write_bytes = write_bytes.saturating_add(vlen);
                on_op(key, Some(val))
            }
            TKV1_OP_DELETE => {
                write_ops = write_ops.saturating_add(1);
                on_op(key, None)
            }
            _ => {
                return Err(Error::Corruption("unknown TKV1 operation tag".into()));
            }
        };
        ops.push(mapped);
    }

    reader.finish()?;
    if write_ops > limits.max_ops || write_bytes > limits.max_write_bytes {
        return Err(Error::InvalidArgument(
            "TKV1 batch write cost exceeds store write limit".into(),
        ));
    }
    Ok(ops)
}

/// Decode and validate a `TKV1` binary batch frame against `limits` and key-namespace rules.
pub fn decode_tkv1_ops<'a>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<TableKvOp<'a>>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |key, val| match val {
        Some(v) => TableKvOp::Put(key, v),
        None => TableKvOp::Delete(key),
    })
}

/// Decode owned operations via [`decode_tkv1_ops`].
pub fn decode_tkv1_owned(
    bytes: &[u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<OwnedTableKvOp>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |key, val| match val {
        Some(v) => OwnedTableKvOp::Put(key.to_vec(), v.to_vec()),
        None => OwnedTableKvOp::Delete(key.to_vec()),
    })
}
