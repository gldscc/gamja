//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use volume::{
    Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Decision, Payload},
    },
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
};

pub(crate) const TABLE_KV_MUTATION_MAGIC: &[u8; 4] = b"TKV1";
pub(crate) const TABLE_KV_MUTATION_BYTES: usize = 4 + 8 + 4 + 4;
pub(crate) const TABLE_KEY_PREFIX: &[u8] = b"\x82tbl/";

const TKV1_MAGIC: &[u8; 4] = b"TKV1";
const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;

pub(crate) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(TABLE_KV_MUTATION_MAGIC)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableKvOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

pub(crate) fn decode_tkv1<'a>(store: &Store, bytes: &'a [u8]) -> Result<Vec<TableKvOp<'a>>> {
    if bytes.len() > store.limits().max_transfer_bytes {
        return Err(Error::InvalidArgument(
            "TKV1 batch exceeds store transfer limit",
        ));
    }
    if bytes.len() < 8 || &bytes[..4] != TKV1_MAGIC {
        return Err(Error::Corruption("invalid TKV1 batch header".into()));
    }
    let count = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let max_ops = store.limits().write_limit().operations;
    if count > max_ops {
        return Err(Error::InvalidArgument(
            "TKV1 batch operation count exceeds store write limit",
        ));
    }

    let mut pos = 8usize;
    let mut ops = Vec::with_capacity(count.min(256));
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| Error::Corruption("truncated TKV1 operation tag".into()))?;
        pos += 1;
        if pos + 4 > bytes.len() {
            return Err(Error::Corruption("truncated TKV1 key length".into()));
        }
        let klen = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if klen > MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("TKV1 key exceeds max key bytes"));
        }
        let key_end = pos
            .checked_add(klen)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| Error::Corruption("truncated TKV1 key bytes".into()))?;
        let key = &bytes[pos..key_end];
        pos = key_end;
        if !key.starts_with(TABLE_KEY_PREFIX) {
            return Err(Error::InvalidArgument(
                "TKV1 key must start with \\x82tbl/ namespace prefix",
            ));
        }
        total_bytes = total_bytes.saturating_add(klen);

        match tag {
            OP_PUT => {
                if pos + 4 > bytes.len() {
                    return Err(Error::Corruption("truncated TKV1 value length".into()));
                }
                let vlen = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if vlen > MAX_VALUE_BYTES {
                    return Err(Error::InvalidArgument("TKV1 value exceeds max value bytes"));
                }
                let val_end = pos
                    .checked_add(vlen)
                    .filter(|&end| end <= bytes.len())
                    .ok_or_else(|| Error::Corruption("truncated TKV1 value bytes".into()))?;
                let val = &bytes[pos..val_end];
                pos = val_end;
                total_bytes = total_bytes.saturating_add(vlen);
                ops.push(TableKvOp::Put(key, val));
            }
            OP_DELETE => {
                ops.push(TableKvOp::Delete(key));
            }
            _ => {
                return Err(Error::Corruption("unknown TKV1 operation tag".into()));
            }
        }
    }

    if pos != bytes.len() {
        return Err(Error::Corruption("trailing bytes in TKV1 batch".into()));
    }
    let cost = WriteCost {
        operations: ops.len(),
        bytes: total_bytes,
    };
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::InvalidArgument(
            "TKV1 batch write cost exceeds store write limit",
        ));
    }
    Ok(ops)
}

pub(crate) fn apply_ops_to_store(store: &Store, ops: &[TableKvOp<'_>]) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    store.transaction_wait(Duration::from_secs(10), |tx| {
        for op in ops {
            match op {
                TableKvOp::Put(k, v) => tx.put(k, v)?,
                TableKvOp::Delete(k) => tx.delete(k)?,
            }
        }
        Ok(())
    })
}

pub(crate) struct TableKvPreparedStage {
    payload: bytes::Bytes,
    encoded: [u8; Decision::HEADER_BYTES + TABLE_KV_MUTATION_BYTES],
    _memory: MemoryLease,
}

impl TableKvPreparedStage {
    pub(crate) fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (1, &mut self.encoded, self.payload.as_ref())
    }
}

pub(crate) struct TableKvPreparedContext;

impl TableKvPreparedContext {
    pub(crate) fn project(
        &self,
        store: &Arc<Store>,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        project(store, payload, record, Decision::decode(record)?)
    }
}

pub(crate) fn prepare_batch(
    store: &Store,
    table_id: u64,
    encoded_ops: bytes::Bytes,
) -> Result<(TableKvPreparedStage, TableKvPreparedContext)> {
    let ops = decode_tkv1(store, &encoded_ops)?;
    let op_count = u32::try_from(ops.len())
        .map_err(|_| Error::InvalidArgument("TKV1 operation count exceeds u32"))?;
    let payload_len = u32::try_from(encoded_ops.len())
        .map_err(|_| Error::InvalidArgument("TKV1 payload length exceeds u32"))?;
    drop(ops);

    let memory = store.reserve_memory(encoded_ops.len() + 256)?;
    let mut encoded = [0u8; Decision::HEADER_BYTES + TABLE_KV_MUTATION_BYTES];
    let dst = &mut encoded[Decision::HEADER_BYTES..];
    dst[..4].copy_from_slice(TABLE_KV_MUTATION_MAGIC);
    dst[4..12].copy_from_slice(&table_id.to_be_bytes());
    dst[12..16].copy_from_slice(&payload_len.to_be_bytes());
    dst[16..20].copy_from_slice(&op_count.to_be_bytes());

    Ok((
        TableKvPreparedStage {
            payload: encoded_ops,
            encoded,
            _memory: memory,
        },
        TableKvPreparedContext,
    ))
}

fn decode_mutation_header(mutation: &[u8]) -> Result<(u64, usize, usize)> {
    if mutation.len() != TABLE_KV_MUTATION_BYTES || !mutation.starts_with(TABLE_KV_MUTATION_MAGIC) {
        return Err(Error::Corruption(
            "invalid TKV1 approval mutation header".into(),
        ));
    }
    let table_id = u64::from_be_bytes(mutation[4..12].try_into().unwrap());
    let payload_len = u32::from_be_bytes(mutation[12..16].try_into().unwrap()) as usize;
    let op_count = u32::from_be_bytes(mutation[16..20].try_into().unwrap()) as usize;
    Ok((table_id, payload_len, op_count))
}

pub(crate) fn project(
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<()> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "TKV1 projection received proof from another Store".into(),
        ));
    }
    let (_table_id, payload_len, op_count) = decode_mutation_header(decision.mutation)?;
    if payload_len == 0
        || record.payload_bytes() != payload_len as u64
        || payload_len > store.limits().max_transfer_bytes
    {
        return Err(Error::Corruption(
            "TKV1 approval payload length outside bound".into(),
        ));
    }
    let _memory = store.reserve_memory(payload_len + 256)?;
    let mut raw = vec![0u8; payload_len];
    payload.read(&mut raw)?;
    let ops = decode_tkv1(store, &raw)?;
    if ops.len() != op_count {
        return Err(Error::Corruption(
            "TKV1 payload operation count disagrees with decision header".into(),
        ));
    }
    apply_ops_to_store(store, &ops)
}

pub(crate) fn checkpoint<'store>(
    tx: Transaction<'store>,
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "TKV1 checkpoint belongs to another Store".into(),
        ));
    }
    let (_table_id, payload_len, _op_count) = decode_mutation_header(decision.mutation)?;
    if payload_len == 0 || record.payload_bytes() != payload_len as u64 {
        return Err(Error::Corruption(
            "TKV1 checkpoint payload length mismatch".into(),
        ));
    }
    // TKV1 batches were atomically projected onto `store` in `project` / `recover`.
    Ok((tx, true))
}
