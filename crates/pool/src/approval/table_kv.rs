//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES, Store, Transaction,
    budget::{MemoryLease, WriteCost},
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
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
const OP_EXTENT_PUT: u8 = 3;

pub(crate) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(TABLE_KV_MUTATION_MAGIC)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableKvOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
    ExtentPut {
        key: &'a [u8],
        flags: u32,
        payload: &'a [u8],
    },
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

    let max_extent_bytes = store
        .limits()
        .max_transfer_bytes
        .min((SEGMENT_BYTES - PAGE_BYTES as u64) as usize);

    let mut pos = 8usize;
    let mut ops = Vec::with_capacity(count.min(256));
    let mut tx_op_count = 0usize;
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
        total_bytes = total_bytes.saturating_add(klen);

        match tag {
            OP_PUT => {
                if !key.starts_with(TABLE_KEY_PREFIX) {
                    return Err(Error::InvalidArgument(
                        "TKV1 OP_PUT key must start with \\x82tbl/ namespace prefix",
                    ));
                }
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
                tx_op_count = tx_op_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(vlen);
                ops.push(TableKvOp::Put(key, val));
            }
            OP_DELETE => {
                if !key.starts_with(TABLE_KEY_PREFIX) && !key.starts_with(EXTENT_REF_PREFIX) {
                    return Err(Error::InvalidArgument(
                        "TKV1 OP_DELETE key must start with \\x82tbl/ or \\x82ext/ prefix",
                    ));
                }
                tx_op_count = tx_op_count.saturating_add(1);
                ops.push(TableKvOp::Delete(key));
            }
            OP_EXTENT_PUT => {
                if !key.starts_with(EXTENT_REF_PREFIX) {
                    return Err(Error::InvalidArgument(
                        "TKV1 OP_EXTENT_PUT key must start with \\x82ext/ namespace prefix",
                    ));
                }
                if pos + 8 > bytes.len() {
                    return Err(Error::Corruption(
                        "truncated TKV1 extent flags or length".into(),
                    ));
                }
                let flags = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap());
                let plen = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if plen == 0 {
                    return Err(Error::InvalidArgument(
                        "TKV1 extent payload must be non-empty",
                    ));
                }
                if plen > max_extent_bytes {
                    return Err(Error::InvalidArgument(
                        "TKV1 extent payload exceeds store transfer or segment limit",
                    ));
                }
                let payload_end = pos
                    .checked_add(plen)
                    .filter(|&end| end <= bytes.len())
                    .ok_or_else(|| Error::Corruption("truncated TKV1 extent payload".into()))?;
                let payload = &bytes[pos..payload_end];
                pos = payload_end;
                tx_op_count = tx_op_count.saturating_add(2);
                total_bytes = total_bytes
                    .saturating_add(plen)
                    .saturating_add(EXTENT_REF_ENCODED_BYTES);
                ops.push(TableKvOp::ExtentPut {
                    key,
                    flags,
                    payload,
                });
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
        operations: tx_op_count,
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
                TableKvOp::ExtentPut {
                    key,
                    flags,
                    payload,
                } => {
                    let addr = tx.append_bytes(payload)?;
                    let ext = ExtentRef {
                        address: addr,
                        byte_len: payload.len() as u32,
                        flags: *flags,
                    };
                    tx.put(key, &ext.encode())?;
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Pool,
        approval::Runtime,
        gc::{OnlineGcConfig, OnlineGcEngine},
        replication::{
            CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer,
            ReplState, ReplicaApplier,
        },
    };
    use bytes::Bytes;
    use contracts::{
        agent::OnlineGcRequest,
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    };
    use std::thread;
    use volume::Limits;

    enum BatchOp<'a> {
        Put(&'a [u8], &'a [u8]),
        Delete(&'a [u8]),
        ExtentPut(&'a [u8], u32, &'a [u8]),
    }

    fn encode_batch(ops: &[BatchOp<'_>]) -> Bytes {
        let mut out = Vec::new();
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(&(ops.len() as u32).to_be_bytes());
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    out.push(OP_PUT);
                    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    out.extend_from_slice(k);
                    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
                    out.extend_from_slice(v);
                }
                BatchOp::Delete(k) => {
                    out.push(OP_DELETE);
                    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    out.extend_from_slice(k);
                }
                BatchOp::ExtentPut(k, flags, payload) => {
                    out.push(OP_EXTENT_PUT);
                    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    out.extend_from_slice(k);
                    out.extend_from_slice(&flags.to_be_bytes());
                    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    out.extend_from_slice(payload);
                }
            }
        }
        Bytes::from(out)
    }

    #[test]
    fn tkv1_extent_put_validates_bounds_and_replicates_with_online_gc_reclaim() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let img_sa = dir.path().join("sa.img");
        let img_p = dir.path().join("p.img");
        let img_f = dir.path().join("f.img");
        for p in [&img_sa, &img_p, &img_f] {
            drop(Pool::create_image(p, 384 << 20, limits.clone())?);
        }

        // 1. Standalone validation + OnlineGcEngine protect/reclaim on `\x82ext/` extents.
        let rt_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
        let ext_vec_key =
            b"\x82ext/vec/\x00\x00\x00\x00\x00\x00\x00\x01/\x00\x00\x00\x01/\x00\x00\x00\x00";
        let ext_raw_key =
            b"\x82ext/vraw/\x00\x00\x00\x00\x00\x00\x00\x01/\x00\x00\x00\x01/\x00\x00\x00\x00";
        let tbl_key = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/meta/spfresh_dir";

        // Reject OP_EXTENT_PUT on `\x82tbl/` and empty payload; reject OP_PUT on `\x82ext/`.
        assert!(matches!(
            rt_sa.commit_table_kv_batch(1, encode_batch(&[BatchOp::ExtentPut(tbl_key, 1, b"x")])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            rt_sa
                .commit_table_kv_batch(1, encode_batch(&[BatchOp::ExtentPut(ext_vec_key, 1, b"")])),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            rt_sa.commit_table_kv_batch(1, encode_batch(&[BatchOp::Put(ext_vec_key, b"bad")])),
            Err(Error::InvalidArgument(_))
        ));

        let payload_vec = vec![0x5Au8; 16 * 1024];
        let payload_raw = vec![0xA5u8; 64 * 1024];
        rt_sa.commit_table_kv_batch(
            1,
            encode_batch(&[
                BatchOp::ExtentPut(ext_vec_key, 1, &payload_vec),
                BatchOp::ExtentPut(ext_raw_key, 2, &payload_raw),
                BatchOp::Put(tbl_key, b"dir-v1"),
            ]),
        )?;
        rt_sa.pool().raw_store().seal_active_data_segments()?;

        let snap = rt_sa.pool().raw_store().snapshot()?;
        let ext_vec = ExtentRef::decode(&snap.get(ext_vec_key)?.unwrap())?;
        let ext_raw = ExtentRef::decode(&snap.get(ext_raw_key)?.unwrap())?;
        assert_eq!(ext_vec.flags, 1);
        assert_eq!(ext_raw.flags, 2);
        let mut got_vec = vec![0u8; payload_vec.len()];
        let mut got_raw_slice = vec![0u8; 1024];
        let sub_addr = volume::Address {
            offset: ext_raw.address.offset + 4096,
            ..ext_raw.address
        };
        snap.read_bytes_batch(&mut [
            (ext_vec.address, got_vec.as_mut_slice()),
            (sub_addr, got_raw_slice.as_mut_slice()),
        ])?;
        assert_eq!(got_vec, payload_vec);
        assert_eq!(got_raw_slice, &payload_raw[4096..5120]);
        drop(snap);

        let gc = OnlineGcEngine::for_runtime(rt_sa.clone(), OnlineGcConfig::default())?;
        let r_live = gc.run_once(OnlineGcRequest::default())?;
        assert!(r_live.ran);
        assert_eq!(r_live.reclaimed_bytes, 0);

        // Delete both `\x82ext/` keys via TKV1 OP_DELETE and verify OnlineGcEngine reclaims segment.
        rt_sa.commit_table_kv_batch(
            1,
            encode_batch(&[BatchOp::Delete(ext_vec_key), BatchOp::Delete(ext_raw_key)]),
        )?;
        let r_reclaim = gc.run_once(OnlineGcRequest::default())?;
        assert!(r_reclaim.ran);
        assert!(
            r_reclaim.reclaimed_bytes >= SEGMENT_BYTES,
            "expected OnlineGcEngine to reclaim deleted TKV1 extent segment, got {r_reclaim:?}"
        );
        drop(gc);
        drop(rt_sa);

        // 2. Quorum Primary -> Follower replication of TKV1 OP_EXTENT_PUT + crash replay.
        let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
        let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
        rt_f.set_follower_mode();

        let group = ReplicaGroupId([21; 16]);
        let rep_p = ReplicaId([1; 16]);
        let rep_f = ReplicaId([2; 16]);
        let applier_f = Arc::new(ReplicaApplier::new(
            group,
            rep_f,
            rt_f.clone(),
            Arc::new(ReplState::new(rt_f.pool().raw_store())),
            Arc::new(CatchupLog::open(
                dir.path().join("cl-f"),
                rt_f.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?);
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: rep_f,
                node: "follower".into(),
                client: applier_f,
            }],
            Arc::new(ReplState::new(rt_p.pool().raw_store())),
            Arc::new(CatchupLog::open(
                dir.path().join("cl-p"),
                rt_p.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
            0,
            AuthorityTerm::ZERO,
        )?;
        rt_p.attach_quorum(coord.clone())?;

        let rt_worker = rt_p.clone();
        let worker = thread::spawn(move || -> Result<()> {
            while !rt_worker.is_closed_and_idle()? {
                match rt_worker.dispatch_batch(Duration::from_millis(10)) {
                    Ok(_) => {}
                    Err(Error::OutcomeUnknown(_)) => break,
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        });

        rt_p.commit_table_kv_batch(
            7,
            encode_batch(&[
                BatchOp::ExtentPut(ext_vec_key, 11, &payload_vec),
                BatchOp::ExtentPut(ext_raw_key, 22, &payload_raw),
            ]),
        )?;
        for rt in [&rt_p, &rt_f] {
            let snap = rt.pool().raw_store().snapshot()?;
            let e_v = ExtentRef::decode(&snap.get(ext_vec_key)?.unwrap())?;
            let e_r = ExtentRef::decode(&snap.get(ext_raw_key)?.unwrap())?;
            let mut out_v = vec![0u8; payload_vec.len()];
            let mut out_r = vec![0u8; payload_raw.len()];
            snap.read_bytes_batch(&mut [
                (e_v.address, out_v.as_mut_slice()),
                (e_r.address, out_r.as_mut_slice()),
            ])?;
            assert_eq!(out_v, payload_vec);
            assert_eq!(out_r, payload_raw);
        }

        rt_p.close_admission()?;
        worker.join().expect("dispatch worker panicked")?;
        coord.shutdown();
        drop((coord, rt_p, rt_f));

        // Crash reopen without checkpointing on Follower verifies local extent materialization.
        let reopened_f = Runtime::open(std::slice::from_ref(&img_f), limits)?;
        let snap_f = reopened_f.pool().raw_store().snapshot()?;
        let e_v = ExtentRef::decode(&snap_f.get(ext_vec_key)?.unwrap())?;
        let mut out_v = vec![0u8; payload_vec.len()];
        snap_f.read_bytes(e_v.address, &mut out_v)?;
        assert_eq!(out_v, payload_vec);
        Ok(())
    }
}
