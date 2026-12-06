//! Tier 1 Approval Journal projection, validation, and checkpointing for `b"TKV1"` table KV batches.

use contracts::{
    auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX,
    },
    table::{TABLE_KEY_PREFIX, TKV1_MAGIC},
};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use volume::{
    KvOp, PAGE_BYTES, SEGMENT_BYTES, Store, Transaction,
    budget::{MemoryLease, WriteCost},
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
    journal::{
        Record,
        approval::{Decision, Payload},
    },
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
};

pub(crate) const TABLE_KV_MUTATION_BYTES: usize = 4 + 8 + 4 + 4;
const GLOBAL_SCHEMA_TABLES_PREFIX: &[u8] = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x00/meta/tables/";
const LOCAL_SCHEMA_KEY_LEN: usize = TABLE_KEY_PREFIX.len() + 8 + b"/meta/schema".len();

fn is_ddl_schema_key(key: &[u8]) -> bool {
    key.starts_with(GLOBAL_SCHEMA_TABLES_PREFIX)
        || (key.starts_with(TABLE_KEY_PREFIX)
            && key.len() == LOCAL_SCHEMA_KEY_LEN
            && key.ends_with(b"/meta/schema"))
}

fn is_auto_rag_kv_key(key: &[u8]) -> bool {
    key.starts_with(AUTO_RAG_POLICY_PREFIX)
        || key.starts_with(AUTO_RAG_STATS_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
}

pub(crate) fn is_allowed_tkv1_kv_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || branch::keys::is_internal_branch_key(key)
        || is_auto_rag_kv_key(key)
}

fn is_cow_gen_key(key: &[u8]) -> bool {
    is_ddl_schema_key(key)
        || key.starts_with(branch::keys::HIST)
        || key.starts_with(branch::keys::PIN)
        || key == branch::keys::MAIN_LAST_GEN
}

const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;
const OP_EXTENT_PUT: u8 = 3;

pub(crate) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(TKV1_MAGIC)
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

struct Tkv1Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Tkv1Cursor<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn read_u8(&mut self, err: &'static str) -> Result<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| Error::Corruption(err.into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32_be(&mut self, err: &'static str) -> Result<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(Error::Corruption(err.into()));
        }
        let val = model::binary::read_u32_be(&self.bytes[self.pos..self.pos + 4])?;
        self.pos += 4;
        Ok(val)
    }

    fn read_slice(&mut self, len: usize, err: &'static str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| Error::Corruption(err.into()))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_key(&mut self) -> Result<&'a [u8]> {
        let klen = self.read_u32_be("truncated TKV1 key length")? as usize;
        if klen > MAX_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "TKV1 key exceeds max key bytes".into(),
            ));
        }
        self.read_slice(klen, "truncated TKV1 key bytes")
    }

    fn finish(self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(Error::Corruption("trailing bytes in TKV1 batch".into()));
        }
        Ok(())
    }
}

fn validate_tkv1_header(store: &Store, bytes: &[u8]) -> Result<(usize, usize)> {
    if bytes.len() > store.limits().max_transfer_bytes {
        return Err(Error::InvalidArgument(
            "TKV1 batch exceeds store transfer limit".into(),
        ));
    }
    if bytes.len() < 8 || &bytes[..4] != TKV1_MAGIC {
        return Err(Error::Corruption("invalid TKV1 batch header".into()));
    }
    let count = model::binary::read_u32_be(&bytes[4..8])? as usize;
    let max_ops = store.limits().write_limit().operations;
    if count > max_ops {
        return Err(Error::InvalidArgument(
            "TKV1 batch operation count exceeds store write limit".into(),
        ));
    }
    let max_extent_bytes = store
        .limits()
        .max_transfer_bytes
        .min((SEGMENT_BYTES - PAGE_BYTES as u64) as usize);
    Ok((count, max_extent_bytes))
}

fn decode_put_op<'a>(
    cursor: &mut Tkv1Cursor<'a>,
    key: &'a [u8],
    cost: &mut WriteCost,
) -> Result<TableKvOp<'a>> {
    if !is_allowed_tkv1_kv_key(key) {
        return Err(Error::InvalidArgument(
            "TKV1 OP_PUT key must belong to \\x82tbl/, \\x82rag_*, or branch namespace".into(),
        ));
    }
    let vlen = cursor.read_u32_be("truncated TKV1 value length")? as usize;
    if vlen > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "TKV1 value exceeds max value bytes".into(),
        ));
    }
    let val = cursor.read_slice(vlen, "truncated TKV1 value bytes")?;
    cost.operations = cost.operations.saturating_add(1);
    cost.bytes = cost.bytes.saturating_add(vlen);
    Ok(TableKvOp::Put(key, val))
}

fn decode_delete_op<'a>(key: &'a [u8], cost: &mut WriteCost) -> Result<TableKvOp<'a>> {
    if !is_allowed_tkv1_kv_key(key) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "TKV1 OP_DELETE key must belong to \\x82tbl/, \\x82ext/, \\x82rag_*, or branch namespace"
                .into(),
        ));
    }
    cost.operations = cost.operations.saturating_add(1);
    Ok(TableKvOp::Delete(key))
}

fn decode_extent_put_op<'a>(
    cursor: &mut Tkv1Cursor<'a>,
    key: &'a [u8],
    max_extent_bytes: usize,
    cost: &mut WriteCost,
) -> Result<TableKvOp<'a>> {
    if !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "TKV1 OP_EXTENT_PUT key must start with \\x82ext/ namespace prefix".into(),
        ));
    }
    if cursor.pos + 8 > cursor.bytes.len() {
        return Err(Error::Corruption(
            "truncated TKV1 extent flags or length".into(),
        ));
    }
    let flags = cursor.read_u32_be("truncated TKV1 extent flags or length")?;
    let plen = cursor.read_u32_be("truncated TKV1 extent flags or length")? as usize;
    if plen == 0 {
        return Err(Error::InvalidArgument(
            "TKV1 extent payload must be non-empty".into(),
        ));
    }
    if plen > max_extent_bytes {
        return Err(Error::InvalidArgument(
            "TKV1 extent payload exceeds store transfer or segment limit".into(),
        ));
    }
    let payload = cursor.read_slice(plen, "truncated TKV1 extent payload")?;
    cost.operations = cost.operations.saturating_add(2);
    cost.bytes = cost
        .bytes
        .saturating_add(plen)
        .saturating_add(EXTENT_REF_ENCODED_BYTES);
    Ok(TableKvOp::ExtentPut {
        key,
        flags,
        payload,
    })
}

pub(crate) fn decode_tkv1<'a>(store: &Store, bytes: &'a [u8]) -> Result<Vec<TableKvOp<'a>>> {
    let (count, max_extent_bytes) = validate_tkv1_header(store, bytes)?;
    let mut cursor = Tkv1Cursor::new(bytes, 8);
    let mut ops = Vec::with_capacity(count.min(256));
    let mut cost = WriteCost {
        operations: 0,
        bytes: 0,
    };

    for _ in 0..count {
        let tag = cursor.read_u8("truncated TKV1 operation tag")?;
        let key = cursor.read_key()?;
        cost.bytes = cost.bytes.saturating_add(key.len());

        let op = match tag {
            OP_PUT => decode_put_op(&mut cursor, key, &mut cost)?,
            OP_DELETE => decode_delete_op(key, &mut cost)?,
            OP_EXTENT_PUT => decode_extent_put_op(&mut cursor, key, max_extent_bytes, &mut cost)?,
            _ => return Err(Error::Corruption("unknown TKV1 operation tag".into())),
        };
        ops.push(op);
    }

    cursor.finish()?;
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::InvalidArgument(
            "TKV1 batch write cost exceeds store write limit".into(),
        ));
    }
    Ok(ops)
}

pub(crate) fn apply_ops_to_store(store: &Store, ops: &[TableKvOp<'_>]) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    // DDL schema and COW branch generation/pin/history mutations must advance
    // `store.generation()` on every replica so caches and `as_of` snapshots stay coherent.
    let needs_cow = ops.iter().any(|op| match op {
        TableKvOp::ExtentPut { .. } => true,
        TableKvOp::Put(k, _) | TableKvOp::Delete(k) => is_cow_gen_key(k),
    });
    if !needs_cow {
        let mut kv_ops = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                TableKvOp::Put(k, v) => kv_ops.push(KvOp::Put(k, v)),
                TableKvOp::Delete(k) => kv_ops.push(KvOp::Delete(k)),
                TableKvOp::ExtentPut { .. } => unreachable!(),
            }
        }
        return store.commit_kv_ops(&kv_ops, Duration::from_secs(10));
    }
    let puts_pin = ops
        .iter()
        .any(|op| matches!(op, TableKvOp::Put(k, _) if k.starts_with(branch::keys::PIN)));
    let deletes_pin = ops
        .iter()
        .any(|op| matches!(op, TableKvOp::Delete(k) if k.starts_with(branch::keys::PIN)));
    if puts_pin {
        crate::branch::pin_cache_for_store(store.id()).note_pin_created();
    }
    let res = store.transaction_wait(Duration::from_secs(10), |tx| {
        for op in ops {
            match op {
                TableKvOp::Put(k, v) => tx.put(k, v)?,
                TableKvOp::Delete(k) => tx.delete(k)?,
                TableKvOp::ExtentPut {
                    key,
                    flags,
                    payload,
                } => {
                    let byte_len =
                        model::binary::checked_u32_len(payload.len(), "TKV1 extent payload")?;
                    let addr = tx.append_bytes(payload)?;
                    let ext = ExtentRef {
                        address: addr,
                        byte_len,
                        flags: *flags,
                    };
                    tx.put(key, &ext.encode())?;
                }
            }
        }
        Ok(())
    });
    if (res.is_err() && puts_pin) || (res.is_ok() && deletes_pin) {
        crate::branch::pin_cache_for_store(store.id()).note_pin_deleted();
    }
    res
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
        .map_err(|_| Error::InvalidArgument("TKV1 operation count exceeds u32".into()))?;
    let payload_len = u32::try_from(encoded_ops.len())
        .map_err(|_| Error::InvalidArgument("TKV1 payload length exceeds u32".into()))?;
    drop(ops);

    let memory = store.reserve_memory(encoded_ops.len() + 256)?;
    let mut encoded = [0u8; Decision::HEADER_BYTES + TABLE_KV_MUTATION_BYTES];
    let dst = &mut encoded[Decision::HEADER_BYTES..];
    dst[..4].copy_from_slice(TKV1_MAGIC);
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
    if mutation.len() != TABLE_KV_MUTATION_BYTES || !mutation.starts_with(TKV1_MAGIC) {
        return Err(Error::Corruption(
            "invalid TKV1 approval mutation header".into(),
        ));
    }
    let table_id = model::binary::read_u64_be(&mutation[4..12])?;
    let payload_len = model::binary::read_u32_be(&mutation[12..16])? as usize;
    let op_count = model::binary::read_u32_be(&mutation[16..20])? as usize;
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
        approval::Runtime,
        gc::{OnlineGcConfig, OnlineGcEngine},
    };
    use bytes::Bytes;
    use contracts::{agent::OnlineGcRequest, replication::AuthorityTerm};
    use replication::{
        ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
        QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
    };
    use volume::Limits;

    /// Deliver the leader's commit to the follower, as its next replicated message would.
    fn learn_commit(applier: &ReplicaApplier, coord: &QuorumCoordinator) -> Result<()> {
        applier
            .replicated_log()
            .commit_through(coord.committed_order())
            .map(drop)
    }

    enum BatchOp<'a> {
        Put(&'a [u8], &'a [u8]),
        Delete(&'a [u8]),
        ExtentPut(&'a [u8], u32, &'a [u8]),
    }

    fn encode_batch(ops: &[BatchOp<'_>]) -> Bytes {
        let mut out = Vec::new();
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(
            &model::binary::checked_u32_len(ops.len(), "tkv1 op count")
                .unwrap()
                .to_be_bytes(),
        );
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    out.push(OP_PUT);
                    out.extend_from_slice(
                        &model::binary::checked_u32_len(k.len(), "tkv1 put key")
                            .unwrap()
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(k);
                    out.extend_from_slice(
                        &model::binary::checked_u32_len(v.len(), "tkv1 put value")
                            .unwrap()
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(v);
                }
                BatchOp::Delete(k) => {
                    out.push(OP_DELETE);
                    out.extend_from_slice(
                        &model::binary::checked_u32_len(k.len(), "tkv1 delete key")
                            .unwrap()
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(k);
                }
                BatchOp::ExtentPut(k, flags, payload) => {
                    out.push(OP_EXTENT_PUT);
                    out.extend_from_slice(
                        &model::binary::checked_u32_len(k.len(), "tkv1 extent key")
                            .unwrap()
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(k);
                    out.extend_from_slice(&flags.to_be_bytes());
                    out.extend_from_slice(
                        &model::binary::checked_u32_len(payload.len(), "tkv1 extent payload")
                            .unwrap()
                            .to_be_bytes(),
                    );
                    out.extend_from_slice(payload);
                }
            }
        }
        Bytes::from(out)
    }

    #[test]
    fn tkv1_extent_put_validates_bounds_and_replicates_with_online_gc_reclaim() -> Result<()> {
        use crate::test_support::{DispatchWorkers, create_image, grp_id, rep_id};
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let (img_sa, img_p, img_f) = (
            create_image(dir.path(), "sa.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "p.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "f.img", 384 << 20, limits.clone())?,
        );

        let rt_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
        let ext_vec_key =
            b"\x82ext/vec/\x00\x00\x00\x00\x00\x00\x00\x01/\x00\x00\x00\x01/\x00\x00\x00\x00";
        let ext_raw_key =
            b"\x82ext/vraw/\x00\x00\x00\x00\x00\x00\x00\x01/\x00\x00\x00\x01/\x00\x00\x00\x00";
        let tbl_key = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/meta/spfresh_dir";

        for bad in [
            BatchOp::ExtentPut(tbl_key, 1, b"x"),
            BatchOp::ExtentPut(ext_vec_key, 1, b""),
            BatchOp::Put(ext_vec_key, b"bad"),
        ] {
            assert!(matches!(
                rt_sa.commit_table_kv_batch(1, encode_batch(&[bad])),
                Err(Error::InvalidArgument(_))
            ));
        }

        let (payload_vec, payload_raw) = (vec![0x5Au8; 16 * 1024], vec![0xA5u8; 64 * 1024]);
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
        let (ext_vec, ext_raw) = (
            ExtentRef::decode(&snap.get(ext_vec_key)?.unwrap())?,
            ExtentRef::decode(&snap.get(ext_raw_key)?.unwrap())?,
        );
        assert_eq!((ext_vec.flags, ext_raw.flags), (1, 2));
        let (mut got_vec, mut got_raw_slice) = (vec![0u8; payload_vec.len()], vec![0u8; 1024]);
        let sub_addr = volume::Address {
            offset: ext_raw.address.offset + 4096,
            ..ext_raw.address
        };
        snap.read_bytes_batch(&mut [
            (ext_vec.address, got_vec.as_mut_slice()),
            (sub_addr, got_raw_slice.as_mut_slice()),
        ])?;
        assert_eq!(
            (&got_vec, &got_raw_slice[..]),
            (&payload_vec, &payload_raw[4096..5120])
        );
        drop(snap);

        let gc = OnlineGcEngine::for_runtime(rt_sa.clone(), OnlineGcConfig::default())?;
        let r_live = gc.run_once(OnlineGcRequest::default())?;
        assert!(r_live.ran && r_live.reclaimed_bytes == 0);
        rt_sa.commit_table_kv_batch(
            1,
            encode_batch(&[BatchOp::Delete(ext_vec_key), BatchOp::Delete(ext_raw_key)]),
        )?;
        let r_reclaim = gc.run_once(OnlineGcRequest::default())?;
        assert!(r_reclaim.ran && r_reclaim.reclaimed_bytes >= SEGMENT_BYTES);
        drop((gc, rt_sa));

        let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
        let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
        rt_f.set_follower_mode();
        let (group, rep_p, rep_f) = (grp_id(21), rep_id(1), rep_id(2));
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
                client: applier_f.clone(),
            }],
            Arc::new(ReplState::new(rt_p.pool().raw_store())),
            ReplicatedLog::new(
                group,
                rep_p,
                &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
                Arc::new(CatchupLog::open(
                    dir.path().join("cl-p"),
                    rt_p.pool().raw_store(),
                    DEFAULT_MAX_CATCHUP_BYTES,
                )?),
            )?,
        )?;
        rt_p.attach_quorum(coord.clone())?;
        let workers = DispatchWorkers::start(&rt_p, 1);

        rt_p.commit_table_kv_batch(
            7,
            encode_batch(&[
                BatchOp::ExtentPut(ext_vec_key, 11, &payload_vec),
                BatchOp::ExtentPut(ext_raw_key, 22, &payload_raw),
            ]),
        )?;
        learn_commit(&applier_f, &coord)?;
        for rt in [&rt_p, &rt_f] {
            let snap = rt.pool().raw_store().snapshot()?;
            let (ev, er) = (
                ExtentRef::decode(&snap.get(ext_vec_key)?.unwrap())?,
                ExtentRef::decode(&snap.get(ext_raw_key)?.unwrap())?,
            );
            let (mut ov, mut or) = (vec![0u8; payload_vec.len()], vec![0u8; payload_raw.len()]);
            snap.read_bytes_batch(&mut [
                (ev.address, ov.as_mut_slice()),
                (er.address, or.as_mut_slice()),
            ])?;
            assert_eq!((ov, or), (payload_vec.clone(), payload_raw.clone()));
        }
        workers.shutdown()?;
        coord.shutdown();
        drop((coord, applier_f, rt_p, rt_f));

        let reopened_f = Runtime::open(std::slice::from_ref(&img_f), limits)?;
        let snap_f = reopened_f.pool().raw_store().snapshot()?;
        let ev = ExtentRef::decode(&snap_f.get(ext_vec_key)?.unwrap())?;
        let mut out_v = vec![0u8; payload_vec.len()];
        snap_f.read_bytes(ev.address, &mut out_v)?;
        assert_eq!(out_v, payload_vec);
        Ok(())
    }

    #[test]
    fn tkv1_pure_kv_uses_commit_kv_ops_wal_replay_and_linearizes_with_extent_put() -> Result<()> {
        use crate::test_support::{DispatchWorkers, create_image, grp_id, rep_id};
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let (img_sa, img_p, img_f) = (
            create_image(dir.path(), "kv-sa.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "kv-p.img", 384 << 20, limits.clone())?,
            create_image(dir.path(), "kv-f.img", 384 << 20, limits.clone())?,
        );

        let k1 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k1";
        let k2 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k2";
        let k3 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/r/k3";
        let ext_key =
            b"\x82ext/vec/\x00\x00\x00\x00\x00\x00\x00\x01/\x00\x00\x00\x01/\x00\x00\x00\x00";
        let ext_payload = vec![0x3Eu8; 16 * 1024];

        // 1. Standalone: empty no-op + pure KV commit_kv_ops + drop without flush + WAL replay.
        {
            let rt_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
            apply_ops_to_store(&rt_sa.pool().raw_store(), &[])?;
            rt_sa.commit_table_kv_batch(
                1,
                encode_batch(&[BatchOp::Put(k1, b"v1"), BatchOp::Put(k2, b"v2")]),
            )?;
            rt_sa.commit_table_kv_batch(
                1,
                encode_batch(&[
                    BatchOp::Put(k1, b"v1-next"),
                    BatchOp::Delete(k2),
                    BatchOp::Put(k3, b"v3"),
                ]),
            )?;
            assert!(rt_sa.pool().raw_store().overlay_pending_ops() > 0);
        }
        let reopened_sa = Runtime::open(std::slice::from_ref(&img_sa), limits.clone())?;
        let snap_sa = reopened_sa.pool().raw_store().snapshot()?;
        assert_eq!(
            snap_sa.get_with(k1, |v| Ok(v.to_vec()))?,
            Some(b"v1-next".to_vec())
        );
        assert!(snap_sa.get(k2)?.is_none());
        assert_eq!(
            snap_sa.get_with(k3, |v| Ok(v.to_vec()))?,
            Some(b"v3".to_vec())
        );
        drop((snap_sa, reopened_sa));

        // 2. Replicated quorum: pure KV -> overlay WAL on primary & follower, ExtentPut -> CoW
        //    linearization, then another pure KV -> overlay WAL, drop without flush & reopen both.
        {
            let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
            let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
            rt_f.set_follower_mode();
            let (group, rep_p, rep_f) = (grp_id(22), rep_id(1), rep_id(2));
            let applier_f = Arc::new(ReplicaApplier::new(
                group,
                rep_f,
                rt_f.clone(),
                Arc::new(ReplState::new(rt_f.pool().raw_store())),
                Arc::new(CatchupLog::open(
                    dir.path().join("cl-kv-f"),
                    rt_f.pool().raw_store(),
                    DEFAULT_MAX_CATCHUP_BYTES,
                )?),
            )?);
            let coord = QuorumCoordinator::new(
                QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
                vec![QuorumPeer {
                    replica: rep_f,
                    node: "follower".into(),
                    client: applier_f.clone(),
                }],
                Arc::new(ReplState::new(rt_p.pool().raw_store())),
                ReplicatedLog::new(
                    group,
                    rep_p,
                    &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
                    Arc::new(CatchupLog::open(
                        dir.path().join("cl-kv-p"),
                        rt_p.pool().raw_store(),
                        DEFAULT_MAX_CATCHUP_BYTES,
                    )?),
                )?,
            )?;
            rt_p.attach_quorum(coord.clone())?;
            let workers = DispatchWorkers::start(&rt_p, 1);

            rt_p.commit_table_kv_batch(
                7,
                encode_batch(&[BatchOp::Put(k1, b"rep-v1"), BatchOp::Put(k2, b"rep-v2")]),
            )?;
            learn_commit(&applier_f, &coord)?;
            assert!(rt_p.pool().raw_store().overlay_pending_ops() > 0);
            assert!(rt_f.pool().raw_store().overlay_pending_ops() > 0);

            rt_p.commit_table_kv_batch(
                7,
                encode_batch(&[
                    BatchOp::ExtentPut(ext_key, 9, &ext_payload),
                    BatchOp::Delete(k2),
                ]),
            )?;
            learn_commit(&applier_f, &coord)?;
            assert_eq!(rt_p.pool().raw_store().overlay_pending_ops(), 0);
            assert_eq!(rt_f.pool().raw_store().overlay_pending_ops(), 0);

            rt_p.commit_table_kv_batch(7, encode_batch(&[BatchOp::Put(k3, b"post-extent")]))?;
            learn_commit(&applier_f, &coord)?;
            assert!(rt_p.pool().raw_store().overlay_pending_ops() > 0);
            assert!(rt_f.pool().raw_store().overlay_pending_ops() > 0);

            // Replicated DDL schema mutation must advance generation on primary and follower.
            let schema_k = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x07/meta/schema";
            let gen_p_before = rt_p.pool().raw_store().generation()?;
            let gen_f_before = rt_f.pool().raw_store().generation()?;
            rt_p.commit_table_kv_batch(7, encode_batch(&[BatchOp::Delete(schema_k)]))?;
            learn_commit(&applier_f, &coord)?;
            assert_eq!(rt_p.pool().raw_store().overlay_pending_ops(), 0);
            assert_eq!(rt_f.pool().raw_store().overlay_pending_ops(), 0);
            assert!(rt_p.pool().raw_store().generation()? > gen_p_before);
            assert!(rt_f.pool().raw_store().generation()? > gen_f_before);

            rt_p.commit_table_kv_batch(7, encode_batch(&[BatchOp::Put(k3, b"post-extent")]))?;
            learn_commit(&applier_f, &coord)?;
            assert!(rt_p.pool().raw_store().overlay_pending_ops() > 0);
            assert!(rt_f.pool().raw_store().overlay_pending_ops() > 0);

            workers.shutdown()?;
            coord.shutdown();
        }

        for img in [&img_p, &img_f] {
            let reopened = Runtime::open(std::slice::from_ref(img), limits.clone())?;
            let snap = reopened.pool().raw_store().snapshot()?;
            assert_eq!(
                snap.get_with(k1, |v| Ok(v.to_vec()))?,
                Some(b"rep-v1".to_vec())
            );
            assert!(snap.get(k2)?.is_none());
            assert_eq!(
                snap.get_with(k3, |v| Ok(v.to_vec()))?,
                Some(b"post-extent".to_vec())
            );
            let ext = ExtentRef::decode(&snap.get(ext_key)?.unwrap())?;
            assert_eq!(ext.flags, 9);
            let mut got = vec![0u8; ext_payload.len()];
            snap.read_bytes(ext.address, &mut got)?;
            assert_eq!(got, ext_payload);
        }
        Ok(())
    }
}
