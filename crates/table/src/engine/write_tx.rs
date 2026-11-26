//! Staged key-value write overlay (`TKV1`) for atomic `TableEngine` mutations.

use crate::{
    engine::{StagedMutation, TableEngine, WriteContext},
    keys,
};
use contracts::table::TableId;
use model::{Error, Result};
use std::{collections::BTreeMap, time::Duration};
use volume::{
    Address, PAGE_BYTES, SEGMENT_BYTES, Snapshot, Store,
    extent::{EXTENT_REF_ENCODED_BYTES, EXTENT_REF_PREFIX, ExtentRef},
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
};

const TKV1_MAGIC: &[u8; 4] = b"TKV1";
const TKV1_OP_PUT: u8 = 1;
const TKV1_OP_DELETE: u8 = 2;
const TKV1_OP_EXTENT_PUT: u8 = 3;

#[derive(Clone, Debug)]
enum StagedValue {
    Put(Vec<u8>),
    ExtentPut { payload: Vec<u8>, flags: u32 },
    Delete,
}

impl StagedValue {
    fn as_slice(&self) -> Option<&[u8]> {
        match self {
            Self::Put(v) => Some(v.as_slice()),
            Self::ExtentPut { payload, .. } => Some(payload.as_slice()),
            Self::Delete => None,
        }
    }

    fn tx_ops(&self) -> usize {
        match self {
            Self::Put(_) | Self::Delete => 1,
            Self::ExtentPut { .. } => 2,
        }
    }
}

/// Loads and verifies a 1-hop `ExtentRef` from `snap` at `key`, returning `(ExtentRef, payload)`.
pub fn load_extent_snap(snap: &Snapshot, key: &[u8]) -> Result<(ExtentRef, Vec<u8>)> {
    let raw = snap.get(key)?.ok_or(Error::NotFound)?;
    let ext = ExtentRef::decode(&raw)?;
    let mut buf = vec![0u8; ext.byte_len as usize];
    snap.read_bytes(ext.address, &mut buf)?;
    Ok((ext, buf))
}

/// In-transaction KV overlay reading from an immutable `volume::Snapshot` and staging
/// `\x82tbl/` puts, `\x82ext/` 1-hop extent puts, and deletes for atomic commit via
/// `DurabilityBridge::commit_kv_ops` or `Store::transaction_wait`.
pub struct TableWriteTx {
    snapshot: Option<Snapshot>,
    staged: BTreeMap<Vec<u8>, StagedValue>,
    estimated_bytes: usize,
    tx_ops: usize,
}

impl TableWriteTx {
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
            staged: BTreeMap::new(),
            estimated_bytes: 8,
            tx_ops: 0,
        }
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.as_slice().map(<[u8]>::to_vec));
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        let Some(raw) = snap.get(key)? else {
            return Ok(None);
        };
        if key.starts_with(EXTENT_REF_PREFIX) {
            let ext = ExtentRef::decode(&raw)?;
            let mut buf = vec![0u8; ext.byte_len as usize];
            snap.read_bytes(ext.address, &mut buf)?;
            return Ok(Some(buf));
        }
        Ok(Some(raw.to_vec()))
    }

    /// Returns the logical payload byte length of an existing `\x82ext/` key without reading
    /// the physical extent payload from disk.
    pub fn extent_byte_len(&self, key: &[u8]) -> Result<Option<u64>> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(match entry {
                StagedValue::Put(v) => Some(v.len() as u64),
                StagedValue::ExtentPut { payload, .. } => Some(payload.len() as u64),
                StagedValue::Delete => None,
            });
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        let Some(raw) = snap.get(key)? else {
            return Ok(None);
        };
        let ext = ExtentRef::decode(&raw)?;
        Ok(Some(u64::from(ext.byte_len)))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        validate_table_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes",
            ));
        }
        self.stage_entry(key, StagedValue::Put(value.to_vec()));
        Ok(())
    }

    pub fn put_extent(&mut self, key: &[u8], payload: &[u8], flags: u32) -> Result<()> {
        validate_extent_key(key)?;
        if payload.is_empty() {
            return Err(Error::InvalidArgument(
                "table extent payload must be non-empty",
            ));
        }
        if (payload.len() as u64) > SEGMENT_BYTES - PAGE_BYTES as u64
            || u32::try_from(payload.len()).is_err()
        {
            return Err(Error::InvalidArgument(
                "table extent payload exceeds segment capacity",
            ));
        }
        self.stage_entry(
            key,
            StagedValue::ExtentPut {
                payload: payload.to_vec(),
                flags,
            },
        );
        Ok(())
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        validate_table_or_extent_key(key)?;
        self.stage_entry(key, StagedValue::Delete);
        Ok(())
    }

    pub fn delete_extent(&mut self, key: &[u8]) -> Result<()> {
        validate_extent_key(key)?;
        self.stage_entry(key, StagedValue::Delete);
        Ok(())
    }

    fn stage_entry(&mut self, key: &[u8], next: StagedValue) {
        let next_cost = entry_wire_len(key, &next);
        let next_ops = next.tx_ops();
        let (prev_cost, prev_ops) = self
            .staged
            .get(key)
            .map_or((0, 0), |old| (entry_wire_len(key, old), old.tx_ops()));
        self.staged.insert(key.to_vec(), next);
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        self.tx_ops = self.tx_ops - prev_ops + next_ops;
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        snap.read_bytes(address, output)
    }

    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }

    pub fn staged_len(&self) -> usize {
        self.staged.len()
    }

    pub fn staged_tx_ops(&self) -> usize {
        self.tx_ops
    }

    pub fn estimated_tkv1_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub fn drop_snapshot(&mut self) {
        self.snapshot.take();
    }

    pub fn staged_mutations(&self) -> Vec<StagedMutation<'_>> {
        self.staged
            .iter()
            .map(|(key, val)| StagedMutation {
                key: key.as_slice(),
                value: val.as_slice(),
            })
            .collect()
    }

    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.staged.len())
            .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32"))?;
        let mut out = Vec::with_capacity(self.estimated_bytes);
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());
        for (key, val) in &self.staged {
            let klen = u32::try_from(key.len())
                .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32"))?;
            match val {
                StagedValue::Put(bytes) => {
                    out.push(TKV1_OP_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let vlen = u32::try_from(bytes.len())
                        .map_err(|_| Error::InvalidArgument("TKV1 value length exceeds u32"))?;
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                StagedValue::ExtentPut { payload, flags } => {
                    out.push(TKV1_OP_EXTENT_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let plen = u32::try_from(payload.len())
                        .map_err(|_| Error::InvalidArgument("TKV1 extent length exceeds u32"))?;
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

    pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        store.transaction_wait(timeout, |tx| {
            for (key, val) in &self.staged {
                match val {
                    StagedValue::Put(bytes) => tx.put(key, bytes)?,
                    StagedValue::ExtentPut { payload, flags } => {
                        let addr = tx.append_bytes(payload)?;
                        let ext = ExtentRef {
                            address: addr,
                            byte_len: payload.len() as u32,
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

fn validate_table_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(keys::TABLE_KEY_PREFIX) {
        return Err(Error::InvalidArgument(
            "table write key must start with \\x82tbl/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn validate_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table extent key must start with \\x82ext/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table extent key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn validate_table_or_extent_key(key: &[u8]) -> Result<()> {
    if !key.starts_with(keys::TABLE_KEY_PREFIX) && !key.starts_with(EXTENT_REF_PREFIX) {
        return Err(Error::InvalidArgument(
            "table delete key must start with \\x82tbl/ or \\x82ext/ prefix",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "table write key exceeds volume max key bytes",
        ));
    }
    Ok(())
}

fn entry_wire_len(key: &[u8], value: &StagedValue) -> usize {
    match value {
        StagedValue::Put(v) => 1 + 4 + key.len() + 4 + v.len(),
        StagedValue::ExtentPut { payload, .. } => {
            1 + 4 + key.len() + 4 + 4 + payload.len() + EXTENT_REF_ENCODED_BYTES
        }
        StagedValue::Delete => 1 + 4 + key.len(),
    }
}

impl TableEngine {
    pub(crate) fn execute_write_tx<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.write_lock.lock();
        let snap = self.store.snapshot()?;
        let mut wtx = TableWriteTx::new(snap);
        let out = f(&mut wtx)?;
        self.commit_write_tx_locked(table_id, ctx, wtx)?;
        Ok(out)
    }

    pub(crate) fn commit_write_tx_locked(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        mut wtx: TableWriteTx,
    ) -> Result<()> {
        if wtx.is_empty() {
            return Ok(());
        }
        let mutations = wtx.staged_mutations();
        self.bridge.on_tx_staged(ctx, &mutations)?;
        drop(mutations);
        let encoded = wtx.encode_tkv1()?;
        wtx.drop_snapshot();
        if !self.bridge.commit_kv_ops(table_id, &encoded)? {
            wtx.apply_to_store(&self.store, self.write_timeout)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DurabilityBridge, WriteOpKind};
    use contracts::table::{
        AttributeType, AttributeValue, BatchGetReq, BatchGetTableKeys, DistanceMetric, GetItemReq,
        KeyAttribute, KeyCondition, KeyScalar, KeySchema, ProvisionedThroughput, PutItemReq,
        QuantizationKind, QueryReq, ReturnValues, TableKey, TablePort, TableSchema,
        VectorIndexSpec, VectorQueryReq, VectorSearchPort,
    };
    use parking_lot::Mutex;
    use std::{collections::BTreeMap, sync::Arc};
    use volume::{Limits, device::Group};

    struct CapturingBridge {
        store: Arc<Store>,
        batches: Mutex<Vec<(TableId, Vec<u8>)>>,
    }

    impl DurabilityBridge for CapturingBridge {
        fn commit_kv_ops(&self, table_id: TableId, encoded_ops: &[u8]) -> Result<bool> {
            assert_eq!(&encoded_ops[..4], b"TKV1");
            let count = u32::from_be_bytes(encoded_ops[4..8].try_into().unwrap()) as usize;
            let mut pos = 8usize;
            enum TestOp {
                Put(Vec<u8>, Vec<u8>),
                ExtentPut(Vec<u8>, u32, Vec<u8>),
                Delete(Vec<u8>),
            }
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                let tag = encoded_ops[pos];
                pos += 1;
                let klen =
                    u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                let key = encoded_ops[pos..pos + klen].to_vec();
                pos += klen;
                match tag {
                    1 => {
                        assert!(key.starts_with(keys::TABLE_KEY_PREFIX));
                        let vlen = u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap())
                            as usize;
                        pos += 4;
                        let v = encoded_ops[pos..pos + vlen].to_vec();
                        pos += vlen;
                        ops.push(TestOp::Put(key, v));
                    }
                    2 => {
                        assert!(
                            key.starts_with(keys::TABLE_KEY_PREFIX)
                                || key.starts_with(EXTENT_REF_PREFIX)
                        );
                        ops.push(TestOp::Delete(key));
                    }
                    3 => {
                        assert!(key.starts_with(EXTENT_REF_PREFIX));
                        let flags =
                            u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap());
                        let plen =
                            u32::from_be_bytes(encoded_ops[pos + 4..pos + 8].try_into().unwrap())
                                as usize;
                        pos += 8;
                        let payload = encoded_ops[pos..pos + plen].to_vec();
                        pos += plen;
                        ops.push(TestOp::ExtentPut(key, flags, payload));
                    }
                    other => panic!("unexpected TKV1 op tag {other}"),
                }
            }
            assert_eq!(pos, encoded_ops.len());
            self.store.transaction_wait(Duration::from_secs(5), |tx| {
                for op in &ops {
                    match op {
                        TestOp::Put(k, bytes) => tx.put(k, bytes)?,
                        TestOp::ExtentPut(k, flags, payload) => {
                            let addr = tx.append_bytes(payload)?;
                            let ext = ExtentRef {
                                address: addr,
                                byte_len: payload.len() as u32,
                                flags: *flags,
                            };
                            tx.put(k, &ext.encode())?;
                        }
                        TestOp::Delete(k) => tx.delete(k)?,
                    }
                }
                Ok(())
            })?;
            self.batches.lock().push((table_id, encoded_ops.to_vec()));
            Ok(true)
        }
    }

    #[test]
    fn tkv1_overlay_handles_chunked_overflow_and_delete_table() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("tkv-overlay.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let bridge = Arc::new(CapturingBridge {
            store: store.clone(),
            batches: Mutex::new(Vec::new()),
        });
        let engine = TableEngine::with_bridge(store, bridge.clone());

        let tid = TableId(42);
        let schema = TableSchema {
            id: tid,
            name: "overlay-test".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        };
        engine.create_table(&schema)?;

        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("big".into()));
        item.insert("blob".into(), AttributeValue::B(vec![0xAB; 72 * 1024]));
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let got = engine
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("big".into()),
                    sk: None,
                },
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .expect("chunked overflow item must decode cleanly");
        assert_eq!(got, item);
        assert!(bridge.batches.lock().len() >= 2);

        engine.delete_table(tid)?;
        assert!(matches!(engine.get_table_schema(tid), Err(Error::NotFound)));
        assert!(matches!(engine.delete_table(tid), Err(Error::NotFound)));
        let _ = WriteOpKind::DeleteTable;
        Ok(())
    }

    #[test]
    fn split_range_snapshot_fences_stale_routed_reads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("split-read-fence.img");
        let store = Arc::new(Store::new(
            Group::create_image(&img, 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(store);

        let tid = TableId(43);
        let schema = TableSchema {
            id: tid,
            name: "split-read-fence".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: vec![VectorIndexSpec {
                name: "vec_idx".into(),
                vector_attr: "emb".into(),
                dimension: 4,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::Float32,
                nlist: 1,
            }],
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1000,
        };
        engine.create_table(&schema)?;
        for pk in ["a", "z"] {
            engine.put_item(&PutItemReq {
                table_id: tid,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(pk.into())),
                    ("emb".into(), AttributeValue::V(vec![1.0, 0.0, 0.0, 0.0])),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }

        let split_pk = KeyScalar::String("m".into()).encode_order_key()?;
        engine.seal_split_range(tid, &[], Some(&split_pk))?;

        let out_key = TableKey {
            pk: KeyScalar::String("z".into()),
            sk: None,
        };
        assert!(matches!(
            engine.get_item(&GetItemReq {
                table_id: tid,
                key: out_key.clone(),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            engine.batch_get(&BatchGetReq {
                tables: vec![BatchGetTableKeys {
                    table_id: tid,
                    keys: vec![out_key],
                    consistent_read: false,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                }],
            }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            engine.query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".into(),
                        AttributeValue::S("z".into())
                    )]),
                },
                filter: None,
                projection_expr: None,
                consistent_read: false,
                scan_index_forward: true,
                limit: 10,
                exclusive_start_key: None,
            }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            engine.vector_query(&VectorQueryReq {
                table_id: tid,
                index_name: "vec_idx".into(),
                partition_key: Some(AttributeValue::S("z".into())),
                vector: vec![1.0, 0.0, 0.0, 0.0],
                top_k: 5,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: false,
                include_vector: false,
                include_item: true,
            }),
            Err(Error::Conflict(_))
        ));
        assert!(
            engine
                .get_item(&GetItemReq {
                    table_id: tid,
                    key: TableKey {
                        pk: KeyScalar::String("a".into()),
                        sk: None,
                    },
                    consistent_read: false,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })?
                .item
                .is_some()
        );
        Ok(())
    }
}
