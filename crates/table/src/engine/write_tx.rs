//! Staged key-value write overlay (`TKV1`) for atomic `TableEngine` mutations.

use crate::{
    engine::{StagedMutation, TableEngine, WriteContext},
    keys,
};
use contracts::table::TableId;
use model::{Error, Result};
use std::{collections::BTreeMap, time::Duration};
use volume::{
    Address, Snapshot, Store,
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES},
};

const TKV1_MAGIC: &[u8; 4] = b"TKV1";
const TKV1_OP_PUT: u8 = 1;
const TKV1_OP_DELETE: u8 = 2;

/// In-transaction KV overlay reading from an immutable `volume::Snapshot` and staging
/// `\x82tbl/` puts and deletes for atomic commit via `DurabilityBridge::commit_kv_ops` or
/// `Store::transaction_wait`.
pub struct TableWriteTx {
    snapshot: Option<Snapshot>,
    staged: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    estimated_bytes: usize,
}

impl TableWriteTx {
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
            staged: BTreeMap::new(),
            estimated_bytes: 8,
        }
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(entry) = self.staged.get(key) {
            return Ok(entry.clone());
        }
        let snap = self
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("write overlay snapshot already released".into()))?;
        Ok(snap.get(key)?.map(|v| v.to_vec()))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        validate_table_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "table value exceeds volume max value bytes",
            ));
        }
        let prev_cost = self
            .staged
            .get(key)
            .map_or(0, |old| entry_wire_len(key, old.as_deref()));
        let next_cost = entry_wire_len(key, Some(value));
        self.staged.insert(key.to_vec(), Some(value.to_vec()));
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        Ok(())
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        validate_table_key(key)?;
        let prev_cost = self
            .staged
            .get(key)
            .map_or(0, |old| entry_wire_len(key, old.as_deref()));
        let next_cost = entry_wire_len(key, None);
        self.staged.insert(key.to_vec(), None);
        self.estimated_bytes = self.estimated_bytes - prev_cost + next_cost;
        Ok(())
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
                value: val.as_deref(),
            })
            .collect()
    }

    pub fn encode_tkv1(&self) -> Result<Vec<u8>> {
        let count = u32::try_from(self.staged.len())
            .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32"))?;
        let mut out = Vec::with_capacity(self.estimated_bytes);
        out.extend_from_slice(TKV1_MAGIC);
        out.extend_from_slice(&count.to_be_bytes());
        for (key, val_opt) in &self.staged {
            let klen = u32::try_from(key.len())
                .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32"))?;
            match val_opt {
                Some(val) => {
                    out.push(TKV1_OP_PUT);
                    out.extend_from_slice(&klen.to_be_bytes());
                    out.extend_from_slice(key);
                    let vlen = u32::try_from(val.len())
                        .map_err(|_| Error::InvalidArgument("TKV1 value length exceeds u32"))?;
                    out.extend_from_slice(&vlen.to_be_bytes());
                    out.extend_from_slice(val);
                }
                None => {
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
            for (key, val_opt) in &self.staged {
                match val_opt {
                    Some(val) => tx.put(key, val)?,
                    None => tx.delete(key)?,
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

fn entry_wire_len(key: &[u8], value: Option<&[u8]>) -> usize {
    match value {
        Some(v) => 1 + 4 + key.len() + 4 + v.len(),
        None => 1 + 4 + key.len(),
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
            let mut pairs = Vec::with_capacity(count);
            for _ in 0..count {
                let tag = encoded_ops[pos];
                pos += 1;
                let klen =
                    u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                let key = encoded_ops[pos..pos + klen].to_vec();
                pos += klen;
                assert!(key.starts_with(keys::TABLE_KEY_PREFIX));
                let val = if tag == 1 {
                    let vlen =
                        u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    let v = encoded_ops[pos..pos + vlen].to_vec();
                    pos += vlen;
                    Some(v)
                } else {
                    assert_eq!(tag, 2);
                    None
                };
                pairs.push((key, val));
            }
            assert_eq!(pos, encoded_ops.len());
            self.store.transaction_wait(Duration::from_secs(5), |tx| {
                for (k, v) in &pairs {
                    match v {
                        Some(bytes) => tx.put(k, bytes)?,
                        None => tx.delete(k)?,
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
