use super::*;
use crate::engine::{DurabilityBridge, WriteOpKind};
use contracts::table::{
    AttributeType, AttributeValue, BatchGetReq, BatchGetTableKeys, DistanceMetric, GetItemReq,
    KeyAttribute, KeyCondition, KeyScalar, KeySchema, ProvisionedThroughput, PutItemReq,
    QuantizationKind, QueryReq, ReturnValues, TableKey, TablePort, TableSchema, VectorIndexSpec,
    VectorQueryReq, VectorSearchPort,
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
            let klen = u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            let key = encoded_ops[pos..pos + klen].to_vec();
            pos += klen;
            match tag {
                1 => {
                    assert!(key.starts_with(keys::TABLE_KEY_PREFIX));
                    let vlen =
                        u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap()) as usize;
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
                    let flags = u32::from_be_bytes(encoded_ops[pos..pos + 4].try_into().unwrap());
                    let plen = u32::from_be_bytes(encoded_ops[pos + 4..pos + 8].try_into().unwrap())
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
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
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
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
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
                expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("z".into()))]),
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
