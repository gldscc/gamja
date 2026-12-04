use super::*;
use crate::{
    engine::{DurabilityBridge, WriteOpKind},
    keys,
    test_support::{get, put, simple_schema, temp_engine, temp_store, tkey, vec_req},
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, DistanceMetric, KeyCondition, KeyScalar,
    QuantizationKind, QueryReq, TablePort, VectorIndexSpec, VectorSearchPort,
};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

struct CapturingBridge(Arc<Store>, Mutex<Vec<(TableId, Vec<u8>)>>);
impl DurabilityBridge for CapturingBridge {
    fn commit_kv_ops(&self, table_id: TableId, buf: &[u8]) -> Result<bool> {
        assert_eq!(&buf[..4], b"TKV1");
        let u32_at = |p: usize| u32::from_be_bytes(buf[p..p + 4].try_into().unwrap());
        let (count, mut pos, mut ops) = (u32_at(4) as usize, 8usize, Vec::new());
        for _ in 0..count {
            let (tag, klen) = (buf[pos], u32_at(pos + 1) as usize);
            let key = buf[pos + 5..pos + 5 + klen].to_vec();
            pos += 5 + klen;
            match tag {
                1 => {
                    let vl = u32_at(pos) as usize;
                    ops.push((1, key, 0, buf[pos + 4..pos + 4 + vl].to_vec()));
                    pos += 4 + vl;
                }
                2 => ops.push((2, key, 0, vec![])),
                3 => {
                    let (fl, pl) = (u32_at(pos), u32_at(pos + 4) as usize);
                    ops.push((3, key, fl, buf[pos + 8..pos + 8 + pl].to_vec()));
                    pos += 8 + pl;
                }
                other => panic!("tag {other}"),
            }
        }
        assert_eq!(pos, buf.len());
        self.0.transaction_wait(Duration::from_secs(5), |tx| {
            for (tag, k, flags, p) in &ops {
                match tag {
                    1 => tx.put(k, p)?,
                    2 => tx.delete(k)?,
                    _ => {
                        let address = tx.append_bytes(p)?;
                        tx.put(
                            k,
                            &ExtentRef {
                                address,
                                byte_len: p.len() as u32,
                                flags: *flags,
                            }
                            .encode(),
                        )?;
                    }
                }
            }
            Ok(())
        })?;
        self.1.lock().push((table_id, buf.to_vec()));
        Ok(true)
    }
}

#[test]
fn tkv1_overlay_overflow_delete_and_split_range_read_fencing() -> Result<()> {
    let (_d1, store) = temp_store("tkv-overlay.img", 32 << 20)?;
    let bridge = Arc::new(CapturingBridge(store.clone(), Mutex::default()));
    let engine = TableEngine::with_bridge(store, bridge.clone());
    let tid = TableId(42);
    engine.create_table(&simple_schema(tid, "overlay-test", "pk", false))?;
    let item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("big".into())),
        ("blob".into(), AttributeValue::B(vec![0xAB; 72 * 1024])),
    ]);
    put(&engine, tid, item.clone())?;
    assert!(
        get(&engine, tid, tkey("big", None), false)? == Some(item) && bridge.1.lock().len() >= 2
    );
    engine.delete_table(tid)?;
    assert!(
        matches!(engine.get_table_schema(tid), Err(Error::NotFound))
            && matches!(engine.delete_table(tid), Err(Error::NotFound))
    );
    let _ = WriteOpKind::DeleteTable;

    let (_d2, _s2, eng2) = temp_engine("split-fence.img")?;
    let tid2 = TableId(43);
    let mut schema = simple_schema(tid2, "split-fence", "pk", false);
    schema.vector_indexes.push(VectorIndexSpec {
        name: "vec_idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 1,
    });
    eng2.create_table(&schema)?;
    for pk in ["a", "z"] {
        put(
            &eng2,
            tid2,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("emb".into(), AttributeValue::V(vec![1.0, 0.0, 0.0, 0.0])),
            ]),
        )?;
    }
    let split = KeyScalar::String("m".into()).encode_order_key()?;
    eng2.seal_split_range(tid2, &[], Some(&split))?;
    let out = tkey("z", None);
    assert!(matches!(
        get(&eng2, tid2, out.clone(), false),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        eng2.batch_get(&BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: tid2,
                keys: vec![out],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new()
            }]
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        eng2.query(&QueryReq {
            table_id: tid2,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("z".into()))])
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None
        }),
        Err(Error::Conflict(_))
    ));
    let mut vq = vec_req(tid2, "vec_idx", vec![1.0, 0.0, 0.0, 0.0], 5);
    vq.partition_key = Some(AttributeValue::S("z".into()));
    assert!(
        matches!(eng2.vector_query(&vq), Err(Error::Conflict(_)))
            && get(&eng2, tid2, tkey("a", None), false)?.is_some()
    );
    Ok(())
}

#[test]
fn write_tx_zero_copy_helpers_preserve_visibility_accounting_and_chunked_rows() -> Result<()> {
    let (_dir, store) = temp_store("wtx-zerocopy.img", 32 << 20)?;
    let tid = TableId(55);
    let k1 = keys::meta_key(tid, b"k1")?;
    let k2 = keys::meta_key(tid, b"k2")?;
    let ext_k = keys::vec_list_extent_key(tid, 1, 7)?;

    store.transaction_wait(Duration::from_secs(5), |tx| tx.put(&k1, b"snap-v1"))?;

    let snap = store.snapshot()?;
    let mut wtx = TableWriteTx::new(snap);
    assert!(wtx.contains_key(&k1)?);
    assert!(wtx.value_equals(&k1, b"snap-v1")?);
    assert!(!wtx.contains_key(&k2)?);
    assert_eq!(wtx.with_value(&k1, |v| Ok(v.len()))?, Some(7));

    // Owned put + in-place overwrite preserves exact estimated TKV1 wire bytes and op count.
    wtx.put_owned(k2.clone(), b"first".to_vec())?;
    assert_eq!(wtx.staged_len(), 1);
    assert_eq!(wtx.staged_tx_ops(), 1);
    assert!(wtx.value_equals(&k2, b"first")?);

    wtx.put_value_owned(&k2, b"second-longer".to_vec())?;
    assert_eq!(wtx.staged_len(), 1);
    assert_eq!(wtx.staged_tx_ops(), 1);
    assert!(wtx.value_equals(&k2, b"second-longer")?);

    // Owned extent put + zero-copy borrow via with_value.
    wtx.put_extent_owned(ext_k.clone(), vec![0x5a; 2048], 1)?;
    assert_eq!(wtx.staged_tx_ops(), 3);
    assert_eq!(wtx.with_value(&ext_k, |v| Ok(v.len()))?, Some(2048));

    // Owned delete hides snapshot key.
    wtx.delete_owned(k1.clone())?;
    assert!(!wtx.contains_key(&k1)?);
    assert!(!wtx.value_equals(&k1, b"snap-v1")?);

    // Verify estimated_tkv1_bytes matches actual encoded TKV1 frame size (excluding extent ref overhead).
    let encoded = wtx.encode_tkv1()?;
    assert_eq!(
        wtx.estimated_tkv1_bytes(),
        encoded.len() + EXTENT_REF_ENCODED_BYTES
    );

    // Chunked payload round-trip via zero-copy `decode_row_from_write_tx` and `decode_row_from_snapshot`.
    let big_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("chunked".into())),
        ("data".into(), AttributeValue::B(vec![0x7f; 110 * 1024])),
    ]);
    let row_k = keys::row_key(tid, &tkey("chunked", None))?;
    let row_val =
        crate::engine::codec::encode_row_for_write_tx(&mut wtx, tid, &row_k, &big_item, None)?;
    assert_eq!(row_val[0], crate::engine::codec::ROW_TAG_CHUNKED);
    wtx.put_owned(row_k.clone(), row_val)?;
    let decoded_in_tx = wtx
        .with_value(&row_k, |raw| {
            crate::engine::codec::decode_row_from_write_tx(&wtx, raw)
        })?
        .expect("chunked row in tx");
    assert_eq!(decoded_in_tx, big_item);

    wtx.drop_snapshot();
    wtx.apply_to_store(&store, Duration::from_secs(5))?;

    let post_snap = store.snapshot()?;
    let raw_post = post_snap.get(&row_k)?.expect("persisted chunked row");
    assert_eq!(
        crate::engine::codec::decode_row_from_snapshot(&post_snap, &raw_post)?,
        big_item
    );
    Ok(())
}
