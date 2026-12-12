use super::*;
use contracts::table::{MAX_ITEM_BYTES, MAX_WIRE_FRAME_BYTES};

const TABLE: TableId = TableId(7);

fn put(size: usize) -> BatchWriteOp {
    BatchWriteOp::Put(Item::from([("v".into(), AttributeValue::B(vec![1; size]))]))
}

#[test]
fn fitting_batches_visit_each_large_item_once() -> Result<(), RespValue> {
    for count in [1, 12, 25] {
        let ops = (0..count).map(|_| put(256 * 1024)).collect::<Vec<_>>();
        let mut visits = 0;
        let start = std::time::Instant::now();
        let chunks = plan_chunks(ops.into_iter(), MAX_BATCH_WRITE_ITEMS, |ops, last| {
            assert!(last);
            visits += ops.len();
            check_batch(TABLE, ops)
        })?;
        eprintln!("{count} items, {visits} visits, {:?}", start.elapsed());
        assert_eq!(visits, count);
        assert_eq!(chunks.len(), 1);
    }
    Ok(())
}

#[test]
fn exact_frame_fits_and_one_extra_byte_splits_in_order() -> Result<(), RespValue> {
    let count = MAX_BATCH_WRITE_ITEMS;
    let request = |size| {
        TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: TABLE,
                ops: (0..count).map(|_| put(size)).collect(),
            }],
        })
    };
    let overhead = encode_rpc_request(&request(1))
        .map_err(map_table_err)?
        .len()
        - count;
    let payload = MAX_WIRE_FRAME_BYTES - overhead;
    for extra in [0, 1] {
        let size = payload / count;
        let mut ops = (0..count - 1).map(|_| put(size)).collect::<Vec<_>>();
        let last = size + payload % count + extra;
        ops.push(put(last));
        let rpc = TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: TABLE,
                ops,
            }],
        });
        let encoded = encode_rpc_request(&rpc);
        if extra == 0 {
            assert_eq!(encoded.map_err(map_table_err)?.len(), MAX_WIRE_FRAME_BYTES);
        } else {
            assert!(encoded.is_err());
        }
        let TableRpcRequest::BatchWrite(mut req) = rpc else {
            unreachable!()
        };
        let chunks = plan_batch_write_chunks(TABLE, req.tables.remove(0).ops)?;
        assert_eq!(chunks.len(), 1 + extra);
        assert_eq!(chunks[0].len(), count - extra);
        assert_eq!(
            chunks.last().and_then(|chunk| chunk.last()),
            Some(&put(last))
        );
    }
    Ok(())
}

#[test]
fn late_invalid_input_rejects_the_entire_plan() {
    let mut ops = vec![put(1); MAX_BATCH_WRITE_ITEMS];
    ops.push(put(MAX_ITEM_BYTES + 1));
    assert!(plan_batch_write_chunks(TABLE, ops).is_err());
    let mut keys = vec![schema::table_key("p", "s"); MAX_TRANSACT_WRITE_ITEMS];
    keys.push(schema::table_key("p", "x".repeat(2048)));
    assert!(
        plan_fenced_deletes(
            TABLE,
            schema::table_key("p", META_SK),
            schema::meta_cas_condition(None),
            keys,
            false
        )
        .is_err()
    );
}

#[test]
fn fenced_deletes_reserve_one_action_per_transaction() -> Result<(), RespValue> {
    for delete_tombstone in [false, true] {
        let keys = (0..MAX_TRANSACT_WRITE_ITEMS)
            .map(|i| schema::table_key("p", i.to_string()))
            .collect();
        let chunks = plan_fenced_deletes(
            TABLE,
            schema::table_key("p", META_SK),
            schema::meta_cas_condition(None),
            keys,
            delete_tombstone,
        )?;
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].items.len(), MAX_TRANSACT_WRITE_ITEMS);
        assert_eq!(chunks[1].items.len(), 2);
        assert!(matches!(
            chunks[0].items[0],
            TransactWriteAction::ConditionCheck { .. }
        ));
        assert_eq!(
            matches!(
                chunks[1].items[0],
                TransactWriteAction::Delete {
                    condition: Some(_),
                    ..
                }
            ),
            delete_tombstone
        );
    }
    Ok(())
}
