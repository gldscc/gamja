use super::*;
use crate::test_support::{create_branch_meta, simple_schema};
use contracts::{
    storage::KvDurabilityPort,
    table::{
        AttributeType, AttributeValue, KeyAttribute, KeyScalar, LocalSecondaryIndex, Projection,
        TablePort, TransactWriteAction, TransactWriteReq,
    },
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

const TID: TableId = TableId(1);

#[derive(Default)]
struct ChunkBridge {
    attempts: AtomicUsize,
    fail_on: usize,
    fail_after_commit_on: AtomicUsize,
}

impl KvDurabilityPort for ChunkBridge {
    fn commit_kv_ops(&self, _: u64, _: &[u8]) -> Result<bool> {
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
        if attempt == self.fail_on {
            return Err(Error::backend_message(
                "injected failure before chunk commit",
            ));
        }
        Ok(false)
    }

    fn after_commit(&self, _: u64, _: u64) -> Result<()> {
        let attempt = self.attempts.load(Ordering::Relaxed);
        if attempt == self.fail_after_commit_on.load(Ordering::Relaxed) {
            return Err(Error::backend_message(
                "injected failure after chunk commit",
            ));
        }
        Ok(())
    }
}

fn setup(
    raw_op_limit: usize,
    lsi_count: usize,
    pinned: bool,
    fail_on: usize,
) -> Result<(tempfile::TempDir, TableEngine, Arc<ChunkBridge>)> {
    setup_with_limits(
        Limits {
            max_write_operations: raw_op_limit,
            ..Limits::default()
        },
        lsi_count,
        pinned,
        fail_on,
    )
}

fn setup_with_limits(
    limits: Limits,
    lsi_count: usize,
    pinned: bool,
    fail_on: usize,
) -> Result<(tempfile::TempDir, TableEngine, Arc<ChunkBridge>)> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("batch.img"), 32 << 20)?,
        limits,
    )?);
    let mut schema = simple_schema(TID, "batch-limit", "pk", true);
    schema.lsis = (0..lsi_count)
        .map(|index| LocalSecondaryIndex {
            name: format!("by-value-{index}"),
            sort_key: KeyAttribute {
                name: "value".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::KeysOnly,
        })
        .collect();
    TableEngine::new_for_test(Arc::clone(&store)).create_table(&schema)?;
    if pinned {
        create_branch_meta(&store, "pinned", None, &schema.name, None, 0);
    }
    let bridge = Arc::new(ChunkBridge {
        fail_on,
        ..ChunkBridge::default()
    });
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());
    Ok((dir, engine, bridge))
}

fn put_ops(len: usize) -> Vec<BatchWriteOp> {
    (0..len)
        .map(|index| {
            BatchWriteOp::Put(Item::from([
                ("pk".into(), AttributeValue::S(format!("row-{index:02}"))),
                ("sk".into(), AttributeValue::N("1".into())),
                ("value".into(), AttributeValue::N("2".into())),
            ]))
        })
        .collect()
}

fn inline_payload_ops(len: usize, marker: &str) -> Vec<BatchWriteOp> {
    let payload = marker.repeat(3 << 10);
    let mut ops = put_ops(len);
    for op in &mut ops {
        if let BatchWriteOp::Put(item) = op {
            item.insert("payload".into(), AttributeValue::S(payload.clone()));
        }
    }
    ops
}

fn batch(ops: Vec<BatchWriteOp>) -> BatchWriteReq {
    BatchWriteReq {
        tables: vec![BatchWriteTableOps { table_id: TID, ops }],
    }
}

fn transact(ops: Vec<BatchWriteOp>) -> TransactWriteReq {
    TransactWriteReq {
        client_request_token: None,
        items: ops
            .into_iter()
            .map(|op| match op {
                BatchWriteOp::Put(item) => TransactWriteAction::Put {
                    table_id: TID,
                    item,
                    condition: None,
                },
                BatchWriteOp::Delete(key) => TransactWriteAction::Delete {
                    table_id: TID,
                    key,
                    condition: None,
                },
            })
            .collect(),
    }
}

fn assert_committed_items(engine: &TableEngine, base: u64, count: usize) -> Result<Vec<usize>> {
    let snap = engine.store.snapshot()?;
    let prefix = keys::row_prefix(TID)?;
    let changes = engine.changed_since(Some(&prefix), base, None, 25)?;
    assert_eq!(changes.keys.len(), count);
    let write_gens: BTreeMap<_, _> = changes
        .keys
        .into_iter()
        .map(|e| (e.key, e.generation))
        .collect();
    let mut chunks = BTreeMap::new();
    for index in 0..25 {
        let pk = KeyScalar::String(format!("row-{index:02}"));
        let sk = KeyScalar::Number("1".into());
        let row_key = keys::row_key(
            TID,
            &TableKey {
                pk: pk.clone(),
                sk: Some(sk.clone()),
            },
        )?;
        let lsi_key = keys::lsi_key(
            TID,
            keys::deterministic_index_id("by-value-0"),
            &pk,
            &KeyScalar::Number("2".into()),
            &sk,
        )?;
        assert_eq!(snap.get(&row_key)?.is_some(), index < count);
        assert_eq!(snap.get(&lsi_key)?.is_some(), index < count);
        if let Some(&generation) = write_gens.get(&row_key) {
            let (preimage, change) = branch::keys::branch_hist_pair_keys(&lsi_key, generation)?;
            assert!(snap.get(&preimage)?.is_some());
            assert!(snap.get(&change)?.is_some());
            *chunks.entry(generation).or_insert(0) += 1;
        }
    }
    assert_eq!(snap.generation(), base + chunks.len() as u64);
    Ok(chunks.into_values().collect())
}

#[test]
fn branch_history_batch_commits_whole_items_one_generation_per_chunk() -> Result<()> {
    // One base and one LSI key per item, plus one shared table counter per chunk.
    let (_main_dir, main, main_bridge) = setup(52, 1, false, 0)?;
    let req = batch(put_ops(25));
    assert!(main.batch_write(&req)?.unprocessed.is_empty());
    assert_eq!(main_bridge.attempts.load(Ordering::Relaxed), 1);

    let (_dir, engine, bridge) = setup(52, 1, true, 0)?;
    let base = engine.store.generation()?;
    assert!(engine.batch_write(&req)?.unprocessed.is_empty());
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 4);
    assert_eq!(assert_committed_items(&engine, base, 25)?, [8, 8, 8, 1]);
    Ok(())
}

#[test]
fn branch_history_batch_retries_only_unprocessed_items_after_chunk_failure() -> Result<()> {
    let (_dir, engine, bridge) = setup(52, 1, true, 2)?;
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));
    let resp = engine.batch_write(&req)?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 2);
    assert_eq!(
        resp.unprocessed,
        batch(req.tables[0].ops[8..].to_vec()).tables
    );
    assert_eq!(assert_committed_items(&engine, base, 8)?, [8]);

    let retry = BatchWriteReq {
        tables: resp.unprocessed,
    };
    assert!(engine.batch_write(&retry)?.unprocessed.is_empty());
    assert_eq!(assert_committed_items(&engine, base, 25)?, [8, 8, 8, 1]);
    Ok(())
}

#[test]
fn branch_history_batch_chunks_inline_replacements_at_raw_byte_limit() -> Result<()> {
    for (pinned, expected_chunks) in [(false, 1), (true, 2)] {
        let limits = Limits {
            max_write_bytes: 128 << 10,
            ..Limits::default()
        };
        let (_dir, engine, bridge) = setup_with_limits(limits, 0, false, 0)?;
        assert!(
            engine
                .batch_write(&batch(inline_payload_ops(25, "a")))?
                .unprocessed
                .is_empty()
        );
        if pinned {
            create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
        }
        let generation = engine.store.generation()?;
        let attempts = bridge.attempts.load(Ordering::Relaxed);
        let replacements = batch(inline_payload_ops(25, "b"));
        assert!(engine.batch_write(&replacements)?.unprocessed.is_empty());
        assert_eq!(
            bridge.attempts.load(Ordering::Relaxed) - attempts,
            expected_chunks
        );

        if pinned {
            let changes =
                engine.changed_since(Some(&keys::row_prefix(TID)?), generation, None, 25)?;
            assert_eq!(changes.keys.len(), 25);
            let generations: BTreeSet<_> =
                changes.keys.iter().map(|entry| entry.generation).collect();
            assert_eq!(generations.len(), expected_chunks);
        }
    }
    Ok(())
}

#[test]
fn branch_history_batch_rejects_single_replacement_over_raw_byte_limit() -> Result<()> {
    let limits = Limits {
        max_write_bytes: 5 << 10,
        ..Limits::default()
    };
    let (dir, engine, bridge) = setup(512, 0, false, 0)?;
    assert!(
        engine
            .batch_write(&batch(inline_payload_ops(1, "a")))?
            .unprocessed
            .is_empty()
    );
    create_branch_meta(&engine.store, "pinned", None, "batch-limit", None, 0);
    drop(engine);
    // Seed the pin before narrowing the appended-page budget for the replacement.
    let store = Arc::new(Store::new(
        Group::open(&[dir.path().join("batch.img")])?,
        limits,
    )?);
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());
    let generation = engine.store.generation()?;
    let mut ops = inline_payload_ops(1, "b");
    ops.insert(0, put_ops(2).remove(1));
    assert!(
        engine
            .batch_write(&batch(ops))
            .is_err_and(|err| TableEngine::is_write_byte_limit_error(&err))
    );
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(engine.store.generation()?, generation);
    Ok(())
}

#[test]
fn branch_history_batch_returns_only_untouched_items_after_post_commit_failure() -> Result<()> {
    let (_dir, engine, bridge) = setup(52, 1, true, 0)?;
    bridge.fail_after_commit_on.store(1, Ordering::Relaxed);
    let base = engine.store.generation()?;
    let req = batch(put_ops(25));
    let resp = engine.batch_write(&req)?;
    assert_eq!(bridge.attempts.load(Ordering::Relaxed), 1);
    assert_eq!(
        resp.unprocessed,
        batch(req.tables[0].ops[8..].to_vec()).tables
    );
    assert_eq!(assert_committed_items(&engine, base, 8)?, [8]);

    let retry = BatchWriteReq {
        tables: resp.unprocessed,
    };
    assert!(engine.batch_write(&retry)?.unprocessed.is_empty());
    assert_eq!(assert_committed_items(&engine, base, 25)?, [8, 8, 8, 1]);
    Ok(())
}

#[test]
fn transact_write_reports_validation_for_raw_op_overflow() -> Result<()> {
    for (pinned, count) in [(false, 26), (true, 9)] {
        let (_dir, engine, bridge) = setup(52, 1, pinned, 0)?;
        let base = engine.store.generation()?;
        let result = engine.transact_write(&transact(put_ops(count)));
        assert!(result.is_err_and(|err| is_write_op_limit_error(&err)));
        assert_eq!(bridge.attempts.load(Ordering::Relaxed), 0);
        assert_eq!(engine.store.generation()?, base);
        assert!(
            engine
                .store
                .snapshot()?
                .get(&keys::row_key(
                    TID,
                    &TableKey {
                        pk: KeyScalar::String("row-00".into()),
                        sk: Some(KeyScalar::Number("1".into()))
                    },
                )?)?
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn single_item_overflow_is_validation_in_both_write_apis() -> Result<()> {
    for (pinned, raw_limit) in [(false, 6), (true, 18)] {
        let (_dir, engine, bridge) = setup(raw_limit, 5, pinned, 0)?;
        assert!(
            engine
                .batch_write(&batch(put_ops(1)))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        assert!(
            engine
                .transact_write(&transact(put_ops(1)))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        let mut ops = put_ops(2);
        if let BatchWriteOp::Put(item) = &mut ops[0] {
            item.remove("value");
        }
        assert!(
            engine
                .batch_write(&batch(ops))
                .is_err_and(|err| is_write_op_limit_error(&err))
        );
        assert_eq!(bridge.attempts.load(Ordering::Relaxed), 0);
    }
    Ok(())
}
