use super::*;
use crate::{
    engine::{WriteOpKind, write_tx::TableWriteTx},
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, del, full_schema, get, make_item, put,
        slab_live_extent_count, tkey,
    },
};
use contracts::{
    storage::KvDurabilityPort,
    table::{AttributeValue, QuantizationKind, StreamSpecification, StreamViewType, TablePort},
};
use std::sync::Arc;

const TID: TableId = TableId(1706);

struct Trace {
    replica: Arc<ReplicatedTableKvBridge>,
    events: parking_lot::Mutex<Vec<&'static str>>,
}

impl KvDurabilityPort for Trace {
    fn before_write(&self, id: u64) -> Result<()> {
        self.replica.before_write(id)?;
        self.events.lock().push("approved");
        Ok(())
    }

    fn commit_kv_ops(&self, id: u64, ops: &[u8]) -> Result<bool> {
        let committed = self.replica.commit_kv_ops(id, ops)?;
        self.events.lock().push("replicated");
        Ok(committed)
    }

    fn after_commit(&self, id: u64, generation: u64) -> Result<()> {
        self.replica.after_commit(id, generation)?;
        self.events.lock().push("after");
        Ok(())
    }
}

fn exercise_shard(cluster: &K4TableCluster, shard: usize, round: u64) -> Result<()> {
    let store = cluster.primary_stores[shard].clone();
    let trace = Arc::new(Trace {
        replica: ReplicatedTableKvBridge::primary(
            store.clone(),
            cluster.follower_stores[shard].clone(),
        ),
        events: Default::default(),
    });
    let engine = TableEngine::with_bridge(
        store.clone(),
        trace.clone(),
        cluster.slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    for pk in ["a", "b", "c"] {
        let mut item = make_item(pk, 1, 1, "tag", "split", None, None);
        item.insert(
            "payload".into(),
            AttributeValue::B(vec![pk.as_bytes()[0]; 24 * 1024]),
        );
        put(&engine, TID, item)?;
    }
    // Capture the candidates, then race the first preimage out of the snapshot.
    let end = vec![0xff];
    let batch = collect_split_purge_batch(&store.snapshot()?, TID, &end, None, None, 4)?;
    assert_eq!(batch.keys.len(), 3);
    let capped = collect_split_purge_batch(&store.snapshot()?, TID, &end, None, None, 1)?;
    del(&engine, TID, tkey("a", Some(1)))?;
    let ctx = WriteContext {
        table_id: TID,
        kind: WriteOpKind::SplitSeal,
    };
    let mut budget = SplitWriteBudget::new(store.limits());
    // The scan cap can land on an already deleted row. Resume even without a commit.
    trace.events.lock().clear();
    engine.bridge.before_write(&ctx)?;
    let missing = engine.execute_write_tx(TID, &ctx, |tx| {
        engine.delete_split_rows_tx(tx, TID, &capped, &budget, 1)
    })?;
    assert_eq!(missing, (0, 1));
    assert_eq!(capped.next_cursor(missing.1), Some(batch.keys[0].0.clone()));
    assert_eq!(*trace.events.lock(), ["approved"]);

    // Measure the exact first transition without committing or guessing encoded sizes.
    let (ops, bytes) = {
        let mut probe = TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
        let first = SplitDeleteBatch {
            keys: vec![batch.keys[1].clone()],
            ..Default::default()
        };
        assert_eq!(
            engine.delete_split_rows_tx(&mut probe, TID, &first, &budget, 1)?,
            (1, 1)
        );
        (probe.staged_len(), probe.estimated_tkv1_bytes())
    };
    match shard {
        0 | 1 => budget.max_bytes = bytes,
        2 => budget.max_ops = ops,
        _ => budget.max_bytes = bytes + 1,
    }
    trace.events.lock().clear();
    engine.bridge.before_write(&ctx)?;
    let (deleted, processed) = engine.execute_write_tx(TID, &ctx, |tx| {
        engine.delete_split_rows_tx(tx, TID, &batch, &budget, 1)
    })?;
    engine.bridge.after_commit(&ctx, store.generation()?)?;
    assert_eq!(*trace.events.lock(), ["approved", "replicated", "after"]);
    let cursor = batch.next_cursor(processed);
    if shard == 3 {
        assert_eq!((deleted, processed, cursor), (2, 3, None));
    } else {
        assert_eq!((deleted, processed), (1, 2));
        assert_eq!(cursor, Some(keys::row_key(TID, &tkey("b", Some(1)))?));
        assert!(get(&engine, TID, tkey("c", Some(1)), true)?.is_some());
        resume_suffix(&engine, &trace, shard, cursor, end)?;
    }
    assert_empty(&engine, round)
}

fn resume_suffix(
    engine: &TableEngine,
    trace: &Trace,
    shard: usize,
    cursor: Option<Vec<u8>>,
    end: Vec<u8>,
) -> Result<()> {
    trace.events.lock().clear();
    if shard == 1 {
        let (range_start, range_end) = row_pk_bounds(TID, &[], None)?;
        let mut window = SplitReconcileWindow {
            table_id: TID,
            op_id: 19,
            range_start,
            range_end,
            after_row_key: cursor.as_deref(),
            is_final_page: true,
            live_row_keys: Vec::new(),
        };
        let import = WriteContext {
            table_id: TID,
            kind: WriteOpKind::SplitImport,
        };
        engine.bridge.before_write(&import)?;
        assert!(
            engine
                .reconcile_deleted_rows_in_window(&import, &window)
                .is_err()
        );
        assert_eq!(*trace.events.lock(), ["approved"]);
        window.op_id = 0;
        engine.reconcile_deleted_rows_in_window(&import, &window)?;
    } else {
        let req = SplitPurgeReq {
            table_id: TID,
            keep_start_pk: end,
            keep_end_pk: None,
            after_row_key: cursor,
            op_id: 0,
        };
        let page = engine.purge_fenced_out_split_range(&req)?;
        assert_eq!(
            (page.purged, page.complete, page.next_cursor),
            (1, true, None)
        );
    }
    assert_eq!(*trace.events.lock(), ["approved", "replicated", "after"]);
    Ok(())
}

fn assert_empty(engine: &TableEngine, round: u64) -> Result<()> {
    for pk in ["a", "b", "c"] {
        assert!(get(engine, TID, tkey(pk, Some(1)), true)?.is_none());
    }
    let metrics = engine.table_metrics(TID)?;
    assert_eq!((metrics.item_count, metrics.total_bytes), (0, 0));
    // Three ordinary puts and one ordinary delete per round. Split deletes stay silent.
    assert_eq!(metrics.cdc_events_pending, 4 * round);
    Ok(())
}

#[test]
fn missing_preimage_and_exact_budget_survive_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-delete")?;
    let mut schema = full_schema(TID, "split-delete", QuantizationKind::Float32, 4, 4);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    for round in 1..=2 {
        for shard in 0..cluster.shard_count() {
            exercise_shard(&cluster, shard, round)?;
        }
        assert!(slab_live_extent_count(&cluster.slab) > 0);
        let empty = vec![Vec::new(); cluster.shard_count()];
        assert_primary_to_follower_failover_parity(&mut cluster, TID, &empty)?;
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            assert_empty(engine, round)?;
        }
        if round == 1 {
            // Reopen with the former follower images in the writable role.
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
    }
    for engine in &cluster.primary_engines {
        engine.delete_table(TID)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[TID], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TID], &cluster.slab)
}
