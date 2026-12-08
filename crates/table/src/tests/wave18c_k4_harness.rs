//! Wave 18C (`K = 4`) multi-shard TableEngine integration tests exercising:
//! - Reusable `K4TableCluster` (`DEFAULT_TEST_SHARD_COUNT = 4`)
//! - Primary -> Follower replication, Follower write-fencing, and restart/failover parity
//! - Delete, TTL expiry (`TtlReaper`), 2PC (`Prepare`/`Abort`/`Commit`), partition split
//!   (`export_range_snapshot_page` / `import_range_snapshot` / `seal_split_range` / `purge_fenced_out_split_range`),
//!   and `delete_table` with `assert_zero_residual_storage` (`0` KV keys + `0` `CasIndex` live bytes/extents).

use crate::{
    test_support::{
        DEFAULT_TEST_SHARD_COUNT, K4TableCluster, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, del, full_schema, get, make_item, put,
        slab_live_extent_count, tkey,
    },
    workers::TtlReaper,
};
use contracts::{
    slab::SlabPort,
    table::{
        AbortTransactReq, AttributeValue, CommitTransactReq, PartitionId, PrepareTransactReq,
        QuantizationKind, TableId, TableKey, TablePort, TransactId, TransactWriteAction,
    },
};
use model::Result;

#[test]
fn wave18c_k4_table_delete_ttl_2pc_split_drop_zero_residual_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("w18c-tbl-k4")?;
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    assert!(cluster.shard_for_pk("route-probe") < DEFAULT_TEST_SHARD_COUNT);

    let tid = TableId(18_901);
    let schema = full_schema(tid, "wave18c-k4-orders", QuantizationKind::Float32, 4, 4);
    for s in 0..DEFAULT_TEST_SHARD_COUNT {
        cluster.primary_engines[s].create_table(&schema)?;
    }

    // 1. Seed large Slab-backed items across ALL 4 shards (surviving + to-be-deleted + TTL-expiring).
    let mut surviving_keys: Vec<Vec<TableKey>> = vec![Vec::new(); DEFAULT_TEST_SHARD_COUNT];
    for (s, shard_keys) in surviving_keys.iter_mut().enumerate() {
        let eng = &cluster.primary_engines[s];
        // Surviving item with 24 KiB blob so it spills to SlabFabric.
        let pk_keep = format!("s{s}-keep");
        let mut keep_item = make_item(
            &pk_keep,
            1,
            100,
            "live",
            "keep-item",
            Some(9_999_999_999),
            Some(vec![1.0, s as f32 * 0.25, 0.0, 0.0]),
        );
        keep_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xA0 + s as u8; 24 * 1024]),
        );
        put(eng, tid, keep_item)?;
        shard_keys.push(tkey(&pk_keep, Some(1)));

        // Item to be deleted directly.
        let pk_del = format!("s{s}-delete");
        let mut del_item = make_item(&pk_del, 2, 200, "tmp", "delete-me", None, None);
        del_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xB0 + s as u8; 20 * 1024]),
        );
        put(eng, tid, del_item)?;
        del(eng, tid, tkey(&pk_del, Some(2)))?;
        assert!(get(eng, tid, tkey(&pk_del, Some(2)), true)?.is_none());

        // TTL-expiring item.
        let pk_ttl = format!("s{s}-ttl");
        let mut ttl_item = make_item(&pk_ttl, 3, 300, "exp", "expire-me", Some(500), None);
        ttl_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xC0 + s as u8; 20 * 1024]),
        );
        put(eng, tid, ttl_item)?;
        let reaped = TtlReaper::new(eng).reap_expired_once(tid, 1_000, 16)?;
        assert_eq!(reaped, 1, "shard {s} TTL reaper must expire exactly 1 item");
        assert!(get(eng, tid, tkey(&pk_ttl, Some(3)), true)?.is_none());

        // 2PC Prepare + Abort (must leave zero staged row/lock residue).
        let abort_tx = TransactId([0xA0 + s as u8; 16]);
        let pk_abort = format!("s{s}-2pc-abort");
        let mut abort_item = make_item(&pk_abort, 4, 400, "tx", "aborted", None, None);
        abort_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xD0 + s as u8; 20 * 1024]),
        );
        eng.prepare_transact_item(&PrepareTransactReq {
            tx_id: abort_tx,
            partition_id: PartitionId(1),
            action: TransactWriteAction::Put {
                table_id: tid,
                item: abort_item,
                condition: None,
            },
        })?;
        eng.abort_transact(&AbortTransactReq {
            tx_id: abort_tx,
            table_id: tid,
            partition_id: PartitionId(1),
        })?;
        assert!(get(eng, tid, tkey(&pk_abort, Some(4)), true)?.is_none());

        // 2PC Prepare + Commit (must replicate and survive failover).
        let commit_tx = TransactId([0xC0 + s as u8; 16]);
        let pk_commit = format!("s{s}-2pc-commit");
        let mut commit_item = make_item(&pk_commit, 5, 500, "tx", "committed", None, None);
        commit_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xE0 + s as u8; 20 * 1024]),
        );
        eng.prepare_transact_item(&PrepareTransactReq {
            tx_id: commit_tx,
            partition_id: PartitionId(1),
            action: TransactWriteAction::Put {
                table_id: tid,
                item: commit_item,
                condition: None,
            },
        })?;
        eng.commit_transact(&CommitTransactReq {
            tx_id: commit_tx,
            table_id: tid,
            partition_id: PartitionId(1),
        })?;
        shard_keys.push(tkey(&pk_commit, Some(5)));
    }

    assert!(
        cluster.slab.cas_index().live_bytes() > 0 && slab_live_extent_count(&cluster.slab) > 0,
        "expected live SlabFabric extents before failover and drop"
    );

    // 2. Verify Primary -> Follower failover parity, Follower write-fencing, and restart survival across all 4 shards.
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &surviving_keys)?;

    // 3. Exercise cross-shard partition split (shard 0 -> shard 1) and source purge.
    let split_tid = TableId(18_902);
    let split_schema = full_schema(
        split_tid,
        "wave18c-k4-split",
        QuantizationKind::Float32,
        4,
        4,
    );
    cluster.primary_engines[0].create_table(&split_schema)?;
    cluster.primary_engines[1].create_table(&split_schema)?;
    for i in 0..4i64 {
        let mut item = make_item(
            &format!("sp-{i:02}"),
            i + 1,
            i * 10,
            "sp",
            "split",
            None,
            None,
        );
        item.insert(
            "payload".into(),
            AttributeValue::B(vec![0x55 + i as u8; 20 * 1024]),
        );
        put(&cluster.primary_engines[0], split_tid, item)?;
    }
    let split_med = cluster.primary_engines[0]
        .find_median_split_key(split_tid, &[], None)?
        .expect("split median key");
    let (page, next) = cluster.primary_engines[0].export_range_snapshot_page(
        split_tid,
        &split_med,
        None,
        None,
        4 * 1024 * 1024,
    )?;
    assert!(next.is_none());
    let imported = cluster.primary_engines[1].import_range_snapshot(&page)?;
    assert!(imported > 0);
    cluster.primary_engines[0].seal_split_range(&contracts::table::SplitSealReq::unconditional(
        split_tid,
        vec![],
        Some(split_med.clone()),
    ))?;
    let purged = cluster.primary_engines[0].purge_fenced_out_split_range_all(
        split_tid,
        &[],
        Some(&split_med),
    )?;
    assert_eq!(purged, imported as u64);

    // 4. Drop both tables across all 4 shards, seal & compact SlabFabric, and prove EXACT ZERO RESIDUAL.
    for s in 0..DEFAULT_TEST_SHARD_COUNT {
        cluster.primary_engines[s].delete_table(tid)?;
    }
    cluster.primary_engines[0].delete_table(split_tid)?;
    cluster.primary_engines[1].delete_table(split_tid)?;
    let _ = cluster.slab.seal_active_slab()?;
    let _ = cluster.slab.compact()?;

    assert_zero_residual_storage(&cluster.primary_stores, &[tid, split_tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid, split_tid], &cluster.slab)?;
    Ok(())
}
