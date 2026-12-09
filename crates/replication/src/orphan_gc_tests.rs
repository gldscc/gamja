#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    BlockTransport, DEFAULT_ORPHAN_DELETE_GRACE_MS, ErasureProfile, OrphanReason, OrphanShardGc,
    OrphanShardGcConfig, PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplState, SlabConfig,
    SlabFabric,
    slab::ShardTransport,
    state::MAX_PENDING_DELETE_SCAN_LIMIT,
    test_support::{create_store, grp_id, make_target, pattern_bytes, rep_id},
};
use contracts::{
    replication::{AuthorityTerm, ReplicaId},
    slab::{SlabId, SlabPort},
};
use model::Result;
use placement::replication::ReplicaTarget;
use std::{path::Path, sync::Arc};
use volume::{
    Limits, Store,
    block_container::{MIN_CONTAINER_CAPACITY, RingWal},
};

fn open_cluster_transport(
    dir: &Path,
    nodes: u8,
) -> Result<(Arc<BlockTransport>, Vec<Arc<RingWal>>)> {
    let local = Arc::new(BlockTransport::new());
    let mut rings = Vec::with_capacity(usize::from(nodes));
    for i in 1..=nodes {
        let ring = local.open_or_format_disk(
            rep_id(i),
            dir.join(format!("disk-{i}.img")),
            MIN_CONTAINER_CAPACITY,
            format!("disk-{i}"),
        )?;
        rings.push(ring);
    }
    Ok((local, rings))
}

fn cluster_targets(nodes: u8) -> Vec<ReplicaTarget> {
    (1..=nodes)
        .map(|i| make_target(i, &format!("rack-{i}")))
        .collect()
}

fn has_shard(tx: &BlockTransport, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> bool {
    tx.list_local_shards().is_ok_and(|shards| {
        shards
            .iter()
            .any(|s| s.replica == replica && s.slab_id == slab_id && s.shard_index == shard_index)
    })
}

fn count_raw_pending_delete_kv_keys(store: &Store) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
    let mut count = 0usize;
    while let Some(row) = export.next_row()? {
        if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
            break;
        }
        count += 1;
    }
    Ok(count)
}

fn replicate_pending_delete_kv(src: &Store, dst: &Store) -> Result<()> {
    let mut rows = Vec::new();
    let snap = src.snapshot()?;
    let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
    while let Some(row) = export.next_row()? {
        if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
            break;
        }
        rows.push((row.key().to_vec(), row.value().to_vec()));
    }
    dst.transaction_wait(std::time::Duration::from_secs(2), |tx| {
        for (k, v) in &rows {
            tx.put(k, v)?;
        }
        Ok(())
    })
}

fn pending_entry(slab: u64, replica: u8, grace_until_ms: u64) -> PendingShardDelete {
    PendingShardDelete {
        slab_id: SlabId(slab),
        shard_index: 0,
        target_replica: rep_id(replica),
        enqueued_at_ms: 0,
        grace_until_ms,
        reason: OrphanReason::StripeRetired,
    }
}

#[test]
fn orphan_delete_sweep_revisits_older_rows_under_continuous_new_arrivals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "arrivals.img", 32 << 20, Limits::default())?;
    let state = Arc::new(ReplState::new(store));
    let (local, _) = open_cluster_transport(dir.path(), 4)?;
    let fabric = SlabFabric::new(
        SlabConfig::new(cluster_targets(4)),
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?;
    let gc = OrphanShardGc::new(
        Arc::clone(&state),
        OrphanShardGcConfig {
            max_deletes_per_sweep: 1,
            ..Default::default()
        },
    )?;

    // Part 1: Grace-deferred key 1 followed by eligible keys 2 and 3.
    // Even if a higher eligible key arrives before every subsequent tick, the finite pass tail
    // forces wraparound so key 1 is revisited and deleted within a bounded number of ticks.
    let key1 = pending_entry(1, 1, 10);
    let key2 = pending_entry(2, 2, 5);
    let key3 = pending_entry(3, 3, 5);
    state.enqueue_pending_shard_deletes(&[key1, key2, key3])?;

    let t1 = gc.sweep_pending_deletes(&fabric, 5)?;
    assert_eq!((t1.inspected, t1.deferred_grace, t1.deleted), (2, 1, 1));
    assert!(t1.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
    assert!(t1.deleted + t1.retryable_failures <= 1);

    let mut key1_deleted_on_tick = None;
    for (next_slab, tick) in (4u64..).zip(2..=6) {
        state.enqueue_pending_shard_deletes(&[pending_entry(next_slab, 4, 5)])?;
        let report = gc.sweep_pending_deletes(&fabric, 10)?;
        assert!(report.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
        assert!(report.deleted + report.retryable_failures <= 1);
        assert_eq!(report.deleted, 1);
        if !state.has_pending_shard_deletes_for_slab(SlabId(1))? {
            key1_deleted_on_tick = Some(tick);
            break;
        }
    }
    assert_eq!(
        key1_deleted_on_tick,
        Some(3),
        "grace-expired key 1 must be revisited immediately after finishing the initial pass"
    );

    // Drain remaining Part 1 rows cleanly before Part 2.
    while state.count_pending_shard_deletes()? > 0 {
        let report = gc.sweep_pending_deletes(&fabric, 10)?;
        assert!(report.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
        assert!(report.deleted + report.retryable_failures <= 1);
    }

    // Part 2: Previously failed older row (replica 1 fenced) followed by eligible rows,
    // with one higher eligible key arriving before every tick after replica 1 recovers.
    let failed_key = pending_entry(100, 1, 5);
    state.enqueue_pending_shard_deletes(&[
        failed_key,
        pending_entry(101, 2, 5),
        pending_entry(102, 3, 5),
    ])?;
    assert!(local.fence_disk(rep_id(1), "transient target fault"));

    let fail_tick = gc.sweep_pending_deletes(&fabric, 10)?;
    assert_eq!((fail_tick.retryable_failures, fail_tick.deleted), (1, 0));

    // Recover replica 1 by reopening the transport without the disk fence while retaining the
    // in-flight OrphanShardGc pass cursor/tail.
    drop(fabric);
    drop(local);
    let (local, _) = open_cluster_transport(dir.path(), 4)?;
    let fabric = SlabFabric::new(
        SlabConfig::new(cluster_targets(4)),
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?;

    let mut recovered_on_tick = None;
    for (next_slab, tick) in (103u64..).zip(2..=6) {
        state.enqueue_pending_shard_deletes(&[pending_entry(next_slab, 4, 5)])?;
        let report = gc.sweep_pending_deletes(&fabric, 10)?;
        assert!(report.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
        assert!(report.deleted + report.retryable_failures <= 1);
        assert_eq!(report.deleted, 1);
        if !state.has_pending_shard_deletes_for_slab(SlabId(100))? {
            recovered_on_tick = Some(tick);
            break;
        }
    }
    assert_eq!(
        recovered_on_tick,
        Some(4),
        "previously failed key 100 must be revisited and drained once the initial pass finishes"
    );
    Ok(())
}

#[test]
fn orphan_delete_four_shard_restart_failover_and_zero_residual_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let primary_img = dir.path().join("primary-state.img");
    let follower_img = dir.path().join("follower-state.img");
    let group = grp_id(19);
    let t0 = 50_000u64;
    let past_grace = t0 + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1;

    let payload1 = pattern_bytes(64 * 1024, 0x8191);
    let payload2 = pattern_bytes(64 * 1024, 0x8192);
    let payload3 = pattern_bytes(64 * 1024, 0x8193);
    let payload4 = pattern_bytes(64 * 1024, 0x8194);

    const NODES: u8 = 6;
    const SHARDS_PER_SLAB: u64 = 6; // RS_4_2: 4 data shards + 2 parity shards across 6 disks.
    let (slab1, slab2, slab3, ptr1, ptr2, ptr3);

    // Phase 1: Primary (replica 1, Term 1) writes 3 real RS_4_2 (4 data + 2 parity = 6 shards)
    // slabs across 6 disks, releases & retires slab1 and slab2, and leaves a real partially-drained
    // backlog after a transient replica-1 failure.
    {
        let primary_store =
            create_store(dir.path(), "primary-state.img", 32 << 20, Limits::default())?;
        let follower_store = create_store(
            dir.path(),
            "follower-state.img",
            32 << 20,
            Limits::default(),
        )?;
        let primary_state = Arc::new(ReplState::new(Arc::clone(&primary_store)));
        let follower_state = Arc::new(ReplState::new(Arc::clone(&follower_store)));
        primary_state.ensure_meta(group, rep_id(1), AuthorityTerm(1))?;
        follower_state.ensure_meta(group, rep_id(2), AuthorityTerm(1))?;

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(1));
        cfg.meta_ring = Some(Arc::clone(&rings[0]));
        let fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        assert_eq!(fabric.current_profile()?, ErasureProfile::RS_4_2);

        ptr1 = fabric.put(&payload1)?;
        slab1 = fabric.seal_active_slab()?;
        ptr2 = fabric.put(&payload2)?;
        slab2 = fabric.seal_active_slab()?;
        ptr3 = fabric.put(&payload3)?;
        slab3 = ptr3.slab_id;

        for slab in [slab1, slab2] {
            assert!(fabric.cas_index().slab_live_extents(slab).unwrap_or(0) > 0);
            let loc = fabric
                .directory()
                .locate_arc(slab)
                .expect("sealed slab must be present in StripeDir");
            assert_eq!(loc.shards.len(), SHARDS_PER_SLAB as usize);
            for (idx, shard) in loc.shards.iter().enumerate() {
                let rep = ReplicaId(shard.replica);
                assert!(has_shard(&local, rep, slab, idx as u8));
                assert!(local.describe_slab(rep, slab)?.is_some());
            }
        }

        fabric.release_batch(&[ptr1, ptr2])?;
        assert_eq!(fabric.cas_index().refcount_of(ptr1.content_id), None);
        assert_eq!(fabric.cas_index().refcount_of(ptr2.content_id), None);
        assert_eq!(fabric.cas_index().slab_live_extents(slab1), Some(0));
        assert_eq!(fabric.cas_index().slab_live_extents(slab2), Some(0));
        assert!(fabric.cas_index().live_bytes() > 0);

        let gc = OrphanShardGc::new(
            Arc::clone(&primary_state),
            OrphanShardGcConfig {
                grace_window_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
                max_deletes_per_sweep: 1,
            },
        )?;
        assert_eq!(
            gc.retire_slab(&fabric, slab1, t0)?.enqueued_shards,
            SHARDS_PER_SLAB
        );
        assert_eq!(
            gc.retire_slab(&fabric, slab2, t0)?.enqueued_shards,
            SHARDS_PER_SLAB
        );
        assert_eq!(fabric.retired_slab_count(), 2);
        assert_eq!(
            primary_state.count_pending_shard_deletes()?,
            SHARDS_PER_SLAB * 2
        );

        // Fence the target replica of the first queued entry so tick 1 records a retryable
        // failure, then tick 2 advances past it and physically deletes the next shard, leaving
        // `SHARDS_PER_SLAB * 2 - 1` pending deletes on disk.
        let first_pending = primary_state.list_pending_shard_deletes(1)?[0];
        assert!(local.fence_disk(
            first_pending.target_replica,
            "transient disk fault before restart"
        ));
        let s1 = gc.sweep_pending_deletes(&fabric, past_grace)?;
        assert_eq!((s1.retryable_failures, s1.deleted), (1, 0));
        let s2 = gc.sweep_pending_deletes(&fabric, past_grace)?;
        assert_eq!((s2.retryable_failures, s2.deleted), (0, 1));
        assert_eq!(
            primary_state.count_pending_shard_deletes()?,
            SHARDS_PER_SLAB * 2 - 1
        );

        // Replicate durable Tier 1 pending-delete KV state to follower before process restart.
        replicate_pending_delete_kv(&primary_store, &follower_store)?;
        assert_eq!(
            follower_state.count_pending_shard_deletes()?,
            SHARDS_PER_SLAB * 2 - 1
        );
    }

    let expected_remaining = SHARDS_PER_SLAB * 2 - 1;

    // Phase 2: Real process restart — reopen both volume::Stores and all 6 BlockTransport disks
    // from scratch, verify pending backlog and live survivor survived restart intact.
    {
        let primary_store = Arc::new(Store::open(
            std::slice::from_ref(&primary_img),
            Limits::default(),
        )?);
        let primary_state = Arc::new(ReplState::new(Arc::clone(&primary_store)));
        assert_eq!(
            primary_state.count_pending_shard_deletes()?,
            expected_remaining
        );
        assert_eq!(
            count_raw_pending_delete_kv_keys(&primary_store)?,
            expected_remaining as usize
        );

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(1));
        cfg.meta_ring = Some(Arc::clone(&rings[0]));
        let primary_fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        assert_eq!(primary_fabric.get(&ptr3)?.as_ref(), payload3.as_slice());
        assert!(primary_fabric.directory().locate_arc(slab1).is_none());
        assert!(primary_fabric.directory().locate_arc(slab2).is_none());
        assert_eq!(
            primary_fabric
                .cas_index()
                .slab_live_extents(slab1)
                .unwrap_or(0),
            0
        );
        assert_eq!(
            primary_fabric
                .cas_index()
                .slab_live_extents(slab2)
                .unwrap_or(0),
            0
        );
    }

    // Phase 3: Primary-to-Follower role failover (replica 1 -> replica 2, Term 2).
    // New Primary opens its own reopened ReplState and MetaWal ring, drains the inherited
    // backlog across all 6 disks, serves survivor slab3, writes & retires a post-failover
    // RS_4_2 slab4, and verifies exact zero residual across KV, slabs, physical disks, and CAS.
    let slab4;
    let ptr4;
    {
        let follower_store = Arc::new(Store::open(
            std::slice::from_ref(&follower_img),
            Limits::default(),
        )?);
        let follower_state = Arc::new(ReplState::new(Arc::clone(&follower_store)));
        let meta = follower_state.ensure_meta(group, rep_id(2), AuthorityTerm(2))?;
        assert_eq!(meta.current_term, AuthorityTerm(2));
        assert_eq!(
            follower_state.count_pending_shard_deletes()?,
            expected_remaining
        );

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(2));
        cfg.meta_ring = Some(Arc::clone(&rings[1]));
        let follower_fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        assert_eq!(follower_fabric.get(&ptr3)?.as_ref(), payload3.as_slice());

        let follower_gc = OrphanShardGc::new(
            Arc::clone(&follower_state),
            OrphanShardGcConfig {
                grace_window_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
                max_deletes_per_sweep: 2,
            },
        )?;

        let mut total_deleted = 0u64;
        for _ in 0..10 {
            if follower_state.count_pending_shard_deletes()? == 0 {
                break;
            }
            let report = follower_gc.sweep_pending_deletes(&follower_fabric, past_grace)?;
            assert!(report.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
            assert!(report.deleted + report.retryable_failures <= 2);
            assert_eq!(report.retryable_failures, 0);
            total_deleted += report.deleted;
        }
        assert_eq!(total_deleted, expected_remaining);
        assert_eq!(follower_state.count_pending_shard_deletes()?, 0);
        assert_eq!(follower_gc.stats()?.pending_deletes, 0);
        assert_eq!(count_raw_pending_delete_kv_keys(&follower_store)?, 0);

        for slab in [slab1, slab2] {
            for i in 1..=NODES {
                let rep = rep_id(i);
                assert!(local.describe_slab(rep, slab)?.is_none());
                for idx in 0..SHARDS_PER_SLAB as u8 {
                    assert!(!has_shard(&local, rep, slab, idx));
                }
            }
        }
        // Survivor slab3 remains readable after draining slab1 & slab2.
        assert_eq!(follower_fabric.get(&ptr3)?.as_ref(), payload3.as_slice());

        // Write a post-failover RS_4_2 slab on the new Primary, release & retire it, and drain
        // all 6 of its physical shards to prove end-to-end post-failover cleanup.
        ptr4 = follower_fabric.put(&payload4)?;
        slab4 = follower_fabric.seal_active_slab()?;
        assert!(follower_fabric.cas_index().live_bytes() > 0);
        follower_fabric.release(&ptr4)?;
        assert_eq!(
            follower_fabric.cas_index().refcount_of(ptr4.content_id),
            None
        );
        assert_eq!(follower_fabric.cas_index().live_bytes(), 0);
        assert_eq!(
            follower_gc
                .retire_slab(&follower_fabric, slab4, past_grace)?
                .enqueued_shards,
            SHARDS_PER_SLAB
        );
        assert_eq!(follower_fabric.retired_slab_count(), 1);

        let after_slab4_grace = past_grace + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1;
        for _ in 0..3 {
            let report = follower_gc.sweep_pending_deletes(&follower_fabric, after_slab4_grace)?;
            assert_eq!((report.deleted, report.retryable_failures), (2, 0));
        }
        assert_eq!(follower_fabric.retired_slab_count(), 0);
        assert_eq!(follower_fabric.meta_wal_logged_slab_count(), 0);
        assert_eq!(follower_fabric.cas_index().live_bytes(), 0);
        assert_eq!(follower_state.count_pending_shard_deletes()?, 0);
        assert_eq!(count_raw_pending_delete_kv_keys(&follower_store)?, 0);

        for i in 1..=NODES {
            let rep = rep_id(i);
            assert!(local.describe_slab(rep, slab4)?.is_none());
            for idx in 0..SHARDS_PER_SLAB as u8 {
                assert!(!has_shard(&local, rep, slab4, idx));
            }
        }

        // Only survivor slab3's shards remain on the physical disks.
        let remaining_shards = local.list_local_shards()?;
        assert!(
            remaining_shards.iter().all(|s| s.slab_id == slab3),
            "only survivor slab3 shards may remain on disk, found: {remaining_shards:?}"
        );
    }

    // Phase 4: Final restart check confirming zero orphaned queue/slab keys and zero leaked CAS
    // state persist cleanly across reopen.
    {
        let follower_store = Arc::new(Store::open(&[follower_img], Limits::default())?);
        let follower_state = ReplState::new(Arc::clone(&follower_store));
        assert_eq!(follower_state.count_pending_shard_deletes()?, 0);
        assert_eq!(count_raw_pending_delete_kv_keys(&follower_store)?, 0);

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(2));
        cfg.meta_ring = Some(Arc::clone(&rings[1]));
        let reopened = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        assert_eq!(reopened.retired_slab_count(), 0);
        assert_eq!(reopened.meta_wal_logged_slab_count(), 0);
        assert_eq!(reopened.cas_index().live_bytes(), 0);
        for slab in [slab1, slab2, slab4] {
            for i in 1..=NODES {
                assert!(local.describe_slab(rep_id(i), slab)?.is_none());
            }
        }
        assert_eq!(reopened.get(&ptr3)?.as_ref(), payload3.as_slice());
    }
    Ok(())
}
