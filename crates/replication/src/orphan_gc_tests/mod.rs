// Test-only fixtures loaded exclusively under `#[cfg(test)] mod orphan_gc_tests`.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod harness;
mod reverse_scrub;

use self::harness::{
    ReplicatedNode, cluster_targets, count_raw_pending_delete_kv_keys, has_shard,
    open_cluster_transport,
};
use crate::{
    DEFAULT_ORPHAN_DELETE_GRACE_MS, ElectionOutcome, ErasureProfile, OrphanReason, OrphanShardGc,
    OrphanShardGcConfig, PendingShardDelete, QuorumConfig, ReplState, SlabConfig, SlabFabric,
    run_election,
    slab::ShardTransport,
    state::MAX_PENDING_DELETE_SCAN_LIMIT,
    test_support::{create_store, grp_id, pattern_bytes, rep_id},
};
use contracts::{
    replication::{AuthorityTerm, ReplicaId},
    slab::{SlabId, SlabPort},
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use volume::Limits;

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

    // Phase 1: Real 3-replica Raft cluster (r3 Primary, r2/r1 Followers) in Term 1.
    // Primary writes 3 real RS_4_2 slabs across 6 disks, retires slab1 & slab2, replicates
    // pending-delete enqueue & partial drain through QuorumCoordinator + ReplicaApplier,
    // then steps down cleanly before process restart.
    let (r1, r2, r3) = {
        let r1 = ReplicatedNode::create(dir.path(), group, 1)?;
        let r2 = ReplicatedNode::create(dir.path(), group, 2)?;
        let r3 = ReplicatedNode::create(dir.path(), group, 3)?;

        let ElectionOutcome::Leader {
            coordinator: coord_r3,
            ..
        } = run_election(
            &r3.applier,
            QuorumConfig::new(group, r3.id, AuthorityTerm(1)),
            vec![r1.peer(), r2.peer()],
            &BTreeSet::new(),
        )?
        else {
            panic!("expected r3 to win Term 1 election");
        };
        let coord_r3 = Arc::new(coord_r3);
        r3.attach_primary(1, Arc::clone(&coord_r3));
        assert_eq!(
            r3.state.load_meta()?.unwrap().current_term,
            AuthorityTerm(1)
        );

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(3));
        cfg.meta_ring = Some(Arc::clone(&rings[2]));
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
            Arc::clone(&r3.state),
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

        // Production `OrphanShardGc::retire_slab` -> `ReplState::enqueue_shard_deletes`
        // automatically encodes and replicates `TKV1` batches through `KvDurabilityPort`.
        let queued_page =
            r3.state
                .list_shard_deletes_page(None, None, MAX_PENDING_DELETE_SCAN_LIMIT, false)?;
        assert_eq!(queued_page.entries.len(), (SHARDS_PER_SLAB * 2) as usize);

        // Fence the target replica of the first queued entry so tick 1 records a retryable
        // failure, then tick 2 advances past it, physically deletes the second shard, and
        // replicates its `TKV1` deletion through `ReplState::remove_pending_shard_delete`.
        let first_pending = queued_page.entries[0].0;
        assert!(local.fence_disk(
            first_pending.target_replica,
            "transient disk fault before restart"
        ));
        let s1 = gc.sweep_pending_deletes(&fabric, past_grace)?;
        assert_eq!((s1.retryable_failures, s1.deleted), (1, 0));
        let s2 = gc.sweep_pending_deletes(&fabric, past_grace)?;
        assert_eq!((s2.retryable_failures, s2.deleted), (0, 1));

        // Advance followers' committed projection and verify all 3 replicas agree.
        r1.sync_from(&r3, &coord_r3)?;
        r2.sync_from(&r3, &coord_r3)?;

        for node in [&r1, &r2, &r3] {
            assert_eq!(
                node.state.count_pending_shard_deletes()?,
                SHARDS_PER_SLAB * 2 - 1
            );
        }
        r3.detach_primary();
        coord_r3.planned_step_down(AuthorityTerm(1), Duration::from_secs(2))?;
        coord_r3.shutdown();
        (r1, r2, r3)
    };

    let expected_remaining = SHARDS_PER_SLAB * 2 - 1;

    // Phase 2: Real process restart — drop and reopen all 3 replicas' Stores, embedded
    // ApprovalJournals, CatchupLogs, and all 6 BlockTransport disks from scratch.
    let (r1, r2, r3) = {
        let r1 = r1.restart()?;
        let r2 = r2.restart()?;
        let r3 = r3.restart()?;
        for node in [&r1, &r2, &r3] {
            assert_eq!(
                node.state.count_pending_shard_deletes()?,
                expected_remaining
            );
            assert_eq!(
                count_raw_pending_delete_kv_keys(&node.store)?,
                expected_remaining as usize
            );
        }
        // Unpromoted followers must fail closed on pending-delete mutations until elected Primary.
        let sample_pending = r2
            .state
            .list_pending_shard_deletes(1)?
            .into_iter()
            .next()
            .expect("restarted follower must retain pending deletes");
        assert!(matches!(
            r2.state.remove_pending_shard_delete(
                sample_pending.slab_id,
                sample_pending.shard_index,
                sample_pending.target_replica,
            ),
            Err(Error::Conflict(_))
        ));

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(3));
        cfg.meta_ring = Some(Arc::clone(&rings[2]));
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
        (r1, r2, r3)
    };

    // Phase 3: Real Primary-to-Follower role promotion (r3 partitioned -> r2 elected Primary
    // in Term 2 with r1). New Primary drains the replicated backlog, writes & retires a
    // post-failover RS_4_2 slab4, replicates all state changes, and catches up deposed r3.
    let slab4;
    let ptr4;
    let (r1, r2) = {
        let ElectionOutcome::Leader {
            coordinator: coord_r2,
            ..
        } = run_election(
            &r2.applier,
            QuorumConfig::new(group, r2.id, AuthorityTerm(2)),
            vec![r1.peer(), r3.partitioned_peer()],
            &BTreeSet::new(),
        )?
        else {
            panic!("expected r2 to win Term 2 election with r1");
        };
        let coord_r2 = Arc::new(coord_r2);
        r2.attach_primary(2, Arc::clone(&coord_r2));
        assert_eq!(
            r2.state.load_meta()?.unwrap().current_term,
            AuthorityTerm(2)
        );
        assert_eq!(r2.state.count_pending_shard_deletes()?, expected_remaining);

        let (local, rings) = open_cluster_transport(dir.path(), NODES)?;
        let mut cfg = SlabConfig::new(cluster_targets(NODES));
        cfg.fault_tolerance = 2;
        cfg.primary_hint = Some(rep_id(2));
        cfg.meta_ring = Some(Arc::clone(&rings[1]));
        let follower_fabric = SlabFabric::new(cfg, Arc::clone(&local) as Arc<dyn ShardTransport>)?;
        assert_eq!(follower_fabric.get(&ptr3)?.as_ref(), payload3.as_slice());

        let follower_gc = OrphanShardGc::new(
            Arc::clone(&r2.state),
            OrphanShardGcConfig {
                grace_window_ms: DEFAULT_ORPHAN_DELETE_GRACE_MS,
                max_deletes_per_sweep: 2,
            },
        )?;

        let mut total_deleted = 0u64;
        for _ in 0..10 {
            if r2.state.count_pending_shard_deletes()? == 0 {
                break;
            }
            let report = follower_gc.sweep_pending_deletes(&follower_fabric, past_grace)?;
            assert!(report.inspected <= MAX_PENDING_DELETE_SCAN_LIMIT as u64);
            assert!(report.deleted + report.retryable_failures <= 2);
            assert_eq!(report.retryable_failures, 0);
            total_deleted += report.deleted;
        }
        assert_eq!(total_deleted, expected_remaining);
        r1.sync_from(&r2, &coord_r2)?;

        for node in [&r1, &r2] {
            assert_eq!(node.state.count_pending_shard_deletes()?, 0);
            assert_eq!(count_raw_pending_delete_kv_keys(&node.store)?, 0);
        }
        assert_eq!(follower_gc.stats()?.pending_deletes, 0);

        for slab in [slab1, slab2] {
            for i in 1..=NODES {
                let rep = rep_id(i);
                assert!(local.describe_slab(rep, slab)?.is_none());
                for idx in 0..SHARDS_PER_SLAB as u8 {
                    assert!(!has_shard(&local, rep, slab, idx));
                }
            }
        }
        assert_eq!(follower_fabric.get(&ptr3)?.as_ref(), payload3.as_slice());

        // Write a post-failover RS_4_2 slab on the promoted Primary, release & retire it,
        // replicate enqueue + drain, and verify exact zero residual.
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

        let after_slab4_grace = past_grace + DEFAULT_ORPHAN_DELETE_GRACE_MS + 1;
        for _ in 0..3 {
            let report = follower_gc.sweep_pending_deletes(&follower_fabric, after_slab4_grace)?;
            assert_eq!((report.deleted, report.retryable_failures), (2, 0));
        }
        r1.sync_from(&r2, &coord_r2)?;

        // Reconnect deposed Term-1 Primary r3 and verify catch-up drains its backlog to zero.
        r3.applier.catch_up_from(r2.applier.as_ref())?;
        for node in [&r1, &r2, &r3] {
            assert_eq!(node.state.count_pending_shard_deletes()?, 0);
            assert_eq!(count_raw_pending_delete_kv_keys(&node.store)?, 0);
        }
        assert_eq!(follower_fabric.retired_slab_count(), 0);
        assert_eq!(follower_fabric.meta_wal_logged_slab_count(), 0);
        assert_eq!(follower_fabric.cas_index().live_bytes(), 0);

        for i in 1..=NODES {
            let rep = rep_id(i);
            assert!(local.describe_slab(rep, slab4)?.is_none());
            for idx in 0..SHARDS_PER_SLAB as u8 {
                assert!(!has_shard(&local, rep, slab4, idx));
            }
        }
        let remaining_shards = local.list_local_shards()?;
        assert!(
            remaining_shards.iter().all(|s| s.slab_id == slab3),
            "only survivor slab3 shards may remain on disk, found: {remaining_shards:?}"
        );

        r2.detach_primary();
        coord_r2.shutdown();
        (r1, r2)
    };

    // Phase 4: Final restart check confirming zero orphaned queue/slab keys and zero leaked CAS
    // state persist cleanly across reopen on both promoted Primary and Follower.
    {
        let r1 = r1.restart()?;
        let r2 = r2.restart()?;
        for node in [&r1, &r2] {
            assert_eq!(node.state.count_pending_shard_deletes()?, 0);
            assert_eq!(count_raw_pending_delete_kv_keys(&node.store)?, 0);
        }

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

#[test]
fn orphan_delete_concurrent_replicated_enqueues_merge_atomically() -> Result<()> {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    let dir = tempfile::tempdir()?;
    let group = grp_id(20);
    let r1 = ReplicatedNode::create(dir.path(), group, 1)?;
    let r2 = ReplicatedNode::create(dir.path(), group, 2)?;
    let r3 = ReplicatedNode::create(dir.path(), group, 3)?;

    let ElectionOutcome::Leader {
        coordinator: coord_r3,
        ..
    } = run_election(
        &r3.applier,
        QuorumConfig::new(group, r3.id, AuthorityTerm(1)),
        vec![r1.peer(), r2.peer()],
        &BTreeSet::new(),
    )?
    else {
        panic!("expected r3 to win Term 1 election");
    };
    let coord_r3 = Arc::new(coord_r3);
    r3.attach_primary(1, Arc::clone(&coord_r3));

    let run_race = |entry_a: PendingShardDelete,
                    bytes_a: u64,
                    entry_b: PendingShardDelete,
                    bytes_b: u64|
     -> Result<usize> {
        let state_a = r3.state.clone();
        let state_b = r3.state.clone();
        let both_snapshotted = Arc::new(Barrier::new(2));
        let first_committed = Arc::new(Barrier::new(2));
        let b_attempts = Arc::new(AtomicUsize::new(0));

        let (res_a, res_b) = std::thread::scope(|scope| {
            let snap_a = Arc::clone(&both_snapshotted);
            let done_a = Arc::clone(&first_committed);
            let handle_a = scope.spawn(move || {
                let res =
                    state_a.enqueue_shard_deletes_with_hook(&[(entry_a, bytes_a)], |attempt| {
                        if attempt == 0 {
                            snap_a.wait();
                        }
                    });
                done_a.wait();
                res
            });

            let snap_b = Arc::clone(&both_snapshotted);
            let done_b = Arc::clone(&first_committed);
            let attempts_b = Arc::clone(&b_attempts);
            let handle_b = scope.spawn(move || {
                state_b.enqueue_shard_deletes_with_hook(&[(entry_b, bytes_b)], |attempt| {
                    attempts_b.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        snap_b.wait();
                        done_b.wait();
                    }
                })
            });

            (handle_a.join().unwrap(), handle_b.join().unwrap())
        });
        assert_eq!(res_a?, 1);
        assert_eq!(res_b?, 1);
        Ok(b_attempts.load(Ordering::SeqCst))
    };

    // Phase 1: Concurrent replicated insert race (AssertAbsent CAS conflict).
    let insert_a = PendingShardDelete {
        slab_id: SlabId(88),
        shard_index: 2,
        target_replica: rep_id(4),
        enqueued_at_ms: 1_000,
        grace_until_ms: 90_000,
        reason: OrphanReason::HealerRelocated,
    };
    let insert_b = PendingShardDelete {
        slab_id: SlabId(88),
        shard_index: 2,
        target_replica: rep_id(4),
        enqueued_at_ms: 2_000,
        grace_until_ms: 30_000,
        reason: OrphanReason::StripeRetired,
    };
    assert!(
        run_race(insert_a, 4_096, insert_b, 65_536)? >= 2,
        "stale replicated insert must fail conditional commit and retry"
    );
    r1.sync_from(&r3, &coord_r3)?;
    r2.sync_from(&r3, &coord_r3)?;
    for node in [&r1, &r2, &r3] {
        let page = node.state.list_shard_deletes_page(None, None, 8, false)?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].0.grace_until_ms, 90_000);
        assert_eq!(page.entries[0].0.enqueued_at_ms, 1_000);
        assert_eq!(page.entries[0].1, 65_536);
    }

    // Phase 2: Concurrent replicated update race on existing entry (AssertEq CAS conflict).
    let update_a = PendingShardDelete {
        enqueued_at_ms: 1_500,
        grace_until_ms: 200_000,
        ..insert_a
    };
    let update_b = PendingShardDelete {
        enqueued_at_ms: 500,
        grace_until_ms: 120_000,
        ..insert_b
    };
    assert!(
        run_race(update_a, 16_384, update_b, 131_072)? >= 2,
        "stale replicated update must fail conditional commit and retry"
    );
    r1.sync_from(&r3, &coord_r3)?;
    r2.sync_from(&r3, &coord_r3)?;
    for node in [&r1, &r2, &r3] {
        let page = node.state.list_shard_deletes_page(None, None, 8, false)?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].0.grace_until_ms, 200_000);
        assert_eq!(page.entries[0].0.enqueued_at_ms, 500);
        assert_eq!(page.entries[0].1, 131_072);
    }

    r3.detach_primary();
    coord_r3.shutdown();
    Ok(())
}
