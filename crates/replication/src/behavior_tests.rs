#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    ApprovalApplyPort, Clock, ClusterSnapshot, DEFAULT_ORPHAN_DELETE_GRACE_MS, ErasureReader,
    LocalShardStore, OrphanReason, OrphanShardGc, OrphanShardGcConfig, PendingShardDelete,
    QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState, SegmentSealer, SelfHealer,
    test_support::{
        ManualClock, ShardCluster, create_store, dummy_batch, flip_bit_on_disk, grp_id, memory_log,
        pattern_bytes, rep_id, seg_id,
    },
};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, BrakeReason, ErasureScheme, FetchLogReply, FetchLogRequest, QuorumReplica,
    ReadFenceReply, ReadFenceRequest, ReconcilePolicy, ReplicaId, ReplicateReply, ReplicatedBatch,
    ShardDigest, ShardKey, ShardMeta, ShardStore,
};
use model::{Error, Result};
use std::{
    collections::BTreeSet,
    io::Cursor,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Duration,
};
use volume::Limits;

#[test]
fn tier1_planned_step_down_times_out_when_in_flight_batch_blocks() -> Result<()> {
    struct BlockingPeer {
        replica: ReplicaId,
        entered: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl QuorumReplica for BlockingPeer {
        fn replica_id(&self) -> ReplicaId {
            self.replica
        }
        fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
            *self.entered.0.lock().unwrap() = true;
            self.entered.1.notify_all();
            let mut rel = self.release.0.lock().unwrap();
            while !*rel {
                rel = self.release.1.wait(rel).unwrap();
            }
            Ok(ReplicateReply::Accepted {
                term: batch.term,
                durable_order: batch.last_order(),
            })
        }
        fn read_fence(&self, req: ReadFenceRequest) -> Result<ReadFenceReply> {
            Ok(ReadFenceReply::Confirmed {
                term: req.term,
                durable_order: 0,
                durable_term: AuthorityTerm::ZERO,
            })
        }
        fn request_vote(&self, req: VoteRequest) -> Result<VoteReply> {
            Ok(VoteReply {
                term: req.term,
                granted: false,
            })
        }
        fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
            Err(Error::NotFound)
        }
    }

    let dir = tempfile::tempdir()?;
    let group = grp_id(7);
    let store = create_store(dir.path(), "block.img", 128 << 20, Limits::default())?;
    let state = Arc::new(ReplState::new(store.clone()));
    let (journal, log) = memory_log(&dir.path().join("clog"), store, group, rep_id(1))?;
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let peer = Arc::new(BlockingPeer {
        replica: rep_id(2),
        entered: entered.clone(),
        release: release.clone(),
    });
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(1), AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_id(2),
            node: "n2".into(),
            client: peer,
        }],
        state,
        log,
    )?;

    let coord_bg = coord.clone();
    let batch = dummy_batch(group, 1, 1, 0, bytes::Bytes::from_static(b"in-flight"));
    // As the Pool runtime does, the primary holds the entry durably before replicating it.
    let held = &batch.entries[0];
    journal.append_replicated_batch(&[volume::journal::approval::ReplicatedRecord {
        order: held.order,
        epoch: held.epoch,
        term: 1,
        origin_incarnation: held.origin_incarnation,
        origin_sequence: held.origin_sequence,
        mutation: &held.mutation,
        payload: &held.payload,
    }])?;
    let handle = thread::spawn(move || coord_bg.replicate_batch(batch));
    {
        let mut flag = entered.0.lock().unwrap();
        while !*flag {
            flag = entered.1.wait(flag).unwrap();
        }
    }
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_millis(25)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));

    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    handle.join().unwrap()?;
    assert_eq!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(2))?,
        (AuthorityTerm(1), 1)
    );
    coord.shutdown();
    Ok(())
}

#[test]
fn tier2_local_shard_store_atomic_put_orphan_sweep_bitrot_scrub_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store_vol = create_store(dir.path(), "s.img", 128 << 20, Limits::default())?;
    let shard_root = dir.path().join("shards");
    std::fs::create_dir_all(shard_root.join("00"))?;
    let (orphan_top, orphan_sub) = (
        shard_root.join(".tmp-stale-top.shard"),
        shard_root.join("00/.tmp-stale-sub.shard"),
    );
    std::fs::write(&orphan_top, b"partial")?;
    std::fs::write(&orphan_sub, b"partial")?;

    let store = LocalShardStore::open(rep_id(1), shard_root, store_vol)?;
    assert!(!orphan_top.exists() && !orphan_sub.exists());

    let key = ShardKey {
        segment: seg_id(9),
        shard_index: 1,
    };
    let data = pattern_bytes(96 * 1024 + 13, 0x33);
    let meta = ShardMeta {
        key,
        len: data.len() as u64,
        digest: ShardDigest::from_bytes(&data),
        manifest_epoch: 1,
    };

    let mut bad = data.clone();
    bad[500] ^= 1;
    assert!(matches!(
        store.put_shard(meta, &mut Cursor::new(&bad)),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(store.head_shard(key, false), Err(Error::NotFound)));

    store.put_shard(meta, &mut Cursor::new(&data))?;
    store.put_shard(meta, &mut Cursor::new(&data))?;
    assert_eq!(store.head_shard(key, true)?, meta);
    assert_eq!(store.stats()?, (1, data.len() as u64));

    let (mut full, mut slice) = (Vec::new(), Vec::new());
    store.get_shard(key, &mut full)?;
    assert_eq!(full, data);
    store.get_shard_range(key, 65500, 1024, &mut slice)?;
    assert_eq!(slice, &data[65500..66524]);

    flip_bit_on_disk(&store.shard_path(key), 70000)?;
    assert!(matches!(
        store.head_shard(key, true),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        store.get_shard(key, &mut Vec::new()),
        Err(Error::Corruption(_))
    ));

    store.delete_shard(key)?;
    store.delete_shard(key)?;
    assert_eq!(store.stats()?, (0, 0));
    Ok(())
}

#[test]
fn tier2_lrc_12_2_2_half_bandwidth_6_shard_local_repair_and_multi_shard_self_heal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw_store = create_store(dir.path(), "lrc.img", 128 << 20, Limits::default())?;
    let repl_state = ReplState::new(raw_store.clone());
    let mut cluster = ShardCluster::open(dir.path(), &raw_store, 19, 4)?;
    let sealer = SegmentSealer::new(raw_store.clone(), dir.path().join("seal-tmp"))?;
    let seg = seg_id(77);
    let shard_len = 80 * 1024usize;
    let payload = pattern_bytes(12 * shard_len, 0xC4);
    let manifest = cluster.seal(
        &sealer,
        grp_id(6),
        seg,
        ErasureScheme::LRC_12_2_2,
        &payload,
        &repl_state,
        &BTreeSet::new(),
    )?;
    assert_eq!(
        (manifest.shards.len(), manifest.shard_bytes),
        (16, shard_len as u64)
    );

    let reader = ErasureReader::new(raw_store.clone(), cluster.stores.clone());
    let s3_rep = manifest.shards[3].replica;
    cluster.inst_stores[&s3_rep].set_offline(true);
    cluster.reset_counts();
    let mut rec = Vec::new();
    let rep_missing = reader.read_range(
        &manifest,
        (3 * shard_len) as u64,
        shard_len as u64,
        &mut rec,
    )?;
    assert_eq!(rec, &payload[3 * shard_len..4 * shard_len]);
    assert!(rep_missing.degraded && rep_missing.local_lrc_repair);
    assert_eq!(
        (&rep_missing.missing_shards, &rep_missing.shards_read),
        (&vec![3], &vec![0, 1, 2, 4, 5, 12])
    );
    for untouched in [6usize, 7, 8, 9, 10, 11, 13, 14, 15] {
        assert_eq!(
            cluster.inst_stores[&manifest.shards[untouched].replica].get_calls(),
            0
        );
    }

    cluster.inst_stores[&s3_rep].set_offline(false);
    let s9_rep = manifest.shards[9].replica;
    flip_bit_on_disk(
        &cluster.raw_stores[&s9_rep].shard_path(ShardKey {
            segment: seg,
            shard_index: 9,
        }),
        70_000,
    )?;
    cluster.reset_counts();
    rec.clear();
    let rep_corrupt = reader.read_range(
        &manifest,
        (9 * shard_len) as u64,
        shard_len as u64,
        &mut rec,
    )?;
    assert_eq!(rec, &payload[9 * shard_len..10 * shard_len]);
    assert!(rep_corrupt.degraded && rep_corrupt.local_lrc_repair);
    assert_eq!(
        (&rep_corrupt.corrupted_shards, &rep_corrupt.shards_read),
        (&vec![9], &vec![6, 7, 8, 10, 11, 13])
    );

    let (s0_rep, s1_rep) = (manifest.shards[0].replica, manifest.shards[1].replica);
    cluster.inst_stores[&s0_rep].set_offline(true);
    cluster.inst_stores[&s1_rep].set_offline(true);
    for t in &mut cluster.targets {
        if t.replica == s0_rep || t.replica == s1_rep {
            t.unhealthy = true;
        }
    }
    let (full_multi, rep_multi) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(full_multi, payload);
    assert!(rep_multi.degraded && !rep_multi.local_lrc_repair);

    let healer = SelfHealer::new(
        raw_store,
        ReconcilePolicy {
            grace_window_secs: 0,
            ..ReconcilePolicy::default()
        },
        ManualClock::new(0),
    )?;
    let heal = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(
        (
            heal.stripes_repaired,
            heal.shards_repaired,
            heal.corrupt_shards_healed,
            heal.brake_triggered
        ),
        (1, 3, 1, None)
    );
    let healed = repl_state.get_stripe_manifest(seg)?.unwrap();
    assert_eq!(healed.manifest_epoch, 2);
    healed.validate()?;
    assert!(healed.shards[0].replica != s0_rep && healed.shards[1].replica != s1_rep);
    let (after_heal, rep_after) = reader.read_segment_to_vec(&healed)?;
    assert_eq!(after_heal, payload);
    assert!(!rep_after.degraded);
    Ok(())
}

#[test]
fn tier2_self_healer_enforces_all_three_safety_brakes_deterministically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw_store = create_store(dir.path(), "brakes.img", 128 << 20, Limits::default())?;
    let repl_state = ReplState::new(raw_store.clone());
    let group = grp_id(7);
    let cluster = ShardCluster::open(dir.path(), &raw_store, 4, 0)?;
    let sealer = SegmentSealer::new(raw_store.clone(), dir.path().join("seal-tmp"))?;

    let (seg1, seg2, seg3) = (seg_id(1), seg_id(2), seg_id(3));
    let (data1, data2, data3) = (
        pattern_bytes(128 * 1024, 0x11),
        pattern_bytes(128 * 1024, 0x22),
        pattern_bytes(128 * 1024, 0x33),
    );
    let m1 = cluster.seal(
        &sealer,
        group,
        seg1,
        ErasureScheme::RS_2_1,
        &data1,
        &repl_state,
        &BTreeSet::new(),
    )?;
    let m2 = cluster.seal(
        &sealer,
        group,
        seg2,
        ErasureScheme::RS_2_1,
        &data2,
        &repl_state,
        &BTreeSet::new(),
    )?;
    let _m3 = cluster.seal(
        &sealer,
        group,
        seg3,
        ErasureScheme::RS_2_1,
        &data3,
        &repl_state,
        &BTreeSet::new(),
    )?;

    let clock = ManualClock::new(10_000);
    let policy = ReconcilePolicy {
        grace_window_secs: 300,
        max_repair_bytes_per_sec: 64 * 1024,
        max_unhealthy_node_bps: 3334,
        max_stripes_per_sweep: 16,
        sweep_interval_ms: 1000,
        verify_checksums_on_scrub: true,
    };
    let healer = SelfHealer::new(raw_store.clone(), policy, clock.clone())?;

    let mut storm_targets = cluster.targets.clone();
    storm_targets[0].unhealthy = true;
    storm_targets[1].unhealthy = true;
    cluster.reset_counts();
    let storm = healer.sweep(
        &repl_state,
        &ClusterSnapshot {
            targets: storm_targets,
            stores: cluster.stores.clone(),
        },
    )?;
    assert_eq!(
        storm.brake_triggered,
        Some(BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes: 2,
            total_nodes: 4,
            limit_bps: 3334
        })
    );
    assert_eq!((storm.stripes_scanned, storm.shards_repaired), (0, 0));
    assert!(
        cluster
            .inst_stores
            .values()
            .all(|s| s.get_calls() == 0 && s.put_calls() == 0)
    );

    let down_rep = m1.shards[2].replica;
    let mut one_down_targets = cluster.targets.clone();
    one_down_targets
        .iter_mut()
        .filter(|t| t.replica == down_rep)
        .for_each(|t| t.unhealthy = true);
    cluster.inst_stores[&down_rep].set_offline(true);
    repl_state.delete_stripe_manifest(seg3, Some(1))?;
    let m3 = cluster.seal(
        &sealer,
        group,
        seg3,
        ErasureScheme::RS_2_1,
        &data3,
        &repl_state,
        &BTreeSet::from([down_rep]),
    )?;
    if !m2.shards.iter().any(|s| s.replica == down_rep) {
        cluster.raw_stores[&m2.shards[2].replica].delete_shard(ShardKey {
            segment: seg2,
            shard_index: 2,
        })?;
    }
    let snap_down = ClusterSnapshot {
        targets: one_down_targets,
        stores: cluster.stores.clone(),
    };

    let rep_t0 = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (
            rep_t0.stripes_degraded,
            rep_t0.stripes_healthy,
            rep_t0.shards_repaired,
            rep_t0.brake_triggered
        ),
        (2, 1, 0, Some(BrakeReason::GraceWindowPending))
    );
    clock.advance_secs(299);
    let rep_t299 = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (rep_t299.shards_repaired, rep_t299.brake_triggered),
        (0, Some(BrakeReason::GraceWindowPending))
    );

    flip_bit_on_disk(
        &cluster.raw_stores[&m3.shards[0].replica].shard_path(ShardKey {
            segment: seg3,
            shard_index: 0,
        }),
        4096,
    )?;
    let rep_bitrot = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (
            rep_bitrot.corrupt_shards_healed,
            rep_bitrot.shards_repaired,
            rep_bitrot.bytes_repaired
        ),
        (1, 1, 64 * 1024)
    );
    assert_eq!(
        repl_state
            .get_stripe_manifest(seg3)?
            .unwrap()
            .manifest_epoch,
        2
    );

    clock.advance_secs(1);
    let rep_t300 = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (
            rep_t300.shards_repaired,
            rep_t300.bytes_repaired,
            rep_t300.brake_triggered
        ),
        (1, 64 * 1024, Some(BrakeReason::BandwidthBudgetExhausted))
    );
    clock.advance_ms(500);
    let rep_t300_5 = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (rep_t300_5.shards_repaired, rep_t300_5.brake_triggered),
        (0, Some(BrakeReason::BandwidthBudgetExhausted))
    );
    clock.advance_ms(500);
    let rep_t301 = healer.sweep(&repl_state, &snap_down)?;
    assert_eq!(
        (
            rep_t301.shards_repaired,
            rep_t301.bytes_repaired,
            rep_t301.brake_triggered
        ),
        (1, 64 * 1024, None)
    );

    let reader = ErasureReader::new(raw_store, cluster.stores);
    for (seg, data) in [(seg1, &data1), (seg2, &data2), (seg3, &data3)] {
        let m = repl_state.get_stripe_manifest(seg)?.unwrap();
        assert_eq!(m.manifest_epoch, 2);
        let (got, rep) = reader.read_segment_to_vec(&m)?;
        assert_eq!(&got, data);
        assert!(!rep.degraded);
    }
    Ok(())
}

#[test]
fn self_healer_relocation_enqueues_pending_delete_and_orphan_gc_respects_grace_window() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "orphan-reloc.img", 128 << 20, Limits::default())?;
    let repl_state = Arc::new(ReplState::new(store.clone()));
    let mut cluster = ShardCluster::open(dir.path(), &store, 4, 0)?;
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let seg = seg_id(0x51);
    let data = pattern_bytes(128 * 1024, 0x4c);
    let old_manifest = cluster.seal(
        &sealer,
        grp_id(5),
        seg,
        ErasureScheme::RS_2_1,
        &data,
        repl_state.as_ref(),
        &BTreeSet::new(),
    )?;

    let old_replica = old_manifest.shards[2].replica;
    let old_key = ShardKey {
        segment: seg,
        shard_index: 2,
    };
    cluster
        .targets
        .iter_mut()
        .filter(|t| t.replica == old_replica)
        .for_each(|t| t.unhealthy = true);
    cluster.inst_stores[&old_replica].set_offline(true);

    let clock = ManualClock::new(10_000);
    let orphan_gc = Arc::new(OrphanShardGc::new(
        repl_state.clone(),
        OrphanShardGcConfig::default(),
    )?);
    let healer = SelfHealer::new(
        store.clone(),
        ReconcilePolicy {
            grace_window_secs: 0,
            max_unhealthy_node_bps: 3334,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?
    .with_orphan_gc(Arc::clone(&orphan_gc));
    assert_eq!(
        healer.orphan_delete_grace_ms(),
        DEFAULT_ORPHAN_DELETE_GRACE_MS
    );
    assert!(Arc::ptr_eq(healer.orphan_gc(), &orphan_gc));
    assert_eq!(
        healer
            .sweep(repl_state.as_ref(), &cluster.snapshot())?
            .shards_repaired,
        1
    );

    let new_manifest = repl_state.get_stripe_manifest(seg)?.unwrap();
    assert_eq!(new_manifest.manifest_epoch, 2);
    assert_ne!(new_manifest.shards[2].replica, old_replica);
    assert_eq!(
        repl_state.list_pending_shard_deletes(16)?,
        vec![PendingShardDelete {
            key: old_key,
            target_replica: old_replica,
            enqueued_at_ms: 10_000,
            grace_until_ms: 10_000 + DEFAULT_ORPHAN_DELETE_GRACE_MS,
            reason: OrphanReason::HealerRelocated,
        }]
    );

    cluster.inst_stores[&old_replica].set_offline(false);
    clock.advance_secs(299);
    let early = orphan_gc.sweep_pending_deletes(&cluster.stores, clock.now_ms())?;
    assert_eq!(
        (early.inspected, early.deferred_grace, early.deleted),
        (1, 1, 0)
    );
    assert!(
        cluster.raw_stores[&old_replica]
            .head_shard(old_key, true)
            .is_ok()
    );
    let reader = ErasureReader::new(store, cluster.stores.clone());
    assert_eq!(reader.read_segment_to_vec(&old_manifest)?.0, data);

    clock.advance_secs(1);
    cluster.inst_stores[&old_replica].set_offline(true);
    let transient = orphan_gc.sweep_pending_deletes(&cluster.stores, clock.now_ms())?;
    assert_eq!((transient.deleted, transient.retryable_failures), (0, 1));

    cluster.inst_stores[&old_replica].set_offline(false);
    let swept = orphan_gc.sweep_pending_deletes(&cluster.stores, clock.now_ms())?;
    assert_eq!(
        (
            swept.deleted,
            swept.retryable_failures,
            swept.reclaimed_bytes
        ),
        (1, 0, old_manifest.shard_bytes)
    );
    assert_eq!(repl_state.count_pending_shard_deletes()?, 0);
    assert!(matches!(
        cluster.raw_stores[&old_replica].head_shard(old_key, false),
        Err(Error::NotFound)
    ));
    assert_eq!(reader.read_segment_to_vec(&new_manifest)?.0, data);
    let stats = orphan_gc.stats()?;
    assert_eq!(
        (
            stats.pending_deletes,
            stats.deleted_remote_shards_total,
            stats.reclaimed_shard_bytes_total
        ),
        (0, 1, old_manifest.shard_bytes)
    );
    Ok(())
}

#[test]
fn self_healer_enforces_live_rebalance_throttle_mbps_and_uncaps_at_zero() -> Result<()> {
    use std::sync::atomic::{AtomicU32, Ordering};

    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "healer-throttle.img",
        128 << 20,
        Limits::default(),
    )?;
    let repl_state = ReplState::new(store.clone());
    let group = grp_id(0x71);
    let cluster = ShardCluster::open(dir.path(), &store, 4, 0)?;
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;

    // Seal two 2 MiB RS(2,1) stripes -> each shard is 1_048_576 bytes (> 1_000_000 bytes).
    let (seg1, seg2) = (seg_id(0x71), seg_id(0x72));
    let data1 = pattern_bytes(2 * 1024 * 1024, 0x71);
    let data2 = pattern_bytes(2 * 1024 * 1024, 0x72);
    let m1 = cluster.seal(
        &sealer,
        group,
        seg1,
        ErasureScheme::RS_2_1,
        &data1,
        &repl_state,
        &BTreeSet::new(),
    )?;
    let m2 = cluster.seal(
        &sealer,
        group,
        seg2,
        ErasureScheme::RS_2_1,
        &data2,
        &repl_state,
        &BTreeSet::new(),
    )?;

    // Corrupt 1 shard on each stripe so immediate bit-rot healing wants 2 * 1 MiB.
    for m in [&m1, &m2] {
        flip_bit_on_disk(
            &cluster.raw_stores[&m.shards[0].replica].shard_path(ShardKey {
                segment: m.segment,
                shard_index: 0,
            }),
            1024,
        )?;
    }

    let throttle_mbps = Arc::new(AtomicU32::new(1)); // 1 MB/s = 1_000_000 bytes/sec
    let clock = ManualClock::new(10_000);
    let healer = SelfHealer::new(
        store,
        ReconcilePolicy {
            grace_window_secs: 0,
            // Static cap is very large (64 MiB/s) so only dynamic rebalance_throttle can brake.
            max_repair_bytes_per_sec: 64 * 1024 * 1024,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?
    .with_rebalance_throttle(Arc::clone(&throttle_mbps));

    // First sweep heals 1 stripe (1 MiB) and hits dynamic throttle brake before stripe 2.
    let rep1 = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(rep1.stripes_repaired, 1);
    assert_eq!(
        rep1.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // With 0 elapsed time, dynamic throttle still blocks stripe 2.
    let rep2 = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(rep2.stripes_repaired, 0);
    assert_eq!(
        rep2.brake_triggered,
        Some(BrakeReason::BandwidthBudgetExhausted)
    );

    // Setting dynamic throttle back to 0 uncapped immediately allows stripe 2 to heal!
    throttle_mbps.store(0, Ordering::Release);
    let rep3 = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(rep3.stripes_repaired, 1);
    assert_eq!(rep3.brake_triggered, None);
    Ok(())
}

#[test]
fn auto_sealer_and_healer_load_live_placement_policy_from_record() -> Result<()> {
    use crate::{AutoSealer, AutoSealerConfig, placement_policy_from_record};
    use arc_swap::ArcSwap;
    use contracts::controller::PlacementPolicyRecord;
    use placement::PlacementPolicy;

    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "live-policy.img", 128 << 20, Limits::default())?;
    let repl_state = ReplState::new(store.clone());
    let group = grp_id(0x88);
    let mut cluster = ShardCluster::open(dir.path(), &store, 6, 0)?;

    // Nodes 0..3 live in zone "us-east-1a"; nodes 3..6 live in zone "us-west-2a".
    for (idx, target) in cluster.targets.iter_mut().enumerate() {
        let zone = if idx < 3 { "us-east-1a" } else { "us-west-2a" };
        target.zone = Some(zone.to_owned());
        target.labels.insert("zone".to_owned(), zone.to_owned());
    }
    let east_replicas: BTreeSet<_> = cluster.targets[..3].iter().map(|t| t.replica).collect();
    let west_replicas: BTreeSet<_> = cluster.targets[3..].iter().map(|t| t.replica).collect();

    let shared_policy = Arc::new(ArcSwap::from_pointee(PlacementPolicy::default()));
    let sealer = Arc::new(
        SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?
            .with_placement_policy(Arc::clone(&shared_policy)),
    );
    let mut auto_cfg =
        AutoSealerConfig::new(group, cluster.targets[0].replica, ErasureScheme::RS_2_1);
    auto_cfg.sleep_on_throttle = false;
    let auto_sealer = AutoSealer::new(
        store.clone(),
        Arc::clone(&sealer),
        dir.path().join("auto-seal-tmp"),
        auto_cfg,
        ManualClock::new(1_000),
    )?
    .with_placement_policy(Arc::clone(&shared_policy));

    // Push live Controller PlacementPolicyRecord requiring zone "us-east-1a".
    let east_policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "default".to_owned(),
        failure_domain: Some("zone".to_owned()),
        required_zone: Some("us-east-1a".to_owned()),
        preferred_media_class: Some("nvme".to_owned()),
        ..PlacementPolicyRecord::default()
    })?;
    shared_policy.store(Arc::new(east_policy));

    let seg_path = dir.path().join("staged-east.seg");
    model::fs::atomic_write(&seg_path, &pattern_bytes(128 * 1024, 0x88), None)?;
    let sealed = auto_sealer
        .seal_staged_file(
            seg_id(0x88),
            &seg_path,
            &repl_state,
            &cluster.snapshot(),
            None,
        )?
        .expect("AutoSealer must seal onto the 3 east-zone targets");
    assert!(
        sealed
            .shards
            .iter()
            .all(|s| east_replicas.contains(&s.replica)),
        "AutoSealer must enforce live required_zone=us-east-1a"
    );

    // Switch live policy to a nonexistent zone -> AutoSealer skips cleanly with 0 errors.
    let missing_zone = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "default".to_owned(),
        required_zone: Some("eu-central-1a".to_owned()),
        ..PlacementPolicyRecord::default()
    })?;
    shared_policy.store(Arc::new(missing_zone));
    let seg_path_2 = dir.path().join("staged-none.seg");
    model::fs::atomic_write(&seg_path_2, &pattern_bytes(128 * 1024, 0x89), None)?;
    assert!(
        auto_sealer
            .seal_staged_file(
                seg_id(0x89),
                &seg_path_2,
                &repl_state,
                &cluster.snapshot(),
                None
            )?
            .is_none(),
        "AutoSealer must skip when live required_zone has insufficient targets"
    );

    // Now test SelfHealer live policy swap: take one east shard offline and set policy to west.
    let west_policy = placement_policy_from_record(&PlacementPolicyRecord {
        policy_id: "default".to_owned(),
        required_zone: Some("us-west-2a".to_owned()),
        ..PlacementPolicyRecord::default()
    })?;
    shared_policy.store(Arc::new(west_policy));

    let victim_rep = sealed.shards[2].replica;
    cluster.inst_stores[&victim_rep].set_offline(true);
    for t in &mut cluster.targets {
        if t.replica == victim_rep {
            t.unhealthy = true;
        }
    }
    let healer = SelfHealer::new(
        store,
        ReconcilePolicy {
            grace_window_secs: 0,
            max_unhealthy_node_bps: 3334,
            ..ReconcilePolicy::default()
        },
        ManualClock::new(2_000),
    )?
    .with_placement_policy(Arc::clone(&shared_policy));

    let heal = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(heal.shards_repaired, 1);
    let healed = repl_state.get_stripe_manifest(seg_id(0x88))?.unwrap();
    assert!(
        west_replicas.contains(&healed.shards[2].replica),
        "SelfHealer must relocate failed shard into live required_zone=us-west-2a"
    );
    Ok(())
}

#[test]
fn self_healer_grace_tracker_prunes_retired_and_vanished_segments_and_stays_bounded() -> Result<()>
{
    use crate::ManifestStore;
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "grace-prune.img", 64 << 20, Limits::default())?;
    let repl_state = ReplState::new(store.clone());
    let cluster = ShardCluster::open(dir.path(), &store, 4, 4)?;
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let clock = ManualClock::new(10_000);
    let healer = SelfHealer::new(
        store,
        ReconcilePolicy {
            grace_window_secs: 60,
            max_unhealthy_node_bps: 5_000,
            max_stripes_per_sweep: 64,
            ..ReconcilePolicy::default()
        },
        clock.clone(),
    )?;

    let group = grp_id(0x90);
    let seg1 = seg_id(0x91);
    let seg2 = seg_id(0x92);
    let empty = BTreeSet::new();
    let mut m1 = cluster.seal(
        &sealer,
        group,
        seg1,
        ErasureScheme::RS_2_1,
        &pattern_bytes(4096, 0x91),
        &repl_state,
        &empty,
    )?;
    m1.shards[0].replica = rep_id(99);
    m1.manifest_epoch += 1;
    repl_state.commit_manifest(&m1, Some(1))?;

    let mut m2 = cluster.seal(
        &sealer,
        group,
        seg2,
        ErasureScheme::RS_2_1,
        &pattern_bytes(4096, 0x92),
        &repl_state,
        &empty,
    )?;
    m2.shards[0].replica = rep_id(99);
    m2.manifest_epoch += 1;
    repl_state.commit_manifest(&m2, Some(1))?;

    let r1 = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(r1.brake_triggered, Some(BrakeReason::GraceWindowPending));
    assert_eq!(healer.tracked_grace_count(), 2);

    // Retire seg1 -> retired manifest sweep must prune seg1's ShardKey immediately.
    m1.state = contracts::replication::StripeState::Retired;
    m1.manifest_epoch += 1;
    repl_state.commit_manifest(&m1, Some(2))?;
    let _ = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(healer.tracked_grace_count(), 1);

    // Delete seg2's manifest -> next completed full sweep prunes seg2's vanished ShardKey.
    repl_state.delete_stripe_manifest(seg2, None)?;
    let _ = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(healer.tracked_grace_count(), 0);

    // Saturate MAX_TRACKED_UNHEALTHY directly, then add one fresh unhealthy shard and prove
    // it is still tracked cleanly while keeping the tracker bounded.
    let seg3 = seg_id(0x93);
    let mut m3 = cluster.seal(
        &sealer,
        group,
        seg3,
        ErasureScheme::RS_2_1,
        &pattern_bytes(4096, 0x93),
        &repl_state,
        &empty,
    )?;
    m3.shards[0].replica = rep_id(99);
    m3.manifest_epoch += 1;
    repl_state.commit_manifest(&m3, Some(1))?;
    healer.seed_stale_grace_entries_for_test(4096, 1_000);
    assert_eq!(healer.tracked_grace_count(), 4096);

    clock.0.store(20_000, std::sync::atomic::Ordering::Release);
    let r_new = healer.sweep(&repl_state, &cluster.snapshot())?;
    assert_eq!(r_new.brake_triggered, Some(BrakeReason::GraceWindowPending));
    assert!(healer.tracked_grace_count() <= 4096);
    Ok(())
}
