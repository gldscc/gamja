#![allow(clippy::disallowed_methods)]
use crate::replication_support::*;
use crate::support::{create_image, pattern_bytes};
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, ErasureScheme, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReconcilePolicy, ShardDigest, ShardKey, ShardMeta, ShardStore, StripeHealth,
        StripeManifest, StripeState,
    },
    routing::{OwnerEpoch, ShardId},
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, Error, ObjectCondition, ObjectReference, Result};
use replication::*;
use std::{
    io::Cursor,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

#[test]
fn tier1_quorum_3node_deterministic_apply_1_of_3_down_backfill_and_reopen_parity() -> Result<()> {
    const FILES_DS: DatasetId = DatasetId(10);
    const S3_DS: DatasetId = DatasetId(11);
    let dir = tempfile::tempdir()?;
    let group = grp_id(1);
    let shard = ShardId(1);
    let access = Access {
        volume: VolumeId([7; 16]),
        shard,
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [8; 16],
        },
    };

    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let mut inodes = Vec::new();
    for tag in ["p", "f1", "f2"] {
        let img = create_image(
            dir.path(),
            &format!("{tag}.img"),
            128 << 20,
            Limits::default(),
        )?;
        let rt = open_shared_runtime_with_fabric(&img, Arc::clone(&cluster_slab))?;
        let w = DispatchWorkers::start(&rt, 1);
        let blk = rt.block_owner(shard);
        blk.create(
            access.volume,
            access.owner_epoch,
            (16 * SECTOR_BYTES) as u64,
        )?;
        blk.grant(access.volume, access.owner_epoch, access.attachment)?;
        let fs = rt.filesystem(FILES_DS, true)?;
        inodes.push(fs.create_node(
            fs.root(),
            "shared.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?);
        drop((blk, fs));
        w.shutdown()?;
    }
    assert_eq!((inodes[0], inodes[1]), (inodes[1], inodes[2]));
    let file_inode = inodes[0];

    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers_p = DispatchWorkers::start(&p.rt, 2);

    f2.peer.set_offline(true);
    let block_data = vec![0xB1; 2 * SECTOR_BYTES];
    p.rt.block_owner(shard).write(access, 0, &block_data)?;
    let s3_data = b"replicated-s3-object-payload-v1";
    let obj_p = p.rt.user_objects().put_object_bytes(
        S3_DS,
        "alpha",
        s3_data,
        ObjectCondition::Missing,
        b"meta",
    )?;
    let file_data = vec![0xF2; BLOCK_BYTES];
    assert_eq!(
        p.rt.filesystem(FILES_DS, false)?
            .write(file_inode, 0, &file_data)?,
        BLOCK_BYTES
    );

    p.rt.read_fence()?;
    assert_eq!(f2.rt.last_order(), 0);
    let obj_f1 = f1.rt.head_object(S3_DS, "alpha")?;
    let (ObjectReference::Blob(rp), ObjectReference::Blob(rf)) =
        (&obj_p.reference, &obj_f1.reference)
    else {
        panic!("expected blob ref");
    };
    assert_eq!(rp.operation_id, rf.operation_id);
    assert_eq!(obj_p, obj_f1);

    f2.peer.set_delay_ms(400);
    f2.peer.set_offline(false);
    let slow_start = Instant::now();
    let obj_p2 = p.rt.user_objects().put_object_bytes(
        S3_DS,
        "beta",
        b"after-recovery",
        ObjectCondition::Missing,
        &[],
    )?;
    assert!(slow_start.elapsed() < Duration::from_millis(350));
    f2.peer.set_delay_ms(0);

    let deadline = Instant::now() + Duration::from_secs(3);
    while (f2.rt.last_order() < p.rt.last_order()
        || f2.rt.visible_sequences() != p.rt.visible_sequences())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(f2.rt.last_order(), p.rt.last_order());
    assert_eq!(f2.rt.visible_sequences(), p.rt.visible_sequences());
    p.rt.read_fence()?;
    assert_eq!(f2.rt.head_object(S3_DS, "alpha")?, obj_p);
    assert_eq!(f2.rt.head_object(S3_DS, "beta")?, obj_p2);

    let batch = p.rt.checkpoint_batch_limit();
    for rt in [&p.rt, &f1.rt, &f2.rt] {
        while rt.checkpoint(batch)? != 0 {}
    }
    let imgs = [p.img.clone(), f1.img.clone(), f2.img.clone()];
    workers_p.shutdown()?;
    coord.shutdown();
    drop((coord, p, f1, f2));

    for img in &imgs {
        let rt = open_shared_runtime_with_fabric(img, Arc::clone(&cluster_slab))?;
        let mut blk_out = vec![0u8; block_data.len()];
        rt.block_owner(shard).read(access, 0, &mut blk_out)?;
        assert_eq!(blk_out, block_data);
        let mut fs_out = vec![0u8; file_data.len()];
        assert_eq!(
            rt.filesystem(FILES_DS, false)?
                .read(file_inode, 0, &mut fs_out)?,
            file_data.len()
        );
        assert_eq!(fs_out, file_data);
        assert_eq!(rt.head_object(S3_DS, "alpha")?, obj_p);
        let mut s3_out = Vec::new();
        rt.copy_object(S3_DS, "alpha", &mut s3_out)?;
        assert_eq!(s3_out, s3_data);
    }
    Ok(())
}

#[test]
fn tier1_2_of_3_down_fences_outcome_unknown_without_advancing_visible() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(20);
    let dir = tempfile::tempdir()?;
    let group = grp_id(2);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    let objs = p.rt.user_objects();
    objs.put_object_bytes(S3_DS, "ok", b"committed", ObjectCondition::Missing, &[])?;
    let visible_after_first = p.rt.visible_sequences();
    assert_eq!(visible_after_first, [1, 0]);

    f1.peer.set_offline(true);
    f2.peer.set_offline(true);
    assert!(matches!(p.rt.read_fence(), Err(Error::Conflict(_))));
    assert!(matches!(
        objs.put_object_bytes(S3_DS, "uncommitted", b"lost", ObjectCondition::Missing, &[]),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(p.rt.visible_sequences(), visible_after_first);
    assert!(p.rt.require_healthy().is_err());

    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier1_stale_term_rejection_and_durable_step_down_for_read_fence_and_writes() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(21);
    let dir = tempfile::tempdir()?;
    let group = grp_id(3);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 2, &p, &[&f1, &f2])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    f2.peer.set_offline(true);
    f1.peer.set_force_stale_term(5);
    assert!(matches!(p.rt.read_fence(), Err(Error::Conflict(_))));
    assert!(coord.is_stepped_down());
    assert_eq!(coord.current_term(), AuthorityTerm(5));
    assert_eq!(p.state.load_meta()?.unwrap().current_term, AuthorityTerm(5));

    let objs = p.rt.user_objects();
    let visible_before = p.rt.visible_sequences();
    assert!(matches!(
        objs.put_object_bytes(S3_DS, "dep", b"nope", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(p.rt.visible_sequences(), visible_before);
    assert_eq!(p.rt.last_order(), 0);
    assert!(matches!(
        QuorumCoordinator::new(
            QuorumConfig::new(group, rep_id(1), AuthorityTerm(4)),
            vec![],
            p.state.clone(),
            p.applier.replicated_log().clone(),
        ),
        Err(Error::Conflict(_))
    ));
    drop(objs);
    workers.shutdown()?;
    coord.shutdown();

    let dir2 = tempfile::tempdir()?;
    let p2 = ReplicaNode::open(dir2.path(), "p2", group, 1, true)?;
    let f2b = ReplicaNode::open(dir2.path(), "f2b", group, 2, true)?;
    f2b.peer.set_force_stale_term(9);
    let coord2 = start_quorum(group, 1, 3, &p2, &[&f2b])?;
    let workers2 = DispatchWorkers::start(&p2.rt, 1);
    let objs2 = p2.rt.user_objects();
    assert!(matches!(
        objs2.put_object_bytes(S3_DS, "k", b"v", ObjectCondition::Missing, &[]),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(p2.rt.visible_sequences(), [0, 0]);
    assert!(coord2.is_stepped_down());
    assert_eq!(
        p2.state.load_meta()?.unwrap().current_term,
        AuthorityTerm(9)
    );
    drop(objs2);
    workers2.shutdown()?;
    coord2.shutdown();
    Ok(())
}

#[test]
fn tier1_fetch_log_catchup_after_restart_and_bounded_pruning_fail_closed() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(22);
    let dir = tempfile::tempdir()?;
    let group = grp_id(4);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2_init = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    f2_init.peer.set_offline(true);

    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2_init])?;
    let workers = DispatchWorkers::start(&p.rt, 1);
    let objs = p.rt.user_objects();
    for i in 0..10u32 {
        objs.put_object_bytes(
            S3_DS,
            &format!("obj-{i:02}"),
            format!("payload-{i:02}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }
    let batch = p.rt.checkpoint_batch_limit();
    while p.rt.checkpoint(batch)? != 0 {}

    f2_init.peer.detach();
    drop(f2_init);
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let report = f2.applier.catch_up_from(p.applier.as_ref())?;
    assert_eq!(
        (
            report.applied_entries,
            report.durable_order,
            f2.rt.last_order()
        ),
        (10, 10, 10)
    );
    for i in 0..10u32 {
        let mut out = Vec::new();
        f2.rt.copy_object(S3_DS, &format!("obj-{i:02}"), &mut out)?;
        assert_eq!(out, format!("payload-{i:02}").as_bytes());
    }

    let small_log = CatchupLog::open(
        dir.path().join("small-clog"),
        p.rt.pool().raw_store(),
        64 * 1024,
    )?;
    for order in 1..=8u64 {
        small_log.append(&dummy_batch(
            group,
            1,
            order,
            u64::from(order > 1),
            bytes::Bytes::from(vec![order as u8; 20 * 1024]),
        ))?;
    }
    assert!(small_log.earliest_retained_order() > 1);
    assert!(matches!(
        small_log.fetch(0, 16, 1 << 20),
        Err(Error::Conflict(_))
    ));
    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier1_planned_step_down_and_promote_to_term_handoff() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(23);
    let dir = tempfile::tempdir()?;
    let group = grp_id(6);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers_p = DispatchWorkers::start(&p.rt, 1);

    let objs_p = p.rt.user_objects();
    for i in 1..=3u32 {
        objs_p.put_object_bytes(
            S3_DS,
            &format!("k-{i}"),
            format!("v-{i}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(9), Duration::from_secs(2)),
        Err(Error::Conflict(_))
    ));
    assert!(!coord.is_stepped_down());

    f2.peer.set_offline(true);
    objs_p.put_object_bytes(S3_DS, "k-4", b"v-4", ObjectCondition::Missing, &[])?;
    let (fenced_term, final_order) =
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    assert_eq!((fenced_term, final_order), (AuthorityTerm(1), 4));
    assert!(coord.is_stepped_down());
    assert_eq!(p.state.load_meta()?.unwrap().committed_order, 4);
    assert_eq!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?,
        (AuthorityTerm(1), 4)
    );
    assert!(matches!(
        objs_p.put_object_bytes(S3_DS, "k-after", b"no", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(p.rt.last_order(), 4);

    assert!(matches!(
        f2.applier.promote_to_term(AuthorityTerm(2), final_order),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        f2.state.load_meta()?.unwrap().current_term,
        AuthorityTerm(1)
    );
    assert!(matches!(
        f1.applier.promote_to_term(AuthorityTerm(1), final_order),
        Err(Error::Conflict(_))
    ));
    let promoted_order = f1.applier.promote_to_term(AuthorityTerm(2), final_order)?;
    assert_eq!(promoted_order, 4);
    let meta_f1 = f1.state.load_meta()?.unwrap();
    assert_eq!(
        (
            meta_f1.current_term,
            meta_f1.voted_for,
            f1.applier.committed_order()
        ),
        (AuthorityTerm(2), Some(rep_id(2)), 4)
    );
    assert_eq!(
        f1.applier.read_fence(ReadFenceRequest {
            group,
            term: AuthorityTerm(1),
            leader: rep_id(1),
            read_order: 4
        })?,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(2)
        }
    );

    f2.peer.set_offline(false);
    let coord_f1 = start_quorum(group, 2, 2, &f1, &[&p, &f2])?;
    let workers_f1 = DispatchWorkers::start(&f1.rt, 1);
    let objs_f1 = f1.rt.user_objects();
    objs_f1.put_object_bytes(S3_DS, "k-5", b"v-5", ObjectCondition::Missing, &[])?;
    assert_eq!(f1.rt.last_order(), 5);
    assert_eq!(
        coord_f1.planned_step_down(AuthorityTerm(2), Duration::from_secs(5))?,
        (AuthorityTerm(2), 5)
    );

    for (name, rt) in [("p", &p.rt), ("f1", &f1.rt), ("f2", &f2.rt)] {
        for i in 1..=5u32 {
            let mut out = Vec::new();
            rt.copy_object(S3_DS, &format!("k-{i}"), &mut out)?;
            assert_eq!(out, format!("v-{i}").as_bytes(), "replica {name} key k-{i}");
        }
    }
    drop((objs_p, objs_f1));
    workers_p.shutdown()?;
    workers_f1.shutdown()?;
    coord.shutdown();
    coord_f1.shutdown();
    Ok(())
}

#[test]
fn tier2_rs_2_1_seal_degraded_read_bitrot_and_self_heal_with_tier1_quorum_manifest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = grp_id(5);
    let p = ReplicaNode::open(dir.path(), "p", group, 1, true)?;
    let f1 = ReplicaNode::open(dir.path(), "f1", group, 2, true)?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    let cluster = ShardCluster::open(dir.path(), &p.rt.pool().raw_store(), 4, 0)?;
    let sealer = SegmentSealer::new(p.rt.pool().raw_store(), dir.path().join("seal-tmp"))?;
    let seg_id_v = seg_id(42);
    let payload = pattern_bytes(200 * 1024 + 37, 0x5A);
    let manifest = cluster.seal(
        &sealer,
        group,
        seg_id_v,
        ErasureScheme::RS_2_1,
        &payload,
        p.rt.as_ref(),
    )?;
    assert_eq!(
        (
            manifest.manifest_epoch,
            manifest.state,
            manifest.hot_local_released
        ),
        (1, StripeState::Sealed, true)
    );
    assert_eq!(p.rt.get_stripe_manifest(seg_id_v)?, Some(manifest.clone()));
    // Followers learn the commit from the leader's next message; the read fence delivers it.
    p.rt.read_fence()?;
    assert_eq!(f1.rt.get_stripe_manifest(seg_id_v)?, Some(manifest.clone()));

    let reader = ErasureReader::new(p.rt.pool().raw_store(), cluster.stores.clone());
    let (read_fast, rep_fast) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(read_fast, payload);
    assert!(!rep_fast.degraded && rep_fast.shards_read == vec![0, 1]);

    let s0_rep = manifest.shards[0].replica;
    flip_bit_on_disk(
        &cluster.raw_stores[&s0_rep].shard_path(ShardKey {
            segment: seg_id_v,
            shard_index: 0,
        }),
        1234,
    )?;
    let (read_deg, rep_deg) = reader.read_segment_to_vec(&manifest)?;
    assert_eq!(read_deg, payload);
    assert!(rep_deg.degraded && rep_deg.corrupted_shards == vec![0]);
    assert!(rep_deg.shards_read.contains(&1) && rep_deg.shards_read.contains(&2));

    let policy = ReconcilePolicy {
        grace_window_secs: 300,
        ..ReconcilePolicy::default()
    };
    let healer = SelfHealer::new(p.rt.pool().raw_store(), policy, ManualClock::new(1000))?;
    let snap = cluster.snapshot();
    let heal_rep = healer.sweep(p.rt.as_ref(), &snap)?;
    assert_eq!(
        (
            heal_rep.stripes_repaired,
            heal_rep.corrupt_shards_healed,
            heal_rep.shards_repaired,
            heal_rep.brake_triggered
        ),
        (1, 1, 1, None)
    );

    let healed = p.rt.get_stripe_manifest(seg_id_v)?.unwrap();
    assert_eq!(healed.manifest_epoch, 2);
    p.rt.read_fence()?;
    assert_eq!(f1.rt.get_stripe_manifest(seg_id_v)?, Some(healed.clone()));
    assert_eq!(
        healer.inspect_stripe_health(&healed, &snap)?,
        StripeHealth::Healthy
    );
    let (read_post, rep_post) = reader.read_segment_to_vec(&healed)?;
    assert_eq!(read_post, payload);
    assert!(!rep_post.degraded);

    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier2_auto_sealer_seals_closed_segment_idempotently_and_skips_insufficient_domains() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let group = grp_id(61);
    let p = ReplicaNode::open(dir.path(), "auto-p", group, 1, true)?;
    let f1 = ReplicaNode::open(dir.path(), "auto-f1", group, 2, true)?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    let store = p.rt.pool().raw_store();
    let obj_payload = pattern_bytes(192 * 1024 + 19, 0x3b);
    p.rt.pool().user_objects().put_object_bytes(
        DatasetId(10),
        "cold-candidate.bin",
        &obj_payload,
        ObjectCondition::Missing,
        &[],
    )?;
    store.seal_active_data_segments()?;
    let snap = store.snapshot()?;
    let closed = snap.allocated_closed_segments(snap.generation().saturating_add(1))?;
    assert!(!closed.is_empty());
    let expected_by_seg: std::collections::BTreeMap<_, _> = closed
        .iter()
        .map(|&s| {
            (
                segment_id_for_ref(group, s),
                read_closed_segment_bytes(&snap, s).unwrap(),
            )
        })
        .collect();
    drop(snap);

    let cluster = ShardCluster::open(dir.path(), &store, 3, 0)?;
    let sealer = Arc::new(SegmentSealer::new(
        store.clone(),
        dir.path().join("seal-tmp"),
    )?);
    let clock = ManualClock::new(1_000_000);
    let mut cfg = AutoSealerConfig::new(group, rep_id(1), ErasureScheme::RS_2_1);
    cfg.sleep_on_throttle = false;
    cfg.max_bytes_per_sec = 4 * 1024 * 1024;
    let auto_sealer = AutoSealer::new(
        store.clone(),
        sealer,
        dir.path().join("auto-seal-tmp"),
        cfg,
        clock.clone(),
    )?;

    let local1 = &cluster.raw_stores[&rep_id(1)];
    let single_node = ClusterSnapshot {
        targets: vec![cluster.targets[0].clone()],
        stores: std::collections::BTreeMap::from([(rep_id(1), cluster.stores[&rep_id(1)].clone())]),
    };
    let skip_single = auto_sealer.sweep_store(p.rt.as_ref(), &single_node, Some(local1))?;
    assert_eq!((skip_single.segments_sealed, skip_single.errors), (0, 0));
    assert!(skip_single.skipped_insufficient_domains >= 1);

    let full_cluster = cluster.snapshot();
    let skip_lrc = auto_sealer.sweep_store_with_options(
        p.rt.as_ref(),
        &full_cluster,
        Some(local1),
        None,
        Some(ErasureScheme::LRC_12_2_2),
        false,
    )?;
    assert_eq!((skip_lrc.segments_sealed, skip_lrc.errors), (0, 0));
    assert!(skip_lrc.skipped_insufficient_domains >= 1);

    let mut degraded_cluster = full_cluster.clone();
    degraded_cluster.targets[2].unhealthy = true;
    let skip_unhealthy = auto_sealer.sweep_store(p.rt.as_ref(), &degraded_cluster, Some(local1))?;
    assert_eq!(
        (skip_unhealthy.segments_sealed, skip_unhealthy.errors),
        (0, 0)
    );
    assert!(skip_unhealthy.skipped_insufficient_domains >= 1);

    let sealed_report = auto_sealer.sweep_store(p.rt.as_ref(), &full_cluster, Some(local1))?;
    assert_eq!(
        (sealed_report.errors, sealed_report.segments_sealed),
        (0, expected_by_seg.len() as u64)
    );
    assert!(sealed_report.bytes_sealed > 0);
    let reader = ErasureReader::new(store.clone(), cluster.stores.clone());
    p.rt.read_fence()?;
    for manifest in &sealed_report.sealed_manifests {
        assert!(manifest.hot_local_released && manifest.state == StripeState::Sealed);
        assert_eq!(
            p.rt.get_stripe_manifest(manifest.segment)?,
            Some(manifest.clone())
        );
        assert_eq!(
            f1.rt.get_stripe_manifest(manifest.segment)?,
            Some(manifest.clone())
        );
        let (rec, rrep) = reader.read_segment_to_vec(manifest)?;
        assert_eq!(rec, expected_by_seg[&manifest.segment]);
        assert!(!rrep.degraded);
    }

    let second = auto_sealer.sweep_store(p.rt.as_ref(), &full_cluster, Some(local1))?;
    assert_eq!(
        (
            second.segments_sealed,
            second.segments_already_sealed,
            second.errors
        ),
        (0, expected_by_seg.len() as u64, 0)
    );

    let staged_seg = seg_id(0x91);
    let staged_bytes = pattern_bytes(131_072, 0x77);
    let staged_path = dir.path().join("staged-hot.seg");
    std::fs::write(&staged_path, &staged_bytes)?;
    let dummy = vec![0xee; 65_536];
    for stray_idx in 0..3u8 {
        local1.put_shard(
            ShardMeta {
                key: ShardKey {
                    segment: staged_seg,
                    shard_index: stray_idx,
                },
                len: dummy.len() as u64,
                digest: ShardDigest::from_bytes(&dummy),
                manifest_epoch: 1,
            },
            &mut Cursor::new(&dummy),
        )?;
    }
    clock.advance_secs(5);
    let staged_manifest = auto_sealer
        .seal_staged_file(
            staged_seg,
            &staged_path,
            p.rt.as_ref(),
            &full_cluster,
            Some(local1),
        )?
        .unwrap();
    assert!(!staged_path.exists());
    let local_for_staged: Vec<_> = local1
        .list_local_shards()?
        .into_iter()
        .filter(|e| e.key.segment == staged_seg)
        .collect();
    let assigned_on_1 = staged_manifest
        .shards
        .iter()
        .find(|s| s.replica == rep_id(1))
        .map(|s| s.shard_index);
    assert_eq!(local_for_staged.len(), usize::from(assigned_on_1.is_some()));
    if let Some(expected_idx) = assigned_on_1 {
        assert_eq!(local_for_staged[0].key.shard_index, expected_idx);
    }
    assert_eq!(
        reader.read_segment_to_vec(&staged_manifest)?.0,
        staged_bytes
    );

    let stats = auto_sealer.stats();
    assert_eq!(
        stats.sealed_segments_total,
        expected_by_seg.len() as u64 + 1
    );
    assert_eq!(
        stats.sealed_bytes_total,
        sealed_report.bytes_sealed + staged_bytes.len() as u64
    );
    assert_eq!(stats.errors_total, 0);
    assert!(stats.last_seal_unix_ms > 0);

    let mut tight_cfg = AutoSealerConfig::new(group, rep_id(1), ErasureScheme::RS_2_1);
    tight_cfg.sleep_on_throttle = false;
    tight_cfg.max_bytes_per_sec = 64 * 1024;
    let tight = AutoSealer::new(
        store,
        Arc::new(SegmentSealer::new(
            p.rt.pool().raw_store(),
            dir.path().join("seal-tmp-tight"),
        )?),
        dir.path().join("auto-seal-tight"),
        tight_cfg,
        clock.clone(),
    )?;
    let (p_a, p_b) = (
        dir.path().join("tight-a.seg"),
        dir.path().join("tight-b.seg"),
    );
    std::fs::write(&p_a, pattern_bytes(64 * 1024, 0x11))?;
    std::fs::write(&p_b, pattern_bytes(64 * 1024, 0x22))?;
    assert!(
        tight
            .seal_staged_file(seg_id(0x92), &p_a, p.rt.as_ref(), &full_cluster, None)?
            .is_some()
    );
    assert!(
        tight
            .seal_staged_file(seg_id(0x93), &p_b, p.rt.as_ref(), &full_cluster, None)?
            .is_none()
    );
    assert!(p_b.exists());
    clock.advance_secs(1);
    assert!(
        tight
            .seal_staged_file(seg_id(0x93), &p_b, p.rt.as_ref(), &full_cluster, None)?
            .is_some()
    );
    assert!(!p_b.exists());

    coord.shutdown();
    workers.shutdown()?;
    Ok(())
}

#[test]
fn orphan_gc_retire_stripe_rpl1_delete_and_fail_closed_local_reverse_scrub() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = grp_id(62);
    let p = ReplicaNode::open(dir.path(), "retire-p", group, 1, true)?;
    let f1 = ReplicaNode::open(dir.path(), "retire-f1", group, 2, true)?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    let store = p.rt.pool().raw_store();
    let cluster = ShardCluster::open(dir.path(), &store, 3, 0)?;
    let sealer = SegmentSealer::new(store.clone(), dir.path().join("seal-tmp"))?;
    let (seg_active, seg_retired, seg_mismatch) = (seg_id(0xa1), seg_id(0xa2), seg_id(0xa3));
    let (payload_active, payload_retired, payload_mismatch) = (
        pattern_bytes(128 * 1024, 0x11),
        pattern_bytes(128 * 1024, 0x22),
        pattern_bytes(128 * 1024, 0x33),
    );
    let m_active = cluster.seal(
        &sealer,
        group,
        seg_active,
        ErasureScheme::RS_2_1,
        &payload_active,
        p.rt.as_ref(),
    )?;
    let m_retired = cluster.seal(
        &sealer,
        group,
        seg_retired,
        ErasureScheme::RS_2_1,
        &payload_retired,
        p.rt.as_ref(),
    )?;
    let m_mismatch = cluster.seal(
        &sealer,
        group,
        seg_mismatch,
        ErasureScheme::RS_2_1,
        &payload_mismatch,
        p.rt.as_ref(),
    )?;
    p.rt.read_fence()?;
    assert_eq!(
        (
            p.rt.count_stripe_manifests()?,
            f1.rt.count_stripe_manifests()?
        ),
        (3, 3)
    );

    let orphan_gc = OrphanShardGc::new(p.state.clone(), OrphanShardGcConfig::default())?;
    let retire_rep = orphan_gc.retire_stripe(p.rt.as_ref(), seg_retired, 50_000)?;
    assert!(retire_rep.retired && retire_rep.enqueued_shards == 3);
    assert_eq!(
        retire_rep.grace_until_ms,
        50_000 + DEFAULT_ORPHAN_GRACE_WINDOW_MS
    );
    p.rt.read_fence()?;
    assert!(
        p.rt.get_stripe_manifest(seg_retired)?.is_none()
            && f1.rt.get_stripe_manifest(seg_retired)?.is_none()
    );
    assert_eq!(
        (
            p.rt.count_stripe_manifests()?,
            f1.rt.count_stripe_manifests()?,
            p.state.count_pending_shard_deletes()?
        ),
        (2, 2, 3)
    );
    for rt in [&p.rt, &f1.rt] {
        while rt.checkpoint(rt.checkpoint_batch_limit())? != 0 {}
        assert!(rt.get_stripe_manifest(seg_retired)?.is_none());
    }

    let local1 = &cluster.raw_stores[&rep_id(1)];
    let idx_on_1 = |m: &StripeManifest| {
        m.shards
            .iter()
            .find(|s| s.replica == rep_id(1))
            .unwrap()
            .shard_index
    };
    let (active_idx_on_1, retired_idx_on_1, mismatch_idx_on_1) = (
        idx_on_1(&m_active),
        idx_on_1(&m_retired),
        idx_on_1(&m_mismatch),
    );
    let ghost_key = ShardKey {
        segment: seg_id(0xff),
        shard_index: 0,
    };
    let wrong_replica_key = ShardKey {
        segment: seg_active,
        shard_index: (active_idx_on_1 + 1) % 3,
    };
    let mismatch_key = ShardKey {
        segment: seg_mismatch,
        shard_index: mismatch_idx_on_1,
    };

    let orphan_blob = pattern_bytes(64 * 1024, 0xee);
    for key in [ghost_key, wrong_replica_key] {
        local1.put_shard(
            ShardMeta {
                key,
                len: orphan_blob.len() as u64,
                digest: ShardDigest::from_bytes(&orphan_blob),
                manifest_epoch: 1,
            },
            &mut Cursor::new(&orphan_blob),
        )?;
    }
    let stale_blob = pattern_bytes(m_mismatch.shard_bytes as usize, 0xdd);
    local1.put_shard(
        ShardMeta {
            key: mismatch_key,
            len: stale_blob.len() as u64,
            digest: ShardDigest::from_bytes(&stale_blob),
            manifest_epoch: 2,
        },
        &mut Cursor::new(&stale_blob),
    )?;

    let listed = local1.list_local_shards()?;
    assert_eq!(listed.len(), 5);
    let max_mtime_ms = listed.iter().map(|e| e.mtime_unix_ms).max().unwrap_or(0);
    assert!(
        max_mtime_ms > 0
            && listed
                .iter()
                .all(|e| e.file_bytes > e.payload_bytes && e.digest.is_some())
    );

    let fresh_scrub =
        orphan_gc.reverse_scrub_local(local1, p.rt.as_ref(), max_mtime_ms + 10_000)?;
    assert_eq!(
        (
            fresh_scrub.scanned_shards,
            fresh_scrub.kept_referenced,
            fresh_scrub.deferred_grace,
            fresh_scrub.deleted_orphans
        ),
        (5, 1, 4, 0)
    );

    let aged_now_ms = max_mtime_ms.saturating_add(DEFAULT_ORPHAN_GRACE_WINDOW_MS + 1);
    assert!(
        orphan_gc
            .reverse_scrub_local(local1, &FailingManifestStore, aged_now_ms)
            .is_err()
    );
    assert_eq!(local1.list_local_shards()?.len(), 5);

    let aged_scrub = orphan_gc.reverse_scrub_local(local1, p.rt.as_ref(), aged_now_ms)?;
    assert_eq!(
        (
            aged_scrub.scanned_shards,
            aged_scrub.kept_referenced,
            aged_scrub.deferred_grace,
            aged_scrub.deleted_orphans
        ),
        (5, 1, 0, 4)
    );
    assert!(aged_scrub.reclaimed_bytes >= 4 * 64 * 1024);
    assert_eq!(
        local1
            .list_local_shards()?
            .iter()
            .map(|e| e.key)
            .collect::<Vec<_>>(),
        vec![ShardKey {
            segment: seg_active,
            shard_index: active_idx_on_1
        }]
    );
    for dead in [
        ShardKey {
            segment: seg_retired,
            shard_index: retired_idx_on_1,
        },
        ghost_key,
        wrong_replica_key,
        mismatch_key,
    ] {
        assert!(matches!(
            local1.head_shard(dead, false),
            Err(Error::NotFound)
        ));
    }

    let reader = ErasureReader::new(store, cluster.stores);
    let (active_read, active_rep) = reader.read_segment_to_vec(&m_active)?;
    assert_eq!(active_read, payload_active);
    assert!(!active_rep.degraded);
    let stats = orphan_gc.stats()?;
    assert_eq!(
        (
            stats.deleted_local_orphans_total,
            stats.reverse_scrub_runs_total
        ),
        (4, 2)
    );
    assert!(stats.reclaimed_shard_bytes_total >= 4 * 64 * 1024);

    coord.shutdown();
    workers.shutdown()?;
    Ok(())
}
