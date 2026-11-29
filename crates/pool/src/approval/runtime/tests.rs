#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use crate::block;
use contracts::{
    admission::Credits,
    block::{Attachment, SECTOR_BYTES, VolumeId},
    routing::OwnerEpoch,
};
use filesystem::{
    BLOCK_BYTES,
    model::{Kind, SetAttributes},
};
use model::io::Class;
use std::{thread, time::Instant};

#[test]
fn uncertain_publication_completes_waiters_without_dispatching_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 128 << 20, limits.clone())?);
    let runtime = Runtime::open(&paths, limits)?;
    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    let dataset = DatasetId(6);
    let first = runtime
        .admit_put(
            dataset,
            "key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        )?
        .submit(&Bytes::from_static(b"x"), || {
            Err(Error::OutcomeUnknown("owner epoch is uncertain".into()))
        })?;
    let queued = runtime
        .admit_put(
            dataset,
            "key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        )?
        .submit(&Bytes::from_static(b"y"), || {
            unreachable!("fenced successor")
        })?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(first), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(wait(queued), Err(Error::Conflict(_))));
    assert!(runtime.is_closed_and_idle()?);
    assert!(matches!(
        runtime.head_object(dataset, "key"),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn group_commit_batches_mixed_block_files_and_s3_with_single_proof_barrier() -> Result<()> {
    const FILES: DatasetId = DatasetId(15);
    const BUCKET: DatasetId = DatasetId(16);
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    let pool = Pool::create_image(&paths[0], 128 << 20, limits.clone())?;
    let files = pool.filesystem(FILES, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let access = Access {
        shard: ShardId(9),
        volume: VolumeId([71; 16]),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [72; 16],
        },
    };
    let native = block::NativeBlockShard::new(pool.raw_store(), access.shard);
    native.create_volume(access.volume, access.owner_epoch, (8 * SECTOR_BYTES) as u64)?;
    native.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((files, native, pool));

    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    let credits = Credits::new(8, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    // Warm up lane 0's open journal segment so segment-allocation COW I/O does not skew barrier counts.
    let warmup = owner
        .admit_write(
            access,
            (7 * SECTOR_BYTES) as u64,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x01; SECTOR_BYTES]))?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(warmup)?, Outcome::Complete));

    // Part A: Mixed Block + Files + S3 batch settles in ONE dispatch_batch call with
    // exactly 1 payload durability barrier (shared segment) and 1 proof durability barrier.
    let before = runtime.barrier_counts();
    let block_done = owner
        .admit_write(
            access,
            0,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x41; SECTOR_BYTES]))?;
    let file_done = runtime
        .admit_file(
            FILES,
            inode,
            0,
            BLOCK_BYTES,
            credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x42; BLOCK_BYTES]), |_| Ok(()))?;
    let put_done = runtime
        .admit_put(
            BUCKET,
            "batched-obj".into(),
            ObjectCondition::Missing,
            vec![43],
            credits.acquire(Class::S3, 1, 32 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x43; 32 * 1024]), || Ok(5))?;

    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 3);
    let after = runtime.barrier_counts();
    assert_eq!(after[0].payload - before[0].payload, 1);
    assert_eq!(after[0].proof - before[0].proof, 1);
    assert_eq!(after[1], before[1]);
    assert!(matches!(wait(block_done)?, Outcome::Complete));
    assert!(matches!(wait(file_done)?, Outcome::Complete));
    let Outcome::Object(info) = wait(put_done)? else {
        unreachable!()
    };
    assert_eq!(info.application_metadata, [43]);
    assert_eq!(runtime.pending_status()?.lanes, [4, 0]);

    // Part B: 3 disjoint payload-less Block discards execute with 0 payload + 1 proof barrier.
    let before_discards = runtime.barrier_counts();
    let mut discard_done = Vec::new();
    for sector in 1u64..=3 {
        let req =
            block::approval::Request::new(access, sector * SECTOR_BYTES as u64, SECTOR_BYTES)?;
        let pending = runtime.admit(req.footprint(), None, 0)?;
        discard_done.push(owner.submit(pending, req, None)?);
    }
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 3);
    let after_discards = runtime.barrier_counts();
    assert_eq!(after_discards[0].payload - before_discards[0].payload, 0);
    assert_eq!(after_discards[0].proof - before_discards[0].proof, 1);
    assert_eq!(after_discards[1], before_discards[1]);
    for done in discard_done {
        assert!(matches!(wait(done)?, Outcome::Complete));
    }
    assert_eq!(runtime.pending_status()?.lanes, [7, 0]);

    // Reopen without checkpointing to verify replay across all 3 protocols, then checkpoint cleanly.
    drop((owner, runtime));
    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    let mut b_buf = [0u8; SECTOR_BYTES];
    owner.read(access, 0, &mut b_buf)?;
    assert_eq!(b_buf, [0x41; SECTOR_BYTES]);
    let mut f_buf = [0u8; BLOCK_BYTES];
    assert_eq!(
        runtime.read_file(FILES, inode, 0, &mut f_buf, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(f_buf, [0x42; BLOCK_BYTES]);
    let mut s_buf = Vec::new();
    let replayed = runtime.copy_object(BUCKET, "batched-obj", &mut s_buf)?;
    assert_eq!(replayed, *info);
    assert_eq!(s_buf, vec![0x43; 32 * 1024]);

    assert_eq!(runtime.checkpoint(16)?, 7);
    assert!(runtime.pending_status()?.is_empty());
    drop((owner, runtime));
    let runtime = Runtime::open(&paths, limits)?;
    let owner = runtime.block_owner(access.shard);
    owner.read(access, 0, &mut b_buf)?;
    assert_eq!(b_buf, [0x41; SECTOR_BYTES]);
    s_buf.clear();
    assert_eq!(
        runtime.copy_object(BUCKET, "batched-obj", &mut s_buf)?,
        *info
    );
    assert_eq!(s_buf, vec![0x43; 32 * 1024]);
    Ok(())
}

#[test]
fn group_commit_rejects_stale_item_and_orders_preparing_barriers_and_partial_files() -> Result<()> {
    const FILES: DatasetId = DatasetId(17);
    const BUCKET: DatasetId = DatasetId(18);
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    let pool = Pool::create_image(&paths[0], 128 << 20, limits.clone())?;
    let files = pool.filesystem(FILES, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let access = Access {
        shard: ShardId(10),
        volume: VolumeId([81; 16]),
        owner_epoch: OwnerEpoch(2),
        attachment: Attachment {
            generation: 1,
            writer: [82; 16],
        },
    };
    let next_access = Access {
        attachment: Attachment {
            generation: 2,
            writer: [83; 16],
        },
        ..access
    };
    let native = block::NativeBlockShard::new(pool.raw_store(), access.shard);
    native.create_volume(access.volume, access.owner_epoch, (2 * SECTOR_BYTES) as u64)?;
    native.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((files, native, pool));

    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    let credits = Credits::new(8, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    // 1. Stale item 2 of 4 fails validate_epoch without creating a sequence hole,
    //    preserving item 3 S3 operation_id, plus partial-block unaligned Files writes.
    let item0 = owner
        .admit_write(
            access,
            0,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x11; SECTOR_BYTES]))?;
    let item1_stale = runtime
        .admit_put(
            BUCKET,
            "stale-key".into(),
            ObjectCondition::Missing,
            vec![22],
            credits.acquire(Class::S3, 1, 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x22; 1024]), || {
            Err(Error::Conflict("stale owner epoch".into()))
        })?;
    let item2_s3 = runtime
        .admit_put(
            BUCKET,
            "survivor-key".into(),
            ObjectCondition::Missing,
            vec![33],
            credits.acquire(Class::S3, 1, 16 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x33; 16 * 1024]), || Ok(9))?;
    let item3_files = runtime
        .admit_file(
            FILES,
            inode,
            3,
            BLOCK_BYTES,
            credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x44; BLOCK_BYTES]), |_| Ok(()))?;

    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 4);
    assert!(matches!(wait(item0)?, Outcome::Complete));
    assert!(matches!(wait(item1_stale), Err(Error::Conflict(_))));
    let Outcome::Object(survivor_obj) = wait(item2_s3)? else {
        unreachable!()
    };
    assert_eq!(survivor_obj.key, "survivor-key");
    assert_eq!(survivor_obj.application_metadata, [33]);
    assert!(matches!(wait(item3_files)?, Outcome::Complete));
    assert_eq!(runtime.pending_status()?.lanes, [3, 0]);
    assert!(matches!(
        runtime.head_object(BUCKET, "stale-key"),
        Err(Error::NotFound)
    ));

    // Partial-block patch over unaligned range + commit barrier + ingress cancel edge cleanup.
    let patch = runtime
        .admit_file(FILES, inode, 4, 2, credits.acquire(Class::Nfs, 1, 2)?)?
        .submit(Bytes::from_static(b"yz"), |_| Ok(()))?;
    let commit = runtime.commit_file(FILES, inode, 0, 0)?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(patch)?, Outcome::Complete));
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(commit)?, Outcome::Complete));

    let canceled = runtime.admit_put(
        BUCKET,
        "survivor-key".into(),
        ObjectCondition::Any,
        vec![],
        credits.acquire(Class::S3, 1, 1)?,
    )?;
    drop(canceled);
    let updated_put = runtime
        .admit_put(
            BUCKET,
            "survivor-key".into(),
            ObjectCondition::Version(survivor_obj.version),
            vec![34],
            credits.acquire(Class::S3, 1, 16 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x34; 16 * 1024]), || Ok(9))?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    let Outcome::Object(updated_obj) = wait(updated_put)? else {
        unreachable!()
    };
    assert_eq!(updated_obj.generation, survivor_obj.generation + 1);

    // 2. Preparing Block write holds back disjoint write_and_flush, flush, and revoke barriers.
    let prior = owner.admit_write(
        access,
        0,
        SECTOR_BYTES,
        credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
    )?;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::scope(|scope| -> Result<()> {
        let rt = &runtime;
        let owner_ref = &owner;
        let flush_write = scope.spawn(move || {
            let res = owner_ref.write_and_flush(access, SECTOR_BYTES as u64, &[0x19; SECTOR_BYTES]);
            let _ = done_tx.send(res);
        });
        thread::sleep(Duration::from_millis(30));
        assert_eq!(rt.dispatch_batch(Duration::from_millis(20))?, 0);
        assert!(done_rx.try_recv().is_err());

        let prior_done = prior.submit(Bytes::from_static(&[0x17; SECTOR_BYTES]))?;
        assert_eq!(rt.dispatch_batch(Duration::from_millis(100))?, 1);
        assert!(matches!(wait(prior_done)?, Outcome::Complete));
        assert_eq!(rt.dispatch_batch(Duration::from_millis(100))?, 1);
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("write_and_flush completed")?;
        flush_write.join().expect("thread panicked");
        Ok(())
    })?;

    let revoke = runtime
        .admit(block::approval::barrier(access), None, 0)?
        .submit(
            Action::Control(
                owner.owner.clone(),
                access.volume,
                access.owner_epoch,
                Control::Revoke(access.attachment),
            ),
            0,
        )?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(revoke)?, Outcome::Complete));
    let done = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| -> Result<()> {
        let rt = &runtime;
        let owner_ref = &owner;
        let done_ref = &done;
        let worker = scope.spawn(move || -> Result<()> {
            let res = (|| -> Result<()> {
                owner_ref.grant(
                    next_access.volume,
                    next_access.owner_epoch,
                    next_access.attachment,
                )?;
                assert!(matches!(owner_ref.flush(access), Err(Error::Unauthorized)));
                Ok(())
            })();
            done_ref.store(true, std::sync::atomic::Ordering::Release);
            res
        });
        while !done.load(std::sync::atomic::Ordering::Acquire) {
            rt.dispatch_batch(Duration::from_millis(5))?;
        }
        worker.join().expect("grant/flush thread panicked")
    })?;

    // 3. Reopen without checkpointing, verify replay across all 3 protocols, then checkpoint.
    drop((owner, runtime));
    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    assert!(matches!(
        runtime.head_object(BUCKET, "stale-key"),
        Err(Error::NotFound)
    ));
    let mut s3_out = Vec::new();
    assert_eq!(
        runtime.copy_object(BUCKET, "survivor-key", &mut s3_out)?,
        *updated_obj
    );
    assert_eq!(s3_out, vec![0x34; 16 * 1024]);
    let mut blk_out = [0u8; 2 * SECTOR_BYTES];
    assert!(matches!(
        owner.read(access, 0, &mut blk_out),
        Err(Error::Unauthorized)
    ));
    owner.read(next_access, 0, &mut blk_out)?;
    assert_eq!(&blk_out[..SECTOR_BYTES], &[0x17; SECTOR_BYTES]);
    assert_eq!(&blk_out[SECTOR_BYTES..], &[0x19; SECTOR_BYTES]);
    let mut head = [99u8; 8];
    assert_eq!(
        runtime.read_file(FILES, inode, 0, &mut head, |attrs| {
            assert_eq!(attrs.size, BLOCK_BYTES as u64 + 3);
            Ok(())
        })?,
        8
    );
    assert_eq!(head, [0, 0, 0, 0x44, b'y', b'z', 0x44, 0x44]);

    let checkpointed = runtime.checkpoint(16)?;
    assert!(checkpointed >= 5);
    assert!(runtime.pending_status()?.is_empty());
    drop((owner, runtime));

    let runtime = Runtime::open(&paths, limits)?;
    s3_out.clear();
    assert_eq!(
        runtime.copy_object(BUCKET, "survivor-key", &mut s3_out)?,
        *updated_obj
    );
    assert_eq!(s3_out, vec![0x34; 16 * 1024]);
    head.fill(99);
    assert_eq!(
        runtime.read_file(FILES, inode, 0, &mut head, |_| Ok(()))?,
        8
    );
    assert_eq!(head, [0, 0, 0, 0x44, b'y', b'z', 0x44, 0x44]);
    Ok(())
}

#[test]
fn quorum_lock_poison_fences_runtime_fail_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 128 << 20, limits.clone())?);
    let runtime = Runtime::open(&paths, limits)?;

    let rt = runtime.clone();
    let handle = thread::spawn(move || {
        let _guard = rt.quorum.write().unwrap();
        panic!("simulated panic while holding Runtime::quorum");
    });
    assert!(handle.join().is_err());
    assert!(runtime.quorum.is_poisoned());

    assert!(matches!(
        runtime.require_writable(),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(runtime.fenced.load(Ordering::Acquire));
    assert!(matches!(
        runtime.require_healthy(),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        runtime.read_fence(),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(runtime.quorum().is_none());
    assert!(!runtime.is_follower());

    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    assert!(matches!(
        runtime.admit_put(
            DatasetId(6),
            "poisoned-key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        runtime.head_object(DatasetId(6), "poisoned-key"),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

fn wait(mut completion: Completion) -> Result<Outcome> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match completion.0.try_recv() {
            Ok(outcome) => return outcome,
            Err(oneshot::error::TryRecvError::Empty) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("approval outcome did not arrive: {error}"),
        }
    }
}

fn encode_tkv1_batch(ops: &[(u8, &[u8], &[u8])]) -> Bytes {
    let mut out = Vec::new();
    out.extend_from_slice(b"TKV1");
    out.extend_from_slice(&(ops.len() as u32).to_be_bytes());
    for &(tag, key, val) in ops {
        out.push(tag);
        out.extend_from_slice(&(key.len() as u32).to_be_bytes());
        out.extend_from_slice(key);
        if tag == 1 {
            out.extend_from_slice(&(val.len() as u32).to_be_bytes());
            out.extend_from_slice(val);
        }
    }
    Bytes::from(out)
}

#[test]
fn tkv1_rejects_non_table_prefix_and_malformed_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("tkv-validate.img")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 64 << 20, limits.clone())?);
    let runtime = Runtime::open(&paths, limits)?;

    for bad_key in [
        b"\x80pool/secret".as_slice(),
        b"\x80repl/meta/v1".as_slice(),
        b"\x82pool/block/v1/x".as_slice(),
        b"KV01/other".as_slice(),
        b"".as_slice(),
    ] {
        for tag in [1u8, 2u8] {
            let batch = encode_tkv1_batch(&[(tag, bad_key, b"payload")]);
            let err = runtime.commit_table_kv_batch(1, batch).unwrap_err();
            assert!(
                matches!(err, Error::InvalidArgument(_) | Error::Corruption(_)),
                "expected InvalidArgument/Corruption for {bad_key:?}, got {err:?}"
            );
            assert!(runtime.pool().raw_store().get(bad_key)?.is_none());
        }
    }

    for malformed in [
        Bytes::from_static(b"TKV"),
        Bytes::from_static(b"TKV2\x00\x00\x00\x00"),
        Bytes::from_static(b"TKV1\x00\x00\x00\x01\x09"),
        Bytes::from_static(b"TKV1\x00\x00\x00\x00extra"),
    ] {
        let err = runtime.commit_table_kv_batch(1, malformed).unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidArgument(_) | Error::Corruption(_)
        ));
    }
    Ok(())
}

#[test]
fn tkv1_standalone_and_quorum_replication_with_crash_replay() -> Result<()> {
    use crate::replication::{
        CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer,
        ReplState, ReplicaApplier,
    };
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};

    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let img_standalone = dir.path().join("standalone.img");
    let img_p = dir.path().join("primary.img");
    let img_f = dir.path().join("follower.img");
    for p in [&img_standalone, &img_p, &img_f] {
        drop(Pool::create_image(p, 64 << 20, limits.clone())?);
    }

    // 1. Standalone mode applies TKV1 directly into pool.store.
    let rt_sa = Runtime::open(std::slice::from_ref(&img_standalone), limits.clone())?;
    let k1 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k1";
    let k2 = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k2";
    rt_sa.commit_table_kv_batch(1, encode_tkv1_batch(&[(1, k1, b"v1"), (1, k2, b"v2")]))?;
    assert_eq!(
        rt_sa.pool().raw_store().get(k1)?.as_deref(),
        Some(b"v1".as_slice())
    );
    assert_eq!(
        rt_sa.pool().raw_store().get(k2)?.as_deref(),
        Some(b"v2".as_slice())
    );
    rt_sa.commit_table_kv_batch(1, encode_tkv1_batch(&[(2, k1, b"")]))?;
    assert!(rt_sa.pool().raw_store().get(k1)?.is_none());
    drop(rt_sa);

    // 2. Quorum Primary -> Follower replication via ApprovalJournal (GJA2) + apply_replicated_batch.
    let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
    let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits.clone())?;
    rt_f.set_follower_mode();

    let group = ReplicaGroupId([11; 16]);
    let rep_p = ReplicaId([1; 16]);
    let rep_f = ReplicaId([2; 16]);
    let applier_f = Arc::new(ReplicaApplier::new(
        group,
        rep_f,
        rt_f.clone(),
        Arc::new(ReplState::new(rt_f.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-f"),
            rt_f.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_f,
            node: "follower".into(),
            client: applier_f,
        }],
        Arc::new(ReplState::new(rt_p.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            rt_p.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
        0,
        AuthorityTerm::ZERO,
    )?;
    rt_p.attach_quorum(coord.clone())?;

    let rt_worker = rt_p.clone();
    let worker = thread::spawn(move || -> Result<()> {
        while !rt_worker.is_closed_and_idle()? {
            match rt_worker.dispatch_batch(Duration::from_millis(10)) {
                Ok(_) => {}
                Err(Error::OutcomeUnknown(_)) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    });

    rt_p.commit_table_kv_batch(
        42,
        encode_tkv1_batch(&[(1, k1, b"alpha"), (1, k2, b"beta")]),
    )?;
    rt_p.commit_table_kv_batch(42, encode_tkv1_batch(&[(1, k1, b"alpha-v2"), (2, k2, b"")]))?;

    assert_eq!(
        rt_p.pool().raw_store().get(k1)?.as_deref(),
        Some(b"alpha-v2".as_slice())
    );
    assert!(rt_p.pool().raw_store().get(k2)?.is_none());
    assert_eq!(
        rt_f.pool().raw_store().get(k1)?.as_deref(),
        Some(b"alpha-v2".as_slice())
    );
    assert!(rt_f.pool().raw_store().get(k2)?.is_none());
    assert_eq!(rt_p.pending_status()?.total, 2);
    assert_eq!(rt_f.pending_status()?.total, 2);

    rt_p.close_admission()?;
    worker.join().expect("dispatch worker panicked")?;
    coord.shutdown();
    drop((coord, rt_p, rt_f));

    // 3. Crash replay (reopen WITHOUT checkpointing) on both Primary and Follower, then checkpoint.
    for path in [&img_p, &img_f] {
        let reopened = Runtime::open(std::slice::from_ref(path), limits.clone())?;
        assert_eq!(
            reopened.pool().raw_store().get(k1)?.as_deref(),
            Some(b"alpha-v2".as_slice())
        );
        assert!(reopened.pool().raw_store().get(k2)?.is_none());
        assert_eq!(reopened.checkpoint(16)?, 2);
        assert!(reopened.pending_status()?.is_empty());
        drop(reopened);

        let settled = Runtime::open(std::slice::from_ref(path), limits.clone())?;
        assert!(settled.pending_status()?.is_empty());
        assert_eq!(
            settled.pool().raw_store().get(k1)?.as_deref(),
            Some(b"alpha-v2".as_slice())
        );
    }
    Ok(())
}

#[test]
fn checkpoint_condvar_wakes_immediately_on_completion_and_panic_unwind() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 64 << 20, limits.clone())?);
    let runtime = Runtime::open(&paths, limits)?;

    // 1. Normal completion wakes a contended waiter immediately via Condvar.
    let epoch0 = runtime.checkpoint_epoch()?;
    let guard = CheckpointInFlight::enter(&runtime);
    let rt_wait = runtime.clone();
    let started = Instant::now();
    let waiter = thread::spawn(move || {
        rt_wait.wait_checkpoint_progress(
            epoch0,
            Duration::from_micros(100),
            Instant::now() + Duration::from_secs(2),
        )
    });
    thread::sleep(Duration::from_millis(5));
    drop(guard);
    waiter.join().expect("waiter panicked")?;
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "Condvar wakeup should not wait for full 2s deadline"
    );
    assert_eq!(runtime.checkpoint_epoch()?, epoch0.wrapping_add(1));

    // 2. Contended busy drop decrements in_flight without advancing epoch; holder drop advances it.
    let epoch1 = runtime.checkpoint_epoch()?;
    let holder = CheckpointInFlight::enter(&runtime);
    let mut contender = CheckpointInFlight::enter(&runtime);
    contender.mark_contended_busy();
    drop(contender);
    assert_eq!(runtime.checkpoint_epoch()?, epoch1);
    drop(holder);
    assert_eq!(runtime.checkpoint_epoch()?, epoch1.wrapping_add(1));

    // 3. Panic unwind while CheckpointInFlight is active still notifies Condvar and resets in_flight.
    let epoch2 = runtime.checkpoint_epoch()?;
    let rt_wait2 = runtime.clone();
    let started2 = Instant::now();
    let waiter2 = thread::spawn(move || {
        rt_wait2.wait_checkpoint_progress(
            epoch2,
            Duration::from_micros(100),
            Instant::now() + Duration::from_secs(2),
        )
    });
    let rt_panic = runtime.clone();
    let panicker = thread::spawn(move || {
        let _guard = CheckpointInFlight::enter(&rt_panic);
        thread::sleep(Duration::from_millis(5));
        panic!("simulated checkpoint panic");
    });
    assert!(panicker.join().is_err());
    waiter2.join().expect("panic waiter panicked")?;
    assert!(
        started2.elapsed() < Duration::from_millis(500),
        "panic unwind should wake Condvar immediately"
    );
    assert_eq!(runtime.checkpoint_epoch()?, epoch2.wrapping_add(1));
    assert_eq!(
        runtime
            .checkpoint_sync
            .lock()
            .expect("checkpoint_sync intact")
            .in_flight,
        0
    );
    Ok(())
}

#[test]
fn settle_pending_backoff_resolves_writer_contention_and_preserves_empty_bound() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 64 << 20, limits.clone())?);
    let runtime = Runtime::open(&paths, limits)?;

    // 1. Empty-retry bound (~50ms) returns Corruption cleanly when nothing is checkpointable.
    let empty_started = Instant::now();
    let empty_err = runtime.settle_pending(|| Ok(true)).unwrap_err();
    assert!(matches!(empty_err, Error::Corruption(_)));
    assert!(
        empty_started.elapsed() < Duration::from_millis(500),
        "empty retry bound should complete near 50ms"
    );

    // 2. Contention on raw Store writer ("raw writer is busy") backs off and succeeds on release.
    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    let put = runtime
        .admit_put(
            DatasetId(7),
            "contended-key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 16)?,
        )?
        .submit(&Bytes::from_static(b"contended-value"), || Ok(1))?;
    assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(put)?, Outcome::Object(_)));
    assert_eq!(runtime.pending_status()?.total, 1);

    let store = runtime.pool().raw_store();
    let tx = store.begin_write()?;
    let rt_settle = runtime.clone();
    let settler = thread::spawn(move || {
        rt_settle.settle_pending(|| Ok(!rt_settle.pending_status()?.is_empty()))
    });
    thread::sleep(Duration::from_millis(5));
    drop(tx);
    settler.join().expect("settler thread panicked")?;
    assert!(runtime.pending_status()?.is_empty());
    Ok(())
}
