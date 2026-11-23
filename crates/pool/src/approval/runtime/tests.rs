use super::*;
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
fn server_workers_settle_mixed_jobs_and_wait_for_preparing_block_before_flush() -> Result<()> {
    const FILES: DatasetId = DatasetId(5);
    const BUCKET: DatasetId = DatasetId(6);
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
        shard: ShardId(7),
        volume: VolumeId([11; 16]),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 2,
            writer: [14; 16],
        },
    };
    let owner = block::NativeBlockShard::new(pool.raw_store(), access.shard);
    owner.create_volume(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
    owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((files, owner, pool));
    Pool::bind_shared_approval(&paths, limits.clone())?;
    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    let credits = Credits::new(4, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    let block = owner.admit_write(
        access,
        0,
        SECTOR_BYTES,
        credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
    )?;
    // Register this barrier while the Block request only has its header.
    let flush = runtime
        .admit(block::approval::barrier(access), None, 0)?
        .submit(Action::Flush(owner.owner.clone(), access), 0)?;
    let mut revoke = runtime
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
    let next_access = Access {
        attachment: Attachment {
            generation: 3,
            writer: [15; 16],
        },
        ..access
    };
    let file = runtime.admit_file(
        FILES,
        inode,
        0,
        BLOCK_BYTES,
        credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
    )?;
    let mut commit = runtime.commit_file(FILES, inode, 0, 0)?;
    let put = runtime
        .admit_put(
            BUCKET,
            "object".into(),
            ObjectCondition::Missing,
            vec![7],
            credits.acquire(Class::S3, 1, 6)?,
        )?
        .submit(&Bytes::from_static(b"object"), || {
            assert_eq!(model::io::current(), Class::S3);
            Ok(7)
        })?;

    thread::scope(|scope| -> Result<()> {
        let worker = || -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !runtime.is_closed_and_idle()? {
                assert!(
                    Instant::now() < deadline,
                    "approval workers did not quiesce"
                );
                runtime.dispatch(Duration::from_millis(20))?;
            }
            Ok(())
        };
        let first = scope.spawn(worker);
        let second = scope.spawn(worker);
        let Outcome::Object(info) = wait(put)? else {
            unreachable!()
        };
        assert_eq!(info.application_metadata, [7]);
        assert!(matches!(
            commit.0.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let written = file.submit(Bytes::from_static(&[4; BLOCK_BYTES]), |_| {
            assert_eq!(model::io::current(), Class::Nfs);
            Ok(())
        })?;
        assert!(matches!(wait(written)?, Outcome::Complete));
        assert!(matches!(wait(commit)?, Outcome::Complete));

        let mut flush = flush;
        assert!(matches!(
            flush.0.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            revoke.0.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            wait(block.submit(Bytes::from_static(&[3; SECTOR_BYTES]))?)?,
            Outcome::Complete
        ));
        assert!(matches!(wait(flush)?, Outcome::Complete));
        assert!(matches!(wait(revoke)?, Outcome::Complete));
        owner.grant(
            next_access.volume,
            next_access.owner_epoch,
            next_access.attachment,
        )?;
        assert!(matches!(owner.flush(access), Err(Error::Unauthorized)));

        // An ingress cancel before body preparation removes its dependency edges.
        let canceled = runtime.admit_put(
            BUCKET,
            "object".into(),
            ObjectCondition::Any,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        )?;
        drop(canceled);
        let next = runtime
            .admit_put(
                BUCKET,
                "object".into(),
                ObjectCondition::Version(info.version),
                vec![8],
                credits.acquire(Class::S3, 1, 7)?,
            )?
            .submit(&Bytes::from_static(b"current"), || Ok(7))?;
        let Outcome::Object(updated) = wait(next)? else {
            unreachable!()
        };
        assert_eq!(updated.generation, info.generation + 1);
        runtime.close_admission()?;
        first.join().unwrap()?;
        second.join().unwrap()?;
        Ok(())
    })?;
    // Keep the last approvals in the journal when reopening with a new writer.
    drop((owner, runtime));

    let runtime = Runtime::open(&paths, limits)?;
    let mut bytes = [0; SECTOR_BYTES];
    let owner = runtime.block_owner(access.shard);
    assert!(matches!(
        owner.read(access, 0, &mut bytes),
        Err(Error::Unauthorized)
    ));
    owner.read(next_access, 0, &mut bytes)?;
    assert_eq!(bytes, [3; SECTOR_BYTES]);
    let mut file = [0; BLOCK_BYTES];
    assert_eq!(
        runtime.read_file(FILES, inode, 0, &mut file, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(file, [4; BLOCK_BYTES]);
    let mut object = Vec::new();
    assert_eq!(
        runtime
            .copy_object(BUCKET, "object", &mut object)?
            .application_metadata,
        [8]
    );
    assert_eq!(object, b"current");
    drop(owner);
    runtime.close_admission()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("worker handles are closed")
        .drain(Duration::from_secs(3))?;
    Ok(())
}

#[test]
fn uncertain_publication_completes_waiters_without_dispatching_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    drop(Pool::create_image(&paths[0], 128 << 20, limits.clone())?);
    Pool::bind_shared_approval(&paths, limits.clone())?;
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
    assert!(runtime.dispatch(Duration::ZERO)?);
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
fn files_range_replay_and_checkpoint_preserve_partial_blocks() -> Result<()> {
    const DATASET: DatasetId = DatasetId(7);
    const TRANSFER: usize = 1024 * 1024;
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    let pool = Pool::create_image(&paths[0], 128 << 20, limits.clone())?;
    let files = pool.filesystem(DATASET, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|error| Error::Backend(Box::new(error)))?;
    drop((files, pool));
    Pool::bind_shared_approval(&paths, limits.clone())?;

    let runtime = Runtime::open(&paths, limits.clone())?;
    let credits = Credits::new(
        1,
        limits.memory_bytes,
        limits.max_transfer_bytes,
        [false, false, true],
    )?;
    for (offset, body) in [
        (3, Bytes::from_static(&[1; TRANSFER])),
        (4, Bytes::from_static(b"yz")),
        (4, Bytes::from_static(b"yz")),
        (2 * TRANSFER as u64 + 3, Bytes::from_static(&[2; TRANSFER])),
    ] {
        let bytes = body.len();
        let completion = runtime
            .admit_file(
                DATASET,
                inode,
                offset,
                bytes,
                credits.acquire(Class::Nfs, 1, bytes)?,
            )?
            .submit(body, |_| Ok(()))?;
        assert!(runtime.dispatch(Duration::ZERO)?);
        assert!(matches!(wait(completion)?, Outcome::Complete));
    }
    drop(runtime);

    let check = |runtime: &Runtime| -> Result<()> {
        let mut head = [99; 8];
        let bytes = runtime.read_file(DATASET, inode, 0, &mut head, |attrs| {
            assert_eq!(attrs.size, 3 * TRANSFER as u64 + 3);
            Ok(())
        })?;
        assert_eq!(bytes, head.len());
        assert_eq!(head, [0, 0, 0, 1, b'y', b'z', 1, 1]);
        let mut tail = [99; 4];
        assert_eq!(
            runtime.read_file(DATASET, inode, 3 * TRANSFER as u64, &mut tail, |_| Ok(()))?,
            3
        );
        assert_eq!(tail, [2, 2, 2, 99]);
        let mut gap = [99; 4];
        assert_eq!(
            runtime.read_file(DATASET, inode, TRANSFER as u64, &mut gap, |_| Ok(()))?,
            4
        );
        assert_eq!(gap, [1, 1, 1, 0]);
        Ok(())
    };
    let runtime = Runtime::open(&paths, limits.clone())?;
    check(&runtime)?;
    assert_eq!(runtime.checkpoint(4)?, 3);
    drop(runtime);
    let runtime = Runtime::open(&paths, limits.clone())?;
    check(&runtime)?;
    assert_eq!(runtime.checkpoint(4)?, 1);
    check(&runtime)?;
    drop(runtime);
    let runtime = Runtime::open(&paths, limits)?;
    check(&runtime)
}

#[test]
fn write_and_flush_orders_behind_prior_write_on_disjoint_range() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool")];
    let limits = Limits::default();
    let pool = Pool::create_image(&paths[0], 64 << 20, limits.clone())?;
    let access = Access {
        shard: ShardId(3),
        volume: VolumeId([33; 16]),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [34; 16],
        },
    };
    let native = block::NativeBlockShard::new(pool.raw_store(), access.shard);
    native.create_volume(access.volume, access.owner_epoch, (2 * SECTOR_BYTES) as u64)?;
    native.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((native, pool));
    Pool::bind_shared_approval(&paths, limits.clone())?;

    let runtime = Runtime::open(&paths, limits.clone())?;
    let owner = runtime.block_owner(access.shard);
    let credits = Credits::new(2, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;
    // Admit sector 0 (still preparing!) before submitting write_and_flush on sector 1.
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
            let res = owner_ref.write_and_flush(access, SECTOR_BYTES as u64, &[9; SECTOR_BYTES]);
            let _ = done_tx.send(res);
        });
        // Give write_and_flush time to register its volume barrier behind `prior`.
        thread::sleep(Duration::from_millis(30));
        // Dispatching must NOT execute write_and_flush while sector 0 is still preparing!
        assert!(!rt.dispatch(Duration::from_millis(20))?);
        assert!(done_rx.try_recv().is_err());

        // Now submit sector 0 and dispatch both in order (1 round-trip each -> 2 pending records).
        let prior_done = prior.submit(Bytes::from_static(&[7; SECTOR_BYTES]))?;
        assert!(rt.dispatch(Duration::from_millis(100))?);
        assert!(matches!(wait(prior_done)?, Outcome::Complete));
        assert!(rt.dispatch(Duration::from_millis(100))?);
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("write_and_flush completed")?;
        flush_write.join().expect("thread panicked");
        Ok(())
    })?;
    assert_eq!(runtime.pending_status()?.total, 2);
    let mut out = [0; 2 * SECTOR_BYTES];
    owner.read(access, 0, &mut out)?;
    assert_eq!(&out[..SECTOR_BYTES], &[7; SECTOR_BYTES]);
    assert_eq!(&out[SECTOR_BYTES..], &[9; SECTOR_BYTES]);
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
