use bytes::Bytes;
use contracts::{
    admission::Credits,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, RelocationAction,
        RelocationRequest, RelocationState, SECTOR_BYTES, VolumeId,
    },
    frames::{FrameCredit, FrameSink},
    puts::PutPreparation,
    routing::{OwnerEpoch, ShardId},
};
use filesystem::{
    BLOCK_BYTES,
    model::{Error as FsError, Kind, SetAttributes},
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, PublicationRequest, Result, io::Class};
use pool::{
    OfflinePool, Pool, SYSTEM_DATASET,
    approval::{Owner, Runtime},
    block::{ColdConfig, RelocationAdmin},
};
use std::{
    io::Cursor,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

struct Workers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl Workers {
    fn start(runtime: &Arc<Runtime>, dispatchers: usize, checkpoint: bool) -> Self {
        let mut handles = Vec::with_capacity(dispatchers + usize::from(checkpoint));
        for _ in 0..dispatchers {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                while !rt.is_closed_and_idle()? {
                    rt.dispatch_batch(Duration::from_millis(10))?;
                }
                Ok(())
            }));
        }
        if checkpoint {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                let batch = rt.checkpoint_batch_limit();
                while !rt.is_closed_and_idle()? {
                    if !rt.pending_status()?.is_empty() {
                        match rt.checkpoint(batch) {
                            Ok(_) | Err(Error::ResourceExhausted(_)) => {}
                            Err(error) => return Err(error),
                        }
                    } else {
                        rt.wait_checkpoint(Duration::from_millis(20));
                    }
                }
                Ok(())
            }));
        }
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }

    fn shutdown(self) -> Result<()> {
        self.runtime.close_admission()?;
        for handle in self.handles {
            handle.join().expect("approval worker panicked")?;
        }
        Ok(())
    }
}

struct CollectingSink(Vec<u8>);

impl FrameSink for CollectingSink {
    fn frame_bytes(&self) -> usize {
        65536
    }

    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }

    fn push(&mut self, _: FrameCredit, frame: Bytes) -> Result<()> {
        self.0.extend_from_slice(&frame);
        Ok(())
    }
}

fn create_image(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Result<std::path::PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits)?);
    Ok(path)
}

#[test]
fn mixed_batch_checkpoint_splits_cleanly_under_tight_write_limit_and_wakes_condvar() -> Result<()> {
    const FILES: DatasetId = DatasetId(10);
    const BUCKET: DatasetId = DatasetId(11);
    let dir = tempfile::tempdir()?;
    // Enough for any single approval (Block 40 sectors ~43 ops, Files 1 block ~50 ops, S3 ~20 ops),
    // NOT enough for all three in one checkpoint transaction.
    let limits = Limits {
        max_write_operations: 72,
        ..Limits::default()
    };
    let image = create_image(dir.path(), "pool.img", 128 << 20, limits.clone())?;
    let paths = [image];
    let runtime = Owner::open_for_serving(&paths, None, limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, false);

    let shard = ShardId(1);
    let volume = VolumeId([21; 16]);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [22; 16],
    };
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };
    let block = runtime.block_owner(shard);
    block.create(volume, epoch, (48 * SECTOR_BYTES) as u64)?;
    block.grant(volume, epoch, attachment)?;

    let files = runtime.filesystem(FILES, true)?;
    let inode = files
        .create_node(
            files.root(),
            "f",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;

    let objects = runtime.user_objects();
    // Queue a 40-sector Block write (~43 ops), an S3 PUT (~18 ops), and a Files write (~50 ops).
    // A single tx limit of 72 ops cannot fit all three together, so checkpoint(16) MUST split!
    let block_data = vec![0xA5; 40 * SECTOR_BYTES];
    block.write(access, 0, &block_data)?;
    let s3_data = vec![0x5A; 16 * 1024];
    let obj = objects.put_object_bytes(BUCKET, "k1", &s3_data, ObjectCondition::Missing, b"m")?;
    let file_data = vec![0x3C; BLOCK_BYTES];
    assert_eq!(
        files
            .write(inode, 0, &file_data)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        BLOCK_BYTES
    );

    assert_eq!(runtime.pending_status()?.total, 3);
    let first_batch = runtime.checkpoint(16)?;
    assert!(
        (1..3).contains(&first_batch),
        "expected write-cost split (1 or 2 records), got {first_batch}"
    );
    let mut total_checkpointed = first_batch;
    while total_checkpointed < 3 {
        let step = runtime.checkpoint(16)?;
        assert!(step > 0);
        total_checkpointed += step;
    }
    assert!(runtime.pending_status()?.is_empty());

    // Verify all three protocols read back identically from COW.
    let mut block_out = vec![0; block_data.len()];
    block.read(access, 0, &mut block_out)?;
    assert_eq!(block_out, block_data);
    let mut s3_out = Vec::new();
    objects.get_range(&obj, 0, obj.size, &mut s3_out)?;
    assert_eq!(s3_out, s3_data);
    let mut file_out = vec![0; file_data.len()];
    assert_eq!(
        files
            .read(inode, 0, &mut file_out)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        file_data.len()
    );
    assert_eq!(file_out, file_data);

    // Verify event-driven checkpoint Condvar wakes immediately when a lane hits >= SLOTS / 2 (32).
    let woke = Arc::new(AtomicBool::new(false));
    let woke_clone = woke.clone();
    let rt_waiter = runtime.clone();
    let waiter = thread::spawn(move || {
        let signalled = rt_waiter.wait_checkpoint(Duration::from_secs(5));
        woke_clone.store(signalled, Ordering::Release);
    });
    // Wait briefly so waiter enters wait_timeout.
    thread::sleep(Duration::from_millis(20));
    let started = Instant::now();
    for i in 0..34usize {
        objects.put_object_bytes(
            BUCKET,
            &format!("burst/{i:03}"),
            b"x",
            ObjectCondition::Missing,
            &[],
        )?;
    }
    waiter.join().expect("waiter panicked");
    assert!(
        woke.load(Ordering::Acquire),
        "checkpoint Condvar should be signalled at >= SLOTS / 2"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "checkpoint Condvar should wake promptly without timing out"
    );

    drop((files, objects, block));
    workers.shutdown()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("no lingering Runtime refs")
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn runtime_user_objects_supports_projected_reads_listing_streaming_clone_cas_and_publication()
-> Result<()> {
    const BUCKET: DatasetId = DatasetId(20);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let image = create_image(dir.path(), "s3.img", 128 << 20, limits.clone())?;
    let paths = [image];

    // Pre-populate COW objects before binding.
    {
        let pool = Pool::open(&paths, limits.clone())?;
        let cow = pool.user_objects();
        cow.put_object_bytes(BUCKET, "a", b"cow-a", ObjectCondition::Missing, b"ca")?;
        cow.put_object_bytes(BUCKET, "c", b"cow-c", ObjectCondition::Missing, b"cc")?;
        cow.put_object_bytes(BUCKET, "e", b"cow-e", ObjectCondition::Missing, b"ce")?;
    }

    let runtime = Owner::open_for_serving(&paths, None, limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, false);
    let objects = runtime.user_objects();

    // SYSTEM_DATASET rejected everywhere.
    assert!(matches!(
        objects.head_object(SYSTEM_DATASET, "x"),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        objects.put_object_bytes(SYSTEM_DATASET, "x", b"1", ObjectCondition::Any, &[]),
        Err(Error::InvalidArgument(_))
    ));

    // Zero-copy prepare_put -> BufferedPut -> put_verified_buffered!
    let buffered = objects
        .clone()
        .prepare_put(BUCKET, "b", 12)?
        .expect("small PUT should be buffered");
    let PutPreparation::Buffered(plan) = buffered else {
        panic!("expected Buffered put preparation");
    };
    let obj_b = plan.publish(b"pending-b-01".to_vec(), ObjectCondition::Missing, b"mb1")?;
    assert_eq!(obj_b.size, 12);
    assert_eq!(obj_b.application_metadata, b"mb1");

    // Overwrite COW key "c" twice (pending across lanes) and add 0-byte object "d" + key "f".
    let obj_c1 = objects.put_object_bytes(BUCKET, "c", b"v2-c", ObjectCondition::Any, b"mc2")?;
    let obj_c2 = objects.put_object_bytes(
        BUCKET,
        "c",
        b"v3-c-final",
        ObjectCondition::Version(obj_c1.version),
        b"mc3",
    )?;
    assert_eq!(obj_c2.generation, obj_c1.generation + 1);
    let obj_d = objects.put_object(
        BUCKET,
        "d",
        &mut Cursor::new(Vec::<u8>::new()),
        ObjectCondition::Missing,
        b"empty",
    )?;
    assert_eq!(obj_d.size, 0);
    let _obj_f =
        objects.put_object_bytes(BUCKET, "f", b"pend-f", ObjectCondition::Missing, b"mf")?;

    // Projected open_read (pending => supports_frames == false; COW => supports_frames == true).
    let reply_b = objects.open_read(BUCKET, "b").unwrap()?;
    assert_eq!(reply_b.object, obj_b);
    assert!(!reply_b.body.supports_frames());
    let mut slice = Vec::new();
    reply_b.body.copy(8, 4, &mut slice)?;
    assert_eq!(slice, b"b-01");

    let reply_a = objects.open_read(BUCKET, "a").unwrap()?;
    assert!(reply_a.body.supports_frames());
    let mut frames = CollectingSink(Vec::new());
    reply_a.body.frames(0, 5, &mut frames)?;
    assert_eq!(frames.0, b"cow-a");

    // verified_frames: None while pending, Some for COW!
    assert!(objects.verified_frames(&obj_b).is_none());
    let head_a = objects.head_object(BUCKET, "a")?;
    assert!(objects.verified_frames(&head_a).is_some());

    // Exact get_range on BOTH pending versions of "c" (obj_c1 and obj_c2) plus 0-byte obj_d!
    let mut out = Vec::new();
    objects.get_range(&obj_c1, 0, obj_c1.size, &mut out)?;
    assert_eq!(out, b"v2-c");
    out.clear();
    objects.get_range(&obj_c2, 3, 7, &mut out)?;
    assert_eq!(out, b"c-final");
    out.clear();
    objects.get_range(&obj_d, 0, 0, &mut out)?;
    assert!(out.is_empty());

    // Snapshot-atomic merge-join list_objects across COW + pending + overwrites + pagination!
    let page1 = objects.list_objects(BUCKET, "", None, 2)?;
    let keys1: Vec<_> = page1.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys1, vec!["a", "b"]);
    assert_eq!(page1.next_cursor.as_deref(), Some("b"));

    let page2 = objects.list_objects(BUCKET, "", page1.next_cursor.as_deref(), 2)?;
    let keys2: Vec<_> = page2.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys2, vec!["c", "d"]);
    assert_eq!(page2.objects[0].version, obj_c2.version);
    assert_eq!(page2.objects[0].application_metadata, b"mc3");
    assert_eq!(page2.next_cursor.as_deref(), Some("d"));

    let page3 = objects.list_objects(BUCKET, "", page2.next_cursor.as_deref(), 4)?;
    let keys3: Vec<_> = page3.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys3, vec!["e", "f"]);
    assert_eq!(page3.next_cursor, None);

    // Clone a pending object onto another pending key (must settle source & target cleanly).
    let cloner = objects.cloning().expect("cloning supported");
    let cloned = cloner.clone_object(
        cloner.domain_id(),
        &obj_b,
        "f",
        ObjectCondition::Any,
        b"cloned",
    )?;
    assert_eq!(cloned.size, obj_b.size);
    assert_eq!(cloned.application_metadata, b"cloned");
    out.clear();
    objects.get_range(&cloned, 0, cloned.size, &mut out)?;
    assert_eq!(out, b"pending-b-01");

    // Rename a pending object ("c") to a new key ("g"), and verify "c" is gone & "g" matches.
    let pending_c =
        objects.put_object_bytes(BUCKET, "c", b"before-rename", ObjectCondition::Any, &[])?;
    objects.rename_object(BUCKET, "c", "g")?;
    assert!(matches!(
        objects.head_object(BUCKET, "c"),
        Err(Error::NotFound)
    ));
    let head_g = objects.head_object(BUCKET, "g")?;
    assert_eq!(head_g.content_hash, pending_c.content_hash);

    // Delete a pending object with CAS.
    let del_target =
        objects.put_object_bytes(BUCKET, "del", b"bye", ObjectCondition::Missing, &[])?;
    assert!(matches!(
        objects.delete_object(BUCKET, "del", ObjectCondition::Version(obj_b.version)),
        Err(Error::Conflict(_))
    ));
    objects.delete_object(BUCKET, "del", ObjectCondition::Version(del_target.version))?;
    assert!(matches!(
        objects.head_object(BUCKET, "del"),
        Err(Error::NotFound)
    ));

    // > 1 MiB streaming PUT overwriting a pending key with Version CAS!
    let small_prev =
        objects.put_object_bytes(BUCKET, "big", b"small", ObjectCondition::Missing, &[])?;
    let big_body = vec![0x77; (1024 * 1024) + 17 * 1024];
    let big = objects.put_object(
        BUCKET,
        "big",
        &mut Cursor::new(&big_body),
        ObjectCondition::Version(small_prev.version),
        b"bigmeta",
    )?;
    assert_eq!(big.size, big_body.len() as u64);
    assert_eq!(big.generation, small_prev.generation + 1);
    out.clear();
    objects.get_range(&big, 0, big.size, &mut out)?;
    assert_eq!(out, big_body);

    // threshold == 0 streaming PUT path!
    let streaming_only = runtime.user_objects_with_threshold(0)?;
    let s0 = streaming_only.put_object_bytes(
        BUCKET,
        "stream0",
        b"hello-stream0",
        ObjectCondition::Missing,
        &[],
    )?;
    assert!(streaming_only.verified_frames(&s0).is_some());

    // Idempotent put_object_once over a pending key + lookup_publication!
    let pending_pub =
        objects.put_object_bytes(BUCKET, "once", b"old", ObjectCondition::Missing, &[])?;
    let pub_req = PublicationRequest {
        dataset_id: BUCKET,
        request_id: ChunkId::from_bytes(b"req-once-1"),
        signature: ChunkId::from_bytes(b"new-once-body"),
        key: "once".into(),
        condition: ObjectCondition::Version(pending_pub.version),
        application_metadata: b"once-meta".to_vec(),
    };
    let pub_iface = objects.publication().expect("publication supported");
    assert!(pub_iface.lookup_publication(&pub_req)?.is_none());
    let published = pub_iface.put_object_once(&pub_req, &mut Cursor::new(b"new-once-body"))?;
    assert_eq!(published.generation, pending_pub.generation + 1);
    assert_eq!(
        pub_iface.lookup_publication(&pub_req)?,
        Some(published.clone())
    );
    // Replay returns identical object.
    let replayed = pub_iface.put_object_once(&pub_req, &mut Cursor::new(b"new-once-body"))?;
    assert_eq!(replayed, published);

    drop((streaming_only, objects));
    workers.shutdown()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("no lingering Runtime refs")
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn filesystem_via_runtime_projects_reads_falls_back_on_open_unlinked_and_barriers_cow() -> Result<()>
{
    const DATASET: DatasetId = DatasetId(30);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let image = create_image(dir.path(), "fs.img", 128 << 20, limits.clone())?;
    let paths = [image];

    let runtime = Owner::open_for_serving(&paths, None, limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, false);

    // Pool::filesystem attaches Weak<Runtime> bridge with zero Arc<Runtime> cycles!
    let files = runtime.filesystem(DATASET, true)?;
    // Strong count: 1 (`runtime` local) + 2 (`workers` dispatch threads) + 1 (`workers.runtime`) = 4;
    // `files` itself must NOT add a strong reference!
    let count_with_files = Arc::strong_count(&runtime);
    let files2 = runtime.pool().filesystem(DATASET, false)?;
    assert_eq!(Arc::strong_count(&runtime), count_with_files);
    drop(files2);

    let inode = files
        .create_node(
            files.root(),
            "alpha",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let attrs0 = files
        .getattr(inode)
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let epoch0 = files
        .live_epoch()
        .map_err(|e| Error::Backend(Box::new(e)))?;

    // write_checked with stale generation returns FsError::Stale (MUST NOT fall back to COW!).
    assert!(matches!(
        files.write_checked(inode, attrs0.generation + 99, 0, b"stale"),
        Err(FsError::Stale)
    ));
    assert!(runtime.pending_status()?.is_empty());

    // Valid write_checked routes through NFS2 approval journal!
    assert_eq!(
        files
            .write_checked(inode, attrs0.generation, 0, b"hello-nfs2-world")
            .map_err(|e| Error::Backend(Box::new(e)))?,
        16
    );
    assert_eq!(runtime.pending_status()?.total, 1);

    // Projected reads & live_epoch see the uncheckpointed write immediately!
    let attrs1 = files
        .getattr(inode)
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert_eq!(attrs1.size, 16);
    assert!(
        files
            .live_epoch()
            .map_err(|e| Error::Backend(Box::new(e)))?
            > epoch0,
        "live_epoch must reflect pending journal edit"
    );
    let mut buf = [0u8; 16];
    assert_eq!(
        files
            .read(inode, 0, &mut buf)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        16
    );
    assert_eq!(&buf, b"hello-nfs2-world");

    // COMMIT routes through commit_approved -> validate_commit without recursing!
    files
        .commit(inode, 0, 16)
        .map_err(|e| Error::Backend(Box::new(e)))?;

    // SETATTR truncate uses Inode COW barrier (settles pending write first, then truncates).
    files
        .setattr(
            inode,
            &SetAttributes {
                size: Some(5),
                ..Default::default()
            },
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert!(runtime.pending_status()?.is_empty());
    let mut short = [0u8; 16];
    assert_eq!(
        files
            .read(inode, 0, &mut short)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        5
    );
    assert_eq!(&short[..5], b"hello");

    // Write again (pending), then rename (Dataset barrier settles pending writes!).
    files
        .write(inode, 5, b"-again")
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert_eq!(runtime.pending_status()?.total, 1);
    files
        .rename(files.root(), "alpha", files.root(), "beta")
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert!(runtime.pending_status()?.is_empty());

    // Open-unlinked file (`nlink == 0`): write falls back cleanly to COW under Inode barrier!
    let unlinked = files
        .create_node(
            files.root(),
            "ghost",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    files
        .open_inode(unlinked)
        .map_err(|e| Error::Backend(Box::new(e)))?;
    files
        .write(unlinked, 0, b"before-unlink")
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert_eq!(runtime.pending_status()?.total, 1);
    files
        .remove(files.root(), "ghost")
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert!(runtime.pending_status()?.is_empty());
    // Now nlink == 0 while opened == 1: write MUST take FallbackCow and succeed!
    assert_eq!(
        files
            .write(unlinked, 7, b"unlinked!")
            .map_err(|e| Error::Backend(Box::new(e)))?,
        9
    );
    let mut ghost_buf = [0u8; 16];
    assert_eq!(
        files
            .read(unlinked, 0, &mut ghost_buf)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        16
    );
    assert_eq!(&ghost_buf, b"before-unlinked!");
    files
        .close_inode(unlinked)
        .map_err(|e| Error::Backend(Box::new(e)))?;

    // Leave one uncheckpointed write on `inode` before dropping without drain -> test replay!
    files
        .write(inode, 0, b"CRASH")
        .map_err(|e| Error::Backend(Box::new(e)))?;
    assert_eq!(runtime.pending_status()?.total, 1);

    drop(files);
    workers.shutdown()?;
    drop(runtime);

    // Reopen and verify projected read replays the uncheckpointed write transparently.
    let runtime = Owner::open_for_serving(&paths, None, limits)?.into_runtime();
    let files = runtime.filesystem(DATASET, false)?;
    let mut replayed = [0u8; 11];
    assert_eq!(
        files
            .read(inode, 0, &mut replayed)
            .map_err(|e| Error::Backend(Box::new(e)))?,
        11
    );
    assert_eq!(&replayed, b"CRASH-again");
    drop(files);
    runtime.close_admission()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("sole owner after drop(files)")
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn block_approval_supports_cold_bar1_sweep_write_and_flush_and_shared_relocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let src_path = create_image(dir.path(), "src.img", 256 << 20, limits.clone())?;
    let dst_path = create_image(dir.path(), "dst.img", 256 << 20, limits.clone())?;

    let src_rt = Owner::open_for_serving(&[src_path], None, limits.clone())?.into_runtime();
    let dst_rt = Owner::open_for_serving(&[dst_path], None, limits.clone())?.into_runtime();
    let src_workers = Workers::start(&src_rt, 2, true);
    let dst_workers = Workers::start(&dst_rt, 2, true);

    let shard = ShardId(2);
    let volume = VolumeId([42; 16]);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [43; 16],
    };
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };

    let frame_bytes = 4 * SECTOR_BYTES;
    let src_block = Arc::new(
        src_rt
            .block_owner(shard)
            .with_cold_storage(ColdConfig::new(frame_bytes, 0)?)?
            .with_standalone_attachment_recovery(),
    );
    assert!(src_block.has_background_checkpoint());
    assert!(src_block.background_checkpoint_interval().is_some());
    assert!(src_block.supports_attachment_capacity_recovery());

    let dst_block = Arc::new(
        dst_rt
            .block_owner(shard)
            .with_cold_storage(ColdConfig::new(frame_bytes, 0)?)?,
    );
    assert!(dst_block.import().is_some());

    src_block.create(volume, epoch, (8 * SECTOR_BYTES) as u64)?;
    src_block.grant(volume, epoch, attachment)?;

    // Write compressible data via write_and_flush & write_buffered_and_flush.
    let first_frame = vec![0x22; frame_bytes];
    src_block.write_and_flush(access, 0, &first_frame)?;
    let sector4 = Bytes::from(vec![0x33; SECTOR_BYTES]);
    src_block.write_buffered_and_flush(access, (4 * SECTOR_BYTES) as u64, sector4.clone())?;

    // Settle into COW (`BAR1` references) and drive Cold sweep to compress `BAR1` sectors!
    src_rt.settle_pending(|| Ok(!src_rt.pending_status()?.is_empty()))?;
    for _ in 0..8 {
        src_block.checkpoint_background()?;
    }
    assert!(
        src_block
            .cold_stats()
            .is_some_and(|stats| stats.frames_published >= 1),
        "Cold Block sweep must compress BAR1 approved sectors"
    );

    // Read back cold-compressed sectors and overwrite one sector inside the cold frame!
    let mut readback = vec![0u8; 5 * SECTOR_BYTES];
    src_block.read(access, 0, &mut readback)?;
    assert_eq!(&readback[..frame_bytes], first_frame.as_slice());
    assert_eq!(&readback[frame_bytes..], sector4.as_ref());

    let patch_s1 = vec![0x99; SECTOR_BYTES];
    src_block.write(access, SECTOR_BYTES as u64, &patch_s1)?;

    // Live COW relocation from shared `approval::Block` source to shared `approval::Block` target!
    let target_import: Arc<dyn BlockImport> = dst_block.clone();
    let admin = RelocationAdmin::new(src_block.clone(), target_import)?;
    let req = RelocationRequest {
        id: [7; 16],
        source: access,
        target_pool: dst_block.pool_id(),
    };
    assert_eq!(
        admin.relocate(req, RelocationAction::Status)?,
        RelocationState::Idle
    );
    assert_eq!(
        admin.relocate(req, RelocationAction::Prepare)?,
        RelocationState::Prepared
    );

    // Mutate source while prepared (uncheckpointed write + discard), then CatchUp.
    let patch_s5 = vec![0xAB; SECTOR_BYTES];
    src_block.write(access, (5 * SECTOR_BYTES) as u64, &patch_s5)?;
    src_block.discard(access, (4 * SECTOR_BYTES) as u64, SECTOR_BYTES)?;
    assert_eq!(
        admin.relocate(req, RelocationAction::CatchUp)?,
        RelocationState::Prepared
    );

    // One final write right before Finish (may still be uncheckpointed in journal!).
    let patch_s6 = vec![0xCD; SECTOR_BYTES];
    src_block.write(access, (6 * SECTOR_BYTES) as u64, &patch_s6)?;
    let RelocationState::Published(next_epoch) = admin.relocate(req, RelocationAction::Finish)?
    else {
        panic!("expected Published state from Finish");
    };
    assert_eq!(next_epoch, OwnerEpoch(epoch.0 + 1));

    // Source is now retired and must reject further writes.
    assert!(src_block.write(access, 0, &[1; SECTOR_BYTES]).is_err());

    // Verify and activate on shared destination `approval::Block`!
    let proof = contracts::block::Relocation {
        source_pool: src_block.pool_id(),
        bytes: (8 * SECTOR_BYTES) as u64,
        writer_generation: attachment.generation,
    };
    dst_block.verify_relocation(volume, next_epoch, proof)?;
    dst_block.activate_relocation(volume, next_epoch, proof, attachment)?;

    let dst_access = Access {
        owner_epoch: next_epoch,
        ..access
    };
    let mut dst_data = vec![0u8; 7 * SECTOR_BYTES];
    dst_block.read(dst_access, 0, &mut dst_data)?;
    assert_eq!(&dst_data[0..SECTOR_BYTES], &vec![0x22; SECTOR_BYTES]);
    assert_eq!(
        &dst_data[SECTOR_BYTES..2 * SECTOR_BYTES],
        patch_s1.as_slice()
    );
    assert_eq!(
        &dst_data[2 * SECTOR_BYTES..4 * SECTOR_BYTES],
        &vec![0x22; 2 * SECTOR_BYTES]
    );
    assert_eq!(
        &dst_data[4 * SECTOR_BYTES..5 * SECTOR_BYTES],
        &vec![0x00; SECTOR_BYTES]
    );
    assert_eq!(
        &dst_data[5 * SECTOR_BYTES..6 * SECTOR_BYTES],
        patch_s5.as_slice()
    );
    assert_eq!(
        &dst_data[6 * SECTOR_BYTES..7 * SECTOR_BYTES],
        patch_s6.as_slice()
    );

    // Destination also accepts fresh writes on the new epoch!
    let post_move = vec![0xEE; SECTOR_BYTES];
    dst_block.write_and_flush(dst_access, (7 * SECTOR_BYTES) as u64, &post_move)?;
    let mut tail = vec![0u8; SECTOR_BYTES];
    dst_block.read(dst_access, (7 * SECTOR_BYTES) as u64, &mut tail)?;
    assert_eq!(tail, post_move);

    drop((admin, src_block, dst_block));
    src_workers.shutdown()?;
    dst_workers.shutdown()?;
    Arc::try_unwrap(src_rt)
        .ok()
        .expect("sole src runtime")
        .drain(Duration::from_secs(5))?;
    Arc::try_unwrap(dst_rt)
        .ok()
        .expect("sole dst runtime")
        .drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn owner_open_for_serving_offline_pool_drain_guard_and_device_replacement_rules() -> Result<()> {
    const FILES: DatasetId = DatasetId(40);
    const BUCKET: DatasetId = DatasetId(41);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let image = create_image(dir.path(), "owner.img", 512 << 20, limits.clone())?;
    let paths = [image];

    // 1. Implicit approval_directory binds at creation time and rejects device 0 replacement.
    let shared = Owner::open_for_serving(&paths, None, limits.clone())?;
    assert!(matches!(
        shared.validate_device_replacement(0),
        Err(Error::Conflict(_))
    ));
    shared.validate_device_replacement(1)?;

    let runtime = shared.runtime().clone();
    let workers = Workers::start(&runtime, 2, false);
    let objects = shared.user_objects();
    let files = shared.filesystem(FILES, true)?;
    let inode = files
        .create_node(
            files.root(),
            "note.txt",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    files
        .write(inode, 0, &[0x55; BLOCK_BYTES])
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let obj = objects.put_object_bytes(
        BUCKET,
        "journaled",
        &[0x66; 32 * 1024],
        ObjectCondition::Missing,
        b"jmeta",
    )?;
    assert_eq!(runtime.pending_status()?.total, 2);

    // Drain via Owner::drain_for_maintenance -> DrainedShared keeps Pool + journal_segments open!
    drop((files, objects));
    workers.shutdown()?;
    drop(runtime);
    let drained = shared.drain_for_maintenance(Duration::from_secs(5))?;
    assert!(drained.generation() > 0);
    // DrainedShared keeps the bound Pool open for maintenance while rejecting device 0 replacement
    // when using implicit `<control.path>.store-approval`.
    assert!(matches!(
        drained.replace_device(
            0,
            dir.path().join("rejected-control.img"),
            Some(128 << 20),
            |_, _| Ok(()),
        ),
        Err(Error::Conflict(_))
    ));
    pool::gc::sweep_indexed(&drained)?;
    let member1 = dir.path().join("member1.img");
    let device_id = drained.join_image(&member1, 32 << 20)?;
    assert_eq!(device_id, 1);
    let member1_replaced = dir.path().join("member1-replaced.img");
    drained.replace_device(device_id, &member1_replaced, Some(32 << 20), |_, _| Ok(()))?;
    pool::evacuation::remove(&drained, device_id, |_, _| Ok(()))?;
    drop(drained);

    // 2. Reopening leaves an uncheckpointed write; raw Pool::open fails closed while unsettled.
    let reopened = Owner::open_for_serving(&paths, None, limits.clone())?;
    let rt2 = reopened.runtime().clone();
    let workers2 = Workers::start(&rt2, 1, false);
    let obj2 = reopened.user_objects().put_object_bytes(
        BUCKET,
        "pending-before-offline",
        b"offline-must-settle-me",
        ObjectCondition::Missing,
        b"ok",
    )?;
    assert_eq!(rt2.pending_status()?.total, 1);
    workers2.shutdown()?;
    drop((rt2, reopened));

    // Raw Pool::open MUST fail closed whenever uncheckpointed approvals remain!
    assert!(matches!(
        Pool::open(&paths, limits.clone()),
        Err(Error::Conflict(_))
    ));

    // 3. OfflinePool::open settles pending approvals and reads zero-copy journal segments!
    {
        let offline = OfflinePool::open(&paths, None, limits.clone())?;
        let mut out = Vec::new();
        offline
            .user_objects()
            .get_range(&obj, 0, obj.size, &mut out)?;
        assert_eq!(out, vec![0x66; 32 * 1024]);
        assert_eq!(
            offline
                .user_objects()
                .head_object(BUCKET, "pending-before-offline")?,
            obj2
        );
        out.clear();
        offline
            .user_objects()
            .get_range(&obj2, 0, obj2.size, &mut out)?;
        assert_eq!(out, b"offline-must-settle-me");
    }

    // OfflinePool::open_for_maintenance and open_for_physical_maintenance work cleanly.
    {
        let maint = OfflinePool::open_for_maintenance(&paths, None, limits.clone())?;
        assert!(matches!(
            maint.validate_device_replacement(0),
            Err(Error::Conflict(_))
        ));
    }
    {
        let phys = OfflinePool::open_for_physical_maintenance(&paths, None, limits.clone())?;
        pool::gc::sweep_indexed(&phys)?;
    }

    // 4. OfflinePool::move_files_to transfers a settled bound Files dataset (with NFS2 journal blocks!)
    let target_img = create_image(dir.path(), "target.img", 128 << 20, limits.clone())?;
    let target_paths = [target_img];
    {
        let src = OfflinePool::open_for_store_move(&paths, None, limits.clone(), None)?;
        let dst = OfflinePool::open_for_store_move(&target_paths, None, limits.clone(), None)?;
        src.validate_files_move(&dst, FILES)?;
        src.move_files_to(&dst, FILES)?;
        let moved = dst.filesystem(FILES, false)?;
        let mut data = vec![0u8; BLOCK_BYTES];
        assert_eq!(
            moved
                .read(inode, 0, &mut data)
                .map_err(|e| Error::Backend(Box::new(e)))?,
            BLOCK_BYTES
        );
        assert_eq!(data, vec![0x55; BLOCK_BYTES]);
    }

    // 5. Explicit approval_directory allows control member (device 0) replacement and keeps
    //    journaled zero-copy payloads intact after device 0 moves to a new path!
    let explicit_approval = dir.path().join("explicit-approval");
    let explicit_src = dir.path().join("explicit-src.img");
    let explicit_dst = dir.path().join("explicit-dst.img");
    drop(Pool::create_image_with_approval(
        &explicit_src,
        128 << 20,
        Some(&explicit_approval),
        limits.clone(),
    )?);
    // Implicit sidecar does not exist, so opening without explicit approval_dir fails closed.
    assert!(
        Owner::open_for_serving(std::slice::from_ref(&explicit_src), None, limits.clone()).is_err()
    );

    let explicit_owner = Owner::open_for_serving(
        std::slice::from_ref(&explicit_src),
        Some(&explicit_approval),
        limits.clone(),
    )?;
    explicit_owner.validate_device_replacement(0)?;
    let explicit_rt = explicit_owner.runtime().clone();
    let explicit_workers = Workers::start(&explicit_rt, 1, false);
    let kept_payload = vec![0x7Au8; 16 * 1024];
    let kept = explicit_owner.user_objects().put_object_bytes(
        BUCKET,
        "survives-device0-replace",
        &kept_payload,
        ObjectCondition::Missing,
        b"explicit-dir",
    )?;
    assert_eq!(explicit_rt.pending_status()?.total, 1);
    explicit_workers.shutdown()?;
    drop(explicit_rt);
    let drained_explicit = explicit_owner.drain_for_maintenance(Duration::from_secs(5))?;
    drained_explicit.replace_device(0, &explicit_dst, Some(128 << 20), |_, _| Ok(()))?;
    drop(drained_explicit);
    std::fs::remove_file(&explicit_src)?;

    let reopened_explicit = OfflinePool::open(
        std::slice::from_ref(&explicit_dst),
        Some(&explicit_approval),
        limits,
    )?;
    let mut readback = Vec::new();
    reopened_explicit
        .user_objects()
        .get_range(&kept, 0, kept.size, &mut readback)?;
    assert_eq!(readback, kept_payload);
    Ok(())
}

#[test]
fn settle_pending_retries_cleanly_under_concurrent_checkpoint_contention() -> Result<()> {
    const BUCKET: DatasetId = DatasetId(50);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let image = create_image(dir.path(), "contention.img", 128 << 20, limits.clone())?;
    let runtime = Owner::open_for_serving(&[image], None, limits.clone())?.into_runtime();
    let workers = Workers::start(&runtime, 2, true);
    let objects = runtime.user_objects();
    let credits = Credits::new(4, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    // Drive concurrent small PUTs + deletes (which call enter_barrier + settle_pending)
    // while the background checkpoint thread is actively checkpointing!
    thread::scope(|scope| -> Result<()> {
        let mut tasks = Vec::new();
        for t in 0..2usize {
            let objects = objects.clone();
            tasks.push(scope.spawn(move || -> Result<()> {
                for i in 0..20usize {
                    let key = format!("t{t}/k{i}");
                    objects.put_object_bytes(
                        BUCKET,
                        &key,
                        b"payload",
                        ObjectCondition::Any,
                        &[],
                    )?;
                    if i % 3 == 0 {
                        objects.delete_object(BUCKET, &key, ObjectCondition::Any)?;
                    }
                }
                Ok(())
            }));
        }
        // Also exercise direct admit_put alongside ObjectService calls.
        let direct = runtime
            .admit_put(
                BUCKET,
                "direct-key".into(),
                ObjectCondition::Missing,
                vec![1],
                credits.acquire(Class::S3, 1, 4)?,
            )?
            .submit(&Bytes::from_static(b"abcd"), || Ok(1))?;
        let mut out = Vec::new();
        for task in tasks {
            task.join().expect("contention task panicked")?;
        }
        let runtime_ref = &runtime;
        runtime_ref.settle_pending(|| Ok(!runtime_ref.pending_status()?.is_empty()))?;
        let head = objects.head_object(BUCKET, "direct-key")?;
        objects.get_range(&head, 0, head.size, &mut out)?;
        assert_eq!(out, b"abcd");
        drop(direct);
        Ok(())
    })?;

    drop(objects);
    workers.shutdown()?;
    Arc::try_unwrap(runtime)
        .ok()
        .expect("sole runtime")
        .drain(Duration::from_secs(5))?;
    Ok(())
}
