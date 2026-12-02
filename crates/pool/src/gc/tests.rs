use super::*;
use crate::test_support::{PartialRead, pattern_bytes};
use contracts::{BlobPort, NamespacePort};
use model::{DatasetId, ObjectCondition, OperationId};
use std::{io::Cursor, time::Duration};
use volume::device::{FaultAction, FaultInjection};

fn object_receipt(object: &model::ObjectInfo) -> &model::PreparedReceipt {
    let model::ObjectReference::Blob(receipt) = &object.reference else {
        panic!("native object must have Blob receipt")
    };
    receipt
}

fn clone_object(pool: &Pool, source: &model::ObjectInfo, key: &str) -> model::ObjectInfo {
    let objs = pool.user_objects();
    let cl = objs.cloning().unwrap();
    cl.clone_object(cl.domain_id(), source, key, ObjectCondition::Missing, &[])
        .unwrap()
}

fn read_object(pool: &Pool, object: &model::ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    pool.user_objects()
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

#[test]
fn gc_fault_recovery_repack_and_shared_manifest_lifecycle_and_corruption_guards() -> Result<()> {
    for fault in [
        FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        },
        FaultInjection {
            event: 3,
            action: FaultAction::FailAfter,
        },
    ] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool.img");
        let (current, prepared_bytes, pending_bytes) = (
            pattern_bytes(1024 * 1024, 1),
            pattern_bytes(160_000, 2),
            pattern_bytes(2_500_000, 3),
        );
        let state_bytes = vec![7; 80_000];
        let (prepared, shared);
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
            pool.user_objects().put_object(
                DatasetId(1),
                "dead",
                &mut Cursor::new(pattern_bytes(3_000_000, 10)),
                ObjectCondition::Missing,
                &[],
            )?;
            pool.user_objects()
                .delete_object(DatasetId(1), "dead", ObjectCondition::Any)?;
            let object = pool.user_objects().put_object(
                DatasetId(1),
                "current",
                &mut Cursor::new(&current),
                ObjectCondition::Missing,
                &[],
            )?;
            shared = clone_object(&pool, &object, "shared-current");
            assert!(
                native::Stage::decode(
                    &pool
                        .raw_store()
                        .get(&native::stage(
                            DatasetId(1),
                            object_receipt(&shared).operation_id
                        ))?
                        .unwrap()
                )?
                .shared
                .is_some()
            );
            prepared = pool.blob().prepare(
                DatasetId(2),
                OperationId(111),
                &mut Cursor::new(&prepared_bytes),
            )?;
            assert!(
                pool.blob()
                    .prepare(
                        DatasetId(3),
                        OperationId(222),
                        &mut PartialRead {
                            input: Cursor::new(pending_bytes.clone()),
                            left: 1_800_000
                        }
                    )
                    .is_err()
            );
            pool.protocol_records("gc-fault")?
                .save("large", &state_bytes)?;
            let backing = pool.protocol_objects("records-gc-fault")?;
            for obj in backing
                .list_objects(crate::SYSTEM_DATASET, "", None, 128)?
                .objects
            {
                backing.delete_object(crate::SYSTEM_DATASET, &obj.key, ObjectCondition::Any)?;
            }
            pool.raw_store()
                .transaction(|tx| tx.put(b"opaque proof", b"keep"))?;
            pool.drain(Duration::from_secs(2))?;
            assert!(
                collect_with_publish_hook(&pool, Options::default(), |g| g
                    .inject_fault(Some(fault)))
                .is_err()
            );
            assert!(pool.raw_store().is_fenced());
        }
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
        let object = pool.user_objects().head_object(DatasetId(1), "current")?;
        assert_eq!(
            (read_object(&pool, &object), read_object(&pool, &shared)),
            (current.clone(), current.clone())
        );
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut bytes)?;
        assert_eq!(bytes, prepared_bytes);
        let resumed = pool.blob().prepare(
            DatasetId(3),
            OperationId(222),
            &mut Cursor::new(&pending_bytes),
        )?;
        bytes.clear();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut bytes)?;
        assert_eq!(bytes, pending_bytes);
        assert_eq!(
            pool.protocol_records("gc-fault")?.load("large")?,
            Some(contracts::StateValue::from(state_bytes))
        );
        if matches!(fault.action, FaultAction::FailBefore) {
            pool.drain(Duration::from_secs(2))?;
            let before = pool.raw_store().generation()?;
            assert!(repack_indexed(&pool)?.generation > before);
            drop(pool);
            let reopened = Pool::open(&[image], volume::Limits::default())?;
            assert_eq!(
                reopened.raw_store().get(b"opaque proof")?.unwrap().as_ref(),
                b"keep"
            );
            assert_eq!(read_object(&reopened, &object), current);
        }
    }

    {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("shared.img");
        let expected = pattern_bytes(1024 * 1024, 91);
        let ds = DatasetId(7);
        let (first, second, other, prepared_alias, canonical);
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
            let objs = pool.user_objects();
            let source = objs.put_object(
                ds,
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            first = clone_object(&pool, &source, "first");
            second = clone_object(&pool, &first, "second");
            canonical = native::ManifestId(object_receipt(&source).operation_id.0);
            let src8 = objs.put_object(
                DatasetId(8),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            other = clone_object(&pool, &src8, "other");

            let src9 = objs.put_object(
                DatasetId(9),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            let raw = pool.raw_store();
            let mut tx = raw.begin_write()?;
            prepared_alias = pool
                .blob()
                .clone_receipt_in(&mut tx, object_receipt(&src9))?;
            let prep_key = native::stage(prepared_alias.dataset_id, prepared_alias.operation_id);
            let mut prep_stage = native::Stage::decode(&tx.get(&prep_key)?.unwrap())?;
            assert!(prep_stage.shared.is_some());
            prep_stage.kind = native::StageKind::Prepared;
            tx.put(&prep_key, &prep_stage.encode())?;
            tx.commit()?;
            objs.delete_object(DatasetId(9), "source", ObjectCondition::Any)?;
            objs.delete_object(ds, "source", ObjectCondition::Any)?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(
                (stats.marked_shared_manifests, stats.pruned_shared_manifests),
                (3, 0)
            );
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
            assert_eq!(
                (read_object(&pool, &first), read_object(&pool, &second)),
                (expected.clone(), expected.clone())
            );
            let mut actual = Vec::new();
            pool.blob().read_range(
                &prepared_alias,
                0,
                prepared_alias.logical_bytes,
                &mut actual,
            )?;
            assert_eq!(actual, expected);

            let op = OperationId(canonical.0);
            pool.raw_store().transaction(|tx| {
                tx.delete(&native::stage(ds, op))?;
                tx.delete(&native::retired_key(ds, op))
            })?;
            pool.user_objects()
                .delete_object(ds, "first", ObjectCondition::Any)?;
            let prep_key = native::stage(prepared_alias.dataset_id, prepared_alias.operation_id);
            pool.raw_store().transaction(|tx| {
                let mut st = native::Stage::decode(&tx.get(&prep_key)?.unwrap())?;
                st.kind = native::StageKind::Aborted;
                tx.put(&prep_key, &st.encode())
            })?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(
                (stats.marked_shared_manifests, stats.pruned_shared_manifests),
                (2, 1)
            );
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
            assert_eq!(
                (read_object(&pool, &second), read_object(&pool, &other)),
                (expected.clone(), expected.clone())
            );
            pool.user_objects()
                .delete_object(ds, "second", ObjectCondition::Any)?;
            let r = object_receipt(&second);
            pool.metadata().commit_object(
                &model::UploadRequest {
                    dataset_id: ds,
                    operation_id: r.operation_id,
                    key: second.key.clone(),
                    expected_generation: second.generation - 1,
                },
                r,
                ObjectCondition::Missing,
                &[],
            )?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(
                (stats.pruned_shared_manifests, stats.marked_shared_manifests),
                (1, 1)
            );
            assert!(stats.pruned_manifest_blocks > 0 && stats.pruned_hash_entries > 0);
        }
        let pool = Pool::open(&[image], volume::Limits::default())?;
        assert!(
            pool.raw_store()
                .get(&native::shared_manifest(ds, canonical))?
                .is_none()
        );
        assert!(matches!(
            pool.blob()
                .read_range(object_receipt(&second), 0, second.size, &mut Vec::new()),
            Err(Error::NotFound)
        ));
        assert_eq!(read_object(&pool, &other), expected);
    }

    for corruption in [
        "header",
        "missing-body",
        "dimensions",
        "other-dataset",
        "pending",
    ] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("corrupt-shared.img");
        let object;
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
            let src = pool.user_objects().put_object(
                DatasetId(7),
                "source",
                &mut Cursor::new(pattern_bytes(1024 * 1024, 92)),
                ObjectCondition::Missing,
                &[],
            )?;
            object = clone_object(&pool, &src, "clone");
            let id = native::ManifestId(object_receipt(&src).operation_id.0);
            let header = native::shared_manifest(DatasetId(7), id);
            let missing = pool
                .raw_store()
                .export(Some(&native::manifest_prefix(DatasetId(7), id)))?
                .next_row()?
                .unwrap()
                .key()
                .to_vec();
            pool.raw_store().transaction(|tx| match corruption {
                "header" => {
                    let mut b = tx.get(&header)?.unwrap().to_vec();
                    b[0] = 2;
                    tx.put(&header, &b)
                }
                "missing-body" => tx.delete(&missing),
                "dimensions" => {
                    let mut v = native::SharedManifest::decode(&tx.get(&header)?.unwrap())?;
                    v.logical += 1;
                    tx.put(&header, &v.encode())
                }
                "other-dataset" => {
                    let v = tx.get(&header)?.unwrap();
                    tx.put(&native::shared_manifest(DatasetId(8), id), &v)?;
                    tx.delete(&header)
                }
                _ => {
                    let k = native::stage(DatasetId(7), object_receipt(&object).operation_id);
                    let mut v = tx.get(&k)?.unwrap().to_vec();
                    v[4] = 0;
                    tx.put(&k, &v)
                }
            })?;
            pool.drain(Duration::from_secs(2))?;
            assert!(
                matches!(
                    collect(&pool, Options::default()),
                    Err(Error::Corruption(_))
                ),
                "{corruption}"
            );
        }
        assert_eq!(
            Pool::open(&[image], volume::Limits::default())?
                .user_objects()
                .head_object(DatasetId(7), "clone")?,
            object
        );
    }
    Ok(())
}

#[test]
fn indexed_sweep_rejects_malformed_reference_rows_before_publishing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (kind, suffix, bytes) in [
        (native::LOCATOR, 0, 1),
        (native::SHARED_MANIFEST, 0, 1),
        (native::LOCATOR, 16, volume::PAGE_BYTES),
        (native::SHARED_MANIFEST, 24, volume::PAGE_BYTES),
    ] {
        let pool = Pool::create_image(
            dir.path()
                .join(format!("{}-{suffix}.img", char::from(kind))),
            256 << 20,
            volume::Limits::default(),
        )?;
        let mut key = native::kind_prefix(kind).to_vec();
        key.resize(key.len() + suffix, 1);
        pool.raw_store()
            .transaction(|tx| tx.put(&key, &vec![1; bytes]))?;
        pool.drain(Duration::from_secs(2))?;
        let before = pool.raw_store().generation()?;
        assert!(matches!(sweep_indexed(&pool), Err(Error::Corruption(_))));
        assert_eq!(pool.raw_store().generation()?, before);
    }
    Ok(())
}

#[test]
fn shared_gc_preserves_mixed_live_segment_and_reclaims_dead_lane() -> Result<()> {
    use crate::{
        approval::Footprint,
        block::approval as block,
        files_approval as files, object_approval as objects,
        test_support::{create_file_inode, setup_block_vol},
    };
    use bytes::Bytes;
    use contracts::routing::ShardId;
    use filesystem::BLOCK_BYTES;
    use std::{sync::mpsc, thread};
    use volume::journal::approval::{BatchOutcomes, BatchRecord, Work};

    enum Command {
        Block(block::Mutation),
        Files(Box<files::Mutation>),
        Object(Box<objects::Mutation>),
    }

    let dir = tempfile::tempdir()?;
    let paths = [dir.path().join("pool.img")];
    let limits = volume::Limits::default();
    let (dataset, bucket) = (DatasetId(11), DatasetId(12));
    let (inode, access) = {
        let pool = Pool::create_image(&paths[0], 320 << 20, limits.clone())?;
        let inode = create_file_inode(&pool, dataset, "file")?;
        let (_, access) = setup_block_vol(
            &pool,
            ShardId(1),
            5,
            1,
            1,
            6,
            contracts::block::SECTOR_BYTES as u64,
        )?;
        (inode, access)
    };

    let mut bound = Pool::open_shared::<Command, 4>(&paths, None, limits.clone())?;
    let (pool, shared) = (&bound.pool, &bound.shared);
    let executor = &shared.executor;
    let files = pool.filesystem(dataset, false)?;
    let block_owner = crate::block::NativeBlockShard::new(pool.raw_store(), access.shard);

    let b_req = block::Request::new(access, 0, contracts::block::SECTOR_BYTES)?;
    let r = executor.register(b_req.footprint())?;
    executor.prepared(
        r,
        Command::Block(b_req.prepare(
            &block_owner,
            Some(Bytes::from_static(&[7; contracts::block::SECTOR_BYTES])),
        )?),
    )?;

    let prepare_s3 = |cond, body: &Bytes| -> Result<(Footprint, Command)> {
        let req = objects::Request::new(pool, bucket, "replace".into(), cond, vec![])?;
        let fp = req.footprint();
        Ok((fp, Command::Object(Box::new(req.prepare(pool, body)?))))
    };
    let dispatch_obj = |work: Work<'_, Command>| {
        let Work::Mutations(items, pub_) = work else {
            unreachable!()
        };
        let (rec, Command::Object(m)) = items.into_iter().next().unwrap() else {
            unreachable!()
        };
        let out = m
            .prepare_batch(pool, &shared.objects, &pub_, 0, || Ok(1))
            .and_then(|(mut st, mut ctx)| {
                let (ep, enc, desc, it) = st.batch_parts();
                let frames: Vec<_> = it.collect();
                let mut records = [BatchRecord {
                    batch_index: 0,
                    epoch: ep,
                    encoded: enc,
                    descriptor: desc,
                    frames: &frames,
                }];
                pub_.commit_batch(&mut records, |_, p, record| {
                    ctx.project(&shared.objects, p, record)
                })
                .and_then(|_| ctx.take_object())
            });
        BatchOutcomes::single((rec, out))
    };

    let obsolete = thread::scope(|scope| -> Result<_> {
        let ((ready, held), (release, resume)) = (mpsc::channel(), mpsc::channel());
        let first = scope.spawn({
            let (executor, block_owner, shared) = (&executor, &block_owner, &shared);
            move || {
                executor.dispatch_batch(Duration::ZERO, |work| {
                    let Work::Mutations(items, pub_) = work else {
                        unreachable!()
                    };
                    let (rec, Command::Block(m)) = items.into_iter().next().unwrap() else {
                        unreachable!()
                    };
                    let out = m.prepare_batch(block_owner, &shared.block, &pub_).and_then(
                        |(mut st, ctx)| {
                            let (ep, enc, body) = st.batch_parts();
                            let frames = [body];
                            let mut records = [BatchRecord {
                                batch_index: 0,
                                epoch: ep,
                                encoded: enc,
                                descriptor: &[],
                                frames: &frames,
                            }];
                            pub_.commit_batch(&mut records, |_, p, record| {
                                ctx.project(&shared.block, p, record)
                            })?;
                            ctx.record_access(block_owner);
                            ready.send(()).unwrap();
                            resume.recv_timeout(Duration::from_secs(3)).unwrap();
                            Ok(())
                        },
                    );
                    BatchOutcomes::single((rec, out))
                })
            }
        });
        held.recv_timeout(Duration::from_secs(3)).unwrap();
        let (fp, old) = prepare_s3(
            ObjectCondition::Missing,
            &Bytes::from_static(&[2; 64 * 1024]),
        )?;
        let r = executor.register(fp)?;
        executor.prepared(r, old)?;
        let res = executor.dispatch_batch(Duration::ZERO, dispatch_obj);
        release.send(()).unwrap();
        first
            .join()
            .unwrap()?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1?;
        res?.unwrap().into_iter().next().unwrap().1
    })?;

    let (fp, new) = prepare_s3(
        ObjectCondition::Version(obsolete.version),
        &Bytes::from_static(b"new"),
    )?;
    let r = executor.register(fp)?;
    executor.prepared(r, new)?;
    let current = executor
        .dispatch_batch(Duration::ZERO, dispatch_obj)?
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1?;

    let fw = files::Request::new(dataset, inode, 0, BLOCK_BYTES)?;
    let r = executor.register(fw.footprint())?;
    executor.prepared(
        r,
        Command::Files(Box::new(fw.prepare(Bytes::from_static(&[3; BLOCK_BYTES]))?)),
    )?;
    executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, pub_) = work else {
                unreachable!()
            };
            let (rec, Command::Files(m)) = items.into_iter().next().unwrap() else {
                unreachable!()
            };
            let out = m
                .prepare_batch(pool, &files, &shared.files, &pub_, |_| Ok(()))
                .and_then(|(mut st, mut ctx)| {
                    let (ep, enc, body) = st.batch_parts();
                    let frames = [body];
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: ep,
                        encoded: enc,
                        descriptor: &[],
                        frames: &frames,
                    }];
                    pub_.commit_batch(&mut records, |_, p, record| {
                        ctx.project(&shared.files, p, record)
                    })
                    .map(|_| ())
                });
            BatchOutcomes::single((rec, out))
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1?;
    drop((block_owner, files));

    let options = Options {
        relocate_below_percent: 100,
        ..Options::default()
    };
    assert!(matches!(
        bound.collect(options, Duration::from_secs(2)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(bound.checkpoint(4)?.count(), 4);
    let pending = bound.shared.executor.register(block::barrier(access))?;
    assert!(matches!(
        bound.collect(options, Duration::from_secs(2)),
        Err(Error::Conflict(_))
    ));
    bound.shared.executor.cancel(pending)?;
    let stats = bound.collect(options, Duration::from_secs(2))?;
    assert_eq!(
        (stats.reclaimed_journal_segments, stats.copied_chunks),
        (1, 0)
    );
    assert!(stats.pruned_locators > 0);
    assert!(matches!(
        bound.shared.executor.register(block::barrier(access)),
        Err(Error::ResourceExhausted(_))
    ));
    drop(bound);

    let bound = Pool::open_shared::<Command, 4>(&paths, None, limits)?;
    let owner = crate::block::NativeBlockShard::new(bound.pool.raw_store(), access.shard);
    let (mut sec, mut fdata, mut odata) = (
        [0; contracts::block::SECTOR_BYTES],
        [0; BLOCK_BYTES],
        Vec::new(),
    );
    bound.shared.block.read(&owner, access, 0, &mut sec)?;
    assert_eq!(sec, [7; contracts::block::SECTOR_BYTES]);
    let files = bound.pool.filesystem(dataset, false)?;
    assert_eq!(
        bound
            .shared
            .files
            .read(&files, inode, 0, &mut fdata, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(fdata, [3; BLOCK_BYTES]);
    assert_eq!(
        bound
            .shared
            .objects
            .copy(&bound.pool, bucket, "replace", &mut odata)?,
        current
    );
    assert_eq!(odata, b"new");
    Ok(())
}

#[test]
fn offline_and_online_gc_protect_live_extent_refs_and_reclaim_once_deleted() -> Result<()> {
    use contracts::agent::OnlineGcRequest;
    use volume::extent::{EXTENT_REF_PREFIX, ExtentRef};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("extent-gc.img");
    let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
    let mut ext_key = EXTENT_REF_PREFIX.to_vec();
    ext_key.extend_from_slice(b"vec/1/0");

    let payload_a = pattern_bytes(256 * 1024, 777);
    let addr_a = pool.raw_store().transaction(|tx| {
        let addr = tx.append_bytes(&payload_a)?;
        tx.put(
            &ext_key,
            &ExtentRef {
                address: addr,
                byte_len: payload_a.len() as u32,
                flags: 1,
            }
            .encode(),
        )?;
        Ok(addr)
    })?;
    pool.raw_store().seal_active_data_segments()?;
    pool.drain(Duration::from_secs(2))?;
    assert!(
        collect(&pool, Options::default())?
            .physical
            .retained_segments
            >= 1
    );
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
    let snap = pool.raw_store().snapshot()?;
    let mut got = vec![0u8; payload_a.len()];
    snap.read_bytes_batch(&mut [(addr_a, got.as_mut_slice())])?;
    assert_eq!(got, payload_a);
    drop(snap);

    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let r1 = engine.run_once(OnlineGcRequest::default())?;
    assert!(r1.ran && r1.reclaimed_bytes == 0);

    let snap = pool.raw_store().snapshot()?;
    pool.raw_store().transaction(|tx| tx.delete(&ext_key))?;
    let r2 = engine.run_once(OnlineGcRequest::default())?;
    assert!(
        r2.ran && r2.reclaimed_bytes == 0 && pool.raw_store().queued_pending_free_segments() >= 1
    );
    snap.read_bytes_batch(&mut [(addr_a, got.as_mut_slice())])?;
    assert_eq!(got, payload_a);
    drop(snap);

    let r3 = engine.run_once(OnlineGcRequest::default())?;
    assert!(
        r3.ran
            && r3.reclaimed_bytes >= volume::SEGMENT_BYTES
            && pool.raw_store().queued_pending_free_segments() == 0
    );

    let payload_b = pattern_bytes(128 * 1024, 888);
    pool.raw_store().transaction(|tx| {
        let addr = tx.append_bytes(&payload_b)?;
        tx.put(
            &ext_key,
            &ExtentRef {
                address: addr,
                byte_len: payload_b.len() as u32,
                flags: 2,
            }
            .encode(),
        )
    })?;
    pool.raw_store().seal_active_data_segments()?;
    pool.raw_store().transaction(|tx| tx.delete(&ext_key))?;
    pool.drain(Duration::from_secs(2))?;
    assert!(collect(&pool, Options::default())?.physical.free_segments >= 1);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct LocatorClassification {
    key: Vec<u8>,
    chunk_live: bool,
    unselected: prune::LocatorAction,
    selected: prune::LocatorAction,
    seg_live: Option<u64>,
    seg_total: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct SnapshotClassifications {
    marked_operations: u64,
    marked_shared_manifests: u64,
    marked_chunks: u64,
    has_block_pins: bool,
    stages: Vec<(Vec<u8>, bool, bool)>,
    shared_manifests: Vec<(Vec<u8>, bool)>,
    manifest_blocks: Vec<(Vec<u8>, bool)>,
    locators: Vec<LocatorClassification>,
    indexes: Vec<(Vec<u8>, bool)>,
    extent_segments: Vec<(Option<u64>, Option<u64>)>,
}

fn classify_snapshot(
    source: &volume::Snapshot,
    marks: &mut impl mark::MarkRead,
    mark_stats: Stats,
    has_block_pins: bool,
    extra_extent_addrs: &[volume::Address],
) -> Result<SnapshotClassifications> {
    let mut stages = Vec::new();
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut rows = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, op) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        let live_mark = marks.get_mark(&mark::operation(dataset, op))?.is_some();
        let dead_committed = prune::is_dead_committed_stage(source, marks, dataset, op, &stage)?;
        stages.push((row.key().to_vec(), live_mark, dead_committed));
    }

    let mut shared_manifests = Vec::new();
    let shared_prefix = native::kind_prefix(native::SHARED_MANIFEST);
    let mut rows = source.try_clone()?.export(Some(&shared_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&shared_prefix) {
            break;
        }
        let (dataset, body) = native::decode_shared_manifest_key(row.key())?;
        let live = prune::shared_manifest_is_live(marks, dataset, body)?;
        shared_manifests.push((row.key().to_vec(), live));
    }

    let mut manifest_blocks = Vec::new();
    let manifest_prefix = native::kind_prefix(native::MANIFEST);
    let mut rows = source.try_clone()?.export(Some(&manifest_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&manifest_prefix) {
            break;
        }
        let (dataset, op, _) = native::decode_manifest_key(row.key())?;
        let live = prune::manifest_block_is_live(source, marks, dataset, op)?;
        manifest_blocks.push((row.key().to_vec(), live));
    }

    let mut locators = Vec::new();
    let loc_prefix = native::kind_prefix(native::LOCATOR);
    let mut rows = source.try_clone()?.export(Some(&loc_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&loc_prefix) {
            break;
        }
        let (dataset, handle) = native::decode_locator(row.key())?;
        let loc = native::Locator::decode(dataset, handle, row.value())?;
        let chunk_live = marks.get_mark(&mark::chunk(dataset, handle))?.is_some();
        let action_unselected = prune::classify_locator(marks, dataset, handle, loc, false)?;
        let action_selected = prune::classify_locator(marks, dataset, handle, loc, true)?;
        let seg_live = marks.get_mark(&mark::segment(loc.address))?;
        let seg_total = marks.get_mark(&mark::segment_total(loc.address))?;
        locators.push(LocatorClassification {
            key: row.key().to_vec(),
            chunk_live,
            unselected: action_unselected,
            selected: action_selected,
            seg_live,
            seg_total,
        });
    }

    let mut indexes = Vec::new();
    let idx_prefix = native::kind_prefix(native::INDEX);
    let mut rows = source.try_clone()?.export(Some(&idx_prefix))?;
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&idx_prefix) {
            break;
        }
        let (dataset, hash) = native::decode_index_key(row.key())?;
        let handle = native::handle(row.value())?;
        let live = prune::index_is_live(source, marks, dataset, hash, handle, false)?;
        indexes.push((row.key().to_vec(), live));
    }

    let mut extent_segments = Vec::new();
    for &addr in extra_extent_addrs {
        extent_segments.push((
            marks.get_mark(&mark::segment(addr))?,
            marks.get_mark(&mark::segment_total(addr))?,
        ));
    }

    Ok(SnapshotClassifications {
        marked_operations: mark_stats.marked_operations,
        marked_shared_manifests: mark_stats.marked_shared_manifests,
        marked_chunks: mark_stats.marked_chunks,
        has_block_pins,
        stages,
        shared_manifests,
        manifest_blocks,
        locators,
        indexes,
        extent_segments,
    })
}

#[test]
fn offline_and_online_gc_compute_identical_live_dead_classifications_and_preserve_branch_extents()
-> Result<()> {
    use crate::branch::BranchStore;
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    use volume::extent::{EXTENT_REF_PREFIX, ExtentRef};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("parity.img");
    let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
    let objs = pool.user_objects();

    // 1. Live object, shared clone + deleted source, dead unshared object, and already-retired op.
    let live_data = pattern_bytes(160_000, 301);
    let shared_data = pattern_bytes(1024 * 1024, 302);
    let dead_data = pattern_bytes(200_000, 303);
    let base_pinned_data = pattern_bytes(140_000, 304);
    let branch_extent_data = pattern_bytes(128 * 1024, 305);
    let main_extent_data = pattern_bytes(128 * 1024, 306);
    let prepared_data = pattern_bytes(150_000, 307);

    objs.put_object(
        DatasetId(1),
        "live",
        &mut Cursor::new(&live_data),
        ObjectCondition::Missing,
        &[],
    )?;
    let clone_src = objs.put_object(
        DatasetId(1),
        "clone-src",
        &mut Cursor::new(&shared_data),
        ObjectCondition::Missing,
        &[],
    )?;
    let _cloned = clone_object(&pool, &clone_src, "cloned");
    objs.delete_object(DatasetId(1), "clone-src", ObjectCondition::Any)?;

    // Base object created before branch, then deleted on main (retained via branch pin).
    let base_pinned = objs.put_object(
        DatasetId(1),
        "base-pinned",
        &mut Cursor::new(&base_pinned_data),
        ObjectCondition::Missing,
        &[],
    )?;
    let _ = base_pinned;

    // 2. Prepared and Aborted blob stages.
    let _prepared = pool.blob().prepare(
        DatasetId(2),
        OperationId(555),
        &mut Cursor::new(&prepared_data),
    )?;
    let aborted = pool.blob().prepare(
        DatasetId(2),
        OperationId(666),
        &mut Cursor::new(&pattern_bytes(90_000, 308)),
    )?;
    let aborted_key = native::stage(aborted.dataset_id, aborted.operation_id);
    pool.raw_store().transaction(|tx| {
        let mut st = native::Stage::decode(&tx.get(&aborted_key)?.unwrap())?;
        st.kind = native::StageKind::Aborted;
        tx.put(&aborted_key, &st.encode())
    })?;

    // 3. Live EXTENT_REF_PREFIX extent on main.
    let mut main_ext_key = EXTENT_REF_PREFIX.to_vec();
    main_ext_key.extend_from_slice(b"vec/parity/live");
    let main_ext_addr = pool.raw_store().transaction(|tx| {
        let addr = tx.append_bytes(&main_extent_data)?;
        tx.put(
            &main_ext_key,
            &ExtentRef {
                address: addr,
                byte_len: main_extent_data.len() as u32,
                flags: 1,
            }
            .encode(),
        )?;
        Ok(addr)
    })?;

    // 4. Active COW branch with base pin + branch overlay receipt + branch overlay ExtentRef.
    pool.raw_store().seal_active_data_segments()?;
    let branches = BranchStore::new(pool.raw_store());
    let branch_id = BranchId::parse("parity-branch")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("parity".into()),
        as_of: None,
    })?;
    objs.delete_object(DatasetId(1), "base-pinned", ObjectCondition::Any)?;

    // Unshared object created and deleted AFTER branch creation so it is genuinely dead & unpinned.
    objs.put_object(
        DatasetId(1),
        "dead-unshared",
        &mut Cursor::new(&dead_data),
        ObjectCondition::Missing,
        &[],
    )?;
    objs.delete_object(DatasetId(1), "dead-unshared", ObjectCondition::Any)?;

    let branch_rcpt = pool.blob().prepare(
        DatasetId(1),
        OperationId(777),
        &mut Cursor::new(&pattern_bytes(100_000, 309)),
    )?;
    let br_stage_key = native::stage(branch_rcpt.dataset_id, branch_rcpt.operation_id);
    pool.raw_store().transaction(|tx| {
        let mut st = native::Stage::decode(&tx.get(&br_stage_key)?.unwrap())?;
        st.kind = native::StageKind::Committed;
        tx.put(&br_stage_key, &st.encode())
    })?;
    let branch_view = branches.open_view(&branch_id, None)?;
    branch_view.put_receipt(b"branch-rcpt", &branch_rcpt, b"meta")?;

    let mut br_ext_key = EXTENT_REF_PREFIX.to_vec();
    br_ext_key.extend_from_slice(b"vec/parity/branch");
    let br_ext_addr = pool
        .raw_store()
        .transaction(|tx| tx.append_bytes(&branch_extent_data))?;
    branch_view.put(
        &br_ext_key,
        &ExtentRef {
            address: br_ext_addr,
            byte_len: branch_extent_data.len() as u32,
            flags: 2,
        }
        .encode(),
    )?;
    pool.raw_store().seal_active_data_segments()?;

    let extent_addrs = [main_ext_addr, br_ext_addr];

    // Online GC mark pass on active pool snapshot.
    let snap = pool.raw_store().snapshot()?;
    let g_online = snap.generation();
    let online_class = {
        let survey = trace::survey_snapshot(&snap, trace::SurveyMode::FastOnline, &|| Ok(()))?;
        let pages = mark::Marks::pages_for(survey.mark_bound(128)?)?;
        let mut marks = mark::OnlineMarks::create(&pool.raw_store(), pages, 4096, None)?;
        let mut stats = Stats::default();
        let outcome = trace::live_set(
            &snap,
            &mut marks,
            trace::TracePolicy {
                verify_payloads: false,
                has_block_references: survey.block_references != 0,
                check_every: 256,
                check: &|| Ok(()),
            },
            &mut stats,
        )?;
        classify_snapshot(
            &snap,
            &mut marks,
            stats,
            outcome.has_block_pins,
            &extent_addrs,
        )?
    };
    drop(snap);

    // Offline GC mark pass after draining the pool.
    pool.drain(Duration::from_secs(2))?;
    let offline_class = pool.raw_store().maintenance(|session| {
        let _mem = session.reserve_memory(6 * 1024 * 1024)?;
        let source = session.snapshot()?;
        assert!(source.generation() >= g_online);
        let survey = trace::survey_snapshot(&source, trace::SurveyMode::StrictOffline, &|| Ok(()))?;
        let pages = mark::Marks::pages_for(survey.mark_bound(0)?)?;
        let mut marks = mark::Marks::create(session.group(), pages, 4096)?;
        let mut stats = Stats::default();
        let outcome = {
            let mut offline_marks = mark::OfflineMarks {
                marks: &mut marks,
                group: session.group(),
            };
            trace::live_set(
                &source,
                &mut offline_marks,
                trace::TracePolicy {
                    verify_payloads: true,
                    has_block_references: survey.block_references != 0,
                    check_every: 0,
                    check: &|| Ok(()),
                },
                &mut stats,
            )?
        };
        let mut ro_marks = mark::ReadOnlyMarks(&marks);
        classify_snapshot(
            &source,
            &mut ro_marks,
            stats,
            outcome.has_block_pins,
            &extent_addrs,
        )
    })?;

    assert_eq!(offline_class, online_class);
    assert!(
        offline_class
            .stages
            .iter()
            .any(|(_, live, dead)| !*live && *dead)
    );
    assert!(offline_class.stages.iter().any(|(_, live, _)| *live));
    assert!(offline_class.shared_manifests.iter().any(|(_, live)| *live));
    assert!(offline_class.locators.iter().any(|loc| !loc.chunk_live));
    assert!(offline_class.indexes.iter().any(|(_, live)| !*live));
    assert!(
        offline_class
            .extent_segments
            .iter()
            .all(|(live, total)| live.is_some() && total.is_some())
    );

    // Verify offline collect preserves the branch overlay extent (regression guard for unified liveness).
    let stats = collect(&pool, Options::default())?;
    assert!(stats.retired_operations > 0);
    drop((objs, branches, branch_view, pool));

    let reopened = Pool::open(&[image], volume::Limits::default())?;
    let snap = reopened.raw_store().snapshot()?;
    let mut got_br_ext = vec![0u8; branch_extent_data.len()];
    snap.read_bytes_batch(&mut [(br_ext_addr, got_br_ext.as_mut_slice())])?;
    assert_eq!(got_br_ext, branch_extent_data);
    Ok(())
}
