use super::*;
use contracts::{BlobPort, NamespacePort};
use model::{DatasetId, ObjectCondition, OperationId};
use std::{
    io::{Cursor, Read},
    time::Duration,
};
use volume::device::{FaultAction, FaultInjection};

fn input(length: usize, seed: u64) -> Vec<u8> {
    let mut value = seed;
    (0..length)
        .map(|_| {
            value ^= value << 13;
            value ^= value >> 7;
            value ^= value << 17;
            value as u8
        })
        .collect()
}

struct Partial {
    input: Cursor<Vec<u8>>,
    left: usize,
}
impl Read for Partial {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted"));
        }
        let size = output.len().min(self.left);
        let count = self.input.read(&mut output[..size])?;
        self.left -= count;
        Ok(count)
    }
}

fn object_receipt(object: &model::ObjectInfo) -> &model::PreparedReceipt {
    let model::ObjectReference::Blob(receipt) = &object.reference else {
        panic!("native object must have a Blob receipt")
    };
    receipt
}

fn clone_object(pool: &Pool, source: &model::ObjectInfo, key: &str) -> model::ObjectInfo {
    let objects = pool.user_objects();
    let cloning = objects.cloning().unwrap();
    cloning
        .clone_object(
            cloning.domain_id(),
            source,
            key,
            ObjectCondition::Missing,
            &[],
        )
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
    // 1. GC publication I/O faults recover current, shared, prepared, pending, and direct state
    //    roots, and raw index repack preserves external payload and opaque rows.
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
        let current = input(1024 * 1024, 1);
        let prepared_bytes = input(160_000, 2);
        let pending_bytes = input(2_500_000, 3);
        let state_bytes = vec![7; 80_000];
        let prepared;
        let shared;
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
            pool.user_objects().put_object(
                DatasetId(1),
                "dead",
                &mut Cursor::new(input(3_000_000, 10)),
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
            let stage = pool
                .raw_store()
                .get(&native::stage(
                    DatasetId(1),
                    object_receipt(&shared).operation_id,
                ))?
                .unwrap();
            assert!(native::Stage::decode(&stage)?.shared.is_some());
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
                        &mut Partial {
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
                collect_with_publish_hook(&pool, Options::default(), |group| group
                    .inject_fault(Some(fault)))
                .is_err()
            );
            assert!(pool.raw_store().is_fenced());
        }
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
        let objects = pool.user_objects();
        let object = objects.head_object(DatasetId(1), "current")?;
        assert_eq!(read_object(&pool, &object), current);
        assert_eq!(read_object(&pool, &shared), current);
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
            drop(objects);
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

    // 2. Shared manifest survives source retirement, missing original stage, and prepared stage
    //    pin without namespace, then prunes once all aliases & aborted stages are gone.
    {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("shared.img");
        let expected = input(1024 * 1024, 91);
        let dataset = DatasetId(7);
        let first;
        let second;
        let other;
        let prepared_alias;
        let canonical;
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default())?;
            let objects = pool.user_objects();
            let source = objects.put_object(
                dataset,
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            first = clone_object(&pool, &source, "first");
            second = clone_object(&pool, &first, "second");
            canonical = native::ManifestId(object_receipt(&source).operation_id.0);
            let source_other = objects.put_object(
                DatasetId(8),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            other = clone_object(&pool, &source_other, "other");

            // Also create a Prepared shared stage with no namespace entry on DatasetId(9).
            let src9 = objects.put_object(
                DatasetId(9),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )?;
            let store = pool.raw_store();
            let mut tx = store.begin_write()?;
            prepared_alias = pool
                .blob()
                .clone_receipt_in(&mut tx, object_receipt(&src9))?;
            let prep_key = native::stage(prepared_alias.dataset_id, prepared_alias.operation_id);
            let mut prep_stage = native::Stage::decode(&tx.get(&prep_key)?.unwrap())?;
            assert!(prep_stage.shared.is_some());
            prep_stage.kind = native::StageKind::Prepared;
            tx.put(&prep_key, &prep_stage.encode())?;
            tx.commit()?;
            objects.delete_object(DatasetId(9), "source", ObjectCondition::Any)?;

            objects.delete_object(dataset, "source", ObjectCondition::Any)?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(stats.marked_shared_manifests, 3);
            assert_eq!(stats.pruned_shared_manifests, 0);
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
            assert_eq!(read_object(&pool, &first), expected);
            assert_eq!(read_object(&pool, &second), expected);
            let mut actual = Vec::new();
            pool.blob().read_range(
                &prepared_alias,
                0,
                prepared_alias.logical_bytes,
                &mut actual,
            )?;
            assert_eq!(actual, expected);

            // Delete original stage/retired rows and first alias; second alias still pins body.
            let operation = OperationId(canonical.0);
            pool.raw_store().transaction(|tx| {
                tx.delete(&native::stage(dataset, operation))?;
                tx.delete(&native::retired_key(dataset, operation))
            })?;
            pool.user_objects()
                .delete_object(dataset, "first", ObjectCondition::Any)?;
            // Abort the DatasetId(9) prepared alias so its shared manifest gets pruned.
            let prep_key = native::stage(prepared_alias.dataset_id, prepared_alias.operation_id);
            pool.raw_store().transaction(|tx| {
                let mut st = native::Stage::decode(&tx.get(&prep_key)?.unwrap())?;
                st.kind = native::StageKind::Aborted;
                tx.put(&prep_key, &st.encode())
            })?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(stats.marked_shared_manifests, 2);
            assert_eq!(stats.pruned_shared_manifests, 1);
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
            assert_eq!(read_object(&pool, &second), expected);
            assert_eq!(read_object(&pool, &other), expected);
            pool.user_objects()
                .delete_object(dataset, "second", ObjectCondition::Any)?;
            // Weak replay root does not pin the shared body after last alias deletion.
            let receipt = object_receipt(&second);
            pool.metadata().commit_object(
                &model::UploadRequest {
                    dataset_id: dataset,
                    operation_id: receipt.operation_id,
                    key: second.key.clone(),
                    expected_generation: second.generation - 1,
                },
                receipt,
                ObjectCondition::Missing,
                &[],
            )?;
            pool.drain(Duration::from_secs(2))?;
            let stats = collect(&pool, Options::default())?;
            assert_eq!(stats.pruned_shared_manifests, 1);
            assert_eq!(stats.marked_shared_manifests, 1);
            assert!(stats.pruned_manifest_blocks > 0 && stats.pruned_hash_entries > 0);
        }
        {
            let pool = Pool::open(&[image], volume::Limits::default())?;
            assert!(
                pool.raw_store()
                    .get(&native::shared_manifest(dataset, canonical))?
                    .is_none()
            );
            assert!(matches!(
                pool.blob()
                    .read_range(object_receipt(&second), 0, second.size, &mut Vec::new()),
                Err(Error::NotFound)
            ));
            assert_eq!(read_object(&pool, &other), expected);
        }
    }

    // 3. Corrupt live shared manifests (header, missing-body, dimensions, wrong dataset, pending)
    //    all fail closed with Corruption without mutating namespace.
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
            let source = pool.user_objects().put_object(
                DatasetId(7),
                "source",
                &mut Cursor::new(input(1024 * 1024, 92)),
                ObjectCondition::Missing,
                &[],
            )?;
            object = clone_object(&pool, &source, "clone");
            let id = native::ManifestId(object_receipt(&source).operation_id.0);
            let header = native::shared_manifest(DatasetId(7), id);
            let missing = {
                let mut cursor = pool
                    .raw_store()
                    .export(Some(&native::manifest_prefix(DatasetId(7), id)))?;
                cursor.next_row()?.unwrap().key().to_vec()
            };
            pool.raw_store().transaction(|tx| match corruption {
                "header" => {
                    let mut bytes = tx.get(&header)?.unwrap().to_vec();
                    bytes[0] = 2;
                    tx.put(&header, &bytes)
                }
                "missing-body" => tx.delete(&missing),
                "dimensions" => {
                    let mut value = native::SharedManifest::decode(&tx.get(&header)?.unwrap())?;
                    value.logical += 1;
                    tx.put(&header, &value.encode())
                }
                "other-dataset" => {
                    let value = tx.get(&header)?.unwrap();
                    tx.put(&native::shared_manifest(DatasetId(8), id), &value)?;
                    tx.delete(&header)
                }
                "pending" => {
                    let key = native::stage(DatasetId(7), object_receipt(&object).operation_id);
                    let mut value = tx.get(&key)?.unwrap().to_vec();
                    value[4] = 0;
                    tx.put(&key, &value)
                }
                _ => unreachable!(),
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
        let pool = Pool::open(&[image], volume::Limits::default())?;
        assert_eq!(
            pool.user_objects().head_object(DatasetId(7), "clone")?,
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
        let image = dir
            .path()
            .join(format!("{}-{suffix}.img", char::from(kind)));
        let pool = Pool::create_image(image, 256 << 20, volume::Limits::default())?;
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
        block::{NativeBlockShard, approval as block},
        files_approval as files, object_approval as objects,
    };
    use bytes::Bytes;
    use contracts::{
        block::{Access, Attachment, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use filesystem::{
        BLOCK_BYTES,
        model::{Kind, SetAttributes},
    };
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
    let dataset = DatasetId(11);
    let bucket = DatasetId(12);
    let access = Access {
        shard: ShardId(1),
        volume: VolumeId([5; 16]),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [6; 16],
        },
    };
    let pool = Pool::create_image(&paths[0], 320 << 20, limits.clone())?;
    let files = pool.filesystem(dataset, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|error| Error::Backend(Box::new(error)))?;
    let block_owner = NativeBlockShard::new(pool.raw_store(), access.shard);
    block_owner.create_volume(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
    block_owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((files, block_owner, pool));

    let mut bound = Pool::open_shared::<Command, 4>(&paths, None, limits.clone())?;
    let pool = &bound.pool;
    let shared = &bound.shared;
    let executor = &shared.executor;
    let files = pool.filesystem(dataset, false)?;
    let block_owner = NativeBlockShard::new(pool.raw_store(), access.shard);
    let block_write = block::Request::new(access, 0, SECTOR_BYTES)?;
    let receipt = executor.register(block_write.footprint())?;
    executor.prepared(
        receipt,
        Command::Block(
            block_write.prepare(&block_owner, Some(Bytes::from_static(&[7; SECTOR_BYTES])))?,
        ),
    )?;

    let prepare_s3 = |condition, body: &Bytes| -> Result<(Footprint, Command)> {
        let request = objects::Request::new(pool, bucket, "replace".into(), condition, vec![])?;
        let footprint = request.footprint();
        Ok((
            footprint,
            Command::Object(Box::new(request.prepare(pool, body)?)),
        ))
    };
    let dispatch_object = |work: Work<'_, Command>| {
        let Work::Mutations(items, publication) = work else {
            unreachable!()
        };
        assert_eq!(items.len(), 1);
        let (receipt, Command::Object(mutation)) = items.into_iter().next().unwrap() else {
            unreachable!()
        };
        let outcome = match mutation.prepare_batch(pool, &shared.objects, &publication, 0, || Ok(1))
        {
            Ok((mut stage, mut ctx)) => {
                let (epoch, encoded, descriptor, iter) = stage.batch_parts();
                let frames: Vec<&[u8]> = iter.collect();
                let mut records = [BatchRecord {
                    batch_index: 0,
                    epoch,
                    encoded,
                    descriptor,
                    frames: &frames,
                }];
                match publication.commit_batch(&mut records, |_, payload, record| {
                    ctx.project(&shared.objects, payload, record)
                }) {
                    Ok(_) => ctx.take_object(),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };
        BatchOutcomes::single((receipt, outcome))
    };

    let obsolete = thread::scope(|scope| -> Result<_> {
        let (ready, held) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let block_owner = &block_owner;
        let first = scope.spawn(move || {
            executor.dispatch_batch(Duration::ZERO, |work| {
                let Work::Mutations(items, publication) = work else {
                    unreachable!()
                };
                assert_eq!(items.len(), 1);
                let (receipt, Command::Block(mutation)) = items.into_iter().next().unwrap() else {
                    unreachable!()
                };
                let outcome = match mutation.prepare_batch(block_owner, &shared.block, &publication)
                {
                    Ok((mut stage, ctx)) => {
                        let (epoch, encoded, body) = stage.batch_parts();
                        let frames = [body];
                        let mut records = [BatchRecord {
                            batch_index: 0,
                            epoch,
                            encoded,
                            descriptor: &[],
                            frames: &frames,
                        }];
                        match publication.commit_batch(&mut records, |_, payload, record| {
                            ctx.project(&shared.block, payload, record)
                        }) {
                            Ok(_) => {
                                ctx.record_access(block_owner);
                                ready.send(()).unwrap();
                                resume.recv_timeout(Duration::from_secs(3)).unwrap();
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    }
                    Err(err) => Err(err),
                };
                BatchOutcomes::single((receipt, outcome))
            })
        });
        held.recv_timeout(Duration::from_secs(3)).unwrap();
        let (footprint, old) = prepare_s3(
            ObjectCondition::Missing,
            &Bytes::from_static(&[2; 64 * 1024]),
        )?;
        let receipt = executor.register(footprint)?;
        executor.prepared(receipt, old)?;
        let result = executor.dispatch_batch(Duration::ZERO, dispatch_object);
        release.send(()).unwrap();
        first
            .join()
            .unwrap()?
            .expect("Block approval")
            .into_iter()
            .next()
            .unwrap()
            .1?;
        result?
            .expect("S3 approval on the other lane")
            .into_iter()
            .next()
            .unwrap()
            .1
    })?;

    let (footprint, new) = prepare_s3(
        ObjectCondition::Version(obsolete.version),
        &Bytes::from_static(b"new"),
    )?;
    let receipt = executor.register(footprint)?;
    executor.prepared(receipt, new)?;
    let current = executor
        .dispatch_batch(Duration::ZERO, dispatch_object)?
        .expect("new S3 approval")
        .into_iter()
        .next()
        .unwrap()
        .1?;
    let write = files::Request::new(dataset, inode, 0, BLOCK_BYTES)?;
    let receipt = executor.register(write.footprint())?;
    executor.prepared(
        receipt,
        Command::Files(Box::new(
            write.prepare(Bytes::from_static(&[3; BLOCK_BYTES]))?,
        )),
    )?;
    executor
        .dispatch_batch(Duration::ZERO, |work| {
            let Work::Mutations(items, publication) = work else {
                unreachable!()
            };
            assert_eq!(items.len(), 1);
            let (receipt, Command::Files(mutation)) = items.into_iter().next().unwrap() else {
                unreachable!()
            };
            let outcome =
                match mutation.prepare_batch(pool, &files, &shared.files, &publication, |_| Ok(()))
                {
                    Ok((mut stage, mut ctx)) => {
                        let (epoch, encoded, body) = stage.batch_parts();
                        let frames = [body];
                        let mut records = [BatchRecord {
                            batch_index: 0,
                            epoch,
                            encoded,
                            descriptor: &[],
                            frames: &frames,
                        }];
                        publication
                            .commit_batch(&mut records, |_, payload, record| {
                                ctx.project(&shared.files, payload, record)
                            })
                            .map(|_| ())
                    }
                    Err(err) => Err(err),
                };
            BatchOutcomes::single((receipt, outcome))
        })?
        .expect("Files approval")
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
    assert_eq!(stats.reclaimed_journal_segments, 1);
    assert_eq!(stats.copied_chunks, 0);
    assert!(stats.pruned_locators > 0);
    assert!(matches!(
        bound.shared.executor.register(block::barrier(access)),
        Err(Error::ResourceExhausted(_))
    ));
    drop(bound);

    let bound = Pool::open_shared::<Command, 4>(&paths, None, limits)?;
    let pool = &bound.pool;
    let owner = NativeBlockShard::new(pool.raw_store(), access.shard);
    let mut sector = [0; SECTOR_BYTES];
    bound.shared.block.read(&owner, access, 0, &mut sector)?;
    assert_eq!(sector, [7; SECTOR_BYTES]);
    let files = pool.filesystem(dataset, false)?;
    let mut data = [0; BLOCK_BYTES];
    assert_eq!(
        bound
            .shared
            .files
            .read(&files, inode, 0, &mut data, |_| Ok(()))?,
        BLOCK_BYTES
    );
    assert_eq!(data, [3; BLOCK_BYTES]);
    let mut data = Vec::new();
    assert_eq!(
        bound
            .shared
            .objects
            .copy(pool, bucket, "replace", &mut data)?,
        current
    );
    assert_eq!(data, b"new");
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

    let payload_a = input(256 * 1024, 777);
    let addr_a = pool.raw_store().transaction(|tx| {
        let addr = tx.append_bytes(&payload_a)?;
        let ext = ExtentRef {
            address: addr,
            byte_len: payload_a.len() as u32,
            flags: 1,
        };
        tx.put(&ext_key, &ext.encode())?;
        Ok(addr)
    })?;
    // Close the active data segment so offline/online GC see it as a closed physical segment.
    pool.raw_store().seal_active_data_segments()?;

    // 1. Offline GC (`collect`) protects the live `\x82ext/` extent.
    pool.drain(Duration::from_secs(2))?;
    let offline_live = collect(&pool, Options::default())?;
    assert!(offline_live.physical.retained_segments >= 1);
    drop(pool);

    // Reopen and verify extent payload is intact via batched direct I/O.
    let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default())?;
    let snap = pool.raw_store().snapshot()?;
    let mut got_a = vec![0u8; payload_a.len()];
    snap.read_bytes_batch(&mut [(addr_a, got_a.as_mut_slice())])?;
    assert_eq!(got_a, payload_a);
    drop(snap);

    // 2. Online Epoch GC (`OnlineGcEngine`) protects live `\x82ext/` closed segments.
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?;
    let online_live = engine.run_once(OnlineGcRequest::default())?;
    assert!(online_live.ran);
    assert_eq!(online_live.reclaimed_bytes, 0);

    // Verify payload is still readable after OnlineGcEngine run.
    let snap = pool.raw_store().snapshot()?;
    let mut verify_a = vec![0u8; payload_a.len()];
    snap.read_bytes_batch(&mut [(addr_a, verify_a.as_mut_slice())])?;
    assert_eq!(verify_a, payload_a);

    // 3. Delete `\x82ext/` record while `snap` is still pinned: Online GC defers reclamation!
    pool.raw_store().transaction(|tx| tx.delete(&ext_key))?;
    let online_pinned = engine.run_once(OnlineGcRequest::default())?;
    assert!(online_pinned.ran);
    assert_eq!(online_pinned.reclaimed_bytes, 0);
    assert!(pool.raw_store().queued_pending_free_segments() >= 1);

    // Old pinned snapshot still reads `addr_a` safely while pinned!
    let mut pinned_a = vec![0u8; payload_a.len()];
    snap.read_bytes_batch(&mut [(addr_a, pinned_a.as_mut_slice())])?;
    assert_eq!(pinned_a, payload_a);
    drop(snap);

    // 4. Once older snapshot drops, Online Epoch GC automatically reclaims the segment!
    let online_reclaimed = engine.run_once(OnlineGcRequest::default())?;
    assert!(online_reclaimed.ran);
    assert!(
        online_reclaimed.reclaimed_bytes >= volume::SEGMENT_BYTES,
        "expected OnlineGcEngine to reclaim deleted extent segment, got {online_reclaimed:?}"
    );
    assert_eq!(pool.raw_store().queued_pending_free_segments(), 0);

    // 5. Also verify offline GC (`collect`) reclaims deleted `\x82ext/` segments cleanly.
    let payload_b = input(128 * 1024, 888);
    pool.raw_store().transaction(|tx| {
        let addr = tx.append_bytes(&payload_b)?;
        let ext = ExtentRef {
            address: addr,
            byte_len: payload_b.len() as u32,
            flags: 2,
        };
        tx.put(&ext_key, &ext.encode())
    })?;
    pool.raw_store().seal_active_data_segments()?;
    pool.raw_store().transaction(|tx| tx.delete(&ext_key))?;
    pool.drain(Duration::from_secs(2))?;
    let offline_reclaimed = collect(&pool, Options::default())?;
    assert!(
        offline_reclaimed.physical.free_segments >= 1,
        "expected offline GC to free deleted extent segment, got {offline_reclaimed:?}"
    );
    Ok(())
}
