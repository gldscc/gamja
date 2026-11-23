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

#[test]
fn typed_publication_io_failure_recovers_current_prepared_pending_and_direct_state_roots() {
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
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("pool.img");
        let current = input(1024 * 1024, 1);
        let prepared_bytes = input(160_000, 2);
        let pending_bytes = input(2_500_000, 3);
        let state_bytes = vec![7; 80_000];
        let prepared;
        let shared;
        {
            let pool =
                Pool::create_image(&image, 1024 * 1024 * 1024, volume::Limits::default()).unwrap();
            pool.user_objects()
                .put_object(
                    DatasetId(1),
                    "dead",
                    &mut Cursor::new(input(3_000_000, 10)),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            pool.user_objects()
                .delete_object(DatasetId(1), "dead", ObjectCondition::Any)
                .unwrap();
            let object = pool
                .user_objects()
                .put_object(
                    DatasetId(1),
                    "current",
                    &mut Cursor::new(&current),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            shared = clone_object(&pool, &object, "shared-current");
            let stage = pool
                .raw_store()
                .get(&native::stage(
                    DatasetId(1),
                    object_receipt(&shared).operation_id,
                ))
                .unwrap()
                .unwrap();
            assert!(native::Stage::decode(&stage).unwrap().shared.is_some());
            prepared = pool
                .blob()
                .prepare(
                    DatasetId(2),
                    OperationId(111),
                    &mut Cursor::new(&prepared_bytes),
                )
                .unwrap();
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
            let records = pool.protocol_records("gc-fault").unwrap();
            records.save("large", &state_bytes).unwrap();
            let backing = pool.protocol_objects("records-gc-fault").unwrap();
            let page = backing
                .list_objects(crate::SYSTEM_DATASET, "", None, 128)
                .unwrap();
            assert_eq!(page.objects.len(), 1);
            for object in page.objects {
                backing
                    .delete_object(crate::SYSTEM_DATASET, &object.key, ObjectCondition::Any)
                    .unwrap();
            }
            pool.drain(Duration::from_secs(2)).unwrap();
            assert!(
                collect_with_publish_hook(&pool, Options::default(), |group| group
                    .inject_fault(Some(fault)))
                .is_err()
            );
            assert!(pool.raw_store().is_fenced());
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        let object = objects.head_object(DatasetId(1), "current").unwrap();
        let mut bytes = Vec::new();
        objects
            .get_range(&object, 0, object.size, &mut bytes)
            .unwrap();
        assert_eq!(bytes, current);
        assert_eq!(read_object(&pool, &shared), current);
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut bytes)
            .unwrap();
        assert_eq!(bytes, prepared_bytes);
        let resumed = pool
            .blob()
            .prepare(
                DatasetId(3),
                OperationId(222),
                &mut Cursor::new(&pending_bytes),
            )
            .unwrap();
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut bytes)
            .unwrap();
        assert_eq!(bytes, pending_bytes);
        assert_eq!(
            pool.protocol_records("gc-fault")
                .unwrap()
                .load("large")
                .unwrap(),
            Some(contracts::StateValue::from(state_bytes))
        );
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
fn raw_index_repack_preserves_external_payload_and_opaque_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("image");
    let data = input(192 * 1024, 2);
    let dataset = DatasetId(4);
    let pool = Pool::create_image(&image, 256 << 20, volume::Limits::default())?;
    let object = pool.user_objects().put_object(
        dataset,
        "live",
        &mut Cursor::new(&data),
        ObjectCondition::Missing,
        &[],
    )?;
    pool.raw_store()
        .transaction(|tx| tx.put(b"opaque proof", b"keep"))?;
    pool.drain(Duration::from_secs(2))?;
    let before = pool.raw_store().generation()?;
    assert!(repack_indexed(&pool)?.generation > before);
    drop(pool);
    let pool = Pool::open(&[image], volume::Limits::default())?;
    assert_eq!(
        pool.raw_store().get(b"opaque proof")?.unwrap().as_ref(),
        b"keep"
    );
    assert_eq!(read_object(&pool, &object), data);
    Ok(())
}

#[test]
fn shared_body_survives_original_retirement_and_missing_stage_until_last_alias_is_deleted() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("shared.img");
    let expected = input(1024 * 1024, 91);
    let dataset = DatasetId(7);
    let first;
    let second;
    let other;
    let canonical;
    {
        let pool = Pool::create_image(&image, 1024 << 20, volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        let source = objects
            .put_object(
                dataset,
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        first = clone_object(&pool, &source, "first");
        second = clone_object(&pool, &first, "second");
        canonical = native::ManifestId(object_receipt(&source).operation_id.0);
        let snapshot = pool.raw_store().snapshot().unwrap();
        let header = snapshot
            .get(&native::shared_manifest(dataset, canonical))
            .unwrap()
            .unwrap();
        assert!(native::SharedManifest::decode(&header).unwrap().chunks >= 5);
        for object in [&first, &second] {
            let stage = snapshot
                .get(&native::stage(dataset, object_receipt(object).operation_id))
                .unwrap()
                .unwrap();
            assert_eq!(
                native::Stage::decode(&stage).unwrap().shared,
                Some(canonical)
            );
        }
        drop(snapshot);
        let source_other = objects
            .put_object(
                DatasetId(8),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        other = clone_object(&pool, &source_other, "other");
        objects
            .delete_object(dataset, "source", ObjectCondition::Any)
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        let stats = collect(&pool, Options::default()).unwrap();
        assert_eq!(
            stats.marked_shared_manifests, 2,
            "aliases trace each dataset body once"
        );
        assert_eq!(stats.pruned_shared_manifests, 0);
        assert!(stats.retired_operations >= 1);
    }
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        assert_eq!(read_object(&pool, &first), expected);
        assert_eq!(read_object(&pool, &second), expected);
        assert_eq!(read_object(&pool, &other), expected);
        // The independent header, not the original operation or its history, owns canonical blocks.
        let operation = OperationId(canonical.0);
        pool.raw_store()
            .transaction(|tx| {
                tx.delete(&native::stage(dataset, operation))?;
                tx.delete(&native::retired_key(dataset, operation))
            })
            .unwrap();
        pool.user_objects()
            .delete_object(dataset, "first", ObjectCondition::Any)
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        let stats = collect(&pool, Options::default()).unwrap();
        assert_eq!(stats.marked_shared_manifests, 2);
        assert_eq!(stats.pruned_shared_manifests, 0);
    }
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        assert_eq!(read_object(&pool, &second), expected);
        assert_eq!(read_object(&pool, &other), expected);
        pool.user_objects()
            .delete_object(dataset, "second", ObjectCondition::Any)
            .unwrap();
        // A delayed terminal notification is a weak replay root, not a shared-body lease.
        let receipt = object_receipt(&second);
        pool.metadata()
            .commit_object(
                &model::UploadRequest {
                    dataset_id: dataset,
                    operation_id: receipt.operation_id,
                    key: second.key.clone(),
                    expected_generation: second.generation - 1,
                },
                receipt,
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        let stats = collect(&pool, Options::default()).unwrap();
        assert_eq!(stats.pruned_shared_manifests, 1);
        assert_eq!(stats.marked_shared_manifests, 1);
        assert!(stats.pruned_manifest_blocks > 0 && stats.pruned_hash_entries > 0);
    }
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let snapshot = pool.raw_store().snapshot().unwrap();
        assert!(
            snapshot
                .get(&native::shared_manifest(dataset, canonical))
                .unwrap()
                .is_none()
        );
        let prefix = native::manifest_prefix(dataset, canonical);
        assert!(
            snapshot
                .scan(Some(&prefix), 1)
                .unwrap()
                .entries
                .first()
                .is_none_or(|row| !row.0.starts_with(&prefix))
        );
        drop(snapshot);
        assert!(matches!(
            pool.blob()
                .read_range(object_receipt(&second), 0, second.size, &mut Vec::new()),
            Err(Error::NotFound)
        ));
        assert_eq!(read_object(&pool, &other), expected);
        pool.drain(Duration::from_secs(2)).unwrap();
        // Historical NBS2 stages no longer pin a removed independent header/body.
        assert_eq!(
            collect(&pool, Options::default())
                .unwrap()
                .pruned_shared_manifests,
            0
        );
    }
}

#[test]
fn live_shared_manifest_missing_header_body_or_valid_dimensions_fails_closed() {
    for corruption in [
        "header",
        "missing-body",
        "dimensions",
        "other-dataset",
        "pending",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("corrupt-shared.img");
        let object;
        {
            let pool = Pool::create_image(&image, 1024 << 20, volume::Limits::default()).unwrap();
            let source = pool
                .user_objects()
                .put_object(
                    DatasetId(7),
                    "source",
                    &mut Cursor::new(input(1024 * 1024, 92)),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            object = clone_object(&pool, &source, "clone");
            let id = native::ManifestId(object_receipt(&source).operation_id.0);
            let header = native::shared_manifest(DatasetId(7), id);
            let missing = {
                let mut cursor = pool
                    .raw_store()
                    .export(Some(&native::manifest_prefix(DatasetId(7), id)))
                    .unwrap();
                cursor.next_row().unwrap().unwrap().key().to_vec()
            };
            pool.raw_store()
                .transaction(|tx| match corruption {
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
                })
                .unwrap();
            pool.drain(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(
                    collect(&pool, Options::default()),
                    Err(Error::Corruption(_))
                ),
                "{corruption}"
            );
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        assert_eq!(
            pool.user_objects()
                .head_object(DatasetId(7), "clone")
                .unwrap(),
            object
        );
    }
}

#[test]
fn prepared_shared_stage_pins_body_without_namespace_and_aborted_alias_does_not() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("prepared-shared.img");
    let expected = input(1024 * 1024, 93);
    let prepared;
    {
        let pool = Pool::create_image(&image, 1024 << 20, volume::Limits::default()).unwrap();
        let source = pool
            .user_objects()
            .put_object(
                DatasetId(9),
                "source",
                &mut Cursor::new(&expected),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let store = pool.raw_store();
        let mut tx = store.begin_write().unwrap();
        prepared = pool
            .blob()
            .clone_receipt_in(&mut tx, object_receipt(&source))
            .unwrap();
        let key = native::stage(prepared.dataset_id, prepared.operation_id);
        let mut stage = native::Stage::decode(&tx.get(&key).unwrap().unwrap()).unwrap();
        assert!(stage.shared.is_some());
        stage.kind = native::StageKind::Prepared;
        tx.put(&key, &stage.encode()).unwrap();
        tx.commit().unwrap();
        pool.user_objects()
            .delete_object(DatasetId(9), "source", ObjectCondition::Any)
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        assert_eq!(
            collect(&pool, Options::default())
                .unwrap()
                .marked_shared_manifests,
            1
        );
    }
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let mut actual = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut actual)
            .unwrap();
        assert_eq!(actual, expected);
        let key = native::stage(prepared.dataset_id, prepared.operation_id);
        pool.raw_store()
            .transaction(|tx| {
                let mut stage = native::Stage::decode(&tx.get(&key)?.unwrap())?;
                stage.kind = native::StageKind::Aborted;
                tx.put(&key, &stage.encode())
            })
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        let stats = collect(&pool, Options::default()).unwrap();
        assert_eq!(stats.marked_shared_manifests, 0);
        assert_eq!(stats.pruned_shared_manifests, 1);
    }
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
    let pool = Pool::create_image(&paths[0], 512 << 20, limits.clone())?;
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
    Pool::bind_shared_approval(&paths, limits.clone())?;

    let mut bound = Pool::open_shared::<Command, 4>(&paths, limits.clone())?;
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

    let bound = Pool::open_shared::<Command, 4>(&paths, limits)?;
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
