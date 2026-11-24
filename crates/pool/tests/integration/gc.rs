use contracts::{BlobPort, DecisionOutbox, NamespacePort};
use model::*;
use pool::{
    Pool,
    gc::{Options, collect},
};
use std::{
    io::{Cursor, Read},
    time::Duration,
};

fn bytes(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn body(pool: &Pool, object: &ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    pool.user_objects()
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

struct Unreadable;
impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("receiver replay must not consume body")
    }
}

struct Partial {
    bytes: Cursor<Vec<u8>>,
    left: usize,
}
impl Read for Partial {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted upload"));
        }
        let length = output.len().min(self.left);
        let n = self.bytes.read(&mut output[..length])?;
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn typed_collection_prunes_history_relocates_sparse_payload_and_preserves_all_roots() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let live_bytes = bytes(300_000, 1);
    let dead_bytes = bytes(1_400_000, 2);
    let base_bytes = bytes(180_000, 3);
    let prepared_bytes = bytes(170_000, 4);
    let pending_bytes = bytes(2_500_000, 5);
    let detached_bytes = bytes(200_000, 50);
    let request = PublicationRequest {
        dataset_id: DatasetId(1),
        key: "object".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"immutable dead input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"old metadata result".to_vec(),
    };
    let original;
    let current;
    let prepared;
    let inode;
    let detached_receipt;
    {
        let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        original = objects
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Cursor::new(&dead_bytes))
            .unwrap();
        let ObjectReference::Blob(receipt) = &original.reference else {
            panic!()
        };
        let upload = UploadRequest {
            dataset_id: original.dataset_id,
            operation_id: receipt.operation_id,
            key: original.key.clone(),
            expected_generation: original.generation - 1,
        };
        pool.metadata()
            .commit_object(
                &upload,
                receipt,
                request.condition,
                &request.application_metadata,
            )
            .unwrap();
        current = objects
            .put_object(
                DatasetId(1),
                "object",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Any,
                b"current attrs",
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "shared",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();

        // Filesystem open-unlinked orphan + private detached Node3 stage base.
        let fs = pool.filesystem(DatasetId(2), true).unwrap();
        inode = fs
            .replace_object(
                1,
                "orphan",
                &mut Cursor::new(&base_bytes),
                filesystem::model::EntryCondition::Missing,
                &[],
            )
            .unwrap()
            .0
            .inode;
        fs.write(inode, 10, b"dirty").unwrap();
        fs.open_inode(inode).unwrap();
        fs.remove(1, "orphan").unwrap();

        let temp_attrs = fs
            .replace_object(
                1,
                "temporary",
                &mut Cursor::new(&detached_bytes),
                filesystem::model::EntryCondition::Missing,
                &[],
            )
            .unwrap()
            .0;
        let mut namespace = b"filesystem/".to_vec();
        namespace.extend(2u64.to_be_bytes());
        let db = kv::Database::raw(pool.raw_store(), &namespace).unwrap();
        let nodes = kv::TableDefinition::<u64, &[u8]>::new("nodes");
        let stages = kv::TableDefinition::<u64, &[u8]>::new("stages");
        let mut found = None;
        filesystem::roots::visit_snapshot_receipts(
            &db.begin_read().unwrap(),
            DatasetId(2),
            &mut |r| {
                if r.receipt.content_hash == ChunkId::from_bytes(&detached_bytes) {
                    found = Some(r.receipt);
                }
                Ok(())
            },
        )
        .unwrap();
        detached_receipt = found.unwrap();
        let mut detached = db
            .begin_read()
            .unwrap()
            .open_table(nodes)
            .unwrap()
            .get(temp_attrs.inode)
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        assert_eq!(detached[0], 3);
        detached[1..9].copy_from_slice(&999u64.to_be_bytes());
        detached[54..58].copy_from_slice(&0u32.to_be_bytes());
        {
            let tx = db.begin_write().unwrap();
            tx.open_table(nodes)
                .unwrap()
                .insert(999, detached.as_slice())
                .unwrap();
            tx.open_table(stages)
                .unwrap()
                .insert(999, &[1][..])
                .unwrap();
            tx.commit().unwrap();
        }
        fs.remove(1, "temporary").unwrap();

        // Prepared blob and protocol state large record.
        prepared = pool
            .blob()
            .prepare(
                DatasetId(3),
                OperationId(999),
                &mut Cursor::new(&prepared_bytes),
            )
            .unwrap();
        pool.protocol_records("gc-state")
            .unwrap()
            .save("large", &vec![9; 80_000])
            .unwrap();

        drop((fs, db, objects));
        pool.drain(Duration::from_secs(2)).unwrap();
        let stats = collect(&pool, Options::default()).unwrap();
        assert!(
            stats.pruned_manifest_blocks > 0
                && stats.pruned_locators > 0
                && stats.pruned_hash_entries > 0
        );
        assert!(stats.retired_operations > 0);
        assert!(stats.copied_chunks > 0);
        assert!(stats.physical.free_segments > 0);
    }

    // Reopen and verify all roots survived and second GC is a no-op.
    {
        let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "object").unwrap()),
            live_bytes
        );
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "shared").unwrap()),
            live_bytes
        );
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
        assert_eq!(
            objects
                .publication()
                .unwrap()
                .put_object_once(&request, &mut Unreadable)
                .unwrap(),
            original
        );
        assert_eq!(
            objects.head_object(DatasetId(1), "object").unwrap().version,
            current.version
        );
        let ObjectReference::Blob(orig_receipt) = &original.reference else {
            panic!()
        };
        assert!(matches!(
            pool.blob()
                .read_range(orig_receipt, 0, orig_receipt.logical_bytes, &mut Vec::new()),
            Err(Error::NotFound)
        ));
        let mut out = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut out)
            .unwrap();
        assert_eq!(out, prepared_bytes);
        out.clear();
        pool.blob()
            .read_range(
                &detached_receipt,
                0,
                detached_receipt.logical_bytes,
                &mut out,
            )
            .unwrap();
        assert_eq!(out, detached_bytes);

        let fs = pool.filesystem(DatasetId(2), false).unwrap();
        let mut fs_out = vec![0; base_bytes.len()];
        fs.read(inode, 0, &mut fs_out).unwrap();
        let mut expected = base_bytes.clone();
        expected[10..15].copy_from_slice(b"dirty");
        assert_eq!(fs_out, expected);
        assert_eq!(
            pool.protocol_records("gc-state")
                .unwrap()
                .load("large")
                .unwrap(),
            Some(contracts::StateValue::from(vec![9; 80_000]))
        );
        let unique = pool.blob().stats().unwrap().unique_chunks;
        objects
            .put_object(
                DatasetId(1),
                "dedup-after-gc",
                &mut Cursor::new(&live_bytes),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert_eq!(pool.blob().stats().unwrap().unique_chunks, unique);
        drop((fs, objects));
        pool.drain(Duration::from_secs(2)).unwrap();
        assert_eq!(
            collect(&pool, Options::default()).unwrap().pruned_locators,
            0
        );
    }

    // Interrupted Pending stream prefix survives GC and resumes with the same operation ID.
    {
        let pending_img = dir.path().join("pending.img");
        let operation = OperationId(123);
        {
            let pool =
                Pool::create_image(&pending_img, 384 << 20, volume::Limits::default()).unwrap();
            assert!(
                pool.blob()
                    .prepare(
                        DatasetId(7),
                        operation,
                        &mut Partial {
                            bytes: Cursor::new(pending_bytes.clone()),
                            left: 1_800_000,
                        }
                    )
                    .is_err()
            );
            assert!(
                pool.blob()
                    .scan_stages(None, 128)
                    .unwrap()
                    .stages
                    .iter()
                    .any(|s| s.logical_bytes > 0 && s.kind == pool::blob::StageKind::Pending)
            );
            pool.drain(Duration::from_secs(2)).unwrap();
            collect(&pool, Options::default()).unwrap();
        }
        let pool = Pool::open(&[pending_img], volume::Limits::default()).unwrap();
        let resumed = pool
            .blob()
            .prepare(DatasetId(7), operation, &mut Cursor::new(&pending_bytes))
            .unwrap();
        let mut out = Vec::new();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut out)
            .unwrap();
        assert_eq!(out, pending_bytes);
    }

    // Repeated tiny live appends across GC passes keep reusing the same payload tail segment.
    let tiny_img = dir.path().join("tiny.img");
    drop(Pool::create_image(&tiny_img, 320 << 20, volume::Limits::default()).unwrap());
    for round in 0..4 {
        let pool = Pool::open(std::slice::from_ref(&tiny_img), volume::Limits::default()).unwrap();
        pool.user_objects()
            .put_object(
                DatasetId(1),
                &format!("live-{round}"),
                &mut Cursor::new(bytes(256, round + 80)),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        assert_eq!(collect(&pool, Options::default()).unwrap().copied_chunks, 0);
    }
    let pool = Pool::open(&[tiny_img], volume::Limits::default()).unwrap();
    let mut prefix = pool::blob::PREFIX.to_vec();
    prefix.push(b'l');
    let mut rows = pool.raw_store().export(Some(&prefix)).unwrap();
    let mut segment = None;
    let mut count = 0;
    while let Some(row) = rows.next_row().unwrap() {
        if !row.key().starts_with(&prefix) {
            break;
        }
        let (address, _) = pool::blob::NativeBlob::payload_reference(row.key(), row.value())
            .unwrap()
            .unwrap();
        let identity = (address.device, address.segment, address.generation);
        assert!(segment.is_none_or(|value| value == identity));
        segment = Some(identity);
        count += 1;
    }
    assert_eq!(count, 4);
}

#[test]
fn gc_bounds_mixed_segment_relocation_and_fails_closed_on_corruption_or_scratch_limits() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Each GC pass relocates only one mixed segment and never repeats all live tails.
    {
        let image = dir.path().join("mixed.img");
        let a = bytes(100_000, 40);
        let b = bytes(110_000, 41);
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default()).unwrap();
            let objects = pool.user_objects();
            objects
                .put_object(
                    DatasetId(1),
                    "dead-a",
                    &mut Cursor::new(bytes(1_200_000, 42)),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            objects
                .put_object(
                    DatasetId(1),
                    "a",
                    &mut Cursor::new(&a),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            objects
                .delete_object(DatasetId(1), "dead-a", ObjectCondition::Any)
                .unwrap();
            drop(objects);
            pool.drain(Duration::from_secs(2)).unwrap();
            pool.raw_store()
                .maintenance(|session| {
                    session.group().seal_active_segments()?;
                    let root = session.group().root();
                    session.group().commit(root)?;
                    Ok(())
                })
                .unwrap();
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            let objects = pool.user_objects();
            objects
                .put_object(
                    DatasetId(1),
                    "dead-b",
                    &mut Cursor::new(bytes(1_300_000, 43)),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            objects
                .put_object(
                    DatasetId(1),
                    "b",
                    &mut Cursor::new(&b),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            objects
                .delete_object(DatasetId(1), "dead-b", ObjectCondition::Any)
                .unwrap();
            drop(objects);
            pool.drain(Duration::from_secs(2)).unwrap();
            let first = collect(&pool, Options::default()).unwrap();
            assert!(first.copied_bytes > 0 && first.copied_bytes < 150_000);
            assert!(first.pruned_locators > 0);
        }
        {
            let pool = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
            assert_eq!(
                body(
                    &pool,
                    &pool.user_objects().head_object(DatasetId(1), "a").unwrap()
                ),
                a
            );
            assert_eq!(
                body(
                    &pool,
                    &pool.user_objects().head_object(DatasetId(1), "b").unwrap()
                ),
                b
            );
            pool.drain(Duration::from_secs(2)).unwrap();
            let second = collect(&pool, Options::default()).unwrap();
            assert!(second.copied_bytes > 0 && second.copied_bytes <= (a.len() + b.len()) as u64);
            assert!(second.pruned_locators > 0);
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        pool.drain(Duration::from_secs(2)).unwrap();
        assert_eq!(collect(&pool, Options::default()).unwrap().copied_chunks, 0);
    }

    // 2. Live namespace pointing to ABORTED stage fails closed without mutating namespace.
    {
        let image = dir.path().join("aborted-ref.img");
        let original;
        {
            let pool = Pool::create_image(&image, 384 << 20, volume::Limits::default()).unwrap();
            original = pool
                .user_objects()
                .put_object(
                    DatasetId(1),
                    "object",
                    &mut Cursor::new(b"body"),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            let ObjectReference::Blob(receipt) = &original.reference else {
                panic!()
            };
            let mut key = pool::blob::PREFIX.to_vec();
            key.push(b's');
            key.extend(receipt.dataset_id.0.to_be_bytes());
            key.extend(receipt.operation_id.0.to_be_bytes());
            pool.raw_store()
                .transaction(|tx| {
                    let mut value = tx.get(&key)?.unwrap().to_vec();
                    value[4] = 3;
                    tx.put(&key, &value)
                })
                .unwrap();
            pool.drain(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                collect(&pool, Options::default()),
                Err(Error::Corruption(_))
            ));
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        assert_eq!(
            pool.user_objects()
                .head_object(DatasetId(1), "object")
                .unwrap(),
            original
        );
    }

    // 3. Scratch mark-page and pool-capacity limits reject before rewrite and keep current bytes.
    for (idx, (capacity, options)) in [
        (
            384 << 20,
            Options {
                max_mark_pages: 1,
                ..Options::default()
            },
        ),
        (64 * 1024 * 1024, Options::default()),
    ]
    .into_iter()
    .enumerate()
    {
        let image = dir.path().join(format!("scratch-{idx}.img"));
        let input = bytes(2_000_000, 70);
        {
            let pool = Pool::create_image(&image, capacity, volume::Limits::default()).unwrap();
            pool.user_objects()
                .put_object(
                    DatasetId(1),
                    "current",
                    &mut Cursor::new(&input),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            pool.drain(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                collect(&pool, options),
                Err(Error::ResourceExhausted(_))
            ));
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        assert_eq!(
            body(
                &pool,
                &pool
                    .user_objects()
                    .head_object(DatasetId(1), "current")
                    .unwrap()
            ),
            input
        );
    }
}
