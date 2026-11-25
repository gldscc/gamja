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

#[test]
fn online_gc_compacts_reclaims_under_concurrent_load_and_respects_adaptive_thresholds() {
    use contracts::agent::OnlineGcRequest;
    use pool::gc::{AdaptiveThresholdTier, OnlineGcConfig, OnlineGcEngine};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };

    // 1. 3-phase online GC under active concurrent foreground reads & writes:
    //    0 corruption, 0 clobbered keys, mixed segment compacted & reclaimed, survives reopen.
    {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("online-concurrent.img");
        let pool =
            Arc::new(Pool::create_image(&image, 384 << 20, volume::Limits::default()).unwrap());
        let objects = pool.user_objects();

        // Populate segment 0 with ~1.5 MiB dead + ~200 KiB live (~12% live -> well below 50%).
        let live_keep = bytes(200_000, 101);
        objects
            .put_object(
                DatasetId(1),
                "dead-big",
                &mut Cursor::new(bytes(1_500_000, 102)),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "keep-me",
                &mut Cursor::new(&live_keep),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead-big", ObjectCondition::Any)
            .unwrap();
        // Close the mixed segment online (zero drain!) so Phase 1/2/3 can compact & reclaim it.
        pool.raw_store().seal_active_data_segments().unwrap();

        let engine = Arc::new(
            OnlineGcEngine::for_pool(
                &pool,
                OnlineGcConfig {
                    max_bytes_per_sec: 16 * 1024 * 1024,
                    max_batch_chunks: 4,
                    max_batch_bytes: 128 * 1024,
                    ..OnlineGcConfig::default()
                },
            )
            .unwrap(),
        );

        let stop = Arc::new(AtomicBool::new(false));
        let writes_done = Arc::new(AtomicU64::new(0));
        let reads_done = Arc::new(AtomicU64::new(0));

        // Concurrent foreground writer overwriting and creating keys continuously.
        let writer_pool = pool.clone();
        let writer_stop = stop.clone();
        let writer_count = writes_done.clone();
        let writer = std::thread::spawn(move || {
            let svc = writer_pool.user_objects();
            let mut seq = 0u64;
            while !writer_stop.load(Ordering::Acquire) {
                let key = format!("hot-{}", seq % 8);
                let payload = format!("version-{seq:06}-payload-data").into_bytes();
                match svc.put_object(
                    DatasetId(1),
                    &key,
                    &mut Cursor::new(&payload),
                    ObjectCondition::Any,
                    &[],
                ) {
                    Ok(info) => {
                        let got = body(&writer_pool, &info);
                        assert_eq!(got, payload, "concurrent writer saw clobbered value");
                        writer_count.fetch_add(1, Ordering::Relaxed);
                        seq += 1;
                    }
                    Err(Error::ResourceExhausted(_)) => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) => panic!("unexpected foreground write error during online GC: {err}"),
                }
            }
            seq
        });

        // Concurrent foreground reader hammering `keep-me` with 0ms pause.
        let reader_pool = pool.clone();
        let reader_stop = stop.clone();
        let reader_count = reads_done.clone();
        let expected_keep = live_keep.clone();
        let reader = std::thread::spawn(move || {
            let svc = reader_pool.user_objects();
            while !reader_stop.load(Ordering::Acquire) {
                let info = svc.head_object(DatasetId(1), "keep-me").unwrap();
                let got = body(&reader_pool, &info);
                assert_eq!(
                    got, expected_keep,
                    "reader saw corrupted keep-me during online GC"
                );
                reader_count.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Give foreground threads a brief head start, then run Online GC live!
        while writes_done.load(Ordering::Relaxed) < 5 || reads_done.load(Ordering::Relaxed) < 5 {
            std::thread::sleep(Duration::from_millis(2));
        }
        let report1 = engine.run_once(OnlineGcRequest::default()).unwrap();
        assert!(report1.ran);
        // Run a second pass in case any reader pin deferred reclamation during pass 1.
        let report2 = engine.run_once(OnlineGcRequest::default()).unwrap();
        assert!(report2.ran);

        stop.store(true, Ordering::Release);
        let written = writer.join().unwrap();
        reader.join().unwrap();
        assert!(written >= 5);
        assert!(reads_done.load(Ordering::Relaxed) >= 5);

        // One final reclamation flush after concurrent readers stop guarantees physical reclaim.
        let report3 = engine.run_once(OnlineGcRequest::default()).unwrap();
        let snap = engine.snapshot();
        assert!(snap.runs_total >= 3);
        assert!(
            snap.compacted_chunks_total > 0 && snap.compacted_bytes_total > 0,
            "expected surviving live chunks to be compacted: {snap:?} r1={report1:?} r2={report2:?} r3={report3:?}"
        );
        assert!(
            snap.reclaimed_bytes_total >= volume::SEGMENT_BYTES,
            "expected mixed segment to be physically reclaimed: {snap:?} r1={report1:?} r2={report2:?} r3={report3:?}"
        );
        assert!(pool.raw_store().reusable_free_segments() >= 1);

        // Verify live object + all hot keys survive reopen and pass strict offline GC check.
        drop(objects);
        drop(engine);
        drop(pool);
        let reopened = Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
        let obj = reopened
            .user_objects()
            .head_object(DatasetId(1), "keep-me")
            .unwrap();
        assert_eq!(body(&reopened, &obj), live_keep);
        for slot in 0..8u64.min(written) {
            let key = format!("hot-{slot}");
            let info = reopened
                .user_objects()
                .head_object(DatasetId(1), &key)
                .unwrap();
            let data = body(&reopened, &info);
            assert!(data.starts_with(b"version-"));
        }
        reopened.drain(Duration::from_secs(2)).unwrap();
        collect(&reopened, Options::default()).unwrap();
    }

    // 2. Adaptive disk-pressure thresholds (50% Normal / 70% Elevated / 85% High),
    //    dry-run non-mutation, epoch-deferred pinning, and bandwidth throttling.
    {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("online-adaptive.img");
        let pool = Pool::create_image(&image, 512 << 20, volume::Limits::default()).unwrap();
        let objects = pool.user_objects();

        // Build a closed mixed segment with ~60% live (600 KiB live, 400 KiB dead; incompressible).
        let live60 = bytes(600_000, 201);
        let dead40 = bytes(400_000, 202);
        objects
            .put_object(
                DatasetId(1),
                "live60",
                &mut Cursor::new(&live60),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "dead40",
                &mut Cursor::new(&dead40),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead40", ObjectCondition::Any)
            .unwrap();
        pool.raw_store().seal_active_data_segments().unwrap();

        // Engine with tight 1 MiB/s ceiling to verify deterministic bandwidth throttling too.
        let engine = OnlineGcEngine::for_pool(
            &pool,
            OnlineGcConfig {
                max_bytes_per_sec: 1024 * 1024,
                max_batch_chunks: 4,
                max_batch_bytes: 128 * 1024,
                ..OnlineGcConfig::default()
            },
        )
        .unwrap();

        // Dry-run at Normal (50% threshold): 0 candidates, ran=false.
        let dry = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 10_000,
                    dry_run: true,
                },
                Some(50),
            )
            .unwrap();
        assert!(!dry.ran);
        assert!(dry.detail.contains("candidates=0"));

        // Normal tier (<75%, threshold 50%): 60%-live segment MUST NOT be compacted.
        let r_normal = engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(50))
            .unwrap();
        assert!(r_normal.ran);
        assert_eq!(
            engine.snapshot().adaptive_threshold_tier,
            AdaptiveThresholdTier::Normal
        );
        assert_eq!(engine.snapshot().compacted_chunks_total, 0);

        // Pin a snapshot so Phase 3 defers reclamation into pending_free!
        let pinned = pool.raw_store().snapshot().unwrap();

        // Elevated tier (75..85%, threshold 70%): 60%-live segment IS compacted & throttled!
        let started = std::time::Instant::now();
        let r_elevated = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 30_000,
                    dry_run: false,
                },
                Some(80),
            )
            .unwrap();
        let elapsed = started.elapsed();
        assert!(r_elevated.ran);
        assert_eq!(
            engine.snapshot().adaptive_threshold_tier,
            AdaptiveThresholdTier::Elevated
        );
        assert!(engine.snapshot().compacted_bytes_total >= 500_000);
        // 600 KiB at Elevated 75% of 1 MiB/s (~768 KiB/s, burst 192 KiB) must throttle >= 300ms.
        assert!(
            elapsed >= Duration::from_millis(250),
            "expected bandwidth throttle >= 250ms, elapsed={elapsed:?}"
        );
        // Segment was retired into pending_free, HELD while `pinned` is alive!
        assert_eq!(r_elevated.reclaimed_bytes, 0);
        assert!(pool.raw_store().queued_pending_free_segments() >= 1);
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "live60").unwrap()),
            live60
        );

        // Drop `pinned`: next Online GC run immediately reclaims the queued segment!
        drop(pinned);
        let r_release = engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(80))
            .unwrap();
        assert!(r_release.reclaimed_bytes >= volume::SEGMENT_BYTES);
        assert_eq!(pool.raw_store().queued_pending_free_segments(), 0);

        // Seal the segment holding relocated `live60` so the next test segment starts clean at 78% live.
        pool.raw_store().seal_active_data_segments().unwrap();

        // Now build a closed mixed segment with ~78% live (780 KiB live, 220 KiB dead).
        let live78 = bytes(780_000, 203);
        let dead22 = bytes(220_000, 204);
        objects
            .put_object(
                DatasetId(1),
                "live78",
                &mut Cursor::new(&live78),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .put_object(
                DatasetId(1),
                "dead22",
                &mut Cursor::new(&dead22),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        objects
            .delete_object(DatasetId(1), "dead22", ObjectCondition::Any)
            .unwrap();
        pool.raw_store().seal_active_data_segments().unwrap();

        let compacted_before_high = engine.snapshot().compacted_bytes_total;
        // Elevated tier (threshold 70%): 78%-live segment is NOT compacted.
        engine
            .run_once_with_usage_override(OnlineGcRequest::default(), Some(80))
            .unwrap();
        assert_eq!(
            engine.snapshot().compacted_bytes_total,
            compacted_before_high
        );

        // High tier (>=85%, threshold 85%): 78%-live segment IS compacted & reclaimed!
        let r_high = engine
            .run_once_with_usage_override(
                OnlineGcRequest {
                    mark_timeout_ms: 30_000,
                    dry_run: false,
                },
                Some(88),
            )
            .unwrap();
        assert_eq!(
            engine.snapshot().adaptive_threshold_tier,
            AdaptiveThresholdTier::High
        );
        assert!(engine.snapshot().compacted_bytes_total > compacted_before_high);
        assert!(r_high.reclaimed_bytes >= volume::SEGMENT_BYTES);
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "live78").unwrap()),
            live78
        );
        assert_eq!(
            body(&pool, &objects.head_object(DatasetId(1), "live60").unwrap()),
            live60
        );
    }
}
