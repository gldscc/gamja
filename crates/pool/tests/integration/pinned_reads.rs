use contracts::{
    ObjectService,
    frames::{FrameCredit, FrameSink},
};
use model::{DatasetId, Error, ObjectCondition};
use pool::Pool;
use std::time::Duration;

fn input(size: usize) -> Vec<u8> {
    let mut seed = 91u64;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

#[derive(Default)]
struct CountingSink {
    data: Vec<u8>,
    copied: usize,
}
impl FrameSink for CountingSink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> model::Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: bytes::Bytes) -> model::Result<()> {
        self.data.extend_from_slice(&bytes);
        Ok(())
    }
    fn push_copy(&mut self, c: FrameCredit, bytes: &[u8]) -> model::Result<()> {
        self.copied += bytes.len();
        self.push(c, bytes::Bytes::copy_from_slice(bytes))
    }
}

#[test]
fn pinned_files_listing_unaligned_overlay_and_owned_frames_survive_mutations() {
    use filesystem::{
        BLOCK_BYTES,
        model::{EntryCondition, Kind, SetAttributes},
    };

    let dir = tempfile::tempdir().unwrap();
    let dataset = DatasetId(7);

    // 1. Ordered native listing stops early and falls back cleanly on sparse empty directories,
    //    and 1-view unaligned reads combine base + overlay + hole while keeping head/drain contracts.
    {
        let path = dir.path().join("files.img");
        let mut expected = input(15 * BLOCK_BYTES);
        let inode;
        let previous;
        {
            let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
            let files = pool.filesystem(dataset, true).unwrap();
            let shared = objects::FileObjects::new(files.clone()).unwrap();
            for key in ["dense/a/x", "dense/a-", "dense/a.", "dense/a0", "dense/aé"] {
                shared
                    .put_object(
                        dataset,
                        key,
                        &mut &b"data"[..],
                        ObjectCondition::Missing,
                        b"meta",
                    )
                    .unwrap();
            }
            let dense = files.lookup(files.root(), "dense").unwrap();
            let a0 = files.lookup(dense, "a0").unwrap();
            for index in (0..112).rev() {
                files.link(a0, dense, &format!("z{index:03}")).unwrap();
            }
            let sparse = files
                .create_node(
                    files.root(),
                    "sparse",
                    Kind::Directory,
                    &SetAttributes::default(),
                    None,
                )
                .unwrap();
            for index in 0..64 {
                files
                    .create_node(
                        sparse,
                        &format!("a{index:03}"),
                        Kind::Directory,
                        &SetAttributes::default(),
                        None,
                    )
                    .unwrap();
            }
            shared
                .put_object(
                    dataset,
                    "sparse/z",
                    &mut &b"last"[..],
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();

            let nested = files
                .create_node(
                    files.root(),
                    "nested",
                    Kind::Directory,
                    &SetAttributes::default(),
                    None,
                )
                .unwrap();
            let (entry, _) = files
                .replace_object(
                    nested,
                    "mixed",
                    &mut expected.as_slice(),
                    EntryCondition::Any,
                    &[],
                )
                .unwrap();
            inode = entry.inode;
            previous = files.getattr(inode).unwrap();
            let changed = [23; BLOCK_BYTES];
            files
                .write(inode, 4 * BLOCK_BYTES as u64, &changed)
                .unwrap();
            expected[4 * BLOCK_BYTES..5 * BLOCK_BYTES].copy_from_slice(&changed);
            expected.resize(17 * BLOCK_BYTES, 0);
            files
                .setattr(
                    inode,
                    &SetAttributes {
                        size: Some(expected.len() as u64),
                        ..Default::default()
                    },
                )
                .unwrap();
        }

        let pool = Pool::open(
            &[path],
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let store = pool.raw_store();
        let files = pool.filesystem(dataset, false).unwrap();
        let shared = objects::FileObjects::new(files.clone()).unwrap();

        let before = store.telemetry().reads;
        let page = shared
            .list_objects(dataset, "dense/", Some("dense/a-"), 2)
            .unwrap();
        let first_reads = store.telemetry().reads - before;
        assert_eq!(
            page.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            ["dense/a.", "dense/a/x"]
        );
        let next = shared
            .list_objects(dataset, "dense/", page.next_cursor.as_deref(), 2)
            .unwrap();
        assert_eq!(
            next.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            ["dense/a0", "dense/aé"]
        );
        let all = shared.list_objects(dataset, "dense/", None, 128).unwrap();
        assert_eq!(all.objects.len(), 117);
        assert!(first_reads < all.objects.len() as u64);

        let long_after = format!("sparse/{}", "a".repeat(256));
        let sparse_page = shared
            .list_objects(dataset, "sparse/", Some(&long_after), 1)
            .unwrap();
        assert_eq!(sparse_page.objects.len(), 1);
        assert_eq!(sparse_page.objects[0].key, "sparse/z");
        assert!(sparse_page.next_cursor.is_none());
        assert_eq!(store.activity().read_views, 0);

        // Unaligned 1-view read across base + overlay + hole + version check + head error mapping.
        let current = files.getattr(inode).unwrap();
        let mut output = vec![9; 16 * BLOCK_BYTES];
        assert!(matches!(
            files.read_version(inode, previous.generation, previous.change, 1, &mut output),
            Err(filesystem::model::Error::Conflict)
        ));
        assert!(output.iter().all(|b| *b == 9));
        assert_eq!(
            files
                .read_version(inode, current.generation, current.change, 1, &mut output)
                .unwrap(),
            output.len()
        );
        assert_eq!(output, expected[1..=output.len()]);
        let key = "nested/mixed";
        let head = shared.head_object(dataset, key).unwrap();
        assert_eq!(head.size, current.size);
        assert!(matches!(
            shared.head_object(dataset, "nested"),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            shared.head_object(dataset, "nested/mixed/child"),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            shared.head_object(dataset, "nested//mixed"),
            Err(Error::InvalidArgument(_))
        ));

        let selected = shared.open_read(dataset, key).unwrap().unwrap();
        assert!(!selected.body.supports_frames());
        assert_eq!(store.activity().read_views, 1);
        assert!(pool.drain(Duration::from_millis(5)).is_err());
        output.clear();
        selected
            .body
            .copy(1, (16 * BLOCK_BYTES) as u64, &mut output)
            .unwrap();
        assert_eq!(output, expected[1..=output.len()]);
        assert_eq!(store.activity().read_views, 0);
        pool.drain(Duration::from_secs(1)).unwrap();
    }

    // 2. Shared file owned frames vs overlay/extension fallback, selected overlay pinning across
    //    write/replace/delete, wrong export_id rejection before output, and protocol scope frames.
    {
        let path = dir.path().join("frames.img");
        let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
        let objects = pool.tenant_protocol_objects("frames").unwrap();
        let other = pool.tenant_protocol_objects("other").unwrap();
        let data = vec![5; 800000];
        let obj = objects
            .put_object(
                dataset,
                "blob",
                &mut &data[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let mut sink = CountingSink::default();
        objects
            .verified_frames(&obj)
            .unwrap()
            .get_range_frames(&obj, 0, obj.size, &mut sink)
            .unwrap();
        assert_eq!((sink.data, sink.copied), (data.clone(), 0));
        assert!(matches!(
            other.head_object(dataset, "blob"),
            Err(Error::NotFound)
        ));

        let files = pool.filesystem(dataset, true).unwrap();
        let shared = objects::FileObjects::new(files.clone()).unwrap();
        let shared_obj = shared
            .put_object(
                dataset,
                "shared",
                &mut &data[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let before = pool.blob().frame_read_stats();
        let mut sink = CountingSink::default();
        shared
            .verified_frames(&shared_obj)
            .unwrap()
            .get_range_frames(&shared_obj, 0, shared_obj.size, &mut sink)
            .unwrap();
        assert_eq!((sink.data, sink.copied), (data.clone(), 0));
        assert!(pool.blob().frame_read_stats().chunks > before.chunks);

        // Pin before patching -> pinned body still serves original via frames; after patch,
        // verified_frames falls back to copy with overlay + sparse extension, and wrong export_id
        // fails before any output.
        let opened_before_patch = shared.open_read(dataset, "shared").unwrap().unwrap();
        assert!(opened_before_patch.body.supports_frames());
        let inode = files.lookup(files.root(), "shared").unwrap();
        files.write(inode, 100, b"patched").unwrap();
        let mut sel = CountingSink::default();
        opened_before_patch
            .body
            .frames(0, opened_before_patch.object.size, &mut sel)
            .unwrap();
        assert_eq!((sel.data, sel.copied), (data.clone(), 0));

        // Pin the patched overlay, then overwrite, replace, and delete; pinned body keeps overlay.
        let pinned_overlay = shared.open_read(dataset, "shared").unwrap().unwrap();
        assert!(!pinned_overlay.body.supports_frames());
        let patched = shared.head_object(dataset, "shared").unwrap();
        let mut sink = CountingSink::default();
        shared
            .verified_frames(&patched)
            .unwrap()
            .get_range_frames(&patched, 0, patched.size, &mut sink)
            .unwrap();
        let mut expected = data;
        expected[100..107].copy_from_slice(b"patched");
        assert_eq!((sink.data, sink.copied), (expected.clone(), expected.len()));

        let mut wrong = patched;
        if let model::ObjectReference::File(ref mut r) = wrong.reference {
            r.export_id[0] ^= 1;
        }
        let mut bad_sink = CountingSink::default();
        assert!(
            shared
                .verified_frames(&wrong)
                .unwrap()
                .get_range_frames(&wrong, 0, 1, &mut bad_sink)
                .is_err()
        );
        assert!(bad_sink.data.is_empty());

        files.write(inode, 100, b"mutated").unwrap();
        shared
            .put_object(
                dataset,
                "shared",
                &mut &b"replacement"[..],
                ObjectCondition::Any,
                b"new",
            )
            .unwrap();
        shared
            .delete_object(dataset, "shared", ObjectCondition::Any)
            .unwrap();
        let mut overlay_out = Vec::new();
        pinned_overlay
            .body
            .copy(0, pinned_overlay.object.size, &mut overlay_out)
            .unwrap();
        assert_eq!(overlay_out, expected);
        assert_eq!(pool.raw_store().activity().read_views, 0);
    }
}

struct LastFrame {
    store: std::sync::Arc<volume::Store>,
    last: Option<bytes::Bytes>,
    seen: usize,
    peak_views: usize,
}
impl FrameSink for LastFrame {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> model::Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: bytes::Bytes) -> model::Result<()> {
        self.peak_views = self.peak_views.max(self.store.activity().read_views);
        self.seen += bytes.len();
        self.last = Some(bytes);
        Ok(())
    }
    fn push_copy(&mut self, _: FrameCredit, _: &[u8]) -> model::Result<()> {
        panic!("native pinned frame path must not copy into sink")
    }
}

#[test]
fn pinned_native_object_reads_and_frames_survive_overwrite_drain_gc_and_reject_bad_stage() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Native protocol read describes once (2 reads), pins cloned body across overwrite/delete,
    //    enforces scope isolation, and shares 1 snapshot/reservation with the last frame through
    //    drain + GC + reopen.
    {
        let path = dir.path().join("native.img");
        let bytes = input(400000);
        {
            let pool = Pool::create_image(
                &path,
                32 << 20,
                volume::Limits {
                    max_read_views: 2,
                    ..Default::default()
                },
            )
            .unwrap();
            let service = pool.protocol_objects("pinned").unwrap();
            let other = pool.protocol_objects("other").unwrap();
            let source = service
                .put_object(
                    pool::SYSTEM_DATASET,
                    "source",
                    &mut &bytes[..],
                    ObjectCondition::Missing,
                    b"original",
                )
                .unwrap();
            let cloning = service.cloning().unwrap();
            let alias = cloning
                .clone_object(
                    cloning.domain_id(),
                    &source,
                    "alias",
                    ObjectCondition::Missing,
                    b"alias",
                )
                .unwrap();
            service
                .delete_object(pool::SYSTEM_DATASET, "source", ObjectCondition::Any)
                .unwrap();

            let store = pool.raw_store();
            let reads = store.telemetry().reads;
            let reply = service
                .open_read(pool::SYSTEM_DATASET, "alias")
                .unwrap()
                .unwrap();
            assert_eq!(store.telemetry().reads - reads, 2);
            assert_eq!(reply.object, alias);
            assert_eq!(store.activity().read_views, 1);

            service
                .put_object(
                    pool::SYSTEM_DATASET,
                    "alias",
                    &mut &bytes[..],
                    ObjectCondition::Any,
                    b"kept",
                )
                .unwrap();
            assert!(matches!(
                other.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
                Err(Error::NotFound)
            ));
            let unrelated = store.snapshot().unwrap();
            let mut sink = LastFrame {
                store: store.clone(),
                last: None,
                seen: 0,
                peak_views: 0,
            };
            assert!(reply.body.supports_frames());
            reply.body.frames(0, reply.object.size, &mut sink).unwrap();
            assert_eq!((sink.seen, sink.peak_views), (bytes.len(), 2));
            drop(unrelated);
            assert_eq!(store.activity().read_views, 1);
            assert!(pool.drain(Duration::from_millis(5)).is_err());
            let retained = store.budget_stats().used_bytes;
            drop(sink.last.take());
            assert_eq!(store.activity().read_views, 0);
            assert!(retained - store.budget_stats().used_bytes >= 2 * 1024 * 1024);
            drop((sink, other, service, store));
            pool.drain(Duration::from_secs(1)).unwrap();
            pool::gc::sweep_indexed(&pool).unwrap();
        }
        let reopened = Pool::open(
            &[path],
            volume::Limits {
                max_read_views: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let reply = reopened
            .protocol_objects("pinned")
            .unwrap()
            .open_read(pool::SYSTEM_DATASET, "alias")
            .unwrap()
            .unwrap();
        let mut actual = Vec::new();
        reply.body.copy(0, reply.object.size, &mut actual).unwrap();
        assert_eq!(actual, bytes);
    }

    // 2. One-view copy releases view on invalid range, finishes after drain starts, and rejects
    //    receipt stage mismatch before any output.
    {
        let pool = Pool::create_image(
            dir.path().join("one-view.img"),
            32 << 20,
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let service = pool.protocol_objects("one-view").unwrap();
        service
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &b"selected bytes"[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let mut output = Vec::new();
        let bad = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert!(matches!(
            bad.body.copy(u64::MAX, 1, &mut output),
            Err(Error::InvalidArgument(_))
        ));
        assert!(output.is_empty());
        assert_eq!(pool.raw_store().activity().read_views, 0);

        let reply = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert!(!reply.body.supports_frames());
        assert!(pool.drain(Duration::from_millis(5)).is_err());
        reply.body.copy(2, 5, &mut output).unwrap();
        assert_eq!(output, b"lecte");
        assert_eq!(pool.raw_store().activity().read_views, 0);

        // Corrupt the stage digest on a fresh pool: copy rejects with Corruption before any output.
        let bad_pool = Pool::create_image(
            dir.path().join("bad-stage.img"),
            32 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let bad_svc = bad_pool.protocol_objects("bad-stage").unwrap();
        let bad_obj = bad_svc
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &b"body"[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let model::ObjectReference::Blob(bad_receipt) = bad_obj.reference else {
            panic!()
        };
        let mut key = pool::blob::PREFIX.to_vec();
        key.push(b's');
        key.extend(bad_receipt.dataset_id.0.to_be_bytes());
        key.extend(bad_receipt.operation_id.0.to_be_bytes());
        bad_pool
            .raw_store()
            .transaction(|tx| {
                let mut bytes = tx.get(&key)?.unwrap().to_vec();
                bytes[29] ^= 1;
                tx.put(&key, &bytes)
            })
            .unwrap();
        let reply = bad_svc
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            reply.body.copy(0, reply.object.size, &mut out),
            Err(Error::Corruption(_))
        ));
        assert!(out.is_empty());
        assert_eq!(bad_pool.raw_store().activity().read_views, 0);
    }
}
