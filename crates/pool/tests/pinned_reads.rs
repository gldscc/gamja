use contracts::frames::{FrameCredit, FrameSink};
use model::{Error, ObjectCondition};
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

#[test]
fn ordered_files_listing_stops_early_and_releases_its_view_for_sparse_fallback() {
    use contracts::ObjectService;
    use filesystem::model::{Kind, SetAttributes};

    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("listing.img"),
        256 << 20,
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let dataset = model::DatasetId(7);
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
    let inode = files.lookup(dense, "a0").unwrap();
    for index in (0..112).rev() {
        files.link(inode, dense, &format!("z{index:03}")).unwrap();
    }
    let store = pool.raw_store();
    {
        let view = files.native_listing().unwrap().unwrap();
        let node = view.node(inode).unwrap();
        assert_eq!(node.kind(), Kind::File);
        let before = store.telemetry().reads;
        let (attributes, hash, metadata) = node.metadata().unwrap();
        assert_eq!(
            store.telemetry().reads - before,
            2,
            "metadata must read only its registry and record after selecting the node"
        );
        assert_eq!(attributes.inode, inode);
        assert!(hash.is_some());
        assert_eq!(metadata, b"meta");
        assert_eq!(store.activity().read_views, 1);
    }
    let before = store.telemetry().reads;
    let page = shared
        .list_objects(dataset, "dense/", Some("dense/a-"), 2)
        .unwrap();
    let first_reads = store.telemetry().reads - before;
    assert_eq!(
        page.objects
            .iter()
            .map(|object| object.key.as_str())
            .collect::<Vec<_>>(),
        ["dense/a.", "dense/a/x"]
    );
    assert_eq!(
        page.objects[1],
        shared.head_object(dataset, "dense/a/x").unwrap()
    );
    assert_eq!(page.next_cursor.as_deref(), Some("dense/a/x"));
    let next = shared
        .list_objects(dataset, "dense/", page.next_cursor.as_deref(), 2)
        .unwrap();
    assert_eq!(
        next.objects
            .iter()
            .map(|object| object.key.as_str())
            .collect::<Vec<_>>(),
        ["dense/a0", "dense/aé"]
    );
    let all = shared.list_objects(dataset, "dense/", None, 128).unwrap();
    assert_eq!(all.objects.len(), 117);
    assert!(
        first_reads < all.objects.len() as u64,
        "small page used {first_reads} reads for {} files",
        all.objects.len()
    );
    let before = store.telemetry().reads;
    let narrow = shared.list_objects(dataset, "dense/a/", None, 1).unwrap();
    assert_eq!(narrow.objects, [page.objects[1].clone()]);
    assert!(narrow.next_cursor.is_none());
    assert!(store.telemetry().reads - before < all.objects.len() as u64);
    assert_eq!(store.activity().read_views, 0);

    let sparse = files
        .create_node(
            files.root(),
            "sparse",
            Kind::Directory,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    // Empty subtrees must exhaust the bounded attempt before it reaches the live key.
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
    let object = shared
        .put_object(
            dataset,
            "sparse/z",
            &mut &b"last"[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let page = shared.list_objects(dataset, "sparse/", None, 1).unwrap();
    assert_eq!(page.objects.as_slice(), std::slice::from_ref(&object));
    assert!(page.next_cursor.is_none());
    let long_after = format!("sparse/{}", "a".repeat(256));
    let page = shared
        .list_objects(dataset, "sparse/", Some(&long_after), 1)
        .unwrap();
    assert_eq!(page.objects, [object]);
    assert!(page.next_cursor.is_none());
    assert_eq!(store.activity().read_views, 0);
}

#[test]
fn unaligned_files_read_combines_base_overlay_and_hole_with_one_view() {
    use filesystem::{
        BLOCK_BYTES,
        model::{EntryCondition, Kind, SetAttributes},
    };

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    let dataset = model::DatasetId(7);
    let pool = Pool::create_image(&path, 256 << 20, volume::Limits::default()).unwrap();
    let files = pool.filesystem(dataset, true).unwrap();
    let parent = files
        .create_node(
            files.root(),
            "nested",
            Kind::Directory,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let mut expected = input(15 * BLOCK_BYTES);
    let (entry, _) = files
        .replace_object(
            parent,
            "mixed",
            &mut expected.as_slice(),
            EntryCondition::Any,
            &[],
        )
        .unwrap();
    let inode = entry.inode;
    let previous = files.getattr(inode).unwrap();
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
    drop((files, pool));

    let pool = Pool::open(
        &[path],
        volume::Limits {
            max_read_views: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let files = pool.filesystem(dataset, false).unwrap();
    let current = files.getattr(inode).unwrap();
    let mut output = vec![9; 16 * BLOCK_BYTES];
    assert!(matches!(
        files.read_version(inode, previous.generation, previous.change, 1, &mut output),
        Err(filesystem::model::Error::Conflict)
    ));
    assert!(output.iter().all(|byte| *byte == 9));
    assert_eq!(files.read(inode, 1, &mut output).unwrap(), output.len());
    assert_eq!(output, expected[1..=output.len()]);
    output.fill(9);
    assert_eq!(
        files
            .read_version(inode, current.generation, current.change, 1, &mut output)
            .unwrap(),
        output.len()
    );
    assert_eq!(output, expected[1..=output.len()]);
    assert_eq!(pool.raw_store().activity().read_views, 0);

    use contracts::ObjectService;
    let store = pool.raw_store();
    let before = store.telemetry().reads;
    let parent = files.lookup(files.root(), "nested").unwrap();
    assert_eq!(files.getattr(parent).unwrap().kind, Kind::Directory);
    let inode = files.lookup(parent, "mixed").unwrap();
    let attributes = files.getattr(inode).unwrap();
    let (hash, metadata) = files
        .metadata_for_version(inode, attributes.generation, attributes.change)
        .unwrap();
    let old_reads = store.telemetry().reads - before;

    let shared = objects::FileObjects::new(files).unwrap();
    let key = "nested/mixed";
    let before = store.telemetry().reads;
    let head = shared.head_object(dataset, key).unwrap();
    assert!(store.telemetry().reads - before < old_reads);
    assert_eq!(head.size, attributes.size);
    assert_eq!(head.content_hash, hash);
    assert_eq!(head.application_metadata, metadata);
    assert_eq!(store.activity().read_views, 0);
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
    assert!(matches!(
        shared.head_object(model::DatasetId(999), key),
        Err(Error::NotFound)
    ));

    let aborted = shared.open_read(dataset, key).unwrap().unwrap();
    assert_eq!(head, aborted.object);
    assert!(!aborted.body.supports_frames());
    assert_eq!(pool.raw_store().activity().read_views, 1);
    drop(aborted);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    let selected = shared.open_read(dataset, key).unwrap().unwrap();
    assert!(pool.drain(Duration::from_millis(5)).is_err());
    output.clear();
    selected
        .body
        .copy(1, (16 * BLOCK_BYTES) as u64, &mut output)
        .unwrap();
    assert_eq!(output, expected[1..=output.len()]);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    pool.drain(Duration::from_secs(1)).unwrap();
}

#[test]
fn shared_file_body_keeps_the_selected_overlay_after_write_and_replace() {
    use contracts::ObjectService;
    use filesystem::BLOCK_BYTES;

    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("share.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let dataset = model::DatasetId(7);
    let files = pool.filesystem(dataset, true).unwrap();
    let shared = objects::FileObjects::new(files.clone()).unwrap();
    let key = "nested/mixed";
    let mut expected = input(3 * BLOCK_BYTES);
    let placed = shared
        .put_object(
            dataset,
            key,
            &mut expected.as_slice(),
            ObjectCondition::Missing,
            b"original",
        )
        .unwrap();
    let model::ObjectReference::File(reference) = placed.reference else {
        panic!("expected file")
    };
    let changed = [26; BLOCK_BYTES];
    files
        .write(reference.inode, BLOCK_BYTES as u64, &changed)
        .unwrap();
    expected[BLOCK_BYTES..2 * BLOCK_BYTES].copy_from_slice(&changed);
    let selected = shared.open_read(dataset, key).unwrap().unwrap();
    assert!(!selected.body.supports_frames());
    assert_eq!(pool.raw_store().activity().read_views, 1);
    files
        .write(reference.inode, BLOCK_BYTES as u64, &[31; BLOCK_BYTES])
        .unwrap();
    let replacement = shared
        .put_object(
            dataset,
            key,
            &mut &b"replacement"[..],
            ObjectCondition::Any,
            b"new",
        )
        .unwrap();
    assert_ne!(selected.object.version, replacement.version);
    shared
        .delete_object(dataset, key, ObjectCondition::Any)
        .unwrap();
    let mut output = Vec::new();
    selected
        .body
        .copy(0, selected.object.size, &mut output)
        .unwrap();
    assert_eq!(output, expected);
    assert_eq!(pool.raw_store().activity().read_views, 0);
    assert!(matches!(
        shared.open_read(dataset, key).unwrap(),
        Err(Error::NotFound)
    ));
}

#[test]
fn native_role_read_describes_once_and_keeps_the_selected_body_after_overwrite_and_delete() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("pool.img"),
        512 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.protocol_objects("pinned").unwrap();
    let other = pool.protocol_objects("other").unwrap();
    let bytes = input(1024 * 1024);
    let source = service
        .put_object(
            pool::SYSTEM_DATASET,
            "source",
            &mut &bytes[..],
            ObjectCondition::Missing,
            b"original attrs",
        )
        .unwrap();
    let cloning = service.cloning().unwrap();
    let alias = cloning
        .clone_object(
            cloning.domain_id(),
            &source,
            "alias",
            ObjectCondition::Missing,
            b"alias attrs",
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
    assert_eq!(
        store.telemetry().reads - reads,
        2,
        "one registry and one namespace row, no operation lookup"
    );
    assert_eq!(reply.object, alias);
    assert_eq!(reply.object.key, "alias");
    assert_eq!(store.activity().read_views, 1);
    service
        .put_object(
            pool::SYSTEM_DATASET,
            "alias",
            &mut &b"replacement"[..],
            ObjectCondition::Any,
            b"new attrs",
        )
        .unwrap();
    service
        .delete_object(pool::SYSTEM_DATASET, "alias", ObjectCondition::Any)
        .unwrap();
    assert!(matches!(
        other.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
        Err(Error::NotFound)
    ));
    let mut actual = Vec::new();
    reply.body.copy(0, reply.object.size, &mut actual).unwrap();
    assert_eq!(actual, bytes);
    assert_eq!(store.activity().read_views, 0);
    assert!(matches!(
        service.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
        Err(Error::NotFound)
    ));
    assert!(
        pool.user_objects()
            .open_read(pool::SYSTEM_DATASET, "alias")
            .unwrap()
            .is_err()
    );
    assert_eq!(store.activity().read_views, 0);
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
fn direct_body_and_last_frame_share_one_snapshot_through_drain_and_gc() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pool.img");
    {
        let pool = Pool::create_image(
            &path,
            512 << 20,
            volume::Limits {
                max_read_views: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let service = pool.protocol_objects("frames").unwrap();
        let bytes = input(400000);
        service
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &bytes[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let store = pool.raw_store();
        let reply = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert_eq!(store.activity().read_views, 1);
        let unrelated = store.snapshot().unwrap();
        let mut sink = LastFrame {
            store: store.clone(),
            last: None,
            seen: 0,
            peak_views: 0,
        };
        assert!(reply.body.supports_frames());
        reply.body.frames(0, reply.object.size, &mut sink).unwrap();
        assert_eq!(sink.seen, bytes.len());
        assert_eq!(sink.peak_views, 2);
        assert_eq!(store.activity().read_views, 2);
        drop(unrelated);
        assert_eq!(store.activity().read_views, 1);
        assert!(pool.drain(Duration::from_millis(5)).is_err());
        let retained = store.budget_stats().used_bytes;
        drop(sink.last.take());
        assert_eq!(store.activity().read_views, 0);
        assert!(
            retained - store.budget_stats().used_bytes >= 2 * 1024 * 1024,
            "the last frame retains the original shared read reservation"
        );
        drop(sink);
        pool.drain(Duration::from_secs(1)).unwrap();
        pool::gc::sweep_indexed(&pool).unwrap();
    }
    let pool = Pool::open(
        &[path],
        volume::Limits {
            max_read_views: 2,
            ..Default::default()
        },
    )
    .unwrap();
    let reply = pool
        .protocol_objects("frames")
        .unwrap()
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    let mut actual = Vec::new();
    reply.body.copy(0, reply.object.size, &mut actual).unwrap();
    assert_eq!(actual, input(400000));
}
#[test]
fn one_view_copy_can_finish_after_drain_starts_and_invalid_ranges_release_the_body() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("pool.img"),
        256 << 20,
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
    pool.drain(Duration::from_secs(1)).unwrap();
}

#[test]
fn selected_body_rejects_a_receipt_stage_mismatch_before_any_output() {
    let directory = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        directory.path().join("bad.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let service = pool.protocol_objects("bad-stage").unwrap();
    let object = service
        .put_object(
            pool::SYSTEM_DATASET,
            "data",
            &mut &b"body"[..],
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let model::ObjectReference::Blob(receipt) = object.reference else {
        panic!()
    };
    let mut key = pool::blob::PREFIX.to_vec();
    key.push(b's');
    key.extend(receipt.dataset_id.0.to_be_bytes());
    key.extend(receipt.operation_id.0.to_be_bytes());
    pool.raw_store()
        .transaction(|tx| {
            let mut bytes = tx.get(&key)?.unwrap().to_vec();
            bytes[29] ^= 1;
            tx.put(&key, &bytes)
        })
        .unwrap();
    let reply = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    let mut output = Vec::new();
    assert!(matches!(
        reply.body.copy(0, reply.object.size, &mut output),
        Err(Error::Corruption(_))
    ));
    assert!(output.is_empty());
    assert_eq!(pool.raw_store().activity().read_views, 0);
}
