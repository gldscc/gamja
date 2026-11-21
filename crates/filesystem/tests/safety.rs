mod support;

use blob::BlobStore;
use contracts::BlobPort;
use filesystem::{
    FileSystem,
    model::{Error, Kind, SetAttributes},
};
use metadata::MetadataStore;
use model::{DatasetId, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{self, Read, Write},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};
use support::*;

#[test]
fn truncate_all_boundary_shapes_then_reextend_never_exposes_old_bytes() {
    for cut in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK - 1] {
        let root = tempfile::tempdir().unwrap();
        let fs = create(root.path());
        let inode = fs
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let source = bytes(17, 3 * BLOCK + 17);
        fs.write(inode, 0, &source).unwrap();
        fs.setattr(
            inode,
            &SetAttributes {
                size: Some(cut as u64),
                ..Default::default()
            },
        )
        .unwrap();
        drop(fs);
        let fs = open(root.path());
        fs.setattr(
            inode,
            &SetAttributes {
                size: Some(source.len() as u64),
                ..Default::default()
            },
        )
        .unwrap();
        let result = read(&fs, inode);
        assert_eq!(&result[..cut], &source[..cut], "prefix at cut {cut}");
        assert!(
            result[cut..].iter().all(|byte| *byte == 0),
            "stale tail at cut {cut}"
        );
    }
}

#[test]
fn restart_grace_protects_orphans_across_multiple_reclaims_and_new_unlinks() {
    let root = tempfile::tempdir().unwrap();
    let fs = create(root.path());
    let old = fs
        .create_node(1, "old-orphan", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let named = fs
        .create_node(
            1,
            "was-open-before-crash",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    fs.write(old, 0, b"old content").unwrap();
    fs.write(named, 0, b"named content").unwrap();
    fs.open_inode(old).unwrap();
    fs.open_inode(named).unwrap();
    fs.remove(1, "old-orphan").unwrap();
    drop(fs);
    let fs = open(root.path());
    fs.suspend_reclamation();
    assert_eq!(read(&fs, old), b"old content");
    fs.open_inode(old).unwrap();
    fs.close_inode(old).unwrap();
    assert_eq!(read(&fs, old), b"old content");
    fs.open_inode(old).unwrap();
    fs.close_inode(old).unwrap();
    fs.remove(1, "was-open-before-crash").unwrap();
    assert_eq!(read(&fs, named), b"named content");
    fs.open_inode(named).unwrap();
    fs.resume_reclamation();
    let mut cursor = None;
    loop {
        let next = fs.reap_orphans(cursor, 1).unwrap();
        if next.is_none() {
            break;
        }
        cursor = next;
    }
    assert!(matches!(fs.getattr(old), Err(Error::Stale)));
    assert_eq!(read(&fs, named), b"named content");
    fs.close_inode(named).unwrap();
    assert!(matches!(fs.getattr(named), Err(Error::Stale)));
}

#[test]
fn directory_replacement_links_and_cookies_remain_consistent_across_restart() {
    let root = tempfile::tempdir().unwrap();
    let fs = create(root.path());
    let a = fs
        .create_node(1, "a", Kind::Directory, &Default::default(), None)
        .unwrap();
    let b = fs
        .create_node(1, "b", Kind::Directory, &Default::default(), None)
        .unwrap();
    let child = fs
        .create_node(a, "child", Kind::Directory, &Default::default(), None)
        .unwrap();
    let replaced = fs
        .create_node(b, "empty", Kind::Directory, &Default::default(), None)
        .unwrap();
    let inode = fs
        .create_node(child, "file", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"stable inode").unwrap();
    let generation = fs.getattr(inode).unwrap().generation;
    assert_eq!(fs.getattr(1).unwrap().nlink, 4);
    assert_eq!(fs.getattr(a).unwrap().nlink, 3);
    assert_eq!(fs.getattr(b).unwrap().nlink, 3);
    fs.rename(a, "child", b, "empty").unwrap();
    assert_eq!(fs.parent(child).unwrap(), b);
    assert_eq!(fs.getattr(a).unwrap().nlink, 2);
    assert_eq!(fs.getattr(b).unwrap().nlink, 3);
    assert!(matches!(fs.getattr(replaced), Err(Error::Stale)));
    assert!(fs.rename(1, "b", child, "cycle").is_err());
    fs.link(inode, a, "alias").unwrap();
    fs.rename(child, "file", a, "alias").unwrap();
    assert_eq!(fs.lookup(child, "file").unwrap(), inode);
    assert_eq!(fs.lookup(a, "alias").unwrap(), inode);
    assert_eq!(fs.getattr(inode).unwrap().nlink, 2);
    for i in 0..150 {
        fs.create_node(
            a,
            &format!("entry-{i:03}"),
            Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    }
    let mut cursor = 0;
    let mut ids = Vec::new();
    loop {
        let page = fs.readdir(a, cursor, 17).unwrap();
        assert!(page.entries.len() <= 17);
        for entry in page.entries {
            assert!(entry.cookie > cursor);
            cursor = entry.cookie;
            ids.push(entry.inode);
        }
        if page.eof {
            break;
        }
    }
    assert_eq!(ids.len(), 151);
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 151);
    drop(fs);
    let fs = open(root.path());
    assert_eq!(fs.parent(child).unwrap(), b);
    assert_eq!(fs.lookup(b, "empty").unwrap(), child);
    assert_eq!(fs.lookup(child, "file").unwrap(), inode);
    assert_eq!(fs.getattr(inode).unwrap().generation, generation);
    assert_eq!(read(&fs, inode), b"stable inode");
}

struct FaultBlob {
    inner: BlobStore,
    prepares: AtomicUsize,
    fail_prepare: AtomicUsize,
    fail_finalize: AtomicBool,
    fail_abort: AtomicBool,
    last_receipt: Mutex<Option<PreparedReceipt>>,
    wrong_receipt: AtomicBool,
}
impl BlobPort for FaultBlob {
    fn prepare(
        &self,
        d: DatasetId,
        o: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        let mut result = self.inner.prepare(d, o, input)?;
        *self.last_receipt.lock().unwrap() = Some(result.clone());
        let count = self.prepares.fetch_add(1, Ordering::SeqCst) + 1;
        if count == self.fail_prepare.load(Ordering::SeqCst) {
            return Err(model::Error::OutcomeUnknown(
                "injected lost prepare response".into(),
            ));
        }
        if self.wrong_receipt.load(Ordering::SeqCst) {
            result.operation_id = OperationId(o.0.checked_add(1).unwrap());
        }
        Ok(result)
    }
    fn read_range(&self, r: &PreparedReceipt, o: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        if n > BLOCK as u64 {
            return Err(model::Error::InvalidArgument(
                "test Blob range exceeds one block",
            ));
        }
        self.inner.read_range(r, o, n, w)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        if self.fail_abort.load(Ordering::SeqCst) && matches!(d, OperationDecision::Aborted(_)) {
            return Err(model::Error::ResourceExhausted(
                "injected abort admission failure".into(),
            ));
        }
        if self.fail_finalize.load(Ordering::SeqCst) && matches!(d, OperationDecision::Committed(_))
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "injected finalize failure",
            )
            .into());
        }
        self.inner.apply_decision(d)
    }
}
fn fault_fs(root: &std::path::Path) -> (FileSystem<MetadataStore, FaultBlob>, Arc<FaultBlob>) {
    let metadata = Arc::new(MetadataStore::create(root.join("allocator.redb"), CACHE).unwrap());
    let blob = Arc::new(FaultBlob {
        inner: BlobStore::create(root.join("blob")).unwrap(),
        prepares: AtomicUsize::new(0),
        fail_prepare: AtomicUsize::new(0),
        fail_finalize: AtomicBool::new(false),
        fail_abort: AtomicBool::new(false),
        last_receipt: Mutex::new(None),
        wrong_receipt: AtomicBool::new(false),
    });
    let fs = FileSystem::create(
        root.join("filesystem.redb"),
        DATASET,
        metadata,
        blob.clone(),
        CACHE,
    )
    .unwrap();
    (fs, blob)
}

#[test]
fn files_reads_preserve_block_ranges_for_a_bounded_blob_port() {
    let root = tempfile::tempdir().unwrap();
    let (fs, _) = fault_fs(root.path());
    let source = bytes(17, 3 * BLOCK + 23);
    let (attrs, _) = fs
        .replace_object(
            fs.root(),
            "bounded",
            &mut source.as_slice(),
            filesystem::model::EntryCondition::Any,
            &[],
        )
        .unwrap();
    let mut output = vec![0; 3 * BLOCK];
    assert_eq!(fs.read(attrs.inode, 17, &mut output).unwrap(), output.len());
    assert_eq!(output, source[17..17 + output.len()]);
}

#[test]
fn prepared_block_failure_keeps_entire_previous_mapping_and_size() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"old").unwrap();
    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(2, Ordering::SeqCst);
    assert!(fs.write(inode, 0, &bytes(19, 2 * BLOCK)).is_err());
    assert_eq!(fs.getattr(inode).unwrap().size, 3);
    let mut read = [0; 3];
    fs.read(inode, 0, &mut read).unwrap();
    assert_eq!(&read, b"old");
    assert!(fs.scan_pending_roots(None, 128).unwrap().is_empty());
    drop(fs);
    drop(blob);
    let fs = open(root.path());
    assert_eq!(support::read(&fs, inode), b"old");
}

#[test]
fn durable_mapping_remains_readable_when_finalize_notification_fails() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    blob.fail_finalize.store(true, Ordering::SeqCst);
    let payload = bytes(23, BLOCK + 37);
    assert_eq!(fs.write(inode, 0, &payload).unwrap(), payload.len());
    let mut output = vec![0; payload.len()];
    assert_eq!(fs.read(inode, 0, &mut output).unwrap(), payload.len());
    assert_eq!(output, payload);
    assert_eq!(fs.scan_pending_roots(None, 128).unwrap().len(), 2);
    assert!(fs.reconcile().is_err());
    blob.fail_finalize.store(false, Ordering::SeqCst);
    assert_eq!(fs.reconcile().unwrap(), 2);
    assert!(fs.scan_pending_roots(None, 128).unwrap().is_empty());
    drop(fs);
    drop(blob);
    let fs = open(root.path());
    assert_eq!(read(&fs, inode), payload);
}

#[test]
fn concurrent_disjoint_writes_preserve_shared_block_updates() {
    let root = tempfile::tempdir().unwrap();
    let fs = Arc::new(create(root.path()));
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    let barrier = Arc::new(Barrier::new(5));
    let mut workers = Vec::new();
    for part in 0..4 {
        let fs = fs.clone();
        let barrier = barrier.clone();
        workers.push(thread::spawn(move || {
            barrier.wait();
            for version in 1..=4 {
                let bytes = vec![(part * 10 + version) as u8; 4096];
                fs.write(inode, part * 4096, &bytes).unwrap();
            }
        }));
    }
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    let result = read(&fs, inode);
    for part in 0..4 {
        assert!(
            result[part * 4096..(part + 1) * 4096]
                .iter()
                .all(|byte| *byte == (part * 10 + 4) as u8)
        );
    }
}

#[test]
fn failed_abort_notification_is_retained_and_retried_without_losing_old_data() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, b"old").unwrap();
    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(1, Ordering::SeqCst);
    blob.fail_abort.store(true, Ordering::SeqCst);
    assert!(fs.write(inode, 0, &bytes(41, BLOCK)).is_err());
    let prepared = blob.last_receipt.lock().unwrap().clone().unwrap();
    blob.inner
        .read_range(&prepared, 0, prepared.logical_bytes, &mut io::sink())
        .unwrap();
    assert!(fs.reconcile().is_err());
    let mut old = [0; 3];
    fs.read(inode, 0, &mut old).unwrap();
    assert_eq!(&old, b"old");
    blob.fail_abort.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    assert!(
        blob.inner
            .read_range(&prepared, 0, 0, &mut io::sink())
            .is_err()
    );
    drop(fs);
    drop(blob);
    assert_eq!(read(&open(root.path()), inode), b"old");
}

#[test]
fn corrupted_blob_payload_is_never_returned_as_successful_filesystem_data() {
    use std::{
        fs::OpenOptions,
        io::{Seek, SeekFrom},
    };
    let root = tempfile::tempdir().unwrap();
    let filesystem = create(root.path());
    let inode = filesystem
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    filesystem
        .write(inode, 0, &bytes(43, BLOCK * 2 + 17))
        .unwrap();
    let generation = std::fs::read_dir(root.path().join("blob/data"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let pack = std::fs::read_dir(generation.join("packs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "pack"))
        .unwrap();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(pack)
        .unwrap();
    file.seek(SeekFrom::End(-1)).unwrap();
    let mut byte = [0; 1];
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 1;
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(&byte).unwrap();
    file.sync_all().unwrap();
    let mut output = vec![0; BLOCK * 2 + 17];
    assert!(matches!(
        filesystem.read(inode, 0, &mut output),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));
    drop(filesystem);
    let filesystem = open(root.path());
    assert!(matches!(
        filesystem.read(inode, 0, &mut output),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));
}

#[test]
fn misrouted_receipt_cannot_publish_or_abort_the_next_allocated_operation() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());
    let inode = fs
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    blob.wrong_receipt.store(true, Ordering::SeqCst);
    assert!(fs.write(inode, 0, b"wrong receipt").is_err());
    assert_eq!(fs.getattr(inode).unwrap().size, 0);
    blob.wrong_receipt.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    fs.write(inode, 0, b"valid retry").unwrap();
    let mut output = [0; 11];
    fs.read(inode, 0, &mut output).unwrap();
    assert_eq!(&output, b"valid retry");
}

mod atomic_write {
    use super::support::BLOCK as BLOCK_BYTES;
    use contracts::BlobPort;
    use filesystem::{AtomicBlockPlan, AtomicBlockWriter, FileSystem, model::*};
    use model::{DatasetId, OperationId, PreparedReceipt};
    use std::{
        io::Cursor,
        sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicU64, AtomicUsize, Ordering},
            mpsc,
        },
        thread,
        time::{Duration, Instant},
    };

    type Files = FileSystem<metadata::MetadataStore, blob::BlobStore>;
    const DATASET: DatasetId = DatasetId(42);
    fn fixture(root: &std::path::Path) -> (Files, Arc<volume::Store>, Arc<blob::BlobStore>) {
        fixture_with_limits(root, volume::Limits::default())
    }
    fn fixture_with_limits(
        root: &std::path::Path,
        mut limits: volume::Limits,
    ) -> (Files, Arc<volume::Store>, Arc<blob::BlobStore>) {
        limits.cache_bytes = 0;
        let group =
            volume::device::Group::create_image(root.join("raw.img"), 64 * 1024 * 1024).unwrap();
        let store = Arc::new(volume::Store::new(group, limits).unwrap());
        let database = kv::Database::raw(store.clone(), b"filesystem-test").unwrap();
        let metadata = Arc::new(
            metadata::MetadataStore::create(root.join("metadata.redb"), 1024 * 1024).unwrap(),
        );
        let blob = Arc::new(blob::BlobStore::create(root.join("blob")).unwrap());
        let files = FileSystem::initialize(database, DATASET, metadata, blob.clone()).unwrap();
        (files, store, blob)
    }
    #[derive(Default)]
    struct Observation {
        pointers: Vec<usize>,
        bytes: Vec<Vec<u8>>,
        reserved: usize,
    }
    struct Encoder {
        blob: Arc<blob::BlobStore>,
        store: Arc<volume::Store>,
        next: AtomicU64,
        reject: bool,
        corrupt_receipt: AtomicUsize,
        max_blocks: AtomicUsize,
        observed: Mutex<Observation>,
    }
    const BAD_PAIR_TABLE: kv::TableDefinition<u64, u64> =
        kv::TableDefinition::new("bad-pair-publisher");
    struct Plan {
        receipts: Vec<PreparedReceipt>,
        dirty_before_reject: bool,
    }
    impl AtomicBlockPlan for Plan {
        fn publish(&self, tx: &kv::WriteTransaction<'_>) -> Result<Vec<PreparedReceipt>> {
            if self.dirty_before_reject {
                tx.open_table(BAD_PAIR_TABLE)
                    .map_err(|_| Error::Resource)?
                    .insert(1, 1)
                    .map_err(|_| Error::Resource)?;
            }
            Ok(self.receipts.clone())
        }
    }
    impl AtomicBlockWriter for Encoder {
        fn max_batch_blocks(&self) -> usize {
            self.max_blocks.load(Ordering::Relaxed)
        }
        fn prepare_stream(
            &self,
            dataset: DatasetId,
            operation: OperationId,
            input: &mut dyn std::io::Read,
        ) -> Result<PreparedReceipt> {
            self.blob
                .prepare(dataset, operation, input)
                .map_err(Error::Storage)
        }
        fn encode(&self, dataset: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
            if self.reject {
                *self.observed.lock().unwrap() = Observation {
                    pointers: blocks.iter().map(|block| block.as_ptr() as usize).collect(),
                    bytes: blocks.iter().map(|block| block.to_vec()).collect(),
                    reserved: self.store.budget_stats().used_bytes,
                };
                return Err(Error::Invalid);
            }
            // Test participant stores payload in the existing reference Blob; native codec publication
            // and same-root payload tests belong to pool/kv. This tests filesystem mapping/locking.
            let mut receipts = Vec::new();
            for block in blocks {
                let operation = OperationId(u128::from(self.next.fetch_add(1, Ordering::Relaxed)));
                receipts.push(
                    self.blob
                        .prepare(dataset, operation, &mut Cursor::new(block))
                        .map_err(Error::Storage)?,
                );
            }
            let corrupt = self.corrupt_receipt.load(Ordering::Relaxed);
            match corrupt {
                1 => receipts.last_mut().unwrap().content_hash.0[0] ^= 1,
                2 => receipts.last_mut().unwrap().dataset_id = DatasetId(999),
                3 => receipts.last_mut().unwrap().logical_bytes -= 1,
                4 => receipts.last_mut().unwrap().operation_id = receipts[0].operation_id,
                5 => {
                    receipts.pop();
                }
                _ => {}
            }
            Ok(Box::new(Plan {
                receipts,
                dirty_before_reject: corrupt != 0,
            }))
        }
    }
    fn encoder(
        blob: Arc<blob::BlobStore>,
        store: Arc<volume::Store>,
        reject: bool,
    ) -> Arc<Encoder> {
        Arc::new(Encoder {
            blob,
            store,
            next: AtomicU64::new(10000),
            reject,
            corrupt_receipt: AtomicUsize::new(0),
            max_blocks: AtomicUsize::new(2),
            observed: Mutex::new(Observation::default()),
        })
    }
    fn read(files: &Files, inode: u64) -> Vec<u8> {
        let mut bytes = vec![0; files.getattr(inode).unwrap().size as usize];
        for (index, chunk) in bytes.chunks_mut(BLOCK_BYTES).enumerate() {
            assert_eq!(
                files
                    .read(inode, (index * BLOCK_BYTES) as u64, chunk)
                    .unwrap(),
                chunk.len()
            );
        }
        bytes
    }

    #[test]
    fn full_blocks_borrow_the_callers_input_and_only_partial_edges_reserve_storage() {
        let root = tempfile::tempdir().unwrap();
        let (files, store, blob) = fixture(root.path());
        let inode = files
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let original = vec![7; 3 * BLOCK_BYTES];
        files.write(inode, 0, &original).unwrap();
        let encoder = encoder(blob, store.clone(), true);
        let files = files.with_atomic_writer(encoder.clone()).unwrap();
        let baseline = store.budget_stats().used_bytes;
        let input = vec![9; 2 * BLOCK_BYTES];
        assert!(matches!(
            files.write_pair(
                inode,
                0,
                &input[..BLOCK_BYTES],
                BLOCK_BYTES as u64,
                &input[BLOCK_BYTES..]
            ),
            Err(Error::Invalid)
        ));
        {
            let seen = encoder.observed.lock().unwrap();
            assert_eq!(
                seen.pointers,
                vec![
                    input.as_ptr() as usize,
                    input[BLOCK_BYTES..].as_ptr() as usize
                ]
            );
            assert_eq!(
                seen.reserved, baseline,
                "pair borrows both inputs without owned blocks"
            );
        }
        // The aligned single-block path must pass the original slice through too.
        assert!(matches!(
            files.write(inode, BLOCK_BYTES as u64, &input[..BLOCK_BYTES]),
            Err(Error::Invalid)
        ));
        {
            let seen = encoder.observed.lock().unwrap();
            assert_eq!(seen.pointers, vec![input.as_ptr() as usize]);
            assert_eq!(seen.bytes, vec![vec![9; BLOCK_BYTES]]);
            assert_eq!(seen.reserved, baseline);
        }
        assert!(matches!(files.write(inode, 0, &input), Err(Error::Invalid)));
        {
            let seen = encoder.observed.lock().unwrap();
            assert_eq!(
                seen.pointers,
                vec![
                    input.as_ptr() as usize,
                    input[BLOCK_BYTES..].as_ptr() as usize
                ]
            );
            assert_eq!(seen.bytes, vec![vec![9; BLOCK_BYTES], vec![9; BLOCK_BYTES]]);
            assert_eq!(
                seen.reserved, baseline,
                "full coverage needs no owned staging blocks"
            );
        }
        assert!(matches!(files.write(inode, 3, &input), Err(Error::Invalid)));
        {
            let seen = encoder.observed.lock().unwrap();
            assert_eq!(seen.pointers[1], input[BLOCK_BYTES - 3..].as_ptr() as usize);
            assert_eq!(seen.bytes.len(), 3);
            assert_eq!(&seen.bytes[0][..3], &[7; 3]);
            assert!(seen.bytes[0][3..].iter().all(|byte| *byte == 9));
            assert!(seen.bytes[1].iter().all(|byte| *byte == 9));
            assert_eq!(&seen.bytes[2][..3], &[9; 3]);
            assert!(seen.bytes[2][3..].iter().all(|byte| *byte == 7));
            assert_eq!(seen.reserved, baseline + 2 * BLOCK_BYTES);
        }
        assert_eq!(store.budget_stats().used_bytes, baseline);
        assert_eq!(
            read(&files, inode),
            original,
            "rejected plans cannot publish modified data"
        );
    }

    #[test]
    fn pair_fallback_has_no_effects_and_bad_receipt_aborts_publisher_mutations() {
        let root = tempfile::tempdir().unwrap();
        let (files, store, blob) = fixture(root.path());
        let inode = files
            .create_node(1, "pair", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let bytes = vec![7; 2 * BLOCK_BYTES];
        files.write(inode, 0, &bytes).unwrap();
        let before = store.generation().unwrap();
        // The native KV facade without an atomic blob participant is still a fallback.
        assert_eq!(
            files
                .write_pair(
                    inode,
                    0,
                    &bytes[..BLOCK_BYTES],
                    BLOCK_BYTES as u64,
                    &bytes[..BLOCK_BYTES]
                )
                .unwrap(),
            None
        );
        let participant = encoder(blob, store.clone(), false);
        let files = files.with_atomic_writer(participant.clone()).unwrap();
        assert_eq!(files.max_atomic_write_blocks(), Some(2));
        let four = [
            (0, &bytes[..BLOCK_BYTES]),
            (BLOCK_BYTES as u64, &bytes[..BLOCK_BYTES]),
            ((2 * BLOCK_BYTES) as u64, &bytes[..BLOCK_BYTES]),
            ((3 * BLOCK_BYTES) as u64, &bytes[..BLOCK_BYTES]),
        ];
        assert_eq!(
            files.write_batch(inode, &four).unwrap(),
            None,
            "default participant stays capped at2"
        );
        let baseline = store.budget_stats().used_bytes;
        assert!(files.reserve_write_buffer(0).unwrap().is_none());
        let raw_bytes = 4 * BLOCK_BYTES + 4096;
        let lease = files.reserve_write_buffer(raw_bytes).unwrap().unwrap();
        assert_eq!(store.budget_stats().used_bytes, baseline + raw_bytes);
        drop(lease);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        let pressure = store
            .reserve_memory(store.limits().memory_bytes / 2 - baseline + 1)
            .unwrap();
        let held = store.budget_stats().used_bytes;
        assert!(files.reserve_write_buffer(1).unwrap().is_none());
        assert_eq!(store.budget_stats().used_bytes, held);
        drop(pressure);
        assert_eq!(store.budget_stats().used_bytes, baseline);
        participant.max_blocks.store(4, Ordering::Relaxed);
        assert_eq!(files.max_atomic_write_blocks(), Some(4));
        assert!(files.write_batch(inode, &four[..1]).unwrap().is_none());
        assert!(files.write_batch(inode, &[four[0]; 5]).unwrap().is_none());
        for mode in 1..=5 {
            participant.corrupt_receipt.store(mode, Ordering::Relaxed);
            assert!(matches!(
                files.write_batch(inode, &four),
                Err(Error::Storage(model::Error::Corruption(_)))
            ));
            assert_eq!(store.generation().unwrap(), before);
            assert_eq!(read(&files, inode), bytes);
            assert_eq!(store.budget_stats().used_bytes, baseline);
        }
        for (a, first, b, second) in [
            (0, &bytes[..BLOCK_BYTES], 0, &bytes[..BLOCK_BYTES]),
            (
                1,
                &bytes[..BLOCK_BYTES],
                BLOCK_BYTES as u64 * 2,
                &bytes[..BLOCK_BYTES],
            ),
            (
                0,
                &bytes[..BLOCK_BYTES - 1],
                BLOCK_BYTES as u64,
                &bytes[..BLOCK_BYTES],
            ),
            (
                u64::MAX - BLOCK_BYTES as u64 + 1,
                &bytes[..BLOCK_BYTES],
                0,
                &bytes[..BLOCK_BYTES],
            ),
        ] {
            assert_eq!(files.write_pair(inode, a, first, b, second).unwrap(), None);
        }
        assert_eq!(store.generation().unwrap(), before);
        participant.corrupt_receipt.store(1, Ordering::Relaxed);
        assert!(matches!(
            files.write_pair(
                inode,
                0,
                &bytes[..BLOCK_BYTES],
                BLOCK_BYTES as u64,
                &bytes[..BLOCK_BYTES]
            ),
            Err(Error::Storage(model::Error::Corruption(_)))
        ));
        assert_eq!(store.generation().unwrap(), before);
        assert_eq!(read(&files, inode), bytes);
        let database = kv::Database::raw(store.clone(), b"filesystem-test").unwrap();
        assert!(
            database
                .begin_read()
                .unwrap()
                .open_table(BAD_PAIR_TABLE)
                .is_err(),
            "publisher table creation must roll back too"
        );
        assert_eq!(store.activity().transactions, 0);
        assert_eq!(store.activity().write_waiters, 0);

        let root = tempfile::tempdir().unwrap();
        let (files, store, blob) = fixture_with_limits(
            root.path(),
            volume::Limits {
                memory_bytes: 16 << 20,
                ..Default::default()
            },
        );
        let participant = encoder(blob, store.clone(), true);
        let files = files.with_atomic_writer(participant.clone()).unwrap();
        let before = store.generation().unwrap();
        assert_eq!(files.max_atomic_write_blocks(), None);
        let used = store.budget_stats().used_bytes;
        assert!(files.reserve_write_buffer(4096).unwrap().is_none());
        assert_eq!(store.budget_stats().used_bytes, used);
        assert_eq!(
            files
                .write_pair(
                    1,
                    0,
                    &bytes[..BLOCK_BYTES],
                    BLOCK_BYTES as u64,
                    &bytes[..BLOCK_BYTES]
                )
                .unwrap(),
            None
        );
        assert!(
            participant.observed.lock().unwrap().bytes.is_empty(),
            "small limits fall back before encode"
        );
        assert_eq!(store.generation().unwrap(), before);
    }

    #[test]
    fn no_truncate_intent_waits_only_for_a_read_view_not_writer_admission() {
        let root = tempfile::tempdir().unwrap();
        let (files, store, blob) = fixture(root.path());
        let inode = files
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let files = Arc::new(
            files
                .with_atomic_writer(encoder(blob, store.clone(), true))
                .unwrap(),
        );
        let held = store.begin_write().unwrap();
        let generation = held.generation();
        let worker_files = files.clone();
        let (done, finished) = mpsc::channel();
        let worker = thread::spawn(move || {
            done.send(worker_files.write(inode, 0, &vec![1; BLOCK_BYTES]))
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let activity = store.activity();
            if activity.read_views != 0 || activity.write_waiters != 0 {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let activity = store.activity();
        assert_eq!(activity.transactions, 1);
        assert_eq!(
            activity.write_waiters, 0,
            "absent marker must not join the writer queue"
        );
        assert_eq!(activity.read_views, 1);
        drop(held);
        assert!(matches!(
            finished.recv_timeout(Duration::from_secs(2)).unwrap(),
            Err(Error::Invalid)
        ));
        worker.join().unwrap();
        assert_eq!(store.generation().unwrap(), generation);
        assert_eq!(store.activity().write_waiters, 0);
    }

    #[test]
    fn atomic_full_and_partial_disjoint_writes_then_truncate_preserve_other_bytes() {
        let root = tempfile::tempdir().unwrap();
        let (files, store, blob) = fixture(root.path());
        let inode = files
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let files = Arc::new(
            files
                .with_atomic_writer(encoder(blob, store.clone(), false))
                .unwrap(),
        );
        let before = store.generation().unwrap();
        let barrier = Arc::new(Barrier::new(5));
        let mut workers = Vec::new();
        for part in 0..4 {
            let files = files.clone();
            let barrier = barrier.clone();
            workers.push(thread::spawn(move || {
                barrier.wait();
                for version in 1..=3 {
                    files
                        .write(inode, part * 4096, &vec![(part * 10 + version) as u8; 4096])
                        .unwrap();
                }
                files
                    .write(
                        inode,
                        (part + 1) * BLOCK_BYTES as u64,
                        &vec![(part + 100) as u8; BLOCK_BYTES],
                    )
                    .unwrap();
            }));
        }
        barrier.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(store.generation().unwrap(), before + 16);
        let mut expected = vec![0; 5 * BLOCK_BYTES];
        for part in 0..4 {
            expected[part * 4096..(part + 1) * 4096].fill((part * 10 + 3) as u8);
            expected[(part + 1) * BLOCK_BYTES..(part + 2) * BLOCK_BYTES].fill((part + 100) as u8);
        }
        assert_eq!(read(&files, inode), expected);
        files
            .setattr(
                inode,
                &SetAttributes {
                    size: Some((BLOCK_BYTES + 5) as u64),
                    ..Default::default()
                },
            )
            .unwrap();
        files
            .setattr(
                inode,
                &SetAttributes {
                    size: Some(expected.len() as u64),
                    ..Default::default()
                },
            )
            .unwrap();
        expected[BLOCK_BYTES + 5..].fill(0);
        assert_eq!(read(&files, inode), expected);
        assert_eq!(store.activity().transactions, 0);
        assert_eq!(store.activity().write_waiters, 0);
    }
}
