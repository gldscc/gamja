use crate::support::{self, *};
use contracts::BlobPort;
use filesystem::{
    AtomicBlockPlan, AtomicBlockWriter, FileSystem,
    model::{Error, Kind, SetAttributes},
};
use metadata::MetadataStore;
use model::{DatasetId, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{self, Cursor, Read, Write},
    path::Path,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
};

struct FaultBlob {
    inner: TestBlob,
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

fn fault_fs(root: &Path) -> (FileSystem<MetadataStore, FaultBlob>, Arc<FaultBlob>) {
    let store = create_store(root);
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(FaultBlob {
        inner: TestBlob::new(store.clone()),
        prepares: AtomicUsize::new(0),
        fail_prepare: AtomicUsize::new(0),
        fail_finalize: AtomicBool::new(false),
        fail_abort: AtomicBool::new(false),
        last_receipt: Mutex::new(None),
        wrong_receipt: AtomicBool::new(false),
    });
    let fs = FileSystem::initialize(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        metadata,
        blob.clone(),
    )
    .unwrap();
    (fs, blob)
}

#[test]
fn corrupted_blob_payload_is_never_returned_as_successful_filesystem_data() {
    let root = tempfile::tempdir().unwrap();
    let (filesystem, blob) = create_with_blob(root.path());
    let inode = filesystem
        .create_node(1, "file", Kind::File, &Default::default(), None)
        .unwrap();
    filesystem
        .write(inode, 0, &bytes(43, BLOCK * 2 + 17))
        .unwrap();
    blob.corrupt_first_slice();
    let mut output = vec![0; BLOCK * 2 + 17];
    assert!(matches!(
        filesystem.read(inode, 0, &mut output),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));
    drop(filesystem);
    drop(blob);
    let filesystem = open(root.path());
    assert!(matches!(
        filesystem.read(inode, 0, &mut output),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));
}

#[test]
fn truncate_all_boundary_shapes_then_reextend_never_exposes_old_bytes() {
    let cuts = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK - 1];
    let source = bytes(17, 3 * BLOCK + 17);
    let root = tempfile::tempdir().unwrap();
    let fs = create(root.path());
    let mut inodes = Vec::with_capacity(cuts.len());
    for (idx, cut) in cuts.into_iter().enumerate() {
        let inode = fs
            .create_node(
                1,
                &format!("file-{idx}"),
                Kind::File,
                &SetAttributes::default(),
                None,
            )
            .unwrap();
        fs.write(inode, 0, &source).unwrap();
        fs.setattr(
            inode,
            &SetAttributes {
                size: Some(cut as u64),
                ..Default::default()
            },
        )
        .unwrap();
        inodes.push((inode, cut));
    }
    drop(fs);
    let fs = open(root.path());
    for (inode, cut) in inodes {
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
fn prepared_block_failure_and_decision_reconcile_preserve_previous_state() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());

    // 1. Multi-block reads preserve per-block range bounds for a bounded BlobPort.
    let bounded_source = bytes(17, 3 * BLOCK + 23);
    let (bounded_attrs, _) = fs
        .replace_object(
            fs.root(),
            "bounded",
            &mut bounded_source.as_slice(),
            filesystem::model::EntryCondition::Any,
            &[],
        )
        .unwrap();
    let mut bounded_out = vec![0; 3 * BLOCK];
    assert_eq!(
        fs.read(bounded_attrs.inode, 17, &mut bounded_out).unwrap(),
        bounded_out.len()
    );
    assert_eq!(bounded_out, bounded_source[17..17 + bounded_out.len()]);

    // 2. Multi-block prepare failure rolls back completely, preserving old mapping and size.
    let rollback = fs
        .create_node(1, "rollback", Kind::File, &Default::default(), None)
        .unwrap();
    fs.write(rollback, 0, b"old").unwrap();
    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(2, Ordering::SeqCst);
    assert!(fs.write(rollback, 0, &bytes(19, 2 * BLOCK)).is_err());
    assert_eq!(fs.getattr(rollback).unwrap().size, 3);
    let mut old_buf = [0; 3];
    fs.read(rollback, 0, &mut old_buf).unwrap();
    assert_eq!(&old_buf, b"old");
    assert!(fs.scan_pending_roots(None, 128).unwrap().is_empty());

    // 3. Failed abort notification is retained and retried until reconcile clears it.
    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(1, Ordering::SeqCst);
    blob.fail_abort.store(true, Ordering::SeqCst);
    assert!(fs.write(rollback, 0, &bytes(41, BLOCK)).is_err());
    let prepared = blob.last_receipt.lock().unwrap().clone().unwrap();
    blob.inner
        .read_range(&prepared, 0, prepared.logical_bytes, &mut io::sink())
        .unwrap();
    assert!(fs.reconcile().is_err());
    fs.read(rollback, 0, &mut old_buf).unwrap();
    assert_eq!(&old_buf, b"old");
    blob.fail_prepare.store(0, Ordering::SeqCst);
    blob.fail_abort.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    assert!(
        blob.inner
            .read_range(&prepared, 0, 0, &mut io::sink())
            .is_err()
    );

    // 4. Failed finalize notification keeps durable mapping readable until reconcile succeeds.
    let finalized = fs
        .create_node(1, "finalized", Kind::File, &Default::default(), None)
        .unwrap();
    blob.fail_finalize.store(true, Ordering::SeqCst);
    let payload = bytes(23, BLOCK + 37);
    assert_eq!(fs.write(finalized, 0, &payload).unwrap(), payload.len());
    let mut output = vec![0; payload.len()];
    assert_eq!(fs.read(finalized, 0, &mut output).unwrap(), payload.len());
    assert_eq!(output, payload);
    assert_eq!(fs.scan_pending_roots(None, 128).unwrap().len(), 2);
    assert!(fs.reconcile().is_err());
    blob.fail_finalize.store(false, Ordering::SeqCst);
    assert_eq!(fs.reconcile().unwrap(), 2);
    assert!(fs.scan_pending_roots(None, 128).unwrap().is_empty());

    drop(fs);
    drop(blob);
    let fs = open(root.path());
    assert_eq!(support::read(&fs, rollback), b"old");
    assert_eq!(support::read(&fs, finalized), payload);
}

#[test]
fn misrouted_receipt_and_restart_orphan_grace_protect_live_state() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = fault_fs(root.path());

    // 1. Misrouted receipt cannot publish or abort the next allocated operation.
    let retry_inode = fs
        .create_node(1, "retry", Kind::File, &Default::default(), None)
        .unwrap();
    blob.wrong_receipt.store(true, Ordering::SeqCst);
    assert!(fs.write(retry_inode, 0, b"wrong receipt").is_err());
    assert_eq!(fs.getattr(retry_inode).unwrap().size, 0);
    blob.wrong_receipt.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    fs.write(retry_inode, 0, b"valid retry").unwrap();

    // 2. Restart grace protects open-unlinked orphans across multiple open/close cycles and new unlinks.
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
    drop(blob);

    let fs = open(root.path());
    assert_eq!(read(&fs, retry_inode), b"valid retry");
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
fn concurrent_disjoint_writes_and_atomic_batch_rollback() {
    #[derive(Default)]
    struct Observation {
        pointers: Vec<usize>,
        bytes: Vec<Vec<u8>>,
        reserved: usize,
    }
    struct Encoder {
        blob: Arc<TestBlob>,
        store: Arc<volume::Store>,
        next: AtomicU64,
        reject: AtomicBool,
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
        fn publish(
            &self,
            tx: &kv::WriteTransaction<'_>,
        ) -> filesystem::model::Result<Vec<PreparedReceipt>> {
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
            input: &mut dyn Read,
        ) -> filesystem::model::Result<PreparedReceipt> {
            self.blob
                .prepare(dataset, operation, input)
                .map_err(Error::Storage)
        }
        fn encode(
            &self,
            dataset: DatasetId,
            blocks: &[&[u8]],
        ) -> filesystem::model::Result<Box<dyn AtomicBlockPlan>> {
            if self.reject.load(Ordering::Relaxed) {
                *self.observed.lock().unwrap() = Observation {
                    pointers: blocks.iter().map(|block| block.as_ptr() as usize).collect(),
                    bytes: blocks.iter().map(|block| block.to_vec()).collect(),
                    reserved: self.store.budget_stats().used_bytes,
                };
                return Err(Error::Invalid);
            }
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

    fn atomic_fixture(
        root: &Path,
        mut limits: volume::Limits,
    ) -> (Fs, Arc<volume::Store>, Arc<TestBlob>) {
        limits.cache_bytes = 0;
        let group =
            volume::device::Group::create_image(root.join("raw.img"), 64 * 1024 * 1024).unwrap();
        let store = Arc::new(volume::Store::new(group, limits).unwrap());
        let database = kv::Database::raw(store.clone(), b"filesystem-test").unwrap();
        let metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap())
                .unwrap(),
        );
        let blob = Arc::new(TestBlob::create(root.join("blob.img")));
        let files = FileSystem::initialize(database, DATASET, metadata, blob.clone()).unwrap();
        (files, store, blob)
    }

    let root = tempfile::tempdir().unwrap();
    let (files, store, blob) = atomic_fixture(root.path(), volume::Limits::default());

    // 1. Non-atomic concurrent disjoint writes preserve shared block updates.
    let shared_inode = files
        .create_node(1, "shared", Kind::File, &Default::default(), None)
        .unwrap();
    let files = Arc::new(files);
    let barrier = Arc::new(Barrier::new(5));
    let mut workers = Vec::new();
    for part in 0..4u64 {
        let fs = files.clone();
        let barrier = barrier.clone();
        workers.push(thread::spawn(move || {
            barrier.wait();
            for version in 1..=3 {
                let data = vec![(part * 10 + version) as u8; 4096];
                fs.write(shared_inode, part * 4096, &data).unwrap();
            }
        }));
    }
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    let shared_bytes = read(&files, shared_inode);
    for part in 0..4usize {
        assert!(
            shared_bytes[part * 4096..(part + 1) * 4096]
                .iter()
                .all(|byte| *byte == (part * 10 + 3) as u8)
        );
    }
    let files = Arc::try_unwrap(files).ok().unwrap();

    // 2. Without atomic writer, write_pair falls back with no effects; with atomic writer,
    // full blocks borrow caller input with zero extra reservation and partial edges reserve 2*BLOCK.
    let inode = files
        .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let original = vec![7; 3 * BLOCK];
    files.write(inode, 0, &original).unwrap();
    let before = store.generation().unwrap();
    assert_eq!(
        files
            .write_pair(
                inode,
                0,
                &original[..BLOCK],
                BLOCK as u64,
                &original[..BLOCK]
            )
            .unwrap(),
        None
    );
    let participant = Arc::new(Encoder {
        blob: blob.clone(),
        store: store.clone(),
        next: AtomicU64::new(10_000),
        reject: AtomicBool::new(true),
        corrupt_receipt: AtomicUsize::new(0),
        max_blocks: AtomicUsize::new(2),
        observed: Mutex::new(Observation::default()),
    });
    let files = files.with_atomic_writer(participant.clone()).unwrap();
    let baseline = store.budget_stats().used_bytes;
    let input = vec![9; 2 * BLOCK];
    assert!(matches!(
        files.write_pair(inode, 0, &input[..BLOCK], BLOCK as u64, &input[BLOCK..]),
        Err(Error::Invalid)
    ));
    {
        let seen = participant.observed.lock().unwrap();
        assert_eq!(
            seen.pointers,
            vec![input.as_ptr() as usize, input[BLOCK..].as_ptr() as usize]
        );
        assert_eq!(seen.reserved, baseline);
    }
    assert!(matches!(files.write(inode, 3, &input), Err(Error::Invalid)));
    {
        let seen = participant.observed.lock().unwrap();
        assert_eq!(seen.pointers[1], input[BLOCK - 3..].as_ptr() as usize);
        assert_eq!(seen.bytes.len(), 3);
        assert_eq!(&seen.bytes[0][..3], &[7; 3]);
        assert_eq!(&seen.bytes[2][..3], &[9; 3]);
        assert_eq!(seen.reserved, baseline + 2 * BLOCK);
    }
    assert_eq!(store.budget_stats().used_bytes, baseline);
    assert_eq!(read(&files, inode), original);

    // 3. Batch limits, memory lease pressure, and corrupt receipts abort all publisher mutations.
    participant.reject.store(false, Ordering::Relaxed);
    assert_eq!(files.max_atomic_write_blocks(), Some(2));
    let four = [
        (0, &original[..BLOCK]),
        (BLOCK as u64, &original[..BLOCK]),
        ((2 * BLOCK) as u64, &original[..BLOCK]),
        ((3 * BLOCK) as u64, &original[..BLOCK]),
    ];
    assert_eq!(files.write_batch(inode, &four).unwrap(), None);
    let lease = files
        .reserve_write_buffer(4 * BLOCK + 4096)
        .unwrap()
        .unwrap();
    assert_eq!(store.budget_stats().used_bytes, baseline + 4 * BLOCK + 4096);
    drop(lease);
    let pressure = store
        .reserve_memory(store.limits().memory_bytes / 2 - baseline + 1)
        .unwrap();
    assert!(files.reserve_write_buffer(1).unwrap().is_none());
    drop(pressure);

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
        assert_eq!(read(&files, inode), original);
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }
    let database = kv::Database::raw(store.clone(), b"filesystem-test").unwrap();
    assert!(
        database
            .begin_read()
            .unwrap()
            .open_table(BAD_PAIR_TABLE)
            .is_err(),
        "publisher table creation must roll back too"
    );
    participant.corrupt_receipt.store(0, Ordering::Relaxed);

    // 4. Atomic concurrent partial + full disjoint writes followed by truncate preserve bytes.
    let atomic_inode = files
        .create_node(1, "atomic", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let files = Arc::new(files);
    let gen_before = store.generation().unwrap();
    let barrier = Arc::new(Barrier::new(5));
    let mut workers = Vec::new();
    for part in 0..4u64 {
        let files = files.clone();
        let barrier = barrier.clone();
        workers.push(thread::spawn(move || {
            barrier.wait();
            for version in 1..=3 {
                files
                    .write(
                        atomic_inode,
                        part * 4096,
                        &vec![(part * 10 + version) as u8; 4096],
                    )
                    .unwrap();
            }
            files
                .write(
                    atomic_inode,
                    (part + 1) * BLOCK as u64,
                    &vec![(part + 100) as u8; BLOCK],
                )
                .unwrap();
        }));
    }
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(store.generation().unwrap(), gen_before + 16);
    let mut expected = vec![0; 5 * BLOCK];
    for part in 0..4usize {
        expected[part * 4096..(part + 1) * 4096].fill((part * 10 + 3) as u8);
        expected[(part + 1) * BLOCK..(part + 2) * BLOCK].fill((part + 100) as u8);
    }
    assert_eq!(read(&files, atomic_inode), expected);
    files
        .setattr(
            atomic_inode,
            &SetAttributes {
                size: Some((BLOCK + 5) as u64),
                ..Default::default()
            },
        )
        .unwrap();
    files
        .setattr(
            atomic_inode,
            &SetAttributes {
                size: Some(expected.len() as u64),
                ..Default::default()
            },
        )
        .unwrap();
    expected[BLOCK + 5..].fill(0);
    assert_eq!(read(&files, atomic_inode), expected);
    assert_eq!(store.activity().transactions, 0);
    assert_eq!(store.activity().write_waiters, 0);

    // 5. Small memory budget falls back before encode.
    let small_root = tempfile::tempdir().unwrap();
    let (small_files, small_store, small_blob) = atomic_fixture(
        small_root.path(),
        volume::Limits::for_memory_budget(16 << 20).unwrap(),
    );
    let small_encoder = Arc::new(Encoder {
        blob: small_blob,
        store: small_store.clone(),
        next: AtomicU64::new(1),
        reject: AtomicBool::new(true),
        corrupt_receipt: AtomicUsize::new(0),
        max_blocks: AtomicUsize::new(2),
        observed: Mutex::new(Observation::default()),
    });
    let small_files = small_files
        .with_atomic_writer(small_encoder.clone())
        .unwrap();
    assert_eq!(small_files.max_atomic_write_blocks(), None);
    assert!(small_files.reserve_write_buffer(4096).unwrap().is_none());
    assert_eq!(
        small_files
            .write_pair(1, 0, &original[..BLOCK], BLOCK as u64, &original[..BLOCK])
            .unwrap(),
        None
    );
    assert!(small_encoder.observed.lock().unwrap().bytes.is_empty());
}
