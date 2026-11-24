use super::blob::TestBlob;
use crate::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, ApprovedWriteCheck,
    ApprovedWriteOutcome, AtomicBlockPlan, AtomicBlockWriter, BLOCK_BYTES, CowBarrierScope,
    FileSystem, FilesApproval, WriteSource,
    format::{TRUNCATES, backend},
    model::*,
};
use ::model::{
    ChunkId, CommittedObject, DatasetId, ObjectCondition, OperationDecision, OperationId,
    PreparedReceipt, PublicationRequest,
};
use contracts::{
    BlobPort, FileProperty,
    frames::{Bytes, CopyWriter, FrameCredit, FrameSink, VerifiedBlobSource},
    shard::ReadBody,
};
use metadata::MetadataStore;
use std::{
    io::{Cursor, Read, Write},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
};

const DATASET: DatasetId = DatasetId(7);

struct VecPayload(Vec<u8>);

impl ApprovedPayload for VecPayload {
    fn copy_range(
        &self,
        _: &kv::Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        output.write_all(&self.0[offset as usize..(offset + length) as usize])?;
        Ok(())
    }
}

struct MockBlob {
    inner: TestBlob,
    next_op: AtomicU64,
    atomic_encodes: AtomicUsize,
}

impl MockBlob {
    fn new(path: &std::path::Path) -> Arc<Self> {
        Arc::new(Self {
            inner: TestBlob::create(path),
            next_op: AtomicU64::new(10_000),
            atomic_encodes: AtomicUsize::new(0),
        })
    }

    fn prepare_committed(&self, dataset: DatasetId, bytes: &[u8]) -> Result<PreparedReceipt> {
        let operation = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128);
        let receipt = self
            .inner
            .prepare(dataset, operation, &mut Cursor::new(bytes))?;
        let committed = CommittedObject {
            dataset_id: dataset,
            key: format!("filesystem/{}", operation.0),
            generation: 1,
            receipt: receipt.clone(),
        };
        self.inner
            .apply_decision(&OperationDecision::Committed(committed))?;
        Ok(receipt)
    }
}

impl BlobPort for MockBlob {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        Some(self)
    }

    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> ::model::Result<PreparedReceipt> {
        self.inner.prepare(dataset, operation, input)
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        self.inner.read_range(receipt, offset, length, output)
    }

    fn apply_decision(&self, decision: &OperationDecision) -> ::model::Result<()> {
        self.inner.apply_decision(decision)
    }
}

impl VerifiedBlobSource for MockBlob {
    fn read_range_frames(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        let mut writer = CopyWriter(sink);
        self.inner.read_range(receipt, offset, length, &mut writer)
    }
}

struct MockPlan(Vec<PreparedReceipt>);

impl AtomicBlockPlan for MockPlan {
    fn publish(&self, _: &kv::WriteTransaction<'_>) -> Result<Vec<PreparedReceipt>> {
        Ok(self.0.clone())
    }
}

impl AtomicBlockWriter for MockBlob {
    fn prepare_encode(
        &self,
        dataset: DatasetId,
        blocks: &[&[u8]],
    ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
        self.encode(dataset, blocks).map(Some)
    }

    fn encode(&self, dataset: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
        self.atomic_encodes.fetch_add(1, Ordering::Relaxed);
        let receipts = blocks
            .iter()
            .map(|block| self.prepare_committed(dataset, block))
            .collect::<Result<Vec<_>>>()?;
        Ok(Box::new(MockPlan(receipts)))
    }

    fn prepare_stream(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        self.inner
            .prepare(dataset, operation, input)
            .map_err(Error::Storage)
    }
}

struct MockWholeBody {
    blob: Arc<MockBlob>,
    _snapshot: kv::Snapshot,
    receipt: PreparedReceipt,
}

impl ReadBody for MockWholeBody {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        self.blob.read_range(&self.receipt, offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        true
    }

    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        self.blob
            .read_range_frames(&self.receipt, offset, length, sink)
    }
}

#[derive(Default)]
struct VecSink(Vec<u8>);

impl FrameSink for VecSink {
    fn frame_bytes(&self) -> usize {
        BLOCK_BYTES
    }

    fn reserve_credit(&mut self) -> ::model::Result<FrameCredit> {
        Ok(Box::new(()))
    }

    fn push(&mut self, _: FrameCredit, bytes: Bytes) -> ::model::Result<()> {
        self.0.extend_from_slice(&bytes);
        Ok(())
    }
}

type TestFiles = FileSystem<MetadataStore, MockBlob>;

struct PendingEntry {
    inode: u64,
    edit: ApprovedWrite,
    payload: Vec<u8>,
    batch: ApprovedBatch,
}

struct MockApproval {
    store: Arc<volume::Store>,
    blob: Arc<MockBlob>,
    files: OnceLock<Weak<TestFiles>>,
    healthy: AtomicBool,
    in_barrier: AtomicBool,
    pending: Mutex<Vec<PendingEntry>>,
    barriers: Mutex<Vec<CowBarrierScope>>,
    commits: Mutex<Vec<(u64, u64, u32)>>,
    approved_writes: AtomicUsize,
    fallback_writes: AtomicUsize,
    require_healthy_calls: AtomicUsize,
    next_time: AtomicI64,
}

struct BarrierReset<'a>(&'a AtomicBool);
impl Drop for BarrierReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl MockApproval {
    fn new(store: Arc<volume::Store>, blob: Arc<MockBlob>) -> Arc<Self> {
        Arc::new(Self {
            store,
            blob,
            files: OnceLock::new(),
            healthy: AtomicBool::new(true),
            in_barrier: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            barriers: Mutex::new(Vec::new()),
            commits: Mutex::new(Vec::new()),
            approved_writes: AtomicUsize::new(0),
            fallback_writes: AtomicUsize::new(0),
            require_healthy_calls: AtomicUsize::new(0),
            next_time: AtomicI64::new(1_000),
        })
    }

    fn attach_files(&self, files: &Arc<TestFiles>) {
        self.files
            .set(Arc::downgrade(files))
            .expect("attach files once");
    }

    fn files(&self) -> Result<Arc<TestFiles>> {
        self.files
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::Storage(::model::Error::OutcomeUnknown("dropped".into())))
    }

    fn take_barriers(&self) -> Vec<CowBarrierScope> {
        std::mem::take(&mut *self.barriers.lock().unwrap())
    }

    fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    fn settle(&self, scope: CowBarrierScope) -> Result<()> {
        let to_settle: Vec<PendingEntry> = {
            let mut pending = self.pending.lock().unwrap();
            let mut drained = Vec::new();
            let mut kept = Vec::new();
            for entry in pending.drain(..) {
                let matches = match scope {
                    CowBarrierScope::Inode(inode) => entry.inode == inode,
                    CowBarrierScope::Dataset => true,
                };
                if matches {
                    drained.push(entry);
                } else {
                    kept.push(entry);
                }
            }
            *pending = kept;
            drained
        };
        if to_settle.is_empty() {
            return Ok(());
        }
        let files = self.files()?;
        for entry in to_settle {
            let raw = self.store.begin_write()?;
            let tx = files.adopt_journal_checkpoint(raw)?;
            files.stage_approved_write(&tx, entry.edit, |fragment, source| {
                let mut block = [0u8; BLOCK_BYTES];
                match source {
                    Some(WriteSource::Block(receipt)) => {
                        self.blob
                            .read_range(
                                &receipt,
                                0,
                                BLOCK_BYTES as u64,
                                &mut Cursor::new(&mut block[..]),
                            )
                            .map_err(Error::Storage)?;
                    }
                    Some(WriteSource::Base {
                        receipt,
                        offset,
                        visible,
                    }) => {
                        self.blob
                            .read_range(
                                &receipt,
                                offset,
                                visible as u64,
                                &mut Cursor::new(&mut block[..visible]),
                            )
                            .map_err(Error::Storage)?;
                    }
                    None => {}
                }
                let slice = &entry.payload[fragment.payload.clone()];
                block[fragment.within..fragment.within + slice.len()].copy_from_slice(slice);
                self.blob.prepare_committed(DATASET, &block)
            })?;
            tx.into_staged_native()?.commit()?;
        }
        Ok(())
    }
}

impl FilesApproval for MockApproval {
    fn require_healthy(&self) -> ::model::Result<()> {
        self.require_healthy_calls.fetch_add(1, Ordering::Relaxed);
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(::model::Error::OutcomeUnknown(
                "mock approval fenced".into(),
            ))
        }
    }

    fn capture_inode(&self, inode: u64) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        let pending = self.pending.lock().unwrap();
        let snapshot = self.store.snapshot()?;
        let batches: Vec<ApprovedBatch> = pending
            .iter()
            .filter(|entry| entry.inode == inode)
            .map(|entry| entry.batch.clone())
            .collect();
        if batches.is_empty() {
            return Ok((snapshot, None));
        }
        let memory = self.store.reserve_memory(batches.len() * 64 + 64)?;
        Ok((snapshot, ApprovedView::budgeted(batches, memory)))
    }

    fn capture_dataset(&self) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        let pending = self.pending.lock().unwrap();
        let snapshot = self.store.snapshot()?;
        let batches: Vec<ApprovedBatch> = pending.iter().map(|entry| entry.batch.clone()).collect();
        if batches.is_empty() {
            return Ok((snapshot, None));
        }
        let memory = self.store.reserve_memory(batches.len() * 64 + 64)?;
        Ok((snapshot, ApprovedView::budgeted(batches, memory)))
    }

    fn pending_dataset_count(&self) -> ::model::Result<(kv::Snapshot, u64)> {
        let pending = self.pending.lock().unwrap();
        let snapshot = self.store.snapshot()?;
        Ok((snapshot, pending.len() as u64))
    }

    fn write_approved(
        &self,
        inode: u64,
        offset: u64,
        body: &[u8],
        check: ApprovedWriteCheck,
    ) -> Result<ApprovedWriteOutcome> {
        self.require_healthy()?;
        let files = self.files()?;
        let (snapshot, pending) = self.capture_inode(inode)?;
        let timestamp = Time {
            seconds: self.next_time.fetch_add(1, Ordering::Relaxed),
            nanos: 0,
        };
        let Some(edit) = files.describe_approved_write_or_fallback(
            snapshot,
            pending,
            inode,
            offset..offset + body.len() as u64,
            timestamp,
            check,
        )?
        else {
            self.fallback_writes.fetch_add(1, Ordering::Relaxed);
            return Ok(ApprovedWriteOutcome::FallbackCow);
        };
        let payload = body.to_vec();
        let approved = ApprovedEdit::write(edit, Arc::new(VecPayload(payload.clone())))?;
        let mut guard = self.pending.lock().unwrap();
        guard.push(PendingEntry {
            inode,
            edit,
            payload,
            batch: Arc::new([approved]),
        });
        self.approved_writes.fetch_add(1, Ordering::Relaxed);
        Ok(ApprovedWriteOutcome::Written(body.len()))
    }

    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.require_healthy()?;
        self.commits.lock().unwrap().push((inode, offset, count));
        self.files()?.validate_commit(inode, offset, count)
    }

    fn barrier_cow(
        &self,
        scope: CowBarrierScope,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        self.require_healthy()?;
        assert!(
            !self.in_barrier.swap(true, Ordering::SeqCst),
            "nested COW barrier detected for {scope:?}"
        );
        let _reset = BarrierReset(&self.in_barrier);
        self.barriers.lock().unwrap().push(scope);
        self.settle(scope)?;
        run()
    }
}

fn fixture(
    dir: &std::path::Path,
) -> (
    Arc<volume::Store>,
    Arc<MockBlob>,
    Arc<MockApproval>,
    Arc<TestFiles>,
) {
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.join("store.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = MockBlob::new(&dir.join("blob.img"));
    let approval = MockApproval::new(store.clone(), blob.clone());
    let files = Arc::new(
        FileSystem::initialize(
            kv::Database::raw(store.clone(), b"files-approval-test").unwrap(),
            DATASET,
            metadata,
            blob.clone(),
        )
        .unwrap()
        .with_atomic_writer(blob.clone())
        .unwrap()
        .with_native_reads(
            |blob, _, receipt, offset, length, output| {
                blob.read_range(receipt, offset, length, output)
            },
            |blob, snapshot, receipt| {
                Ok(Box::new(MockWholeBody {
                    blob: blob.clone(),
                    _snapshot: snapshot,
                    receipt,
                }))
            },
            |blob, _, receipt, offset, length, sink| {
                blob.read_range_frames(receipt, offset, length, sink)
            },
        )
        .with_approval(approval.clone()),
    );
    approval.attach_files(&files);
    (store, blob, approval, files)
}

#[test]
fn projected_reads_and_live_epoch_reflect_uncheckpointed_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, _blob, approval, files) = fixture(dir.path());

    // Create two whole-base object files: `edited` will get approved writes, `untouched` will not.
    let (edited_initial, edited_hash) = files
        .replace_object(
            files.root(),
            "edited",
            &mut Cursor::new(b"hello world!"),
            EntryCondition::Missing,
            b"meta-edited",
        )
        .unwrap();
    let (untouched_attrs, untouched_hash) = files
        .replace_object(
            files.root(),
            "untouched",
            &mut Cursor::new(b"stable bytes"),
            EntryCondition::Missing,
            b"meta-untouched",
        )
        .unwrap();
    approval.take_barriers();
    let epoch_before = files.live_epoch().unwrap();

    // Two uncheckpointed approved writes on `edited`: partial overwrite + EOF extension.
    assert_eq!(
        files
            .write_checked(edited_initial.inode, edited_initial.generation, 6, b"GAMJA")
            .unwrap(),
        5
    );
    assert_eq!(
        files
            .write_checked(edited_initial.inode, edited_initial.generation, 14, b"!!")
            .unwrap(),
        2
    );
    assert_eq!(approval.pending_len(), 2);
    assert!(approval.take_barriers().is_empty());

    // live_epoch advances immediately by pending count.
    assert_eq!(files.live_epoch().unwrap(), epoch_before + 2);

    // getattr sees projected size, change, mtime.
    let projected = files.getattr(edited_initial.inode).unwrap();
    assert_eq!(projected.size, 16);
    assert_eq!(projected.change, edited_initial.change + 2);
    assert_eq!(projected.mtime.seconds, 1_001);

    // read sees projected bytes (base + overwrite + hole + append).
    let mut buf = [0u8; 32];
    let n = files.read(edited_initial.inode, 0, &mut buf).unwrap();
    assert_eq!(n, 16);
    assert_eq!(&buf[..n], b"hello GAMJA!\0\0!!");

    // pin_file sees projected attrs + projected body, and disables frames when pending.
    let (pinned_attrs, pinned_body) = files.pin_file(edited_initial.inode).unwrap();
    assert_eq!(pinned_attrs, projected);
    let body = pinned_body.expect("native body");
    assert!(!body.supports_frames());
    let mut out = Vec::new();
    body.copy(0, 16, &mut out).unwrap();
    assert_eq!(out, b"hello GAMJA!\0\0!!");

    // Untouched whole-base file keeps supports_frames() == true.
    let (_, untouched_body) = files.pin_file(untouched_attrs.inode).unwrap();
    assert!(untouched_body.unwrap().supports_frames());

    // read_version uses projected change and bytes; stale change conflicts.
    let mut ver_buf = [0u8; 16];
    assert!(matches!(
        files.read_version(
            edited_initial.inode,
            edited_initial.generation,
            edited_initial.change,
            0,
            &mut ver_buf
        ),
        Err(Error::Conflict)
    ));
    assert_eq!(
        files
            .read_version(
                edited_initial.inode,
                projected.generation,
                projected.change,
                0,
                &mut ver_buf
            )
            .unwrap(),
        16
    );
    assert_eq!(&ver_buf, b"hello GAMJA!\0\0!!");

    // read_version_base_frames returns Ok(false) when pending, Ok(true) when clean whole-base.
    let mut sink = VecSink::default();
    assert!(
        !files
            .read_version_base_frames(
                edited_initial.inode,
                projected.generation,
                projected.change,
                projected.size,
                0,
                projected.size,
                &mut sink,
            )
            .unwrap()
    );
    assert!(sink.0.is_empty());
    assert!(
        files
            .read_version_base_frames(
                untouched_attrs.inode,
                untouched_attrs.generation,
                untouched_attrs.change,
                untouched_attrs.size,
                0,
                untouched_attrs.size,
                &mut sink,
            )
            .unwrap()
    );
    assert_eq!(sink.0, b"stable bytes");

    // metadata_for_version invalidates stored object hash/metadata when projected data_change moved.
    assert_eq!(
        files
            .metadata_for_version(edited_initial.inode, projected.generation, projected.change)
            .unwrap(),
        (None, Vec::new())
    );
    assert_eq!(
        files
            .metadata_for_version(
                untouched_attrs.inode,
                untouched_attrs.generation,
                untouched_attrs.change,
            )
            .unwrap(),
        (Some(untouched_hash), b"meta-untouched".to_vec())
    );
    assert_ne!(edited_hash, ChunkId([0; 32]));

    // pin_object & head_native_object see projected attrs, invalidated metadata, and projected bytes.
    let (head_attrs, head_hash, head_meta) = files.head_native_object("edited").unwrap().unwrap();
    assert_eq!(head_attrs, projected);
    assert_eq!(head_hash, None);
    assert!(head_meta.is_empty());
    let pinned_obj = files.pin_object("edited").unwrap().unwrap();
    assert_eq!(pinned_obj.attributes, projected);
    assert_eq!(pinned_obj.hash, None);
    assert!(pinned_obj.metadata.is_empty());
    assert!(!pinned_obj.body.supports_frames());
    let mut obj_bytes = Vec::new();
    pinned_obj.body.copy(0, 16, &mut obj_bytes).unwrap();
    assert_eq!(obj_bytes, b"hello GAMJA!\0\0!!");

    // native_listing projects listed nodes with pending edits.
    let listing = files.native_listing().unwrap().unwrap();
    let (listed_attrs, listed_hash, listed_meta) = listing
        .node(edited_initial.inode)
        .unwrap()
        .metadata()
        .unwrap();
    assert_eq!(listed_attrs, projected);
    assert_eq!(listed_hash, None);
    assert!(listed_meta.is_empty());
    let (listed_clean, clean_hash, clean_meta) = listing
        .node(untouched_attrs.inode)
        .unwrap()
        .metadata()
        .unwrap();
    assert_eq!(listed_clean, untouched_attrs);
    assert_eq!(clean_hash, Some(untouched_hash));
    assert_eq!(clean_meta, b"meta-untouched");
}

#[test]
fn write_checked_gating_errors_and_open_unlinked_or_truncate_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, blob, approval, files) = fixture(dir.path());

    // Batch/pair COW paths are disabled when shared approval is attached.
    let file = files
        .create_node(
            files.root(),
            "f",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let subdir = files
        .create_node(
            files.root(),
            "d",
            Kind::Directory,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let symlink = files
        .create_node(
            files.root(),
            "s",
            Kind::Symlink,
            &SetAttributes {
                symlink_target: Some("f".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let block = vec![1u8; BLOCK_BYTES];
    assert_eq!(files.max_atomic_write_blocks(), None);
    assert_eq!(files.max_write_group_blocks(), None);
    assert_eq!(
        files
            .write_pair(file, 0, &block, BLOCK_BYTES as u64, &block)
            .unwrap(),
        None
    );
    assert_eq!(
        files
            .write_batch(file, &[(0, &block), (BLOCK_BYTES as u64, &block)])
            .unwrap(),
        None
    );
    assert!(
        files
            .prepare_batch(file, &[(0, &block), (BLOCK_BYTES as u64, &block)])
            .unwrap()
            .is_none()
    );

    let attrs = files.getattr(file).unwrap();
    approval.take_barriers();

    // Real errors (stale generation, directory, symlink) NEVER fall back to COW.
    assert!(matches!(
        files.write_checked(file, attrs.generation + 1, 0, b"stale"),
        Err(Error::Stale)
    ));
    assert!(matches!(
        files.write_checked(subdir, 1, 0, b"dir"),
        Err(Error::IsDirectory)
    ));
    assert!(matches!(
        files.write_checked(symlink, 1, 0, b"sym"),
        Err(Error::Invalid)
    ));
    assert_eq!(approval.fallback_writes.load(Ordering::Relaxed), 0);
    assert!(approval.take_barriers().is_empty());

    // 0-byte write_checked validates generation & kind without entering a barrier.
    assert_eq!(
        files.write_checked(file, attrs.generation, 0, &[]).unwrap(),
        0
    );
    assert!(matches!(
        files.write_checked(file, attrs.generation + 1, 0, &[]),
        Err(Error::Stale)
    ));
    assert!(approval.take_barriers().is_empty());

    // Pending TRUNCATES entry triggers FallbackCow -> barrier_cow(Inode(file)) -> finish_truncate + write_atomic!
    let tx = files.database.begin_write().unwrap();
    tx.open_table(TRUNCATES)
        .map_err(backend)
        .unwrap()
        .insert(file, 0)
        .unwrap();
    tx.commit().unwrap();
    let encodes_before = blob.atomic_encodes.load(Ordering::Relaxed);
    assert_eq!(
        files
            .write_checked(file, attrs.generation, 0, b"after-trunc")
            .unwrap(),
        11
    );
    assert_eq!(approval.fallback_writes.load(Ordering::Relaxed), 1);
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);
    assert_eq!(
        blob.atomic_encodes.load(Ordering::Relaxed),
        encodes_before + 1
    );
    // TRUNCATES was cleared by COW fallback, so the next write goes straight to journal approval.
    assert_eq!(
        files
            .write_checked(file, attrs.generation, 11, b"-fast")
            .unwrap(),
        5
    );
    assert_eq!(approval.approved_writes.load(Ordering::Relaxed), 1);
    assert!(approval.take_barriers().is_empty());

    // Open-unlinked file (`nlink == 0`) falls back cleanly to COW under Inode barrier.
    files.open_inode(file).unwrap();
    files.remove(files.root(), "f").unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);
    assert_eq!(files.getattr(file).unwrap().nlink, 0);

    // Wrong generation on open-unlinked file still rejects with Stale, not fallback.
    assert!(matches!(
        files.write_checked(file, attrs.generation + 99, 0, b"bad"),
        Err(Error::Stale)
    ));
    assert!(approval.take_barriers().is_empty());

    let encodes_before = blob.atomic_encodes.load(Ordering::Relaxed);
    assert_eq!(
        files
            .write_checked(file, attrs.generation, 16, b"-unlinked")
            .unwrap(),
        9
    );
    assert_eq!(approval.fallback_writes.load(Ordering::Relaxed), 2);
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);
    assert_eq!(
        blob.atomic_encodes.load(Ordering::Relaxed),
        encodes_before + 1
    );

    let mut read = [0u8; 32];
    let n = files.read(file, 0, &mut read).unwrap();
    assert_eq!(&read[..n], b"after-trunc-fast-unlinked");

    // Closing the last open ref triggers CowBarrierScope::Inode(file) and reclaims it.
    files.close_inode(file).unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);
    assert!(matches!(files.getattr(file), Err(Error::Stale)));
}

#[test]
fn commit_routes_through_approval_without_recursion() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, _blob, approval, files) = fixture(dir.path());
    let file = files
        .create_node(
            files.root(),
            "c",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let subdir = files
        .create_node(
            files.root(),
            "dir",
            Kind::Directory,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    files.write(file, 0, b"data").unwrap();

    files.commit(file, 0, 4).unwrap();
    assert_eq!(*approval.commits.lock().unwrap(), vec![(file, 0, 4)]);

    // Invalid range is rejected upfront before calling commit_approved.
    assert!(matches!(
        files.commit(file, u64::MAX, 1),
        Err(Error::Invalid)
    ));
    assert_eq!(approval.commits.lock().unwrap().len(), 1);

    // Non-file inode fails in validate_commit inside commit_approved.
    assert!(matches!(files.commit(subdir, 0, 0), Err(Error::Invalid)));
    assert_eq!(approval.commits.lock().unwrap().len(), 2);
}

#[test]
fn cow_mutator_barriers_and_scopes_respect_strict_lock_dag() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, _blob, approval, files) = fixture(dir.path());

    // create_node: require_healthy only, NO COW barrier.
    let healthy_before = approval.require_healthy_calls.load(Ordering::Relaxed);
    let file = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    assert!(approval.require_healthy_calls.load(Ordering::Relaxed) > healthy_before);
    assert!(approval.take_barriers().is_empty());

    // Approved write followed by setattr -> CowBarrierScope::Inode(file) settles write first!
    files.write(file, 0, b"0123456789").unwrap();
    assert_eq!(approval.pending_len(), 1);
    files
        .setattr(
            file,
            &SetAttributes {
                size: Some(4),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);
    assert_eq!(approval.pending_len(), 0);
    let mut buf = [0u8; 8];
    assert_eq!(files.read(file, 0, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"0123");

    // link -> CowBarrierScope::Inode(file).
    files.link(file, files.root(), "hardlink").unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);

    // close_inode: barrier ONLY when open count drops to 0.
    files.open_inode(file).unwrap();
    files.open_inode(file).unwrap();
    files.close_inode(file).unwrap();
    assert!(approval.take_barriers().is_empty());
    files.close_inode(file).unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(file)]);

    // patch_file_properties -> CowBarrierScope::Dataset (sees pending write's change!).
    files.write(file, 4, b"45").unwrap();
    let projected = files.getattr(file).unwrap();
    files
        .patch_file_properties(
            files.root(),
            "file",
            EntryCondition::Version {
                inode: projected.inode,
                generation: projected.generation,
                change: projected.change,
            },
            &[(
                true,
                FileProperty {
                    namespace: "ns".into(),
                    name: "k".into(),
                    value: b"v".to_vec(),
                },
            )],
        )
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // remove / remove_object -> CowBarrierScope::Dataset.
    files.remove(files.root(), "hardlink").unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // rename / rename_condition -> CowBarrierScope::Dataset.
    files
        .rename(files.root(), "file", files.root(), "moved")
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);
    let moved = files.getattr(file).unwrap();
    files
        .rename_condition(
            files.root(),
            "moved",
            files.root(),
            "moved2",
            EntryCondition::Version {
                inode: moved.inode,
                generation: moved.generation,
                change: moved.change,
            },
            EntryCondition::Missing,
        )
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // remove_object with pending write version -> CowBarrierScope::Dataset settles then deletes.
    files.write(file, 6, b"67").unwrap();
    let moved2 = files.getattr(file).unwrap();
    files
        .remove_object(
            files.root(),
            "moved2",
            EntryCondition::Version {
                inode: moved2.inode,
                generation: moved2.generation,
                change: moved2.change,
            },
        )
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // replace_object & replace_object_once: stage is barrier-free; ONLY publish_stage enters Dataset barrier!
    let request = PublicationRequest {
        dataset_id: DATASET,
        request_id: ChunkId([5; 32]),
        signature: ChunkId([6; 32]),
        condition: ObjectCondition::Missing,
        key: "published".into(),
        application_metadata: b"m".to_vec(),
    };
    files
        .replace_object_once(
            files.root(),
            "published",
            &mut Cursor::new(b"streamed body"),
            EntryCondition::Missing,
            &request,
        )
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // Tree operations: copy_tree (copies uncheckpointed approved write cleanly with non-nested barriers),
    // copy_directory_properties, rename_tree_condition.
    let src_dir = files
        .create_node(
            files.root(),
            "src",
            Kind::Directory,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let child = files
        .create_node(src_dir, "item", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    files.write(child, 0, b"pending-in-tree").unwrap();
    assert_eq!(approval.pending_len(), 1);
    let src_attrs = files.getattr(src_dir).unwrap();
    let epoch = files.live_epoch().unwrap();
    let cancel = AtomicBool::new(false);
    let copied = files
        .copy_tree(
            TreeEdit {
                source: TreeEntry {
                    parent: files.root(),
                    name: "src",
                    condition: EntryCondition::Version {
                        inode: src_attrs.inode,
                        generation: src_attrs.generation,
                        change: src_attrs.change,
                    },
                },
                target: TreeEntry {
                    parent: files.root(),
                    name: "dst",
                    condition: EntryCondition::Missing,
                },
                epoch,
                recursive: true,
            },
            &cancel,
        )
        .unwrap();
    let copy_barriers = approval.take_barriers();
    assert!(!copy_barriers.is_empty());
    assert!(
        copy_barriers
            .iter()
            .all(|scope| *scope == CowBarrierScope::Dataset)
    );
    let copied_child = files.lookup(copied.inode, "item").unwrap();
    let mut copied_bytes = [0u8; 32];
    let n = files.read(copied_child, 0, &mut copied_bytes).unwrap();
    assert_eq!(&copied_bytes[..n], b"pending-in-tree");

    // copy_directory_properties -> CowBarrierScope::Dataset.
    let src_attrs = files.getattr(src_dir).unwrap();
    let dst_attrs = files.getattr(copied.inode).unwrap();
    let epoch = files.live_epoch().unwrap();
    files
        .copy_directory_properties(TreeEdit {
            source: TreeEntry {
                parent: files.root(),
                name: "src",
                condition: EntryCondition::Version {
                    inode: src_attrs.inode,
                    generation: src_attrs.generation,
                    change: src_attrs.change,
                },
            },
            target: TreeEntry {
                parent: files.root(),
                name: "dst",
                condition: EntryCondition::Version {
                    inode: dst_attrs.inode,
                    generation: dst_attrs.generation,
                    change: dst_attrs.change,
                },
            },
            epoch,
            recursive: false,
        })
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // rename_tree_condition -> CowBarrierScope::Dataset (sees pending write in live_epoch!).
    files.write(child, 15, b"!").unwrap();
    let src_attrs = files.getattr(src_dir).unwrap();
    let dst_attrs = files.getattr(copied.inode).unwrap();
    let epoch = files.live_epoch().unwrap();
    files
        .rename_tree_condition(TreeEdit {
            source: TreeEntry {
                parent: files.root(),
                name: "src",
                condition: EntryCondition::Version {
                    inode: src_attrs.inode,
                    generation: src_attrs.generation,
                    change: src_attrs.change,
                },
            },
            target: TreeEntry {
                parent: files.root(),
                name: "dst",
                condition: EntryCondition::Version {
                    inode: dst_attrs.inode,
                    generation: dst_attrs.generation,
                    change: dst_attrs.change,
                },
            },
            epoch,
            recursive: true,
        })
        .unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);

    // reap_orphans & live reconcile -> CowBarrierScope::Dataset.
    files.reap_orphans(None, 32).unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);
    files.reconcile().unwrap();
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);
}

#[test]
fn publish_prepared_and_unbound_write_checked_enforce_barriers_and_generation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(dir.path().join("prep.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let metadata = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = MockBlob::new(&dir.path().join("blob.img"));
    let unbound = FileSystem::initialize(
        kv::Database::raw(store.clone(), b"prep-ns").unwrap(),
        DATASET,
        metadata.clone(),
        blob.clone(),
    )
    .unwrap()
    .with_atomic_writer(blob.clone())
    .unwrap();

    assert!(unbound.max_atomic_write_blocks().is_some());
    let a = unbound
        .create_node(
            unbound.root(),
            "a",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let b = unbound
        .create_node(
            unbound.root(),
            "b",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let a_attrs = unbound.getattr(a).unwrap();
    assert!(matches!(
        unbound.write_checked(a, a_attrs.generation + 1, 0, b"nope"),
        Err(Error::Stale)
    ));
    assert_eq!(
        unbound
            .write_checked(a, a_attrs.generation, 0, b"ok")
            .unwrap(),
        2
    );

    let block = vec![4u8; BLOCK_BYTES];
    let single_inode_batch = unbound
        .prepare_batch(a, &[(0, &block), (BLOCK_BYTES as u64, &block)])
        .unwrap()
        .unwrap();
    let multi_inode_batch = unbound
        .prepare_write_group(&[(a, 0, &block), (b, 0, &block)])
        .unwrap()
        .unwrap();

    // Open same database cleanly: initial open_database reconcile runs before with_approval,
    // so attaching MockApproval afterward records zero barriers from open.
    let approval = MockApproval::new(store.clone(), blob.clone());
    let bound = Arc::new(
        FileSystem::open_database(
            kv::Database::raw(store, b"prep-ns").unwrap(),
            DATASET,
            metadata,
            blob,
        )
        .unwrap()
        .with_approval(approval.clone()),
    );
    approval.attach_files(&bound);
    assert!(approval.take_barriers().is_empty());

    assert_eq!(
        bound.publish_prepared(single_inode_batch).unwrap(),
        vec![BLOCK_BYTES, BLOCK_BYTES]
    );
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Inode(a)]);

    assert_eq!(
        bound.publish_prepared(multi_inode_batch).unwrap(),
        vec![BLOCK_BYTES, BLOCK_BYTES]
    );
    assert_eq!(approval.take_barriers(), vec![CowBarrierScope::Dataset]);
}

#[test]
fn fenced_approval_fails_closed_across_reads_and_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, _blob, approval, files) = fixture(dir.path());
    let file = files
        .create_node(
            files.root(),
            "f",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let link = files
        .create_node(
            files.root(),
            "l",
            Kind::Symlink,
            &SetAttributes {
                symlink_target: Some("f".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let attrs = files.getattr(file).unwrap();

    approval.healthy.store(false, Ordering::Release);
    let mut buf = [0u8; 8];
    let mut sink = VecSink::default();

    assert!(matches!(
        files.getattr(file),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.read(file, 0, &mut buf),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.pin_file(file),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.pin_object("f"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.head_native_object("f"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.native_listing(),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.read_version(file, attrs.generation, attrs.change, 0, &mut buf),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.read_version_base_frames(file, attrs.generation, attrs.change, 0, 0, 0, &mut sink),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.metadata_for_version(file, attrs.generation, attrs.change),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.live_epoch(),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.lookup(files.root(), "f"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.readdir(files.root(), 0, 16),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.readdir_names(files.root(), None, 16),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.parent(files.root()),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.readlink(link),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.file_properties(file),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.open_inode(file),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.create_node(
            files.root(),
            "g",
            Kind::File,
            &SetAttributes::default(),
            None
        ),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.write(file, 0, b"x"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.write_checked(file, attrs.generation, 0, b"x"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.commit(file, 0, 1),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.setattr(file, &SetAttributes::default()),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.remove(files.root(), "f"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.rename(files.root(), "f", files.root(), "f2"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
    assert!(matches!(
        files.link(file, files.root(), "f2"),
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
}
