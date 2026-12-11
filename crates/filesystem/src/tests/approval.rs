#![allow(clippy::disallowed_types)]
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
use contracts::files::{EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime};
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
        o: u64,
        l: u64,
        out: &mut dyn Write,
    ) -> ::model::Result<()> {
        out.write_all(&self.0[o as usize..(o + l) as usize])?;
        Ok(())
    }
}

struct MockBlob {
    inner: TestBlob,
    next_op: AtomicU64,
    encodes: AtomicUsize,
}
impl MockBlob {
    fn new(path: &std::path::Path) -> Arc<Self> {
        Arc::new(Self {
            inner: TestBlob::create(path),
            next_op: 10_000.into(),
            encodes: 0.into(),
        })
    }
    fn commit_bytes(&self, dataset_id: DatasetId, b: &[u8]) -> Result<PreparedReceipt> {
        let op = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128);
        let receipt = self.inner.prepare(dataset_id, op, &mut Cursor::new(b))?;
        let obj = CommittedObject {
            dataset_id,
            key: format!("fs/{}", op.0),
            generation: 1,
            receipt: receipt.clone(),
        };
        self.inner
            .apply_decision(&OperationDecision::Committed(obj))?;
        Ok(receipt)
    }
}
impl BlobPort for MockBlob {
    fn verified_frames(&self) -> Option<&dyn VerifiedBlobSource> {
        Some(self)
    }
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        i: &mut dyn Read,
    ) -> ::model::Result<contracts::PreparedBlob> {
        self.inner.prepare_with_size(d, o, i)
    }
    fn read_range(
        &self,
        r: &PreparedReceipt,
        o: u64,
        l: u64,
        out: &mut dyn Write,
    ) -> ::model::Result<()> {
        self.inner.read_range(r, o, l, out)
    }
    fn apply_decision(&self, d: &OperationDecision) -> ::model::Result<()> {
        self.inner.apply_decision(d)
    }
}
impl VerifiedBlobSource for MockBlob {
    fn read_range_frames(
        &self,
        r: &PreparedReceipt,
        o: u64,
        l: u64,
        s: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        self.inner.read_range(r, o, l, &mut CopyWriter(s))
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
        d: DatasetId,
        b: &[&[u8]],
    ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
        self.encode(d, b).map(Some)
    }
    fn encode(&self, d: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
        self.encodes.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(MockPlan(
            blocks
                .iter()
                .map(|b| self.commit_bytes(d, b))
                .collect::<Result<_>>()?,
        )))
    }
    fn prepare_stream(
        &self,
        d: DatasetId,
        o: OperationId,
        i: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        self.inner
            .prepare_with_size(d, o, i)
            .map_err(Error::Storage)
    }
}

struct MockWholeBody {
    blob: Arc<MockBlob>,
    _snap: kv::Snapshot,
    receipt: PreparedReceipt,
}
impl ReadBody for MockWholeBody {
    fn copy(self: Box<Self>, o: u64, l: u64, out: &mut dyn Write) -> ::model::Result<()> {
        self.blob.read_range(&self.receipt, o, l, out)
    }
    fn supports_frames(&self) -> bool {
        true
    }
    fn frames(self: Box<Self>, o: u64, l: u64, s: &mut dyn FrameSink) -> ::model::Result<()> {
        self.blob.read_range_frames(&self.receipt, o, l, s)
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
    fn push(&mut self, _: FrameCredit, b: Bytes) -> ::model::Result<()> {
        self.0.extend_from_slice(&b);
        Ok(())
    }
}

type TestFiles = FileSystem<MetadataStore, MockBlob>;
struct Pending(u64, ApprovedWrite, Vec<u8>, ApprovedBatch);
struct MockApproval {
    store: Arc<volume::Store>,
    blob: Arc<MockBlob>,
    files: OnceLock<Weak<TestFiles>>,
    healthy: AtomicBool,
    in_bar: AtomicBool,
    pending: Mutex<Vec<Pending>>,
    barriers: Mutex<Vec<CowBarrierScope>>,
    commits: Mutex<Vec<(u64, u64, u32)>>,
    approved: AtomicUsize,
    fallbacks: AtomicUsize,
    health_calls: AtomicUsize,
    next_ts: AtomicI64,
}
struct BarReset<'a>(&'a AtomicBool);
impl Drop for BarReset<'_> {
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
            healthy: true.into(),
            in_bar: false.into(),
            pending: Mutex::default(),
            barriers: Mutex::default(),
            commits: Mutex::default(),
            approved: 0.into(),
            fallbacks: 0.into(),
            health_calls: 0.into(),
            next_ts: 1_000.into(),
        })
    }
    fn attach(&self, f: &Arc<TestFiles>) {
        self.files.set(Arc::downgrade(f)).expect("once");
    }
    fn files(&self) -> Result<Arc<TestFiles>> {
        self.files
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::Storage(::model::Error::OutcomeUnknown("dropped".into())))
    }
    fn bars(&self) -> Vec<CowBarrierScope> {
        std::mem::take(&mut *self.barriers.lock().unwrap())
    }
    fn pending_len(&self) -> usize {
        self.pending.lock().unwrap().len()
    }
    fn capture(&self, inode: Option<u64>) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        let p = self.pending.lock().unwrap();
        let snap = self.store.snapshot()?;
        let bs: Vec<_> = p
            .iter()
            .filter(|e| inode.is_none_or(|i| e.0 == i))
            .map(|e| e.3.clone())
            .collect();
        if bs.is_empty() {
            return Ok((snap, None));
        }
        Ok((
            snap,
            ApprovedView::budgeted(bs, self.store.reserve_memory(p.len() * 64 + 64)?),
        ))
    }
    fn settle(&self, scope: CowBarrierScope) -> Result<()> {
        let (mut todo, mut kept) = (Vec::new(), Vec::new());
        {
            let mut p = self.pending.lock().unwrap();
            for e in p.drain(..) {
                if matches!(scope, CowBarrierScope::Dataset) || scope == CowBarrierScope::Inode(e.0)
                {
                    todo.push(e);
                } else {
                    kept.push(e);
                }
            }
            *p = kept;
        }
        if todo.is_empty() {
            return Ok(());
        }
        let files = self.files()?;
        for Pending(_, edit, payload, _) in todo {
            let tx = files.adopt_journal_checkpoint(self.store.begin_write()?)?;
            files.stage_approved_write(&tx, edit, |frag, src| {
                let mut blk = [0u8; BLOCK_BYTES];
                match src {
                    Some(WriteSource::Block(r)) => self
                        .blob
                        .read_range(&r, 0, BLOCK_BYTES as u64, &mut Cursor::new(&mut blk[..]))
                        .map_err(Error::Storage)?,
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
                                &mut Cursor::new(&mut blk[..visible]),
                            )
                            .map_err(Error::Storage)?;
                    }
                    None => {}
                }
                let s = &payload[frag.payload.clone()];
                blk[frag.within..frag.within + s.len()].copy_from_slice(s);
                self.blob.commit_bytes(DATASET, &blk)
            })?;
            tx.into_staged_native()?.commit()?;
        }
        Ok(())
    }
}
impl FilesApproval for MockApproval {
    fn require_healthy(&self) -> ::model::Result<()> {
        self.health_calls.fetch_add(1, Ordering::Relaxed);
        self.healthy
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or_else(|| ::model::Error::OutcomeUnknown("fenced".into()))
    }
    fn capture_inode(&self, i: u64) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        self.capture(Some(i))
    }
    fn capture_dataset(&self) -> ::model::Result<(kv::Snapshot, Option<ApprovedView>)> {
        self.capture(None)
    }
    fn pending_dataset_count(&self) -> ::model::Result<(kv::Snapshot, u64)> {
        let p = self.pending.lock().unwrap();
        Ok((self.store.snapshot()?, p.len() as u64))
    }
    fn write_approved(
        &self,
        i: u64,
        o: u64,
        body: &[u8],
        chk: ApprovedWriteCheck,
    ) -> Result<ApprovedWriteOutcome> {
        self.require_healthy()?;
        let (files, (snap, pend)) = (self.files()?, self.capture_inode(i)?);
        let ts = FileTime {
            seconds: self.next_ts.fetch_add(1, Ordering::Relaxed),
            nanos: 0,
        };
        let Some(edit) =
            files.describe_approved_write(snap, pend, i, o..o + body.len() as u64, ts, chk)?
        else {
            self.fallbacks.fetch_add(1, Ordering::Relaxed);
            return Ok(ApprovedWriteOutcome::FallbackCow);
        };
        let payload = body.to_vec();
        let ap = ApprovedEdit::write(edit, Arc::new(VecPayload(payload.clone())))?;
        self.pending
            .lock()
            .unwrap()
            .push(Pending(i, edit, payload, Arc::new([ap])));
        self.approved.fetch_add(1, Ordering::Relaxed);
        Ok(ApprovedWriteOutcome::Written(body.len()))
    }
    fn commit_approved(&self, i: u64, o: u64, c: u32) -> Result<()> {
        self.require_healthy()?;
        self.commits.lock().unwrap().push((i, o, c));
        self.files()?.validate_commit(i, o, c)
    }
    fn barrier_cow(
        &self,
        scope: CowBarrierScope,
        run: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        self.require_healthy()?;
        assert!(
            !self.in_bar.swap(true, Ordering::SeqCst),
            "nested barrier {scope:?}"
        );
        let _r = BarReset(&self.in_bar);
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
    let grp = volume::device::Group::create_image(dir.join("store.img"), 64 << 20).unwrap();
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let meta = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"meta").unwrap()).unwrap(),
    );
    let blob = MockBlob::new(&dir.join("blob.img"));
    let ap = MockApproval::new(store.clone(), blob.clone());
    let db = kv::Database::raw(store.clone(), b"files-ap").unwrap();
    let fs = Arc::new(
        FileSystem::initialize(db, DATASET, meta, blob.clone())
            .unwrap()
            .with_atomic_writer(blob.clone())
            .unwrap()
            .with_native_reads(
                |b, _, r, o, l, out| b.read_range(r, o, l, out),
                |b, _snap, receipt| {
                    Ok(Box::new(MockWholeBody {
                        blob: b.clone(),
                        _snap,
                        receipt,
                    }))
                },
                |b, _, r, o, l, s| b.read_range_frames(r, o, l, s),
            )
            .with_approval(ap.clone()),
    );
    ap.attach(&fs);
    (store, blob, ap, fs)
}
fn mk(f: &TestFiles, p: u64, n: &str, k: FileKind) -> u64 {
    f.create_node(p, n, k, &Default::default(), None).unwrap()
}
fn vc(a: &FileAttributes) -> EntryCondition {
    EntryCondition::Version {
        inode: a.inode,
        generation: a.generation,
        change: a.change,
    }
}
fn fenced<T>(r: Result<T>) {
    assert!(matches!(
        r,
        Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
    ));
}
fn load(a: &AtomicUsize) -> usize {
    a.load(Ordering::Relaxed)
}

#[test]
fn projected_reads_and_live_epoch_reflect_uncheckpointed_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let (_s, _b, ap, fs) = fixture(dir.path());
    let (ed, eh, _) = fs
        .replace_object(
            fs.root(),
            "edited",
            &mut Cursor::new(b"hello world!"),
            EntryCondition::Missing,
            b"m-ed",
        )
        .unwrap();
    let (cl, ch, _) = fs
        .replace_object(
            fs.root(),
            "clean",
            &mut Cursor::new(b"stable bytes"),
            EntryCondition::Missing,
            b"m-cl",
        )
        .unwrap();
    ap.bars();
    let ep0 = fs.live_epoch().unwrap();

    assert_eq!(
        fs.write_checked(ed.inode, ed.generation, 6, b"GAMJA")
            .unwrap(),
        5
    );
    assert_eq!(
        fs.write_checked(ed.inode, ed.generation, 14, b"!!")
            .unwrap(),
        2
    );
    assert_eq!((ap.pending_len(), fs.live_epoch().unwrap()), (2, ep0 + 2));
    assert!(ap.bars().is_empty());

    let proj = fs.getattr(ed.inode).unwrap();
    assert_eq!(
        (proj.size, proj.change, proj.mtime.seconds),
        (16, ed.change + 2, 1_001)
    );
    let page = fs.readdir_names(fs.root(), None, 2).unwrap();
    assert!(page.eof);
    assert_eq!(page.directory, fs.getattr(fs.root()).unwrap());
    assert_eq!(page.entries[0].name, "clean");
    assert_eq!(page.entries[0].attrs, Some(cl.clone()));
    assert_eq!(page.entries[1].name, "edited");
    assert_eq!(page.entries[1].attrs, Some(proj.clone()));
    assert_eq!(ap.pending_len(), 2);
    let mut buf = [0u8; 32];
    assert_eq!(
        (fs.read(ed.inode, 0, &mut buf).unwrap(), &buf[..16]),
        (16, &b"hello GAMJA!\0\0!!"[..])
    );

    let pinned_ed = fs.pin_object("edited").unwrap().unwrap();
    assert!(pinned_ed.attributes == proj && !pinned_ed.body.supports_frames());
    let mut out = Vec::new();
    pinned_ed.body.copy(0, 16, &mut out).unwrap();
    assert!(
        out == b"hello GAMJA!\0\0!!"
            && fs
                .pin_object("clean")
                .unwrap()
                .unwrap()
                .body
                .supports_frames()
    );

    let mut vb = [0u8; 16];
    assert!(matches!(
        fs.read_version(ed.inode, ed.generation, ed.change, 0, &mut vb),
        Err(Error::Conflict)
    ));
    assert_eq!(
        (
            fs.read_version(ed.inode, proj.generation, proj.change, 0, &mut vb)
                .unwrap(),
            &vb
        ),
        (16, b"hello GAMJA!\0\0!!")
    );

    let mut sink = VecSink::default();
    let req = |a: &FileAttributes| crate::VersionBaseFramesRequest {
        inode: a.inode,
        generation: a.generation,
        change: a.change,
        size: a.size,
        offset: 0,
        length: a.size,
    };
    assert!(!fs.read_version_base_frames(req(&proj), &mut sink).unwrap() && sink.0.is_empty());
    assert!(fs.read_version_base_frames(req(&cl), &mut sink).unwrap() && sink.0 == b"stable bytes");

    assert_eq!(
        fs.metadata_for_version(ed.inode, proj.generation, proj.change)
            .unwrap(),
        (None, vec![])
    );
    assert_eq!(
        fs.metadata_for_version(cl.inode, cl.generation, cl.change)
            .unwrap(),
        (Some(ch), b"m-cl".to_vec())
    );
    assert_ne!(eh, ChunkId([0; 32]));
    assert_eq!(
        fs.head_native_object("edited").unwrap().unwrap(),
        (proj.clone(), None, vec![])
    );

    let po = fs.pin_object("edited").unwrap().unwrap();
    assert!(
        po.attributes == proj
            && po.hash.is_none()
            && po.metadata.is_empty()
            && !po.body.supports_frames()
    );
    let mut ob = Vec::new();
    po.body.copy(0, 16, &mut ob).unwrap();
    assert_eq!(ob, b"hello GAMJA!\0\0!!");

    let list = fs.native_listing().unwrap().unwrap();
    assert_eq!(
        list.node(ed.inode).unwrap().metadata().unwrap(),
        (proj, None, vec![])
    );
    assert_eq!(
        list.node(cl.inode).unwrap().metadata().unwrap(),
        (cl, Some(ch), b"m-cl".to_vec())
    );

    let sub = mk(&fs, fs.root(), "dir", FileKind::Directory);
    fs.commit(ed.inode, 0, 16).unwrap();
    assert_eq!(*ap.commits.lock().unwrap(), vec![(ed.inode, 0, 16)]);
    assert!(matches!(
        fs.commit(ed.inode, u64::MAX, 1),
        Err(Error::Invalid)
    ));
    assert_eq!(ap.commits.lock().unwrap().len(), 1);
    assert!(matches!(fs.commit(sub, 0, 0), Err(Error::Invalid)));
    assert_eq!(ap.commits.lock().unwrap().len(), 2);
}

#[test]
fn cow_mutator_barriers_fallbacks_and_lock_dag() {
    let dir = tempfile::tempdir().unwrap();
    let (store, blob, ap, fs) = fixture(dir.path());
    let h0 = load(&ap.health_calls);
    let (file, sub) = (
        mk(&fs, fs.root(), "file", FileKind::File),
        mk(&fs, fs.root(), "d", FileKind::Directory),
    );
    let sa = FileSetAttributes {
        symlink_target: Some("file".into()),
        ..Default::default()
    };
    let sym = fs
        .create_node(fs.root(), "s", FileKind::Symlink, &sa, None)
        .unwrap();
    assert!(load(&ap.health_calls) > h0 && ap.bars().is_empty());

    let blk = vec![1u8; BLOCK_BYTES];
    let pair = [(0, blk.as_slice()), (BLOCK_BYTES as u64, blk.as_slice())];
    assert_eq!(
        (fs.max_atomic_write_blocks(), fs.max_write_group_blocks()),
        (None, None)
    );
    assert_eq!(
        fs.write_pair(file, 0, &blk, BLOCK_BYTES as u64, &blk)
            .unwrap(),
        None
    );
    assert!(
        fs.write_batch(file, &pair).unwrap().is_none()
            && fs.prepare_batch(file, &pair).unwrap().is_none()
    );

    let a = fs.getattr(file).unwrap();
    assert!(matches!(
        fs.write_checked(file, a.generation + 1, 0, b"x"),
        Err(Error::Stale)
    ));
    assert!(matches!(
        fs.write_checked(sub, 1, 0, b"d"),
        Err(Error::IsDirectory)
    ));
    assert!(matches!(
        fs.write_checked(sym, 1, 0, b"s"),
        Err(Error::Invalid)
    ));
    assert_eq!(fs.write_checked(file, a.generation, 0, &[]).unwrap(), 0);
    assert!(matches!(
        fs.write_checked(file, a.generation + 1, 0, &[]),
        Err(Error::Stale)
    ));
    assert!(load(&ap.fallbacks) == 0 && ap.bars().is_empty());

    // Pending TRUNCATES entry triggers FallbackCow under Inode barrier.
    let tx = fs.database.begin_write().unwrap();
    tx.open_table(TRUNCATES)
        .map_err(backend)
        .unwrap()
        .insert(file, 0)
        .unwrap();
    tx.commit().unwrap();
    let e0 = load(&blob.encodes);
    assert_eq!(
        fs.write_checked(file, a.generation, 0, b"0123456789")
            .unwrap(),
        10
    );
    assert_eq!(
        (load(&ap.fallbacks), load(&blob.encodes), ap.bars()),
        (1, e0 + 1, vec![CowBarrierScope::Inode(file)])
    );

    // Approved write + setattr settles under Inode barrier.
    assert_eq!(
        fs.write_checked(file, a.generation, 10, b"ABCD").unwrap(),
        4
    );
    assert!(load(&ap.approved) == 1 && ap.pending_len() == 1 && ap.bars().is_empty());
    fs.setattr(
        file,
        &FileSetAttributes {
            size: Some(4),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        (ap.bars(), ap.pending_len()),
        (vec![CowBarrierScope::Inode(file)], 0)
    );
    let mut buf = [0u8; 8];
    assert!(fs.read(file, 0, &mut buf).unwrap() == 4 && &buf[..4] == b"0123");

    // link / open / close barriers.
    fs.link(file, fs.root(), "hardlink").unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Inode(file)]);
    fs.open_inode(file).unwrap();
    fs.open_inode(file).unwrap();
    fs.close_inode(file).unwrap();
    assert!(ap.bars().is_empty());
    fs.close_inode(file).unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Inode(file)]);

    // Dataset mutators + open-unlinked fallback & reclaim.
    fs.write(file, 4, b"45").unwrap();
    let p = FileProperty {
        namespace: "ns".into(),
        name: "k".into(),
        value: b"v".into(),
    };
    let pa = fs.getattr(file).unwrap();
    fs.patch_file_properties(
        fs.root(),
        "file",
        vc(&pa),
        &[contracts::files::PropertyChange {
            set: true,
            property: p,
        }],
    )
    .unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);
    fs.remove(fs.root(), "hardlink").unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);
    fs.rename(fs.root(), "file", fs.root(), "moved").unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);

    fs.open_inode(file).unwrap();
    let mv = fs.getattr(file).unwrap();
    fs.remove_object(fs.root(), "moved", vc(&mv)).unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);
    assert!(matches!(
        fs.write_checked(file, a.generation + 99, 0, b"b"),
        Err(Error::Stale)
    ));
    assert!(ap.bars().is_empty());
    let e0 = load(&blob.encodes);
    assert_eq!(
        fs.write_checked(file, a.generation, 6, b"-unlinked")
            .unwrap(),
        9
    );
    assert_eq!(
        (load(&ap.fallbacks), load(&blob.encodes), ap.bars()),
        (2, e0 + 1, vec![CowBarrierScope::Inode(file)])
    );
    let mut ub = [0u8; 32];
    let n = fs.read(file, 0, &mut ub).unwrap();
    assert_eq!(&ub[..n], b"012345-unlinked");
    fs.close_inode(file).unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Inode(file)]);
    assert!(matches!(fs.getattr(file), Err(Error::Stale)));

    // replace_object_once, copy_tree/rename_tree_condition, reap & reconcile.
    let req = PublicationRequest {
        dataset_id: DATASET,
        request_id: ChunkId([5; 32]),
        signature: ChunkId([6; 32]),
        condition: ObjectCondition::Missing,
        key: "pub".into(),
        application_metadata: b"m".into(),
    };
    fs.replace_object_once(
        fs.root(),
        "pub",
        &mut Cursor::new(b"body"),
        EntryCondition::Missing,
        &req,
    )
    .unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);

    let src = mk(&fs, fs.root(), "src", FileKind::Directory);
    let child = mk(&fs, src, "item", FileKind::File);
    fs.write(child, 0, b"pending-in-tree").unwrap();
    assert_eq!(ap.pending_len(), 1);
    let te = |sc, tc| TreeEdit {
        source: TreeEntry {
            parent: fs.root(),
            name: "src",
            condition: sc,
        },
        target: TreeEntry {
            parent: fs.root(),
            name: "dst",
            condition: tc,
        },
        epoch: fs.live_epoch().unwrap(),
        recursive: true,
    };
    let copied = fs
        .copy_tree(
            te(vc(&fs.getattr(src).unwrap()), EntryCondition::Missing),
            &AtomicBool::new(false),
        )
        .unwrap();
    let cb = ap.bars();
    assert!(!cb.is_empty() && cb.iter().all(|s| *s == CowBarrierScope::Dataset));
    let mut cbuf = [0u8; 32];
    let n = fs
        .read(fs.lookup(copied.inode, "item").unwrap(), 0, &mut cbuf)
        .unwrap();
    assert_eq!(&cbuf[..n], b"pending-in-tree");

    fs.write(child, 15, b"!").unwrap();
    let (sa, da) = (fs.getattr(src).unwrap(), fs.getattr(copied.inode).unwrap());
    fs.rename_tree_condition(te(vc(&sa), vc(&da))).unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);
    fs.reap_orphans(None, 32).unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);
    fs.reconcile().unwrap();
    assert_eq!(ap.bars(), vec![CowBarrierScope::Dataset]);

    // Unbound write_checked + bound publish_prepared single vs multi-inode barriers.
    let meta = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"meta").unwrap()).unwrap(),
    );
    let ub = FileSystem::initialize(
        kv::Database::raw(store.clone(), b"prep-ns").unwrap(),
        DATASET,
        meta.clone(),
        blob.clone(),
    )
    .unwrap()
    .with_atomic_writer(blob.clone())
    .unwrap();
    assert!(ub.max_atomic_write_blocks().is_some());
    let (ia, ib) = (
        mk(&ub, ub.root(), "a", FileKind::File),
        mk(&ub, ub.root(), "b", FileKind::File),
    );
    let aa = ub.getattr(ia).unwrap();
    assert!(matches!(
        ub.write_checked(ia, aa.generation + 1, 0, b"x"),
        Err(Error::Stale)
    ));
    assert_eq!(ub.write_checked(ia, aa.generation, 0, b"ok").unwrap(), 2);
    let s_bat = ub.prepare_batch(ia, &pair).unwrap().unwrap();
    let m_bat = ub
        .prepare_write_group(&[(ia, 0, &blk), (ib, 0, &blk)])
        .unwrap()
        .unwrap();

    let ba = MockApproval::new(store.clone(), blob.clone());
    let bd = Arc::new(
        FileSystem::open_database(
            kv::Database::raw(store, b"prep-ns").unwrap(),
            DATASET,
            meta,
            blob,
        )
        .unwrap()
        .with_approval(ba.clone()),
    );
    ba.attach(&bd);
    assert!(ba.bars().is_empty());
    assert_eq!(
        (bd.publish_prepared(s_bat).unwrap(), ba.bars()),
        (vec![BLOCK_BYTES; 2], vec![CowBarrierScope::Inode(ia)])
    );
    assert_eq!(
        (bd.publish_prepared(m_bat).unwrap(), ba.bars()),
        (vec![BLOCK_BYTES; 2], vec![CowBarrierScope::Dataset])
    );
}

#[test]
fn fenced_approval_fails_closed_across_reads_and_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let (_s, _b, ap, fs) = fixture(dir.path());
    let file = mk(&fs, fs.root(), "f", FileKind::File);
    let sa = FileSetAttributes {
        symlink_target: Some("f".into()),
        ..Default::default()
    };
    let link = fs
        .create_node(fs.root(), "l", FileKind::Symlink, &sa, None)
        .unwrap();
    let a = fs.getattr(file).unwrap();
    ap.healthy.store(false, Ordering::Release);
    let (mut buf, mut sink, r) = ([0u8; 8], VecSink::default(), fs.root());
    let vr = crate::VersionBaseFramesRequest {
        inode: file,
        generation: a.generation,
        change: a.change,
        size: 0,
        offset: 0,
        length: 0,
    };

    fenced(fs.getattr(file));
    fenced(fs.read(file, 0, &mut buf));
    fenced(fs.pin_object("f"));
    fenced(fs.head_native_object("f"));
    fenced(fs.native_listing());
    fenced(fs.read_version(file, a.generation, a.change, 0, &mut buf));
    fenced(fs.read_version_base_frames(vr, &mut sink));
    fenced(fs.metadata_for_version(file, a.generation, a.change));
    fenced(fs.live_epoch());
    fenced(fs.lookup(r, "f"));
    fenced(fs.readdir(r, 0, 16));
    fenced(fs.readdir_names(r, None, 16));
    fenced(fs.readdir_names(r, None, 0));
    fenced(fs.parent(r));
    fenced(fs.readlink(link));
    fenced(fs.file_properties(file));
    fenced(fs.open_inode(file));
    fenced(fs.create_node(r, "g", FileKind::File, &Default::default(), None));
    fenced(fs.write(file, 0, b"x"));
    fenced(fs.write_checked(file, a.generation, 0, b"x"));
    fenced(fs.commit(file, 0, 1));
    fenced(fs.setattr(file, &Default::default()));
    fenced(fs.remove(r, "f"));
    fenced(fs.rename(r, "f", r, "f2"));
    fenced(fs.link(file, r, "f2"));
}
