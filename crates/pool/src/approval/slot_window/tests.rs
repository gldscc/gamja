use super::*;
use crate::{
    Pool,
    approval::{Footprint, Resource},
    files_approval, object_approval,
    test_support::{create_file_inode, create_image, setup_block_vol},
};
use bytes::Bytes;
use contracts::{
    block::{Access as BlockAccess, BlockOwner, SECTOR_BYTES},
    routing::ShardId,
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, ObjectCondition, ObjectVersion};
use std::{
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicU64},
    },
    thread,
    time::{Duration, Instant},
};
use volume::{
    Limits,
    device::Group,
    journal::{
        Shard,
        approval::{Access, ApprovalJournal, BatchOutcomes, BatchRecord, Decision, Executor, Work},
    },
};

const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const FILES_DS: DatasetId = DatasetId(41);
const S3_DS: DatasetId = DatasetId(42);
const S3_KEY: &str = "concurrent/obj";

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for {what}"
        );
        thread::yield_now();
    }
}

#[derive(Clone)]
struct TestRow {
    incarnation: [u8; 16],
    sequence: u64,
    tag: u64,
}
impl SlotEntry for TestRow {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
}

struct SlotWindowFixture {
    _dir: tempfile::TempDir,
    executor: Executor<Footprint, u64, 4>,
    eager: SlotWindow<Arc<TestRow>>,
    lazy: SlotWindow<Arc<TestRow>>,
    wrong: SlotWindow<Arc<TestRow>>,
}

impl SlotWindowFixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let backings = store
            .stable_backing_ids()?
            .expect("image store has stable backing id");
        store.approve_backings(&backings)?;
        let other = Arc::new(Store::new(
            Group::create_image(dir.path().join("other"), 64 << 20)?,
            Limits::default(),
        )?);
        let container = store.block_container();
        let journal = ApprovalJournal::recover(
            [
                Shard::create_embedded(container, store.clone(), 0)?,
                Shard::create_embedded(container, store.clone(), 1)?,
            ],
            |_, _, _| unreachable!("fresh journal"),
        )?;
        let executor = Executor::<Footprint, u64, 4>::new(journal)?;
        let eager = SlotWindow::<Arc<TestRow>>::new(store.clone(), "eager")?;
        let lazy = SlotWindow::<Arc<TestRow>>::lazy(store, "lazy");
        let wrong = SlotWindow::<Arc<TestRow>>::new(other, "wrong")?;
        Ok(Self {
            _dir: dir,
            executor,
            eager,
            lazy,
            wrong,
        })
    }

    fn commit_tag(&self, key_idx: u64, tag: u64, check_wrong: bool) -> Result<()> {
        let r = self.executor.register(Footprint::Single([Access {
            resource: Resource::TableKv(key_idx),
            start: 0,
            end: 1,
            write: true,
        }]))?;
        self.executor.prepared(r, tag)?;
        self.executor
            .dispatch_batch(Duration::ZERO, |work| match work {
                Work::Mutations(items, pub_) => {
                    let (rec, tag) = items.into_iter().next().unwrap();
                    let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                    encoded[Decision::HEADER_BYTES..].copy_from_slice(b"TST1");
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: tag,
                        encoded: &mut encoded,
                        descriptor: &[],
                        frames: &[],
                    }];
                    let res = pub_
                        .commit_batch(&mut records, |_, payload, record| {
                            let row = Arc::new(TestRow {
                                incarnation: payload.incarnation(),
                                sequence: record.sequence(),
                                tag,
                            });
                            if check_wrong {
                                assert!(matches!(
                                    self.wrong.insert(&payload, record, row.clone()),
                                    Err(Error::Corruption(_))
                                ));
                            }
                            self.eager.insert(&payload, record, row.clone())?;
                            self.lazy.insert(&payload, record, row)
                        })
                        .map(|_| ());
                    BatchOutcomes::single((rec, res))
                }
                Work::Barrier(..) => unreachable!(),
            })?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1
    }

    fn retire_both(&self, n: usize, check_wrong: bool) -> Result<usize> {
        let summary = self.executor.checkpoint_prepared(
            n,
            |_| Ok(()),
            |_, tx, _, _, _| Ok((tx, true)),
            |cut| {
                if check_wrong {
                    assert!(matches!(self.wrong.retire(cut), Err(Error::Conflict(_))));
                }
                self.eager.retire(cut)?;
                self.lazy.retire(cut)
            },
        )?;
        Ok(summary.count())
    }
}

#[test]
fn slot_window_idle_fast_path_skips_scan() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    assert_eq!(
        (fx.eager.occupied_count(), fx.lazy.occupied_count()),
        (0, 0)
    );
    assert!(!fx.eager.any(|_| unreachable!())? && !fx.lazy.any(|_| unreachable!())?);
    assert_eq!(fx.lazy.read_slots(|| 99usize, |_| unreachable!())?, 99);
    assert_eq!(
        fx.lazy.snapshot_and_read(|| 42usize, |_| unreachable!())?.1,
        42
    );
    Ok(())
}

#[test]
fn slot_window_insert_rejects_foreign_store_and_retires_to_idle() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    for k in 0..3u64 {
        fx.commit_tag(k, k + 1, true)?;
    }
    assert_eq!(
        (fx.eager.occupied_count(), fx.lazy.occupied_count()),
        (3, 3)
    );
    assert!(fx.eager.any(|r| r.tag == 2)? && fx.lazy.any(|r| r.tag == 3)?);

    assert_eq!(fx.retire_both(3, true)?, 3);
    assert_eq!(
        (fx.eager.occupied_count(), fx.lazy.occupied_count()),
        (0, 0)
    );
    assert!(!fx.eager.any(|_| unreachable!())? && !fx.lazy.any(|_| unreachable!())?);
    Ok(())
}

#[test]
fn slot_window_wraparound_replaces_and_retires_across_slot_cycles() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    for round in 0..(SLOTS + 10) {
        fx.commit_tag(round % 2, round + 4, false)?;
        if round % (SLOTS / 2) == (SLOTS / 2) - 1 {
            fx.retire_both((SLOTS / 2) as usize, false)?;
        }
    }
    assert!(fx.retire_both(SLOTS as usize, false)? > 0);
    assert_eq!(
        (fx.eager.occupied_count(), fx.lazy.occupied_count()),
        (0, 0)
    );
    Ok(())
}

enum ViewCmd {
    Block(crate::block::approval::Mutation),
    Files(Box<files_approval::Mutation>),
    S3(Box<object_approval::Mutation>),
}

struct StopOnDrop<'a>(&'a AtomicBool);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct SharedViewsHarness {
    _dir: tempfile::TempDir,
    bound: crate::SharedPool<ViewCmd, 4>,
    files: Arc<crate::Files>,
    block_owner: crate::block::NativeBlockShard,
    inode: u64,
    block_access: BlockAccess,
}

impl SharedViewsHarness {
    fn open() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let image = create_image(dir.path(), "pool", 128 << 20, Limits::default())?;
        let (inode, block_access) = {
            let pool = Pool::open(std::slice::from_ref(&image), Limits::default())?;
            let inode = create_file_inode(&pool, FILES_DS, "file")?;
            pool.filesystem(FILES_DS, false)?
                .write(inode, 0, &[0u8; BLOCK_BYTES])
                .unwrap();
            let (blk, access) =
                setup_block_vol(&pool, ShardId(2), 21, 3, 1, 22, (4 * SECTOR_BYTES) as u64)?;
            blk.write(access, 0, &[0u8; 2 * SECTOR_BYTES])?;
            (inode, access)
        };
        let bound =
            Pool::open_shared::<ViewCmd, 4>(std::slice::from_ref(&image), None, Limits::default())?;
        let files = bound.pool.filesystem(FILES_DS, false)?;
        let block_owner =
            crate::block::NativeBlockShard::new_for_test(bound.pool.store.clone(), ShardId(2));
        Ok(Self {
            _dir: dir,
            bound,
            files,
            block_owner,
            inode,
            block_access,
        })
    }

    fn dispatch(&self, s3_version: &mut Option<ObjectVersion>) -> Result<()> {
        let (pool, shared) = (&self.bound.pool, &self.bound.shared);
        let outcomes = shared
            .executor
            .dispatch_batch(Duration::ZERO, |work| {
                let Work::Mutations(items, pub_) = work else {
                    unreachable!()
                };
                enum Stage {
                    Block(crate::block::approval::PreparedStage),
                    Files(Box<files_approval::PreparedStage>),
                    S3(Box<object_approval::PreparedStage>),
                }
                enum Context {
                    Block(crate::block::approval::PreparedContext),
                    Files(files_approval::PreparedContext),
                    S3(Box<object_approval::PreparedContext>),
                }
                let mut receipts = Vec::with_capacity(items.len());
                let mut stages = Vec::with_capacity(items.len());
                let mut contexts = Vec::with_capacity(items.len());
                for (rec, cmd) in items {
                    receipts.push(rec);
                    let b_idx = stages.len();
                    let (stage, ctx) = match cmd {
                        ViewCmd::Block(m) => {
                            let (s, c) = m
                                .prepare_batch(&self.block_owner, &shared.block, &pub_)
                                .unwrap();
                            (Stage::Block(s), Context::Block(c))
                        }
                        ViewCmd::Files(m) => {
                            let (s, c) = m
                                .prepare_batch(pool, &self.files, &shared.files, &pub_, |_| Ok(()))
                                .unwrap();
                            (Stage::Files(Box::new(s)), Context::Files(c))
                        }
                        ViewCmd::S3(m) => {
                            let (s, c) = m
                                .prepare_batch(pool, &shared.objects, &pub_, b_idx, || Ok(1))
                                .unwrap();
                            (Stage::S3(Box::new(s)), Context::S3(Box::new(c)))
                        }
                    };
                    stages.push(stage);
                    contexts.push(ctx);
                }
                let (mut bf, mut ff, mut sf) = (Vec::new(), Vec::new(), Vec::new());
                let mut parts = Vec::with_capacity(stages.len());
                for (idx, st) in stages.iter_mut().enumerate() {
                    match st {
                        Stage::Block(s) => {
                            let (ep, enc, b) = s.batch_parts();
                            bf = vec![b];
                            parts.push((idx, ep, enc, &[][..], 0u8));
                        }
                        Stage::Files(s) => {
                            let (ep, enc, b) = s.batch_parts();
                            ff = vec![b];
                            parts.push((idx, ep, enc, &[][..], 1u8));
                        }
                        Stage::S3(s) => {
                            let (ep, enc, d, it) = s.batch_parts();
                            sf = it.collect();
                            parts.push((idx, ep, enc, d, 2u8));
                        }
                    }
                }
                let mut records: Vec<_> = parts
                    .into_iter()
                    .map(
                        |(batch_index, epoch, encoded, descriptor, kind)| BatchRecord {
                            batch_index,
                            epoch,
                            encoded,
                            descriptor,
                            frames: match kind {
                                0 => &bf,
                                1 => &ff,
                                _ => &sf,
                            },
                        },
                    )
                    .collect();
                let res =
                    pub_.commit_batch(&mut records, |idx, payload, record| {
                        match &mut contexts[idx] {
                            Context::Block(c) => c.project(&shared.block, payload, record),
                            Context::Files(c) => c.project(&shared.files, payload, record),
                            Context::S3(c) => c.project(&shared.objects, payload, record),
                        }
                    });
                let mut out = BatchOutcomes::new();
                for (idx, rec) in receipts.into_iter().enumerate() {
                    let r = match &res {
                        Ok(_) => match &mut contexts[idx] {
                            Context::Block(c) => {
                                c.record_access(&self.block_owner);
                                Ok(())
                            }
                            Context::Files(..) => Ok(()),
                            Context::S3(c) => c.take_object().map(|o| {
                                *s3_version = Some(o.version);
                            }),
                        },
                        Err(e) => Err(Error::OutcomeUnknown(e.to_string().into())),
                    };
                    out.push((rec, r));
                }
                out
            })?
            .unwrap();
        for (_, r) in outcomes {
            r?;
        }
        Ok(())
    }

    fn seed_s3(&self) -> Result<Option<ObjectVersion>> {
        let (pool, shared) = (&self.bound.pool, &self.bound.shared);
        let mut s3_version = None;
        let put = object_approval::Request::new(
            pool,
            S3_DS,
            S3_KEY.into(),
            ObjectCondition::Missing,
            vec![1],
        )?;
        let r = shared.executor.register(put.footprint())?;
        shared.executor.prepared(
            r,
            ViewCmd::S3(Box::new(put.prepare(pool, &Bytes::from(vec![1u8; 4096]))?)),
        )?;
        self.dispatch(&mut s3_version)?;
        Ok(s3_version)
    }

    fn enqueue_block(&self, byte: u8) -> Result<()> {
        let req = crate::block::approval::Request::new(self.block_access, 0, 2 * SECTOR_BYTES)?;
        let receipt = self.bound.shared.executor.register(req.footprint())?;
        self.bound.shared.executor.prepared(
            receipt,
            ViewCmd::Block(req.prepare(
                &self.block_owner,
                Some(Bytes::from(vec![byte; 2 * SECTOR_BYTES])),
            )?),
        )
    }

    fn enqueue_files(&self, byte: u8) -> Result<()> {
        let req = files_approval::Request::new(FILES_DS, self.inode, 0, BLOCK_BYTES)?;
        let receipt = self.bound.shared.executor.register(req.footprint())?;
        self.bound.shared.executor.prepared(
            receipt,
            ViewCmd::Files(Box::new(req.prepare(Bytes::from(vec![byte; BLOCK_BYTES]))?)),
        )
    }

    fn enqueue_s3(&self, cond: ObjectCondition, byte: u8) -> Result<()> {
        let (pool, shared) = (&self.bound.pool, &self.bound.shared);
        let probe = object_approval::Request::new(pool, S3_DS, S3_KEY.into(), cond, vec![byte])?;
        let receipt = shared.executor.register(probe.footprint())?;
        drop(probe);
        let body = Bytes::from(vec![byte; 4096]);
        let deadline = Instant::now() + WAIT_TIMEOUT;
        let mutation = loop {
            match object_approval::Request::new(pool, S3_DS, S3_KEY.into(), cond, vec![byte])?
                .prepare(pool, &body)
            {
                Ok(m) => break m,
                Err(Error::ResourceExhausted(_)) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for S3 prepare memory budget"
                    );
                    thread::yield_now();
                }
                Err(e) => return Err(e),
            }
        };
        shared
            .executor
            .prepared(receipt, ViewCmd::S3(Box::new(mutation)))
    }

    fn read_s3_step(&self, last_s3: &mut u64) -> Result<()> {
        let (pool, shared) = (&self.bound.pool, &self.bound.shared);
        let info = shared.objects.head(pool, S3_DS, S3_KEY)?;
        assert!(info.generation >= *last_s3);
        match shared.objects.open_read(pool, S3_DS, S3_KEY) {
            Ok(reply) => {
                *last_s3 = reply.object.generation;
                let mut rbuf = Vec::new();
                reply.body.copy(0, 64, &mut rbuf)?;
                assert_eq!(rbuf, vec![reply.object.application_metadata[0]; 64]);
            }
            Err(Error::ResourceExhausted(_)) => {
                *last_s3 = info.generation;
                thread::yield_now();
            }
            Err(e) => return Err(e),
        }
        assert_eq!(
            shared
                .objects
                .list_objects(pool, S3_DS, "", None, 10)?
                .objects
                .len(),
            1
        );
        let _ = shared.objects.has_pending_key(S3_DS, S3_KEY)?;
        Ok(())
    }

    fn read_files_step(&self, fbuf: &mut [u8; 512]) -> Result<()> {
        let shared = &self.bound.shared;
        assert_eq!(
            shared
                .files
                .read(&self.files, self.inode, 0, fbuf, |_| Ok(()))?,
            fbuf.len()
        );
        assert!(fbuf.iter().all(|&b| b == fbuf[0]));
        let _ = (
            shared.files.pending_dataset_count(FILES_DS)?,
            shared.files.has_pending_inode(FILES_DS, self.inode)?,
        );
        Ok(())
    }

    fn read_block_step(&self, buf: &mut [u8; 2 * SECTOR_BYTES]) -> Result<()> {
        let shared = &self.bound.shared;
        shared
            .block
            .read(&self.block_owner, self.block_access, 0, buf)?;
        assert!(buf.iter().all(|&b| b == buf[0]));
        let _ = shared
            .block
            .has_pending_volume(ShardId(2), self.block_access.volume)?;
        Ok(())
    }

    fn run_with_readers(
        &self,
        reader_kinds: &[u8],
        mut drive_writers: impl FnMut() -> Result<()>,
    ) -> Result<u64> {
        let stop = AtomicBool::new(false);
        let observed_reads = AtomicU64::new(0);
        let ready = Barrier::new(reader_kinds.len() + 1);
        thread::scope(|scope| -> Result<()> {
            let _guard = StopOnDrop(&stop);
            let readers: Vec<_> = reader_kinds
                .iter()
                .copied()
                .map(|kind| {
                    let (stop, observed_reads, ready) = (&stop, &observed_reads, &ready);
                    scope.spawn(move || -> Result<()> {
                        let (mut buf, mut fbuf, mut last_s3) =
                            ([0u8; 2 * SECTOR_BYTES], [0u8; 512], 0u64);
                        ready.wait();
                        while !stop.load(Ordering::Acquire) {
                            match kind {
                                0 => self.read_s3_step(&mut last_s3)?,
                                1 => self.read_files_step(&mut fbuf)?,
                                _ => self.read_block_step(&mut buf)?,
                            }
                            observed_reads.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(())
                    })
                })
                .collect();

            ready.wait();
            drive_writers()?;
            let _ = self.bound.shared.checkpoint(&self.bound.pool, 128)?;
            let after = observed_reads.load(Ordering::Relaxed);
            wait_until(
                WAIT_TIMEOUT,
                || observed_reads.load(Ordering::Relaxed) >= after + 64,
                "post-checkpoint reader observations",
            );
            stop.store(true, Ordering::Release);
            for h in readers {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        Ok(observed_reads.load(Ordering::Relaxed))
    }
}

#[test]
fn concurrent_s3_object_projection_reads_and_retirement() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = fx.seed_s3()?;
    let reads = fx.run_with_readers(&[0, 0], || {
        for round in 2..=25u64 {
            fx.enqueue_s3(ObjectCondition::Version(s3_version.unwrap()), round as u8)?;
            fx.dispatch(&mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.bound.shared.checkpoint(&fx.bound.pool, 16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(!fx.bound.shared.objects.has_pending_key(S3_DS, S3_KEY)?);
    assert_eq!(
        fx.bound
            .shared
            .objects
            .head(&fx.bound.pool, S3_DS, S3_KEY)?
            .application_metadata,
        [25u8]
    );
    Ok(())
}

#[test]
fn concurrent_files_and_block_projection_reads_and_retirement() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = None;
    let reads = fx.run_with_readers(&[1, 1, 2, 2], || {
        for round in 2..=25u64 {
            let byte = round as u8;
            fx.enqueue_block(byte)?;
            fx.enqueue_files(byte)?;
            fx.dispatch(&mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.bound.shared.checkpoint(&fx.bound.pool, 16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(
        !fx.bound
            .shared
            .files
            .has_pending_inode(FILES_DS, fx.inode)?
    );
    assert!(
        !fx.bound
            .shared
            .block
            .has_pending_volume(ShardId(2), fx.block_access.volume)?
    );
    Ok(())
}

#[test]
fn concurrent_all_3_views_batched_commit_and_retire() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = fx.seed_s3()?;
    let reads = fx.run_with_readers(&[0, 1, 2, 0, 1, 2], || {
        for round in 2..=25u64 {
            let byte = round as u8;
            fx.enqueue_block(byte)?;
            fx.enqueue_files(byte)?;
            fx.enqueue_s3(ObjectCondition::Version(s3_version.unwrap()), byte)?;
            fx.dispatch(&mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.bound.shared.checkpoint(&fx.bound.pool, 16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(
        !fx.bound.shared.objects.has_pending_key(S3_DS, S3_KEY)?
            && !fx
                .bound
                .shared
                .files
                .has_pending_inode(FILES_DS, fx.inode)?
            && !fx
                .bound
                .shared
                .block
                .has_pending_volume(ShardId(2), fx.block_access.volume)?
    );
    assert_eq!(
        fx.bound
            .shared
            .objects
            .head(&fx.bound.pool, S3_DS, S3_KEY)?
            .application_metadata,
        [25u8]
    );
    Ok(())
}
