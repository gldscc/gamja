//! Wait-free `ArcSwapOption`-backed bounded approval projection window with O(1) idle read fast-path.

use arc_swap::ArcSwapOption;
use model::{Error, Result};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, LaneCheckpoint, Payload},
    },
};

pub(crate) const LANES: usize = 2;
pub(crate) const WINDOW: usize = LANES * SLOTS as usize;

/// Entry stored inside a [`SlotWindow`], keyed by journal incarnation and sequence.
pub(crate) trait SlotEntry {
    fn incarnation(&self) -> [u8; 16];
    fn sequence(&self) -> u64;
}

impl<T: SlotEntry> SlotEntry for Arc<T> {
    fn incarnation(&self) -> [u8; 16] {
        (**self).incarnation()
    }

    fn sequence(&self) -> u64 {
        (**self).sequence()
    }
}

struct AllocatedSlots<T> {
    slots: Vec<Option<T>>,
    _memory: Arc<MemoryLease>,
}

impl<T> AllocatedSlots<T> {
    fn new(store: &Store, label: &str) -> Result<Self> {
        let memory = Arc::new(store.reserve_memory(WINDOW * size_of::<Option<T>>())?);
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(WINDOW)
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed")))?;
        slots.resize_with(WINDOW, || None);
        Ok(Self {
            slots,
            _memory: memory,
        })
    }

    fn clone_cow(&self, label: &str) -> Result<Self>
    where
        T: Clone,
    {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(self.slots.len())
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed")))?;
        slots.extend(self.slots.iter().cloned());
        Ok(Self {
            slots,
            _memory: Arc::clone(&self._memory),
        })
    }
}

/// Bounded read projection window indexed by `(lane, sequence)` physical proof slot.
///
/// Read operations borrow the published snapshot via wait-free `ArcSwapOption::load()`
/// and bypass scanning whenever `occupied == 0`.
/// Mutations (`insert`, `retire`) serialize under `write_lock` with CoW swaps while
/// preserving exact slot-replacement and `store.snapshot()` linearization invariants.
pub(crate) struct SlotWindow<T> {
    store: Arc<Store>,
    occupied: AtomicUsize,
    inner: ArcSwapOption<AllocatedSlots<T>>,
    write_lock: Mutex<()>,
    label: &'static str,
}

impl<T> SlotWindow<T> {
    /// Eagerly reserve and initialize the full projection slot window.
    pub(crate) fn new(store: Arc<Store>, label: &'static str) -> Result<Self> {
        let allocated = AllocatedSlots::new(&store, label)?;
        Ok(Self {
            store,
            occupied: AtomicUsize::new(0),
            inner: ArcSwapOption::from_pointee(allocated),
            write_lock: Mutex::new(()),
            label,
        })
    }

    /// Create a lazily allocated projection window that reserves zero bytes until first insert.
    pub(crate) fn lazy(store: Arc<Store>, label: &'static str) -> Self {
        Self {
            store,
            occupied: AtomicUsize::new(0),
            inner: ArcSwapOption::empty(),
            write_lock: Mutex::new(()),
            label,
        }
    }

    /// Validate that an incoming proof payload belongs to this window's `Store`.
    pub(crate) fn check_payload(&self, payload: &Payload<'_>) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(Error::Corruption(format!(
                "{} received proof from another Store",
                self.label
            )));
        }
        Ok(())
    }

    /// Install or replace the entry at the physical slot for `(payload.lane(), record.sequence())`.
    pub(crate) fn insert(&self, payload: &Payload<'_>, record: &Record, value: T) -> Result<()>
    where
        T: Clone,
    {
        self.check_payload(payload)?;
        let slot = slot_index(payload.lane(), record.sequence()).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label))
        })?;
        let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
        let current = self.inner.load();
        let mut next = match current.as_ref() {
            Some(table) => table.clone_cow(self.label)?,
            None => AllocatedSlots::new(&self.store, self.label)?,
        };
        drop(current);
        let target = next.slots.get_mut(slot).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label))
        })?;
        let was_empty = target.is_none();
        *target = Some(value);
        let expected_occupied = self.occupied.load(Ordering::Relaxed) + usize::from(was_empty);
        debug_assert_eq!(expected_occupied, next.slots.iter().flatten().count());
        self.inner.store(Some(Arc::new(next)));
        if was_empty {
            self.occupied.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Retire all slots whose `(lane, incarnation, sequence)` are covered by `checkpoint`.
    pub(crate) fn retire(&self, checkpoint: &Checkpoint) -> Result<()>
    where
        T: SlotEntry + Clone,
    {
        if !checkpoint.belongs_to(&self.store) {
            return Err(Error::Conflict(format!(
                "{} checkpoint belongs to another Store",
                self.label
            )));
        }
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
        let current = self.inner.load();
        let Some(table) = current.as_ref() else {
            return Ok(());
        };
        let has_match = table.slots.iter().enumerate().any(|(slot, entry)| {
            entry.as_ref().is_some_and(|item| {
                checkpoint.includes(lane_of(slot), item.incarnation(), item.sequence())
            })
        });
        if !has_match {
            return Ok(());
        }
        let mut next = table.clone_cow(self.label)?;
        drop(current);
        let mut removed = 0usize;
        for (slot, entry) in next.slots.iter_mut().enumerate() {
            if entry.as_ref().is_some_and(|item| {
                checkpoint.includes(lane_of(slot), item.incarnation(), item.sequence())
            }) {
                *entry = None;
                removed += 1;
            }
        }
        if removed > 0 {
            let expected_occupied = self.occupied.load(Ordering::Relaxed) - removed;
            debug_assert_eq!(expected_occupied, next.slots.iter().flatten().count());
            self.inner.store(Some(Arc::new(next)));
            self.occupied.fetch_sub(removed, Ordering::Release);
        }
        Ok(())
    }

    /// Return `true` if any occupied slot satisfies `predicate`, skipping loads when idle.
    pub(crate) fn any(&self, mut predicate: impl FnMut(&T) -> bool) -> Result<bool> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(false);
        }
        let guard = self.inner.load();
        let Some(table) = guard.as_ref() else {
            return Ok(false);
        };
        Ok(table.slots.iter().flatten().any(&mut predicate))
    }

    /// Read the slot array via wait-free `ArcSwapOption::load()`, returning `empty()` when idle.
    pub(crate) fn read_slots<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<T>]) -> Result<R>,
    ) -> Result<R> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            return Ok(empty());
        }
        let guard = self.inner.load();
        match guard.as_ref() {
            Some(table) => read(&table.slots),
            None => Ok(empty()),
        }
    }

    /// Capture a `Store` snapshot linearized with a wait-free read over occupied slots.
    ///
    /// When `occupied == 0`, skips the `ArcSwapOption` load and `O(WINDOW)` scan and returns
    /// `(store.snapshot()?, empty())`.
    pub(crate) fn snapshot_and_read<R>(
        &self,
        empty: impl FnOnce() -> R,
        read: impl FnOnce(&[Option<T>]) -> Result<R>,
    ) -> Result<(Snapshot, R)> {
        if self.occupied.load(Ordering::Acquire) == 0 {
            let snapshot = self.store.snapshot()?;
            if self.occupied.load(Ordering::Acquire) == 0 {
                return Ok((snapshot, empty()));
            }
        }
        let (snapshot, guard) = loop {
            let before = self.inner.load();
            let snapshot = self.store.snapshot()?;
            let after = self.inner.load();
            let unchanged = match (before.as_ref(), after.as_ref()) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            };
            drop(after);
            if unchanged {
                break (snapshot, before);
            }
        };
        let result = match guard.as_ref() {
            Some(table) => read(&table.slots)?,
            None => empty(),
        };
        Ok((snapshot, result))
    }

    #[cfg(test)]
    pub(crate) fn occupied_count(&self) -> usize {
        self.occupied.load(Ordering::Acquire)
    }

    fn poisoned(&self) -> Error {
        Error::OutcomeUnknown(format!("{} is fenced", self.label))
    }
}

pub(crate) const fn lane_of(slot: usize) -> usize {
    slot / SLOTS as usize
}

fn slot_index(lane: usize, sequence: u64) -> Option<usize> {
    if lane >= LANES {
        return None;
    }
    let seq_offset = sequence.checked_sub(1)? % SLOTS;
    Some(lane * SLOTS as usize + seq_offset as usize)
}

pub(crate) fn record_lane_reader(
    readers: &mut [Option<LaneCheckpoint>; LANES],
    lane: usize,
    reader: LaneCheckpoint,
    label: &str,
) -> Result<()> {
    let slot = readers
        .get_mut(lane)
        .ok_or_else(|| Error::Corruption(format!("{label} lane is outside projection window")))?;
    if slot.is_some_and(|existing| existing != reader) {
        return Err(Error::Corruption(format!(
            "{label} lane checkpoint reader mismatch"
        )));
    }
    *slot = Some(reader);
    Ok(())
}

pub(crate) fn resolve_lane_cuts(
    store: &Store,
    snapshot: &Snapshot,
    readers: [Option<LaneCheckpoint>; LANES],
) -> Result<[u64; LANES]> {
    let mut cuts = [0u64; LANES];
    for (cut, reader) in cuts.iter_mut().zip(readers) {
        if let Some(reader) = reader {
            *cut = reader.sequence(store, snapshot)?;
        }
    }
    Ok(cuts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Pool,
        approval::{Footprint, Resource},
        files_approval, object_approval,
        test_support::{create_file_inode, create_image, grp_id, rep_id, seg_id, setup_block_vol},
    };
    use bytes::Bytes;
    use contracts::{
        block::{BlockOwner, SECTOR_BYTES},
        replication::{ErasureScheme, ShardDigest, ShardPlacement, StripeManifest, StripeState},
        routing::ShardId,
    };
    use filesystem::BLOCK_BYTES;
    use model::{DatasetId, ObjectCondition};
    use std::{
        sync::atomic::{AtomicBool, AtomicU64},
        thread,
        time::Duration,
    };
    use volume::{
        Limits,
        device::Group,
        journal::{
            Shard,
            approval::{
                Access, ApprovalJournal, BatchOutcomes, BatchRecord, Decision, Executor, Work,
            },
        },
    };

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

    #[test]
    fn slot_window_fast_path_insert_replace_and_retire() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let other = Arc::new(Store::new(
            Group::create_image(dir.path().join("other"), 64 << 20)?,
            Limits::default(),
        )?);
        let journal = ApprovalJournal::recover(
            [
                Shard::create_segmented(&dir.path().join("a"), store.clone(), 0)?,
                Shard::create_segmented(&dir.path().join("b"), store.clone(), 1)?,
            ],
            |_, _, _| unreachable!("fresh journal"),
        )?;
        let executor = Executor::<Footprint, u64, 4>::new(journal)?;
        let eager = SlotWindow::<Arc<TestRow>>::new(store.clone(), "eager")?;
        let lazy = SlotWindow::<Arc<TestRow>>::lazy(store.clone(), "lazy");
        let wrong = SlotWindow::<Arc<TestRow>>::new(other, "wrong")?;

        assert_eq!((eager.occupied_count(), lazy.occupied_count()), (0, 0));
        assert!(!eager.any(|_| unreachable!())? && !lazy.any(|_| unreachable!())?);
        assert_eq!(lazy.read_slots(|| 99usize, |_| unreachable!())?, 99);
        assert_eq!(
            lazy.snapshot_and_read(|| 42usize, |_| unreachable!())?.1,
            42
        );

        let commit_tag = |key_idx: u64, tag: u64| -> Result<()> {
            let r = executor.register(Footprint::Single([Access {
                resource: Resource::TableKv(key_idx),
                start: 0,
                end: 1,
                write: true,
            }]))?;
            executor.prepared(r, tag)?;
            executor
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
                                assert!(matches!(
                                    wrong.insert(&payload, record, row.clone()),
                                    Err(Error::Corruption(_))
                                ));
                                eager.insert(&payload, record, row.clone())?;
                                lazy.insert(&payload, record, row)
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
        };

        for k in 0..3u64 {
            commit_tag(k, k + 1)?;
        }
        assert_eq!((eager.occupied_count(), lazy.occupied_count()), (3, 3));
        assert!(eager.any(|r| r.tag == 2)? && lazy.any(|r| r.tag == 3)?);

        let retire_both = |n: usize, check_wrong: bool| {
            executor.checkpoint_prepared(
                n,
                |_| Ok(()),
                |_, tx, _, _, _| Ok((tx, true)),
                |cut| {
                    if check_wrong {
                        assert!(matches!(wrong.retire(cut), Err(Error::Conflict(_))));
                    }
                    eager.retire(cut)?;
                    lazy.retire(cut)
                },
            )
        };
        assert_eq!(retire_both(3, true)?.count(), 3);
        assert_eq!((eager.occupied_count(), lazy.occupied_count()), (0, 0));
        assert!(!eager.any(|_| unreachable!())? && !lazy.any(|_| unreachable!())?);

        for round in 0..(SLOTS + 10) {
            commit_tag(round % 2, round + 4)?;
            if round % (SLOTS / 2) == (SLOTS / 2) - 1 {
                retire_both((SLOTS / 2) as usize, false)?;
            }
        }
        assert!(retire_both(SLOTS as usize, false)?.count() > 0);
        assert_eq!((eager.occupied_count(), lazy.occupied_count()), (0, 0));
        Ok(())
    }

    fn make_manifest(seg_byte: u8, epoch: u64) -> StripeManifest {
        let scheme = ErasureScheme::RS_2_1;
        StripeManifest {
            version: StripeManifest::VERSION,
            segment: seg_id(seg_byte),
            group: grp_id(1),
            manifest_epoch: epoch,
            scheme,
            segment_bytes: 4096,
            shard_bytes: scheme.shard_bytes_for(4096).unwrap(),
            segment_digest: ShardDigest::from_bytes(&[seg_byte, epoch as u8]),
            shards: (0..scheme.total_shards())
                .map(|i| ShardPlacement {
                    shard_index: i as u8,
                    replica: rep_id((i + 1) as u8),
                    node: format!("node-{i}"),
                    digest: ShardDigest::from_bytes(&[i as u8, epoch as u8]),
                })
                .collect(),
            state: StripeState::Sealed,
            hot_local_released: false,
        }
    }

    #[test]
    fn concurrent_multithread_reads_project_and_retire_all_4_views() -> Result<()> {
        const FILES_DS: DatasetId = DatasetId(41);
        const S3_DS: DatasetId = DatasetId(42);
        const S3_KEY: &str = "concurrent/obj";
        enum Cmd {
            Block(crate::block::approval::Mutation),
            Files(Box<files_approval::Mutation>),
            S3(Box<object_approval::Mutation>),
            Manifest(Box<StripeManifest>, Option<u64>),
        }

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
            Pool::open_shared::<Cmd, 4>(std::slice::from_ref(&image), None, Limits::default())?;
        let (pool, shared) = (&bound.pool, &bound.shared);
        let files = pool.filesystem(FILES_DS, false)?;
        let block_owner = crate::block::NativeBlockShard::new(pool.store.clone(), ShardId(2));
        let seg = make_manifest(1, 1).segment;

        let dispatch = |s3_version: &mut Option<model::ObjectVersion>| -> Result<()> {
            let outcomes = shared
                .executor
                .dispatch_batch(Duration::ZERO, |work| {
                    let Work::Mutations(items, pub_) = work else {
                        unreachable!()
                    };
                    let mut receipts = Vec::with_capacity(items.len());
                    let mut contexts = Vec::with_capacity(items.len());
                    enum St {
                        B(crate::block::approval::PreparedStage),
                        F(Box<files_approval::PreparedStage>),
                        S(Box<object_approval::PreparedStage>),
                        M(crate::replication::ManifestPreparedStage),
                    }
                    enum Cx {
                        B(crate::block::approval::PreparedContext),
                        F(files_approval::PreparedContext),
                        S(object_approval::PreparedContext),
                        M(crate::replication::ManifestPreparedContext),
                    }
                    let mut stages = Vec::with_capacity(items.len());
                    for (rec, cmd) in items {
                        receipts.push(rec);
                        let b_idx = stages.len();
                        let (st, cx) = match cmd {
                            Cmd::Block(m) => {
                                let (s, c) =
                                    m.prepare_batch(&block_owner, &shared.block, &pub_).unwrap();
                                (St::B(s), Cx::B(c))
                            }
                            Cmd::Files(m) => {
                                let (s, c) = m
                                    .prepare_batch(pool, &files, &shared.files, &pub_, |_| Ok(()))
                                    .unwrap();
                                (St::F(Box::new(s)), Cx::F(c))
                            }
                            Cmd::S3(m) => {
                                let (s, c) = m
                                    .prepare_batch(pool, &shared.objects, &pub_, b_idx, || Ok(1))
                                    .unwrap();
                                (St::S(Box::new(s)), Cx::S(c))
                            }
                            Cmd::Manifest(m, exp) => {
                                let (s, c) = shared.manifests.prepare_batch(&m, exp).unwrap();
                                (St::M(s), Cx::M(c))
                            }
                        };
                        stages.push(st);
                        contexts.push(cx);
                    }
                    let (mut bf, mut ff, mut sf, mut mf) =
                        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                    let mut parts = Vec::with_capacity(stages.len());
                    for (idx, st) in stages.iter_mut().enumerate() {
                        match st {
                            St::B(s) => {
                                let (ep, enc, b) = s.batch_parts();
                                bf = vec![b];
                                parts.push((idx, ep, enc, &[][..], 0u8));
                            }
                            St::F(s) => {
                                let (ep, enc, b) = s.batch_parts();
                                ff = vec![b];
                                parts.push((idx, ep, enc, &[][..], 1u8));
                            }
                            St::S(s) => {
                                let (ep, enc, d, it) = s.batch_parts();
                                sf = it.collect();
                                parts.push((idx, ep, enc, d, 2u8));
                            }
                            St::M(s) => {
                                let (ep, enc, b) = s.batch_parts();
                                mf = vec![b];
                                parts.push((idx, ep, enc, &[][..], 3u8));
                            }
                        }
                    }
                    let mut records: Vec<_> = parts
                        .into_iter()
                        .map(|(batch_index, epoch, encoded, descriptor, k)| BatchRecord {
                            batch_index,
                            epoch,
                            encoded,
                            descriptor,
                            frames: match k {
                                0 => &bf,
                                1 => &ff,
                                2 => &sf,
                                _ => &mf,
                            },
                        })
                        .collect();
                    let res =
                        pub_.commit_batch(&mut records, |idx, payload, record| match &mut contexts
                            [idx]
                        {
                            Cx::B(c) => c.project(&shared.block, payload, record),
                            Cx::F(c) => c.project(&shared.files, payload, record),
                            Cx::S(c) => c.project(&shared.objects, payload, record),
                            Cx::M(c) => c.project(&shared.manifests, payload, record),
                        });
                    let mut out = BatchOutcomes::new();
                    for (idx, rec) in receipts.into_iter().enumerate() {
                        let r = match &res {
                            Ok(_) => match &mut contexts[idx] {
                                Cx::B(c) => {
                                    c.record_access(&block_owner);
                                    Ok(())
                                }
                                Cx::F(..) | Cx::M(..) => Ok(()),
                                Cx::S(c) => c.take_object().map(|o| {
                                    *s3_version = Some(o.version);
                                }),
                            },
                            Err(e) => Err(Error::OutcomeUnknown(e.to_string())),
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
        };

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
            Cmd::S3(Box::new(put.prepare(pool, &Bytes::from(vec![1u8; 4096]))?)),
        )?;
        dispatch(&mut s3_version)?;

        let stop = AtomicBool::new(false);
        let observed_reads = AtomicU64::new(0);
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        thread::scope(|scope| -> Result<()> {
            let _guard = StopOnDrop(&stop);
            let readers: Vec<_> = (0..8usize)
                .map(|wid| {
                    scope.spawn({
                        let (files, block_owner, stop, observed_reads) =
                            (&files, &block_owner, &stop, &observed_reads);
                        move || -> Result<()> {
                            let (mut buf, mut fbuf, mut last_s3, mut last_m) =
                                ([0u8; 2 * SECTOR_BYTES], [0u8; 512], 0u64, 0u64);
                            while !stop.load(Ordering::Acquire) {
                                match wid % 4 {
                                    0 => {
                                        let info = shared.objects.head(pool, S3_DS, S3_KEY)?;
                                        assert!(info.generation >= last_s3);
                                        match shared.objects.open_read(pool, S3_DS, S3_KEY) {
                                            Ok(reply) => {
                                                last_s3 = reply.object.generation;
                                                let mut rbuf = Vec::new();
                                                reply.body.copy(0, 64, &mut rbuf)?;
                                                assert_eq!(
                                                    rbuf,
                                                    vec![reply.object.application_metadata[0]; 64]
                                                );
                                            }
                                            Err(Error::ResourceExhausted(_)) => {
                                                last_s3 = info.generation;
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
                                    }
                                    1 => {
                                        assert_eq!(
                                            shared.files.read(
                                                files,
                                                inode,
                                                0,
                                                &mut fbuf,
                                                |_| Ok(())
                                            )?,
                                            fbuf.len()
                                        );
                                        assert!(fbuf.iter().all(|&b| b == fbuf[0]));
                                        let _ = (
                                            shared.files.pending_dataset_count(FILES_DS)?,
                                            shared.files.has_pending_inode(FILES_DS, inode)?,
                                        );
                                    }
                                    2 => {
                                        shared.block.read(
                                            block_owner,
                                            block_access,
                                            0,
                                            &mut buf,
                                        )?;
                                        assert!(buf.iter().all(|&b| b == buf[0]));
                                        let _ = shared
                                            .block
                                            .has_pending_volume(ShardId(2), block_access.volume)?;
                                    }
                                    _ => {
                                        if let Some(m) = shared.manifests.get(seg)? {
                                            assert!(
                                                m.manifest_epoch >= last_m
                                                    && shared.manifests.list(None, 16)?.len() == 1
                                                    && shared.manifests.count()? >= 1
                                            );
                                            last_m = m.manifest_epoch;
                                        }
                                    }
                                }
                                observed_reads.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok(())
                        }
                    })
                })
                .collect();

            for round in 2..=25u64 {
                let byte = round as u8;
                let b_req =
                    crate::block::approval::Request::new(block_access, 0, 2 * SECTOR_BYTES)?;
                let b_r = shared.executor.register(b_req.footprint())?;
                shared.executor.prepared(
                    b_r,
                    Cmd::Block(b_req.prepare(
                        &block_owner,
                        Some(Bytes::from(vec![byte; 2 * SECTOR_BYTES])),
                    )?),
                )?;

                let f_req = files_approval::Request::new(FILES_DS, inode, 0, BLOCK_BYTES)?;
                let f_r = shared.executor.register(f_req.footprint())?;
                shared.executor.prepared(
                    f_r,
                    Cmd::Files(Box::new(
                        f_req.prepare(Bytes::from(vec![byte; BLOCK_BYTES]))?,
                    )),
                )?;

                let cond = ObjectCondition::Version(s3_version.unwrap());
                let s_req =
                    object_approval::Request::new(pool, S3_DS, S3_KEY.into(), cond, vec![byte])?;
                let s_r = shared.executor.register(s_req.footprint())?;
                let s_body = Bytes::from(vec![byte; 4096]);
                let s_mut = loop {
                    match object_approval::Request::new(
                        pool,
                        S3_DS,
                        S3_KEY.into(),
                        cond,
                        vec![byte],
                    )?
                    .prepare(pool, &s_body)
                    {
                        Ok(m) => break m,
                        Err(Error::ResourceExhausted(_)) => thread::yield_now(),
                        Err(e) => return Err(e),
                    }
                };
                drop(s_req);
                shared.executor.prepared(s_r, Cmd::S3(Box::new(s_mut)))?;

                let mepoch = round - 1;
                let m_r = shared.executor.register(Footprint::Single([Access {
                    resource: Resource::StripeManifest(seg.0),
                    start: 0,
                    end: 1,
                    write: true,
                }]))?;
                shared.executor.prepared(
                    m_r,
                    Cmd::Manifest(
                        Box::new(make_manifest(1, mepoch)),
                        (mepoch > 1).then_some(mepoch - 1),
                    ),
                )?;

                dispatch(&mut s3_version)?;
                if round % 3 == 0 {
                    let _ = shared.checkpoint(pool, 16)?;
                }
            }

            let _ = shared.checkpoint(pool, 128)?;
            let after = observed_reads.load(Ordering::Relaxed);
            while observed_reads.load(Ordering::Relaxed) < after + 64 {
                thread::yield_now();
            }
            stop.store(true, Ordering::Release);
            for h in readers {
                h.join().unwrap()?;
            }
            Ok(())
        })?;

        assert!(observed_reads.load(Ordering::Relaxed) > 0);
        assert!(
            !shared.objects.has_pending_key(S3_DS, S3_KEY)?
                && !shared.files.has_pending_inode(FILES_DS, inode)?
                && !shared
                    .block
                    .has_pending_volume(ShardId(2), block_access.volume)?
        );
        assert_eq!(
            shared
                .objects
                .head(pool, S3_DS, S3_KEY)?
                .application_metadata,
            [25u8]
        );
        assert_eq!(shared.manifests.get(seg)?.unwrap().manifest_epoch, 24);
        Ok(())
    }
}
