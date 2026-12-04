//! Wait-free `ArcSwapOption`-backed bounded approval projection window with O(1) idle read fast-path.

use arc_swap::ArcSwapOption;
use model::{Error, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for SlotWindow CoW serialization.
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
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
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
            .map_err(|_| Error::ResourceExhausted(format!("{label} allocation failed").into()))?;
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
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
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
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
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
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for SlotWindow CoW serialization.
            write_lock: Mutex::new(()),
            label,
        }
    }

    /// Validate that an incoming proof payload belongs to this window's `Store`.
    pub(crate) fn check_payload(&self, payload: &Payload<'_>) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(Error::Corruption(
                format!("{} received proof from another Store", self.label).into(),
            ));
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
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
        })?;
        let _write = self.write_lock.lock().map_err(|_| self.poisoned())?;
        let current = self.inner.load();
        let mut next = match current.as_ref() {
            Some(table) => table.clone_cow(self.label)?,
            None => AllocatedSlots::new(&self.store, self.label)?,
        };
        drop(current);
        let target = next.slots.get_mut(slot).ok_or_else(|| {
            Error::Corruption(format!("{} lane is outside projection window", self.label).into())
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
            return Err(Error::Conflict(
                format!("{} checkpoint belongs to another Store", self.label).into(),
            ));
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
        Error::OutcomeUnknown(format!("{} is fenced", self.label).into())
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
    let slot = readers.get_mut(lane).ok_or_else(|| {
        Error::Corruption(format!("{label} lane is outside projection window").into())
    })?;
    if slot.is_some_and(|existing| existing != reader) {
        return Err(Error::Corruption(
            format!("{label} lane checkpoint reader mismatch").into(),
        ));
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
        block::{Access as BlockAccess, BlockOwner, SECTOR_BYTES},
        replication::{ErasureScheme, ShardDigest, ShardPlacement, StripeManifest, StripeState},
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
            approval::{
                Access, ApprovalJournal, BatchOutcomes, BatchRecord, Decision, Executor, Work,
            },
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

    enum ViewCmd {
        Block(crate::block::approval::Mutation),
        Files(Box<files_approval::Mutation>),
        S3(Box<object_approval::Mutation>),
        Manifest(Box<StripeManifest>, Option<u64>),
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
        seg: contracts::replication::SegmentId,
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
            let bound = Pool::open_shared::<ViewCmd, 4>(
                std::slice::from_ref(&image),
                None,
                Limits::default(),
            )?;
            let files = bound.pool.filesystem(FILES_DS, false)?;
            let block_owner =
                crate::block::NativeBlockShard::new(bound.pool.store.clone(), ShardId(2));
            let seg = make_manifest(1, 1).segment;
            Ok(Self {
                _dir: dir,
                bound,
                files,
                block_owner,
                inode,
                block_access,
                seg,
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
                        Manifest(replication::ManifestPreparedStage),
                    }
                    enum Context {
                        Block(crate::block::approval::PreparedContext),
                        Files(files_approval::PreparedContext),
                        S3(object_approval::PreparedContext),
                        Manifest(crate::approval::manifests::ManifestPreparedContext),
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
                                    .prepare_batch(pool, &self.files, &shared.files, &pub_, |_| {
                                        Ok(())
                                    })
                                    .unwrap();
                                (Stage::Files(Box::new(s)), Context::Files(c))
                            }
                            ViewCmd::S3(m) => {
                                let (s, c) = m
                                    .prepare_batch(pool, &shared.objects, &pub_, b_idx, || Ok(1))
                                    .unwrap();
                                (Stage::S3(Box::new(s)), Context::S3(c))
                            }
                            ViewCmd::Manifest(m, exp) => {
                                let (s, c) = shared.manifests.prepare_batch(&m, exp).unwrap();
                                (Stage::Manifest(s), Context::Manifest(c))
                            }
                        };
                        stages.push(stage);
                        contexts.push(ctx);
                    }
                    let (mut bf, mut ff, mut sf, mut mf) =
                        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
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
                            Stage::Manifest(s) => {
                                let (ep, enc, b) = s.batch_parts();
                                mf = vec![b];
                                parts.push((idx, ep, enc, &[][..], 3u8));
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
                                    2 => &sf,
                                    _ => &mf,
                                },
                            },
                        )
                        .collect();
                    let res =
                        pub_.commit_batch(&mut records, |idx, payload, record| match &mut contexts
                            [idx]
                        {
                            Context::Block(c) => c.project(&shared.block, payload, record),
                            Context::Files(c) => c.project(&shared.files, payload, record),
                            Context::S3(c) => c.project(&shared.objects, payload, record),
                            Context::Manifest(c) => c.project(&shared.manifests, payload, record),
                        });
                    let mut out = BatchOutcomes::new();
                    for (idx, rec) in receipts.into_iter().enumerate() {
                        let r = match &res {
                            Ok(_) => match &mut contexts[idx] {
                                Context::Block(c) => {
                                    c.record_access(&self.block_owner);
                                    Ok(())
                                }
                                Context::Files(..) | Context::Manifest(..) => Ok(()),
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
            let probe =
                object_approval::Request::new(pool, S3_DS, S3_KEY.into(), cond, vec![byte])?;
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

        fn enqueue_manifest(&self, mepoch: u64) -> Result<()> {
            let receipt = self
                .bound
                .shared
                .executor
                .register(Footprint::Single([Access {
                    resource: Resource::StripeManifest(self.seg.0),
                    start: 0,
                    end: 1,
                    write: true,
                }]))?;
            self.bound.shared.executor.prepared(
                receipt,
                ViewCmd::Manifest(
                    Box::new(make_manifest(1, mepoch)),
                    (mepoch > 1).then_some(mepoch - 1),
                ),
            )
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

        fn read_manifest_step(&self, last_m: &mut u64) -> Result<()> {
            let shared = &self.bound.shared;
            if let Some(m) = shared.manifests.get(self.seg)? {
                assert!(
                    m.manifest_epoch >= *last_m
                        && shared.manifests.list(None, 16)?.len() == 1
                        && shared.manifests.count()? >= 1
                );
                *last_m = m.manifest_epoch;
            }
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
                            let (mut buf, mut fbuf, mut last_s3, mut last_m) =
                                ([0u8; 2 * SECTOR_BYTES], [0u8; 512], 0u64, 0u64);
                            ready.wait();
                            while !stop.load(Ordering::Acquire) {
                                match kind {
                                    0 => self.read_s3_step(&mut last_s3)?,
                                    1 => self.read_files_step(&mut fbuf)?,
                                    2 => self.read_block_step(&mut buf)?,
                                    _ => self.read_manifest_step(&mut last_m)?,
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
    fn concurrent_manifest_projection_reads_and_retirement() -> Result<()> {
        let fx = SharedViewsHarness::open()?;
        let mut s3_version = None;
        let reads = fx.run_with_readers(&[3, 3], || {
            for round in 2..=25u64 {
                fx.enqueue_manifest(round - 1)?;
                fx.dispatch(&mut s3_version)?;
                if round % 3 == 0 {
                    let _ = fx.bound.shared.checkpoint(&fx.bound.pool, 16)?;
                }
            }
            Ok(())
        })?;
        assert!(reads > 0);
        assert_eq!(
            fx.bound
                .shared
                .manifests
                .get(fx.seg)?
                .unwrap()
                .manifest_epoch,
            24
        );
        Ok(())
    }

    #[test]
    fn concurrent_all_4_views_batched_commit_and_retire() -> Result<()> {
        let fx = SharedViewsHarness::open()?;
        let mut s3_version = fx.seed_s3()?;
        let reads = fx.run_with_readers(&[0, 1, 2, 3, 0, 1, 2, 3], || {
            for round in 2..=25u64 {
                let byte = round as u8;
                fx.enqueue_block(byte)?;
                fx.enqueue_files(byte)?;
                fx.enqueue_s3(ObjectCondition::Version(s3_version.unwrap()), byte)?;
                fx.enqueue_manifest(round - 1)?;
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
        assert_eq!(
            fx.bound
                .shared
                .manifests
                .get(fx.seg)?
                .unwrap()
                .manifest_epoch,
            24
        );
        Ok(())
    }
}
