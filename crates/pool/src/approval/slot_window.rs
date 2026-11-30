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
        block::NativeBlockShard,
        files_approval, object_approval,
    };
    use bytes::Bytes;
    use contracts::{
        block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        replication::{
            ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest, ShardPlacement,
            StripeManifest, StripeState,
        },
        routing::{OwnerEpoch, ShardId},
    };
    use filesystem::{
        BLOCK_BYTES,
        model::{Kind, SetAttributes},
    };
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
        let other_store = Arc::new(Store::new(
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

        let eager = SlotWindow::<Arc<TestRow>>::new(store.clone(), "eager test")?;
        let lazy = SlotWindow::<Arc<TestRow>>::lazy(store.clone(), "lazy test");
        let wrong = SlotWindow::<Arc<TestRow>>::new(other_store, "wrong store")?;

        // Idle fast-path checks on both eager and lazy windows.
        assert_eq!(eager.occupied_count(), 0);
        assert_eq!(lazy.occupied_count(), 0);
        assert!(!eager.any(|_| unreachable!("idle fast-path must not inspect slots"))?);
        assert!(!lazy.any(|_| unreachable!("idle fast-path must not inspect slots"))?);
        assert_eq!(
            lazy.read_slots(|| 99usize, |_| unreachable!("idle fast-path must not lock"))?,
            99
        );
        let (_, empty_val) =
            lazy.snapshot_and_read(|| 42usize, |_| unreachable!("idle fast-path must not lock"))?;
        assert_eq!(empty_val, 42);

        let mut next_tag = 1u64;
        let commit_tag = |fp: Footprint, tag: u64| -> Result<()> {
            let receipt = executor.register(fp)?;
            executor.prepared(receipt, tag)?;
            executor
                .dispatch_batch(Duration::ZERO, |work| match work {
                    Work::Mutations(items, publication) => {
                        let (r, tag) = items.into_iter().next().unwrap();
                        let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                        encoded[Decision::HEADER_BYTES..].copy_from_slice(b"TST1");
                        let mut records = [BatchRecord {
                            batch_index: 0,
                            epoch: tag,
                            encoded: &mut encoded,
                            descriptor: &[],
                            frames: &[],
                        }];
                        let res = publication
                            .commit_batch(&mut records, |_, payload, record| {
                                let err = wrong
                                    .insert(
                                        &payload,
                                        record,
                                        Arc::new(TestRow {
                                            incarnation: payload.incarnation(),
                                            sequence: record.sequence(),
                                            tag,
                                        }),
                                    )
                                    .unwrap_err();
                                assert!(matches!(err, Error::Corruption(_)));
                                let row = Arc::new(TestRow {
                                    incarnation: payload.incarnation(),
                                    sequence: record.sequence(),
                                    tag,
                                });
                                eager.insert(&payload, record, row.clone())?;
                                lazy.insert(&payload, record, row)
                            })
                            .map(|_| ());
                        BatchOutcomes::single((r, res))
                    }
                    Work::Barrier(..) => unreachable!(),
                })?
                .unwrap();
            Ok(())
        };

        // Insert 3 entries on different footprints -> occupied_count tracks accurately.
        for key_idx in 0..3u64 {
            let fp = Footprint::Single([Access {
                resource: Resource::TableKv(key_idx),
                start: 0,
                end: 1,
                write: true,
            }]);
            commit_tag(fp, next_tag)?;
            next_tag += 1;
        }
        assert_eq!(eager.occupied_count(), 3);
        assert_eq!(lazy.occupied_count(), 3);
        assert!(eager.any(|r| r.tag == 2)?);
        assert!(lazy.any(|r| r.tag == 3)?);

        // Checkpoint the 3 entries and retire -> returns to occupied_count == 0.
        let cut = executor.checkpoint_prepared(
            3,
            |_| Ok(()),
            |_, tx, _, _, _| Ok((tx, true)),
            |cut| {
                assert!(matches!(wrong.retire(cut), Err(Error::Conflict(_))));
                eager.retire(cut)?;
                lazy.retire(cut)
            },
        )?;
        assert_eq!(cut.count(), 3);
        assert_eq!(eager.occupied_count(), 0);
        assert_eq!(lazy.occupied_count(), 0);
        assert!(!eager.any(|_| unreachable!("must return to idle fast-path"))?);
        assert!(!lazy.any(|_| unreachable!("must return to idle fast-path"))?);

        // Fill across > SLOTS commits (retiring every half-window) to verify physical
        // slot wrap-around replacement preserves exact occupied_count.
        for round in 0..(SLOTS + 10) {
            let fp = Footprint::Single([Access {
                resource: Resource::TableKv(round % 2),
                start: 0,
                end: 1,
                write: true,
            }]);
            commit_tag(fp, next_tag)?;
            next_tag += 1;
            if round % (SLOTS / 2) == (SLOTS / 2) - 1 {
                let _ = executor.checkpoint_prepared(
                    (SLOTS / 2) as usize,
                    |_| Ok(()),
                    |_, tx, _, _, _| Ok((tx, true)),
                    |cut| {
                        eager.retire(cut)?;
                        lazy.retire(cut)
                    },
                )?;
            }
        }
        let remaining = executor.checkpoint_prepared(
            SLOTS as usize,
            |_| Ok(()),
            |_, tx, _, _, _| Ok((tx, true)),
            |cut| {
                eager.retire(cut)?;
                lazy.retire(cut)
            },
        )?;
        assert!(remaining.count() > 0);
        assert_eq!(eager.occupied_count(), 0);
        assert_eq!(lazy.occupied_count(), 0);
        Ok(())
    }

    fn make_manifest(seg_byte: u8, epoch: u64) -> StripeManifest {
        let mut seg = [0u8; 16];
        seg[15] = seg_byte;
        let mut grp = [0u8; 16];
        grp[15] = 1;
        let scheme = ErasureScheme::RS_2_1;
        let shards = (0..scheme.total_shards())
            .map(|i| {
                let mut rep = [0u8; 16];
                rep[15] = (i + 1) as u8;
                ShardPlacement {
                    shard_index: i as u8,
                    replica: ReplicaId(rep),
                    node: format!("node-{i}"),
                    digest: ShardDigest::from_bytes(&[i as u8, epoch as u8]),
                }
            })
            .collect();
        StripeManifest {
            version: StripeManifest::VERSION,
            segment: SegmentId(seg),
            group: ReplicaGroupId(grp),
            manifest_epoch: epoch,
            scheme,
            segment_bytes: 4096,
            shard_bytes: scheme.shard_bytes_for(4096).unwrap(),
            segment_digest: ShardDigest::from_bytes(&[seg_byte, epoch as u8]),
            shards,
            state: StripeState::Sealed,
            hot_local_released: false,
        }
    }

    #[test]
    fn concurrent_multithread_reads_project_and_retire_all_4_views() -> Result<()> {
        const FILES_DS: DatasetId = DatasetId(41);
        const S3_DS: DatasetId = DatasetId(42);
        const S3_KEY: &str = "concurrent/obj";
        const SHARD: ShardId = ShardId(2);
        const BLOCK_ACCESS: BlockAccess = BlockAccess {
            volume: VolumeId([21; 16]),
            shard: SHARD,
            owner_epoch: OwnerEpoch(3),
            attachment: Attachment {
                generation: 1,
                writer: [22; 16],
            },
        };

        enum Cmd {
            Block(crate::block::approval::Mutation),
            Files(Box<files_approval::Mutation>),
            S3(Box<object_approval::Mutation>),
            Manifest(Box<StripeManifest>, Option<u64>),
        }

        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
        let files = pool.filesystem(FILES_DS, true)?;
        let inode = files
            .create_node(
                files.root(),
                "file",
                Kind::File,
                &SetAttributes::default(),
                None,
            )
            .unwrap();
        files.write(inode, 0, &[0u8; BLOCK_BYTES]).unwrap();
        let block_owner = NativeBlockShard::new(pool.store.clone(), SHARD);
        block_owner.create_volume(
            BLOCK_ACCESS.volume,
            BLOCK_ACCESS.owner_epoch,
            (4 * SECTOR_BYTES) as u64,
        )?;
        block_owner.attach(
            BLOCK_ACCESS.volume,
            BLOCK_ACCESS.owner_epoch,
            BLOCK_ACCESS.attachment,
        )?;
        block_owner.write(BLOCK_ACCESS, 0, &[0u8; 2 * SECTOR_BYTES])?;
        drop((block_owner, files, pool));

        let bound =
            Pool::open_shared::<Cmd, 4>(std::slice::from_ref(&image), None, Limits::default())?;
        let pool = &bound.pool;
        let shared = &bound.shared;
        let files = pool.filesystem(FILES_DS, false)?;
        let block_owner = NativeBlockShard::new(pool.store.clone(), SHARD);
        let seg_id = make_manifest(1, 1).segment;

        // Seed round 1 so every reader always sees valid committed/projected values.
        let mut s3_version = {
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
            let mut res_obj = None;
            shared.executor.dispatch_batch(Duration::ZERO, |work| {
                let Work::Mutations(items, pub_) = work else {
                    unreachable!()
                };
                let (rec, Cmd::S3(m)) = items.into_iter().next().unwrap() else {
                    unreachable!()
                };
                let (mut st, mut ctx) = m
                    .prepare_batch(pool, &shared.objects, &pub_, 0, || Ok(1))
                    .unwrap();
                let (ep, enc, desc, it) = st.batch_parts();
                let frames: Vec<&[u8]> = it.collect();
                let mut records = [BatchRecord {
                    batch_index: 0,
                    epoch: ep,
                    encoded: enc,
                    descriptor: desc,
                    frames: &frames,
                }];
                pub_.commit_batch(&mut records, |_, p, record| {
                    ctx.project(&shared.objects, p, record)
                })
                .unwrap();
                res_obj = Some(ctx.take_object().unwrap());
                BatchOutcomes::single((rec, Ok(())))
            })?;
            res_obj.unwrap().version
        };

        let stop = AtomicBool::new(false);
        let observed_reads = AtomicU64::new(0);
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        thread::scope(|scope| -> Result<()> {
            let _stop_guard = StopOnDrop(&stop);
            let mut readers = Vec::new();
            for worker_id in 0..8usize {
                let files = &files;
                let block_owner = &block_owner;
                let stop = &stop;
                let observed_reads = &observed_reads;
                readers.push(scope.spawn(move || -> Result<()> {
                    let mut buf = [0u8; 2 * SECTOR_BYTES];
                    let mut fbuf = [0u8; 512];
                    let mut last_s3_gen = 0u64;
                    let mut last_manifest_epoch = 0u64;
                    while !stop.load(Ordering::Acquire) {
                        match worker_id % 4 {
                            0 => {
                                // S3 concurrent reads (head, open_read, list, has_pending)
                                let info = shared.objects.head(pool, S3_DS, S3_KEY)?;
                                assert!(info.generation >= last_s3_gen);
                                match shared.objects.open_read(pool, S3_DS, S3_KEY) {
                                    Ok(reply) => {
                                        assert!(reply.object.generation >= info.generation);
                                        last_s3_gen = reply.object.generation;
                                        let expected_byte = reply.object.application_metadata[0];
                                        let mut reply_buf = Vec::new();
                                        reply.body.copy(0, 64, &mut reply_buf)?;
                                        assert_eq!(reply_buf, vec![expected_byte; 64]);
                                    }
                                    // NativeBlob caps concurrent active sessions at 4 per Pool.
                                    Err(Error::ResourceExhausted(_)) => {
                                        last_s3_gen = info.generation;
                                        thread::yield_now();
                                    }
                                    Err(err) => return Err(err),
                                }
                                let page =
                                    shared.objects.list_objects(pool, S3_DS, "", None, 10)?;
                                assert_eq!(page.objects.len(), 1);
                                let _ = shared.objects.has_pending_key(S3_DS, S3_KEY)?;
                            }
                            1 => {
                                // Files concurrent reads
                                let n =
                                    shared.files.read(files, inode, 0, &mut fbuf, |_| Ok(()))?;
                                assert_eq!(n, fbuf.len());
                                assert!(fbuf.iter().all(|&b| b == fbuf[0]));
                                let _ = shared.files.pending_dataset_count(FILES_DS)?;
                                let _ = shared.files.has_pending_inode(FILES_DS, inode)?;
                            }
                            2 => {
                                // Block concurrent reads
                                shared.block.read(block_owner, BLOCK_ACCESS, 0, &mut buf)?;
                                assert!(buf.iter().all(|&b| b == buf[0]));
                                let _ = shared
                                    .block
                                    .has_pending_volume(SHARD, BLOCK_ACCESS.volume)?;
                            }
                            _ => {
                                // Tier-2 Manifest concurrent reads
                                if let Some(m) = shared.manifests.get(seg_id)? {
                                    assert!(m.manifest_epoch >= last_manifest_epoch);
                                    last_manifest_epoch = m.manifest_epoch;
                                    let listed = shared.manifests.list(None, 16)?;
                                    assert_eq!(listed.len(), 1);
                                    assert!(shared.manifests.count()? >= 1);
                                }
                            }
                        }
                        observed_reads.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                }));
            }

            // Writer + Checkpointer runs 24 rounds updating all 4 views & retiring checkpoints.
            for round in 2..=25u64 {
                let byte = round as u8;

                // Block write
                let b_req =
                    crate::block::approval::Request::new(BLOCK_ACCESS, 0, 2 * SECTOR_BYTES)?;
                let b_r = shared.executor.register(b_req.footprint())?;
                shared.executor.prepared(
                    b_r,
                    Cmd::Block(b_req.prepare(
                        &block_owner,
                        Some(Bytes::from(vec![byte; 2 * SECTOR_BYTES])),
                    )?),
                )?;

                // Files write
                let f_req = files_approval::Request::new(FILES_DS, inode, 0, BLOCK_BYTES)?;
                let f_r = shared.executor.register(f_req.footprint())?;
                shared.executor.prepared(
                    f_r,
                    Cmd::Files(Box::new(
                        f_req.prepare(Bytes::from(vec![byte; BLOCK_BYTES]))?,
                    )),
                )?;

                // S3 conditional overwrite (retry transient NativeBlob 4-op limit while readers run)
                let s_req = object_approval::Request::new(
                    pool,
                    S3_DS,
                    S3_KEY.into(),
                    ObjectCondition::Version(s3_version),
                    vec![byte],
                )?;
                let s_r = shared.executor.register(s_req.footprint())?;
                let s_body = Bytes::from(vec![byte; 4096]);
                let s_mut = loop {
                    let req = object_approval::Request::new(
                        pool,
                        S3_DS,
                        S3_KEY.into(),
                        ObjectCondition::Version(s3_version),
                        vec![byte],
                    )?;
                    match req.prepare(pool, &s_body) {
                        Ok(m) => break m,
                        Err(Error::ResourceExhausted(_)) => thread::yield_now(),
                        Err(err) => return Err(err),
                    }
                };
                drop(s_req);
                shared.executor.prepared(s_r, Cmd::S3(Box::new(s_mut)))?;

                // Tier-2 Manifest CAS update (new manifest must start at epoch 1)
                let manifest_epoch = round - 1;
                let manifest = make_manifest(1, manifest_epoch);
                let expected_epoch = (manifest_epoch > 1).then_some(manifest_epoch - 1);
                let m_fp = Footprint::Single([Access {
                    resource: Resource::StripeManifest(seg_id.0),
                    start: 0,
                    end: 1,
                    write: true,
                }]);
                let m_r = shared.executor.register(m_fp)?;
                shared
                    .executor
                    .prepared(m_r, Cmd::Manifest(Box::new(manifest), expected_epoch))?;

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
                            Manifest(crate::replication::ManifestPreparedStage),
                        }
                        enum Ctx {
                            Block(crate::block::approval::PreparedContext),
                            Files(files_approval::PreparedContext),
                            S3(object_approval::PreparedContext),
                            Manifest(crate::replication::ManifestPreparedContext),
                        }
                        let mut receipts = Vec::with_capacity(items.len());
                        let mut stages = Vec::with_capacity(items.len());
                        let mut contexts = Vec::with_capacity(items.len());
                        for (rec, cmd) in items {
                            receipts.push(rec);
                            let batch_index = stages.len();
                            let (stage, ctx) = match cmd {
                                Cmd::Block(m) => {
                                    let (st, ctx) = m
                                        .prepare_batch(&block_owner, &shared.block, &pub_)
                                        .unwrap();
                                    (Stage::Block(st), Ctx::Block(ctx))
                                }
                                Cmd::Files(m) => {
                                    let (st, ctx) = m
                                        .prepare_batch(pool, &files, &shared.files, &pub_, |_| {
                                            Ok(())
                                        })
                                        .unwrap();
                                    (Stage::Files(Box::new(st)), Ctx::Files(ctx))
                                }
                                Cmd::S3(m) => {
                                    let (st, ctx) = m
                                        .prepare_batch(
                                            pool,
                                            &shared.objects,
                                            &pub_,
                                            batch_index,
                                            || Ok(1),
                                        )
                                        .unwrap();
                                    (Stage::S3(Box::new(st)), Ctx::S3(ctx))
                                }
                                Cmd::Manifest(manifest, expected) => {
                                    let (st, ctx) = shared
                                        .manifests
                                        .prepare_batch(&manifest, expected)
                                        .unwrap();
                                    (Stage::Manifest(st), Ctx::Manifest(ctx))
                                }
                            };
                            stages.push(stage);
                            contexts.push(ctx);
                        }
                        let mut b_frames_vec: Vec<&[u8]> = Vec::new();
                        let mut f_frames_vec: Vec<&[u8]> = Vec::new();
                        let mut s_frames_vec: Vec<&[u8]> = Vec::new();
                        let mut m_frames_vec: Vec<&[u8]> = Vec::new();
                        let mut parts = Vec::with_capacity(stages.len());
                        for (idx, stage) in stages.iter_mut().enumerate() {
                            match stage {
                                Stage::Block(st) => {
                                    let (ep, enc, body) = st.batch_parts();
                                    b_frames_vec = vec![body];
                                    parts.push((idx, ep, enc, &[][..], 0u8));
                                }
                                Stage::Files(st) => {
                                    let (ep, enc, body) = st.batch_parts();
                                    f_frames_vec = vec![body];
                                    parts.push((idx, ep, enc, &[][..], 1u8));
                                }
                                Stage::S3(st) => {
                                    let (ep, enc, desc, it) = st.batch_parts();
                                    s_frames_vec = it.collect();
                                    parts.push((idx, ep, enc, desc, 2u8));
                                }
                                Stage::Manifest(st) => {
                                    let (ep, enc, payload) = st.batch_parts();
                                    m_frames_vec = vec![payload];
                                    parts.push((idx, ep, enc, &[][..], 3u8));
                                }
                            }
                        }
                        let mut records: Vec<BatchRecord<'_>> = parts
                            .into_iter()
                            .map(|(idx, epoch, encoded, descriptor, kind)| {
                                let frames: &[&[u8]] = match kind {
                                    0 => &b_frames_vec,
                                    1 => &f_frames_vec,
                                    2 => &s_frames_vec,
                                    _ => &m_frames_vec,
                                };
                                BatchRecord {
                                    batch_index: idx,
                                    epoch,
                                    encoded,
                                    descriptor,
                                    frames,
                                }
                            })
                            .collect();
                        let commit_res = pub_.commit_batch(&mut records, |idx, payload, record| {
                            match &mut contexts[idx] {
                                Ctx::Block(ctx) => ctx.project(&shared.block, payload, record),
                                Ctx::Files(ctx) => ctx.project(&shared.files, payload, record),
                                Ctx::S3(ctx) => ctx.project(&shared.objects, payload, record),
                                Ctx::Manifest(ctx) => {
                                    ctx.project(&shared.manifests, payload, record)
                                }
                            }
                        });
                        let mut out = BatchOutcomes::new();
                        for (idx, rec) in receipts.into_iter().enumerate() {
                            let res = match &commit_res {
                                Ok(_) => match &mut contexts[idx] {
                                    Ctx::Block(ctx) => {
                                        ctx.record_access(&block_owner);
                                        Ok(())
                                    }
                                    Ctx::Files(..) | Ctx::Manifest(..) => Ok(()),
                                    Ctx::S3(ctx) => ctx.take_object().map(|obj| {
                                        s3_version = obj.version;
                                    }),
                                },
                                Err(err) => Err(Error::OutcomeUnknown(err.to_string())),
                            };
                            out.push((rec, res));
                        }
                        out
                    })?
                    .unwrap();
                for (_, res) in outcomes {
                    res?;
                }

                // Periodically checkpoint & retire to exercise concurrent project/retire/read.
                if round % 3 == 0 {
                    let _ = shared.checkpoint(pool, 16)?;
                }
            }

            // Final checkpoint drains all 4 approval windows down to occupied == 0.
            let _ = shared.checkpoint(pool, 128)?;
            // Let readers also hammer the post-retire idle O(1) fast-path.
            let after_checkpoint = observed_reads.load(Ordering::Relaxed);
            while observed_reads.load(Ordering::Relaxed) < after_checkpoint + 64 {
                thread::yield_now();
            }
            stop.store(true, Ordering::Release);
            for h in readers {
                h.join().unwrap()?;
            }
            Ok(())
        })?;

        assert!(observed_reads.load(Ordering::Relaxed) > 0);
        assert!(!shared.objects.has_pending_key(S3_DS, S3_KEY)?);
        assert!(!shared.files.has_pending_inode(FILES_DS, inode)?);
        assert!(
            !shared
                .block
                .has_pending_volume(SHARD, BLOCK_ACCESS.volume)?
        );
        assert_eq!(
            shared
                .objects
                .head(pool, S3_DS, S3_KEY)?
                .application_metadata,
            [25u8]
        );
        assert_eq!(shared.manifests.get(seg_id)?.unwrap().manifest_epoch, 24);
        Ok(())
    }
}
