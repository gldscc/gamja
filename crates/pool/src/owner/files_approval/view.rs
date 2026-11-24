//! Bounded Files read projection and snapshot-relative checkpoint visibility.
use super::{Files, corrupt, dataset, file_error, range};
use filesystem::{ApprovedBatch, ApprovedEdit, ApprovedView, model::Attributes};
use model::{DatasetId, Error, Result};
use std::sync::{Arc, Mutex};
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

const LANES: usize = 2;
const WINDOW: usize = LANES * SLOTS as usize;

struct Installed {
    dataset: DatasetId,
    inode: u64,
    order: u64,
    sequence: u64,
    incarnation: [u8; 16],
    reader: LaneCheckpoint,
    batch: ApprovedBatch,
}

pub struct View {
    pub(super) store: Arc<Store>,
    slots: Mutex<Vec<Option<Installed>>>,
    _memory: MemoryLease,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let memory = store.reserve_memory(WINDOW * size_of::<Option<Installed>>())?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(WINDOW).map_err(|_| exhausted())?;
        slots.resize_with(WINDOW, || None);
        Ok(Self {
            store,
            slots: Mutex::new(slots),
            _memory: memory,
        })
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        let memory = reserve_range(&self.store)?;
        self.install(payload, record, decision, memory)
    }

    pub(super) fn install(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        memory: MemoryLease,
    ) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(corrupt());
        }
        let dataset = dataset(&decision)?;
        let (edit, hashes) = range::decode(record, decision.mutation, decision.epoch)?;
        let body = range::RangeBody::new(edit, &payload, hashes, memory)?;
        let inode = edit.inode;
        let edit = ApprovedEdit::write(edit, Arc::new(body)).map_err(file_error)?;
        let installed = Installed {
            dataset,
            inode,
            order: decision.order,
            sequence: record.sequence(),
            incarnation: payload.incarnation(),
            reader: payload.checkpoint_reader(),
            batch: Arc::new([edit]),
        };
        let slot = payload.lane() * SLOTS as usize + ((record.sequence() - 1) % SLOTS) as usize;
        let mut slots = self.slots.lock().map_err(|_| poisoned())?;
        *slots.get_mut(slot).ok_or_else(corrupt)? = Some(installed);
        Ok(())
    }

    /// Enumerate the Files namespaces in the captured visible prefixes.
    pub(crate) fn checkpoint_datasets(
        &self,
        through: [u64; LANES],
    ) -> Result<[Option<DatasetId>; WINDOW]> {
        let slots = self.slots.lock().map_err(|_| poisoned())?;
        let mut datasets = std::array::from_fn(|index| {
            let record = slots[index].as_ref()?;
            (record.sequence <= through[index / SLOTS as usize]).then_some(record.dataset)
        });
        datasets.sort_unstable_by_key(|dataset| dataset.map(|dataset| dataset.0));
        Ok(datasets)
    }

    pub fn retire(&self, checkpoint: &Checkpoint) -> Result<()> {
        if !checkpoint.belongs_to(&self.store) {
            return Err(corrupt());
        }
        let mut slots = self.slots.lock().map_err(|_| poisoned())?;
        for (index, row) in slots.iter_mut().enumerate() {
            if row.as_ref().is_some_and(|row| {
                checkpoint.includes(index / SLOTS as usize, row.incarnation, row.sequence)
            }) {
                *row = None;
            }
        }
        Ok(())
    }

    pub fn has_pending_inode(&self, dataset: DatasetId, inode: u64) -> Result<bool> {
        let slots = self.slots.lock().map_err(|_| poisoned())?;
        Ok(slots
            .iter()
            .flatten()
            .any(|row| row.dataset == dataset && row.inode == inode))
    }

    pub fn has_pending_dataset(&self, dataset: DatasetId) -> Result<bool> {
        let slots = self.slots.lock().map_err(|_| poisoned())?;
        Ok(slots.iter().flatten().any(|row| row.dataset == dataset))
    }

    pub fn capture(
        &self,
        dataset: DatasetId,
        inode: u64,
    ) -> Result<(Snapshot, Option<ApprovedView>)> {
        self.capture_matching(|row| row.dataset == dataset && row.inode == inode)
    }

    pub fn capture_dataset(&self, dataset: DatasetId) -> Result<(Snapshot, Option<ApprovedView>)> {
        self.capture_matching(|row| row.dataset == dataset)
    }

    /// Snapshot-atomic `(snapshot, pending_edit_count)` for `FileSystem::live_epoch`.
    pub fn pending_dataset_count(&self, dataset: DatasetId) -> Result<(Snapshot, u64)> {
        let (snapshot, readers, entries, len) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let mut readers = [None; LANES];
            let mut entries = [(0usize, 0u64); WINDOW];
            let mut len = 0usize;
            for (slot, row) in slots.iter().enumerate() {
                let Some(row) = row.as_ref().filter(|row| row.dataset == dataset) else {
                    continue;
                };
                let lane = slot / SLOTS as usize;
                if readers[lane].is_some_and(|reader| reader != row.reader) {
                    return Err(corrupt());
                }
                readers[lane] = Some(row.reader);
                entries[len] = (lane, row.sequence);
                len += 1;
            }
            (snapshot, readers, entries, len)
        };
        if len == 0 {
            return Ok((snapshot, 0));
        }
        let mut cuts = [0u64; LANES];
        for (cut, reader) in cuts.iter_mut().zip(readers) {
            if let Some(reader) = reader {
                *cut = reader.sequence(&self.store, &snapshot)?;
            }
        }
        let count = entries[..len]
            .iter()
            .filter(|&&(lane, sequence)| sequence > cuts[lane])
            .count() as u64;
        Ok((snapshot, count))
    }

    fn capture_matching(
        &self,
        predicate: impl Fn(&Installed) -> bool,
    ) -> Result<(Snapshot, Option<ApprovedView>)> {
        type Batch = (usize, u64, u64, ApprovedBatch);
        let (snapshot, readers, mut pending, mut memory) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let matching = || {
                slots.iter().enumerate().filter_map(|(slot, row)| {
                    row.as_ref()
                        .filter(|row| predicate(row))
                        .map(|row| (slot / SLOTS as usize, row))
                })
            };
            let count = matching().count();
            if count == 0 {
                return Ok((snapshot, None));
            }
            let memory = self
                .store
                .reserve_memory(count * (size_of::<Batch>() + size_of::<ApprovedBatch>()) + 128)?;
            let mut pending = Vec::<Batch>::new();
            pending.try_reserve_exact(count).map_err(|_| exhausted())?;
            let mut readers = [None; LANES];
            for (lane, row) in matching() {
                if readers[lane].is_some_and(|reader| reader != row.reader) {
                    return Err(corrupt());
                }
                readers[lane] = Some(row.reader);
                pending.push((lane, row.sequence, row.order, row.batch.clone()));
            }
            (snapshot, readers, pending, memory)
        };
        let mut cuts = [0; LANES];
        for (cut, reader) in cuts.iter_mut().zip(readers) {
            if let Some(reader) = reader {
                *cut = reader.sequence(&self.store, &snapshot)?;
            }
        }
        // The durable root can advance before the retirement callback gets the
        // projection lock. Resolve cuts from this exact view before replaying inodes.
        pending.retain(|(lane, sequence, _, _)| *sequence > cuts[*lane]);
        pending.sort_unstable_by_key(|(_, _, order, _)| *order);
        let mut batches = Vec::new();
        batches
            .try_reserve_exact(pending.len())
            .map_err(|_| exhausted())?;
        batches.extend(pending.into_iter().map(|(_, _, _, batch)| batch));
        memory.resize(batches.capacity() * size_of::<ApprovedBatch>() + 128)?;
        Ok((snapshot, ApprovedView::budgeted(batches, memory)))
    }

    pub fn read(
        &self,
        files: &Files,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&Attributes) -> filesystem::model::Result<()>,
    ) -> Result<usize> {
        let (snapshot, pending) = self.capture(files.dataset_id(), inode)?;
        files
            .read_approved_at(snapshot, pending, inode, offset, output, check)
            .map_err(file_error)
    }
}

pub(super) fn reserve_range(store: &Store) -> Result<MemoryLease> {
    store.reserve_memory(size_of::<range::RangeBody>() + size_of::<ApprovedEdit>() + 128)
}

fn exhausted() -> Error {
    Error::ResourceExhausted("Files approval projection allocation failed".into())
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("Files approval view is fenced".into())
}
