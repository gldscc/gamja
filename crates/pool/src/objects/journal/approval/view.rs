//! Snapshot-relative projection of acknowledged S3 versions.
use super::{Pool, describe, entry};
use crate::blob::{NativeBlob, journal::Frame};
use contracts::shard::{ReadBody, ReadReply};
use model::{
    DatasetId, Error, MAX_APPLICATION_METADATA_BYTES, ObjectInfo, ObjectPage, ObjectReference,
    Result,
};
use std::{
    cmp::Ordering,
    io::Write,
    ops::Range,
    sync::{Arc, Mutex},
};
use volume::{
    Address, Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

const LANES: usize = 2;
const WINDOW: usize = LANES * SLOTS as usize;

struct Installed {
    incarnation: [u8; 16],
    sequence: u64,
    order: u64,
    reader: LaneCheckpoint,
    object: ObjectInfo,
    frames: Vec<Frame>,
    stored: Option<Address>,
    _memory: MemoryLease,
}

pub struct View {
    store: Arc<Store>,
    slots: Mutex<Vec<Option<Arc<Installed>>>>,
    _memory: MemoryLease,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let memory = store.reserve_memory(WINDOW * size_of::<Option<Arc<Installed>>>())?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(WINDOW).map_err(|_| {
            Error::ResourceExhausted("S3 approval projection allocation failed".into())
        })?;
        slots.resize_with(WINDOW, || None);
        Ok(Self {
            store,
            slots: Mutex::new(slots),
            _memory: memory,
        })
    }

    pub(super) fn belongs_to(&self, pool: &Pool) -> bool {
        Arc::ptr_eq(&self.store, &pool.store)
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(entry::corrupt(
                "S3 projection received proof from another Store",
            ));
        }
        let (entry, description) = describe(&self.store, &payload, record, &decision)?;
        let bytes = (record.payload_bytes() - entry.body_offset()) as usize;
        let stored = if bytes != 0 {
            Some(payload.segment_address(entry.body_offset(), bytes)?)
        } else {
            None
        };
        let row = Arc::new(Installed {
            incarnation: payload.incarnation(),
            sequence: record.sequence(),
            order: decision.order,
            reader: payload.checkpoint_reader(),
            object: description.object,
            frames: description.frames,
            stored,
            _memory: description.memory,
        });
        let slot = payload.lane() * SLOTS as usize + ((record.sequence() - 1) % SLOTS) as usize;
        let mut slots = self.slots.lock().map_err(|_| poisoned())?;
        *slots
            .get_mut(slot)
            .ok_or_else(|| entry::corrupt("S3 proof lane is outside the projection"))? = Some(row);
        Ok(())
    }

    pub fn retire(&self, checkpoint: &Checkpoint) -> Result<()> {
        if !checkpoint.belongs_to(&self.store) {
            return Err(entry::corrupt("S3 checkpoint belongs to another Store"));
        }
        let mut slots = self.slots.lock().map_err(|_| poisoned())?;
        for (slot, row) in slots.iter_mut().enumerate() {
            if row.as_ref().is_some_and(|row| {
                checkpoint.includes(slot / SLOTS as usize, row.incarnation, row.sequence)
            }) {
                *row = None;
            }
        }
        Ok(())
    }

    pub fn has_pending_key(&self, dataset: DatasetId, key: &str) -> Result<bool> {
        let slots = self.slots.lock().map_err(|_| poisoned())?;
        Ok(slots
            .iter()
            .flatten()
            .any(|row| row.object.dataset_id == dataset && row.object.key == key))
    }

    pub fn is_pending_reference(&self, object: &ObjectInfo) -> Result<bool> {
        let (snapshot, row) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let row = slots
                .iter()
                .flatten()
                .find(|row| {
                    row.object.dataset_id == object.dataset_id
                        && row.object.reference == object.reference
                })
                .cloned();
            let snapshot = match &row {
                Some(_) => Some(self.store.snapshot()?),
                None => None,
            };
            (snapshot, row)
        };
        let Some(row) = row else {
            return Ok(false);
        };
        let snapshot = snapshot
            .ok_or_else(|| Error::Corruption("snapshot missing for pending reference".into()))?;
        Ok(row.sequence > row.reader.sequence(&self.store, &snapshot)?)
    }

    fn capture(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        key: &str,
    ) -> Result<(Snapshot, Option<Arc<Installed>>)> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let (snapshot, mut selected) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let selected = slots
                .iter()
                .flatten()
                .filter(|row| row.object.dataset_id == dataset && row.object.key == key)
                .max_by_key(|row| row.order)
                .cloned();
            (snapshot, selected)
        };
        if let Some(row) = &selected
            && row.sequence <= row.reader.sequence(&self.store, &snapshot)?
        {
            selected = None;
        }
        Ok((snapshot, selected))
    }

    pub fn head(&self, pool: &Pool, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            return Ok(row.object.clone());
        }
        let (object, metadata, _) = pool.metadata.describe_at(snapshot, dataset, key)?;
        ObjectInfo::from_blob(object, metadata)
    }

    pub fn open_read(&self, pool: &Pool, dataset: DatasetId, key: &str) -> Result<ReadReply> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            if !matches!(row.object.reference, ObjectReference::Blob(_)) {
                return Err(entry::corrupt("S3 projection has no Blob identity"));
            }
            let retained = row.object.key.capacity()
                + row.object.application_metadata.capacity()
                + size_of::<ObjectInfo>()
                + 1024;
            let memory = self.store.reserve_memory(retained)?;
            let object = row.object.clone();
            let body: Box<dyn ReadBody> = Box::new(ApprovedReadBody {
                store: self.store.clone(),
                snapshot,
                row,
                _head_memory: memory,
            });
            return Ok(ReadReply { object, body });
        }
        let mut memory = pool
            .store
            .reserve_memory(MAX_APPLICATION_METADATA_BYTES + 4 * 4096)?;
        let (object, metadata, snapshot) = pool.metadata.describe_at(snapshot, dataset, key)?;
        let object = ObjectInfo::from_blob(object, metadata)?;
        let retained = object.key.capacity()
            + object.application_metadata.capacity()
            + size_of::<ObjectInfo>()
            + 1024;
        memory.resize(retained)?;
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::Corruption(
                "native namespace is not Blob data".into(),
            ));
        };
        let body = pool
            .blob
            .pinned_body(snapshot, receipt.clone(), memory, true)?;
        Ok(ReadReply { object, body })
    }

    pub fn get_range(
        &self,
        pool: &Pool,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::InvalidArgument(
                "object reference belongs to another backend",
            ));
        };
        if object.dataset_id != receipt.dataset_id
            || object.size != receipt.logical_bytes
            || object.content_hash != Some(receipt.content_hash)
        {
            return Err(Error::Corruption("invalid object reference".into()));
        }
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= object.size)
            .ok_or(Error::InvalidArgument("read range exceeds object"))?;
        let (snapshot, mut selected) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let selected = slots
                .iter()
                .flatten()
                .find(|row| {
                    row.object.dataset_id == object.dataset_id
                        && row.object.reference == object.reference
                })
                .cloned();
            (snapshot, selected)
        };
        if let Some(row) = &selected
            && row.sequence <= row.reader.sequence(&self.store, &snapshot)?
        {
            selected = None;
        }
        if let Some(row) = selected {
            return read_installed(&self.store, &row, &snapshot, offset..end, output);
        }
        pool.blob
            .read_range_at(&snapshot, receipt, offset, length, output)
    }

    pub fn list_objects(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let (snapshot, mut candidates, _memory) = {
            let slots = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let matching = || {
                slots.iter().enumerate().filter_map(|(slot, row)| {
                    row.as_ref()
                        .filter(|row| {
                            row.object.dataset_id == dataset
                                && row.object.key.starts_with(prefix)
                                && after.is_none_or(|cursor| row.object.key.as_str() > cursor)
                        })
                        .map(|row| (slot / SLOTS as usize, row))
                })
            };
            let count = matching().count();
            if count == 0 {
                (snapshot, Vec::new(), None)
            } else {
                let memory = self
                    .store
                    .reserve_memory(count * size_of::<(usize, Arc<Installed>)>() + 128)?;
                let mut candidates = Vec::new();
                candidates.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted("S3 list projection allocation failed".into())
                })?;
                for (lane, row) in matching() {
                    candidates.push((lane, row.clone()));
                }
                (snapshot, candidates, Some(memory))
            }
        };
        let cow_page = pool
            .metadata
            .list_objects_at(&snapshot, dataset, prefix, after, limit)?;
        if candidates.is_empty() {
            return Ok(cow_page);
        }
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            if readers[lane].is_some_and(|reader| reader != row.reader) {
                return Err(entry::corrupt("S3 lane checkpoint reader mismatch"));
            }
            readers[lane] = Some(row.reader);
        }
        let mut cuts = [0u64; LANES];
        for (cut, reader) in cuts.iter_mut().zip(readers) {
            if let Some(reader) = reader {
                *cut = reader.sequence(&self.store, &snapshot)?;
            }
        }
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        if candidates.is_empty() {
            return Ok(cow_page);
        }
        candidates.sort_by(|(_, a), (_, b)| {
            a.object
                .key
                .cmp(&b.object.key)
                .then_with(|| b.order.cmp(&a.order))
        });
        candidates.dedup_by(|(_, later), (_, earlier)| earlier.object.key == later.object.key);
        let mut cow_iter = cow_page.objects.into_iter().peekable();
        let mut pending_iter = candidates
            .into_iter()
            .map(|(_, row)| row.object.clone())
            .peekable();
        let mut objects = Vec::with_capacity(limit);
        while objects.len() < limit {
            let next = match (cow_iter.peek(), pending_iter.peek()) {
                (Some(cow), Some(pending)) => match cow.key.cmp(&pending.key) {
                    Ordering::Less => cow_iter.next(),
                    Ordering::Greater => pending_iter.next(),
                    Ordering::Equal => {
                        let _ = cow_iter.next();
                        pending_iter.next()
                    }
                },
                (Some(_), None) => cow_iter.next(),
                (None, Some(_)) => pending_iter.next(),
                (None, None) => break,
            };
            if let Some(obj) = next {
                objects.push(obj);
            }
        }
        let has_more = cow_iter.peek().is_some()
            || pending_iter.peek().is_some()
            || cow_page.next_cursor.is_some();
        let next_cursor = if has_more {
            objects.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }

    pub fn copy(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn Write,
    ) -> Result<ObjectInfo> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            read_installed(&self.store, &row, &snapshot, 0..row.object.size, output)?;
            return Ok(row.object.clone());
        }
        let (object, metadata, snapshot) = pool.metadata.describe_at(snapshot, dataset, key)?;
        pool.blob.read_range_at(
            &snapshot,
            &object.receipt,
            0,
            object.receipt.logical_bytes,
            output,
        )?;
        ObjectInfo::from_blob(object, metadata)
    }
}

struct ApprovedReadBody {
    store: Arc<Store>,
    snapshot: Snapshot,
    row: Arc<Installed>,
    _head_memory: MemoryLease,
}

impl ReadBody for ApprovedReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= self.row.object.size)
            .ok_or(Error::InvalidArgument("read range exceeds object"))?;
        read_installed(&self.store, &self.row, &self.snapshot, offset..end, output)
    }

    fn supports_frames(&self) -> bool {
        false
    }
}

fn read_installed(
    store: &Store,
    row: &Installed,
    snapshot: &Snapshot,
    range: Range<u64>,
    output: &mut dyn Write,
) -> Result<()> {
    let ObjectReference::Blob(receipt) = &row.object.reference else {
        return Err(entry::corrupt("S3 projection has no Blob identity"));
    };
    if range.start == range.end {
        return Ok(());
    }
    let _work = store.reserve_memory(crate::blob::READ_BYTES)?;
    NativeBlob::read_journal(
        receipt,
        snapshot,
        &row.frames,
        range,
        |offset, bytes| {
            let base = row
                .stored
                .ok_or_else(|| entry::corrupt("missing S3 frame address"))?;
            let offset = u32::try_from(offset)
                .ok()
                .and_then(|offset| base.offset.checked_add(offset))
                .ok_or_else(|| entry::corrupt("S3 frame offset overflow"))?;
            snapshot.read_bytes(Address { offset, ..base }, bytes)
        },
        output,
    )
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("S3 approval projection is fenced".into())
}
