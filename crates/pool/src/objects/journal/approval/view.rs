//! Snapshot-relative projection of acknowledged S3 versions.
use super::{Pool, describe, entry};
use crate::blob::{NativeBlob, journal::Frame};
use model::{DatasetId, Error, ObjectInfo, ObjectReference, Result};
use std::{
    io::Write,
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

    pub fn copy(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn Write,
    ) -> Result<ObjectInfo> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            let ObjectReference::Blob(receipt) = &row.object.reference else {
                return Err(entry::corrupt("S3 projection has no Blob identity"));
            };
            let _work = self.store.reserve_memory(crate::blob::READ_BYTES)?;
            NativeBlob::read_journal(
                receipt,
                &snapshot,
                &row.frames,
                0..row.object.size,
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
            )?;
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

fn poisoned() -> Error {
    Error::OutcomeUnknown("S3 approval projection is fenced".into())
}
