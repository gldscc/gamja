//! Tier 1 Approval Journal projection and checkpoint support for `b"RPL1"` `StripeManifest` decisions.

use super::{
    MANIFEST_MUTATION_BYTES, MANIFEST_MUTATION_MAGIC, MAX_MANIFEST_BYTES, MAX_MANIFEST_SCAN_LIMIT,
    OP_DELETE_MANIFEST, OP_PUT_MANIFEST, STRIPE_PREFIX,
    codec::{
        check_manifest_cas, decode_manifest, decode_manifest_mutation, decode_stripe_key,
        encode_manifest, encode_manifest_mutation, stripe_key,
    },
    store::list_manifests_in_snapshot,
};
use contracts::replication::{SegmentId, StripeManifest};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use volume::{
    Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record, SLOTS,
        approval::{Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

const LANES: usize = 2;
const WINDOW: usize = LANES * SLOTS as usize;

pub(crate) fn matches_manifest_decision(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(MANIFEST_MUTATION_MAGIC)
}

pub(crate) struct ManifestPreparedStage {
    payload: Vec<u8>,
    encoded: [u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES],
    epoch: u64,
    _memory: MemoryLease,
}

impl ManifestPreparedStage {
    pub(crate) fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (self.epoch, &mut self.encoded, &self.payload)
    }
}

pub(crate) struct ManifestPreparedContext;

impl ManifestPreparedContext {
    pub(crate) fn project(
        &self,
        view: &ManifestView,
        payload: Payload<'_>,
        record: &Record,
    ) -> Result<()> {
        view.project(payload, record, Decision::decode(record)?)
    }
}

struct InstalledManifest {
    incarnation: [u8; 16],
    sequence: u64,
    order: u64,
    reader: LaneCheckpoint,
    segment: SegmentId,
    manifest: Option<StripeManifest>,
    _memory: MemoryLease,
}

struct ManifestSlots {
    slots: Vec<Option<Arc<InstalledManifest>>>,
    _memory: MemoryLease,
}

/// Lazy-allocated approval read overlay for uncheckpointed `b"RPL1"` `StripeManifest`
/// decisions. Single-node pools that never commit replicated manifests allocate zero bytes.
pub struct ManifestView {
    store: Arc<Store>,
    slots: Mutex<Option<ManifestSlots>>,
}

impl ManifestView {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            slots: Mutex::new(None),
        }
    }

    pub(crate) fn prepare_batch(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<(ManifestPreparedStage, ManifestPreparedContext)> {
        manifest.validate()?;
        let existing = self.get(manifest.segment)?;
        check_manifest_cas(existing.as_ref(), manifest, expected_epoch)?;
        let payload = encode_manifest(manifest)?;
        let cost = manifest_checkpoint_cost(payload.len());
        if !cost.fits(self.store.limits().write_limit()) {
            return Err(Error::ResourceExhausted(
                "stripe manifest approval does not fit a checkpoint".into(),
            ));
        }
        let memory = self.store.reserve_memory(payload.len() + 256)?;
        let mut encoded = [0u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES];
        encode_manifest_mutation(
            manifest.segment,
            manifest.manifest_epoch,
            OP_PUT_MANIFEST,
            &mut encoded[Decision::HEADER_BYTES..],
        );
        Ok((
            ManifestPreparedStage {
                payload,
                encoded,
                epoch: manifest.manifest_epoch,
                _memory: memory,
            },
            ManifestPreparedContext,
        ))
    }

    pub(crate) fn prepare_delete_batch(
        &self,
        segment: SegmentId,
        expected_epoch: Option<u64>,
    ) -> Result<(ManifestPreparedStage, ManifestPreparedContext)> {
        segment.validate()?;
        let Some(existing) = self.get(segment)? else {
            return Err(Error::NotFound);
        };
        if let Some(expected) = expected_epoch
            && existing.manifest_epoch != expected
        {
            return Err(Error::Conflict(
                "stripe manifest epoch mismatch on delete".into(),
            ));
        }
        let tombstone_epoch = existing
            .manifest_epoch
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
        let cost = manifest_checkpoint_cost(0);
        if !cost.fits(self.store.limits().write_limit()) {
            return Err(Error::ResourceExhausted(
                "stripe manifest delete approval does not fit a checkpoint".into(),
            ));
        }
        let memory = self.store.reserve_memory(256)?;
        let mut encoded = [0u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES];
        encode_manifest_mutation(
            segment,
            tombstone_epoch,
            OP_DELETE_MANIFEST,
            &mut encoded[Decision::HEADER_BYTES..],
        );
        Ok((
            ManifestPreparedStage {
                payload: Vec::new(),
                encoded,
                epoch: tombstone_epoch,
                _memory: memory,
            },
            ManifestPreparedContext,
        ))
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(Error::Corruption(
                "stripe manifest projection received proof from another Store".into(),
            ));
        }
        let decoded = decode_manifest_record(&self.store, &payload, record, &decision)?;
        let row = Arc::new(InstalledManifest {
            incarnation: payload.incarnation(),
            sequence: record.sequence(),
            order: decision.order,
            reader: payload.checkpoint_reader(),
            segment: decoded.segment,
            manifest: decoded.manifest,
            _memory: decoded.memory,
        });
        let slot = payload.lane() * SLOTS as usize + ((record.sequence() - 1) % SLOTS) as usize;
        let mut guard = self.slots.lock().map_err(|_| poisoned())?;
        let table = match guard.as_mut() {
            Some(table) => table,
            None => {
                let table_mem = self
                    .store
                    .reserve_memory(WINDOW * size_of::<Option<Arc<InstalledManifest>>>())?;
                let mut slots = Vec::new();
                slots.try_reserve_exact(WINDOW).map_err(|_| {
                    Error::ResourceExhausted("manifest projection allocation failed".into())
                })?;
                slots.resize_with(WINDOW, || None);
                *guard = Some(ManifestSlots {
                    slots,
                    _memory: table_mem,
                });
                guard.as_mut().expect("initialized manifest slot table")
            }
        };
        *table.slots.get_mut(slot).ok_or_else(|| {
            Error::Corruption("stripe manifest lane outside projection window".into())
        })? = Some(row);
        Ok(())
    }

    pub fn retire(&self, cut: &Checkpoint) -> Result<()> {
        if !cut.belongs_to(&self.store) {
            return Err(Error::Conflict(
                "manifest checkpoint belongs to another Store".into(),
            ));
        }
        let mut guard = self.slots.lock().map_err(|_| poisoned())?;
        let Some(table) = guard.as_mut() else {
            return Ok(());
        };
        for (slot, row) in table.slots.iter_mut().enumerate() {
            if row.as_ref().is_some_and(|installed| {
                cut.includes(
                    slot / SLOTS as usize,
                    installed.incarnation,
                    installed.sequence,
                )
            }) {
                *row = None;
            }
        }
        Ok(())
    }

    pub fn get(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        segment.validate()?;
        let (snapshot, mut selected) = {
            let guard = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let selected = guard.as_ref().and_then(|table| {
                table
                    .slots
                    .iter()
                    .flatten()
                    .filter(|row| row.segment == segment)
                    .max_by_key(|row| row.order)
                    .cloned()
            });
            (snapshot, selected)
        };
        if let Some(row) = &selected
            && row.sequence <= row.reader.sequence(&self.store, &snapshot)?
        {
            selected = None;
        }
        if let Some(row) = selected {
            return Ok(row.manifest.clone());
        }
        let key = stripe_key(segment);
        match snapshot.get(&key)? {
            Some(raw) => Ok(Some(decode_manifest(&raw)?)),
            None => Ok(None),
        }
    }

    pub fn list(&self, after: Option<SegmentId>, limit: usize) -> Result<Vec<StripeManifest>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        if let Some(seg) = after {
            seg.validate()?;
        }
        let capped = limit.min(MAX_MANIFEST_SCAN_LIMIT);
        let (snapshot, pending) = self.capture_pending()?;
        let pending_deletes = pending.iter().filter(|r| r.manifest.is_none()).count();
        let scan_limit = capped
            .saturating_add(pending_deletes)
            .min(MAX_MANIFEST_SCAN_LIMIT);
        let mut merged = BTreeMap::<SegmentId, StripeManifest>::new();
        for manifest in list_manifests_in_snapshot(&snapshot, after, scan_limit)? {
            merged.insert(manifest.segment, manifest);
        }
        for row in pending {
            if after.is_some_and(|cursor| row.segment <= cursor) {
                continue;
            }
            match &row.manifest {
                Some(manifest) => {
                    merged.insert(row.segment, manifest.clone());
                }
                None => {
                    merged.remove(&row.segment);
                }
            }
        }
        Ok(merged.into_values().take(capped).collect())
    }

    pub fn count(&self) -> Result<u64> {
        let (snapshot, pending) = self.capture_pending()?;
        let mut seen = std::collections::BTreeSet::<SegmentId>::new();
        let mut export = snapshot.export(Some(STRIPE_PREFIX))?;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(STRIPE_PREFIX) {
                break;
            }
            if let Ok(seg) = decode_stripe_key(row.key()) {
                seen.insert(seg);
            }
        }
        for row in pending {
            if row.manifest.is_some() {
                seen.insert(row.segment);
            } else {
                seen.remove(&row.segment);
            }
        }
        Ok(seen.len() as u64)
    }

    fn capture_pending(&self) -> Result<(volume::Snapshot, Vec<Arc<InstalledManifest>>)> {
        let (snapshot, mut candidates) = {
            let guard = self.slots.lock().map_err(|_| poisoned())?;
            let snapshot = self.store.snapshot()?;
            let mut candidates = Vec::new();
            if let Some(table) = guard.as_ref() {
                for (slot, row) in table.slots.iter().enumerate() {
                    if let Some(installed) = row.as_ref() {
                        candidates.push((slot / SLOTS as usize, installed.clone()));
                    }
                }
            }
            (snapshot, candidates)
        };
        if candidates.is_empty() {
            return Ok((snapshot, Vec::new()));
        }
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            readers[lane] = Some(row.reader);
        }
        let mut cuts = [0u64; LANES];
        for (cut, reader) in cuts.iter_mut().zip(readers) {
            if let Some(reader) = reader {
                *cut = reader.sequence(&self.store, &snapshot)?;
            }
        }
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        candidates.sort_by_key(|(_, row)| row.order);
        let mut latest = BTreeMap::<SegmentId, Arc<InstalledManifest>>::new();
        for (_, row) in candidates {
            latest.insert(row.segment, row);
        }
        Ok((snapshot, latest.into_values().collect()))
    }
}

pub(crate) fn checkpoint_manifest<'store>(
    mut tx: Transaction<'store>,
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "stripe manifest checkpoint belongs to another Store".into(),
        ));
    }
    let decoded = decode_manifest_record(store, &payload, record, &decision)?;
    let cost = manifest_checkpoint_cost(decoded.raw.len());
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    let key = stripe_key(decoded.segment);
    match decoded.manifest {
        Some(manifest) => {
            if let Some(existing_raw) = tx.get(&key)? {
                let existing = decode_manifest(&existing_raw)?;
                if existing.manifest_epoch > manifest.manifest_epoch {
                    return Err(Error::Corruption(
                        "stripe manifest checkpoint epoch regressed".into(),
                    ));
                }
            }
            tx.put(&key, &decoded.raw)?;
        }
        None => {
            if let Some(existing_raw) = tx.get(&key)? {
                let existing = decode_manifest(&existing_raw)?;
                if existing.manifest_epoch >= decoded.manifest_epoch {
                    return Err(Error::Corruption(
                        "stripe manifest delete checkpoint epoch regressed".into(),
                    ));
                }
                tx.delete(&key)?;
            }
        }
    }
    Ok((tx, true))
}

fn manifest_checkpoint_cost(payload_bytes: usize) -> WriteCost {
    WriteCost {
        operations: 2,
        bytes: STRIPE_PREFIX.len() + 16 + payload_bytes + 128,
    }
}

struct DecodedManifestRecord {
    segment: SegmentId,
    manifest_epoch: u64,
    manifest: Option<StripeManifest>,
    raw: Vec<u8>,
    memory: MemoryLease,
}

fn decode_manifest_record(
    store: &Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<DecodedManifestRecord> {
    let (segment, manifest_epoch, op) = decode_manifest_mutation(decision.mutation)?;
    if decision.epoch != manifest_epoch {
        return Err(Error::Corruption(
            "RPL1 decision epoch disagrees with manifest epoch".into(),
        ));
    }
    if op == OP_DELETE_MANIFEST {
        if record.payload_bytes() != 0 {
            return Err(Error::Corruption(
                "RPL1 stripe manifest delete must carry empty payload".into(),
            ));
        }
        let memory = store.reserve_memory(256)?;
        return Ok(DecodedManifestRecord {
            segment,
            manifest_epoch,
            manifest: None,
            raw: Vec::new(),
            memory,
        });
    }
    let len = usize::try_from(record.payload_bytes())
        .ok()
        .filter(|&n| n > 0 && n <= MAX_MANIFEST_BYTES)
        .ok_or_else(|| Error::Corruption("RPL1 stripe manifest payload outside bound".into()))?;
    let memory = store.reserve_memory(len + 256)?;
    let mut raw = vec![0u8; len];
    payload.read(&mut raw)?;
    let manifest = decode_manifest(&raw)?;
    if manifest.segment != segment || manifest.manifest_epoch != manifest_epoch {
        return Err(Error::Corruption(
            "RPL1 stripe manifest payload disagrees with mutation header".into(),
        ));
    }
    Ok(DecodedManifestRecord {
        segment,
        manifest_epoch,
        manifest: Some(manifest),
        raw,
        memory,
    })
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("stripe manifest projection is fenced".into())
}
