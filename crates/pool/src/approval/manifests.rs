//! Lazy-allocated approval read overlay for uncheckpointed `b"RPL1"` `StripeManifest` decisions.
//!
//! Consumes pure `RPL1` prepare/decode/codec primitives from [`replication`] while keeping
//! `SlotWindow` ownership strictly inside `pool::approval`.

use crate::approval::slot_window::{
    LANES, SlotEntry, SlotWindow, lane_of, record_lane_reader, resolve_lane_cuts,
};
use contracts::replication::{SegmentId, StripeManifest};
use model::Result;
use replication::{
    MAX_MANIFEST_SCAN_LIMIT, ManifestPreparedStage, STRIPE_PREFIX, decode_manifest_record,
    decode_stripe_manifest, decode_stripe_manifest_key, list_manifests_in_snapshot,
    prepare_manifest_delete, prepare_manifest_put, stripe_manifest_key,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{
        Record,
        approval::{Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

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

impl SlotEntry for InstalledManifest {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

/// Lazy-allocated approval read overlay for uncheckpointed `b"RPL1"` `StripeManifest`
/// decisions. Single-node pools that never commit replicated manifests allocate zero bytes.
pub struct ManifestView {
    store: Arc<Store>,
    slots: SlotWindow<Arc<InstalledManifest>>,
}

impl ManifestView {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            slots: SlotWindow::lazy(store.clone(), "stripe manifest projection"),
            store,
        }
    }

    pub(crate) fn prepare_batch(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<(ManifestPreparedStage, ManifestPreparedContext)> {
        manifest.validate()?;
        let existing = self.get(manifest.segment)?;
        let stage = prepare_manifest_put(&self.store, existing.as_ref(), manifest, expected_epoch)?;
        Ok((stage, ManifestPreparedContext))
    }

    pub(crate) fn prepare_delete_batch(
        &self,
        segment: SegmentId,
        expected_epoch: Option<u64>,
    ) -> Result<(ManifestPreparedStage, ManifestPreparedContext)> {
        segment.validate()?;
        let existing = self.get(segment)?;
        let stage =
            prepare_manifest_delete(&self.store, existing.as_ref(), segment, expected_epoch)?;
        Ok((stage, ManifestPreparedContext))
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        self.slots.check_payload(&payload)?;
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
        self.slots.insert(&payload, record, row)
    }

    pub fn retire(&self, cut: &Checkpoint) -> Result<()> {
        self.slots.retire(cut)
    }

    pub fn get(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        segment.validate()?;
        let (snapshot, mut selected) = self.slots.snapshot_and_read(
            || None,
            |slots| {
                Ok(slots
                    .iter()
                    .flatten()
                    .filter(|row| row.segment == segment)
                    .max_by_key(|row| row.order)
                    .cloned())
            },
        )?;
        if let Some(row) = &selected
            && row.sequence <= row.reader.sequence(&self.store, &snapshot)?
        {
            selected = None;
        }
        if let Some(row) = selected {
            return Ok(row.manifest.clone());
        }
        let key = stripe_manifest_key(segment);
        match snapshot.get(&key)? {
            Some(raw) => Ok(Some(decode_stripe_manifest(&raw)?)),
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
        let mut seen = BTreeSet::<SegmentId>::new();
        let mut export = snapshot.export(Some(STRIPE_PREFIX))?;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(STRIPE_PREFIX) {
                break;
            }
            seen.insert(decode_stripe_manifest_key(row.key())?);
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
        let (snapshot, mut candidates) = self.slots.snapshot_and_read(Vec::new, |slots| {
            let mut candidates = Vec::new();
            for (slot, row) in slots.iter().enumerate() {
                if let Some(installed) = row.as_ref() {
                    candidates.push((lane_of(slot), installed.clone()));
                }
            }
            Ok(candidates)
        })?;
        if candidates.is_empty() {
            return Ok((snapshot, Vec::new()));
        }
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            record_lane_reader(&mut readers, lane, row.reader, "stripe manifest")?;
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        candidates.sort_by_key(|(_, row)| row.order);
        let mut latest = BTreeMap::<SegmentId, Arc<InstalledManifest>>::new();
        for (_, row) in candidates {
            latest.insert(row.segment, row);
        }
        Ok((snapshot, latest.into_values().collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::ManifestView;
    use contracts::replication::SegmentId;
    use model::{Error, Result};
    use replication::{STRIPE_PREFIX, stripe_manifest_key};
    use std::sync::Arc;

    #[test]
    fn count_ignores_sibling_prefixes_and_fails_closed_on_corrupt_stripe_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(dir.path().join("manifests.img"), 16 << 20)?,
            volume::Limits::default(),
        )?);
        let seg = SegmentId([7u8; 16]);
        let valid_key = stripe_manifest_key(seg);
        store.transaction(|tx| {
            tx.put(b"\x80repl/meta/v1", b"sibling-before")?;
            tx.put(&valid_key, b"placeholder")?;
            tx.put(b"\x80repl/stripes/v2/other", b"sibling-after")?;
            Ok(())
        })?;

        let view = ManifestView::new(Arc::clone(&store));
        assert_eq!(view.count()?, 1);

        let mut corrupt_key = STRIPE_PREFIX.to_vec();
        corrupt_key.extend_from_slice(&[1, 2, 3]);
        store.transaction(|tx| {
            tx.put(&corrupt_key, b"bad")?;
            Ok(())
        })?;
        assert!(matches!(view.count(), Err(Error::Corruption(_))));
        Ok(())
    }
}
