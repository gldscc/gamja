//! Durable Tier 1 replication metadata (`\x80repl/meta/v1`) and Tier 2 stripe
//! manifests (`\x80repl/stripes/v1/<seg_id>`) persisted inside `volume::Store`.
//!
//! All keys live under `b"\x80repl/"`, which is preserved untouched by logical GC
//! rewrites (`crates/pool/src/gc/rewrite.rs`).

use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, SegmentId, StripeManifest};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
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

pub const META_KEY: &[u8] = b"\x80repl/meta/v1";
pub const STRIPE_PREFIX: &[u8] = b"\x80repl/stripes/v1/";
pub const MANIFEST_MUTATION_MAGIC: &[u8; 4] = b"RPL1";
pub const MANIFEST_MUTATION_BYTES: usize = 4 + 16 + 8 + 1;
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_SCAN_LIMIT: usize = 1024;

const OP_PUT_MANIFEST: u8 = 1;
const LANES: usize = 2;
const WINDOW: usize = LANES * SLOTS as usize;

/// Durable Tier 1 replica authority and commit cursor stored at [`META_KEY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplMeta {
    pub version: u16,
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    /// Strictly monotonic fsynced authority fencing term (`0` only before first term).
    pub current_term: AuthorityTerm,
    /// Highest quorum-committed approval order persisted in `Store` metadata.
    pub committed_order: u64,
    /// Authority term of `committed_order` (`ZERO` iff `committed_order == 0`).
    pub committed_term: AuthorityTerm,
}

impl ReplMeta {
    pub const VERSION: u16 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported replication metadata version".into(),
            ));
        }
        self.group.validate()?;
        self.replica.validate()?;
        if (self.committed_order == 0) != (self.committed_term == AuthorityTerm::ZERO)
            || self.committed_term > self.current_term
        {
            return Err(Error::Corruption(
                "inconsistent replication metadata term or commit cursor".into(),
            ));
        }
        Ok(())
    }
}

/// Durable Tier 1 metadata and Tier 2 `StripeManifest` table backed by `volume::Store`.
#[derive(Clone)]
pub struct ReplState {
    store: Arc<Store>,
}

impl ReplState {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Load durable Tier 1 replica metadata if initialized.
    pub fn load_meta(&self) -> Result<Option<ReplMeta>> {
        let Some(raw) = self.store.get(META_KEY)? else {
            return Ok(None);
        };
        decode_meta(&raw).map(Some)
    }

    /// Initialize Tier 1 metadata if absent, or verify identity and monotonically
    /// advance `current_term` to at least `min_term` in one fsynced COW transaction.
    pub fn ensure_meta(
        &self,
        group: ReplicaGroupId,
        replica: ReplicaId,
        min_term: AuthorityTerm,
    ) -> Result<ReplMeta> {
        group.validate()?;
        replica.validate()?;
        self.store.transaction(|tx| {
            let mut meta = match tx.get(META_KEY)? {
                Some(raw) => {
                    let existing = decode_meta(&raw)?;
                    if existing.group != group || existing.replica != replica {
                        return Err(Error::Conflict(
                            "Store replication metadata belongs to a different group or replica"
                                .into(),
                        ));
                    }
                    existing
                }
                None => ReplMeta {
                    version: ReplMeta::VERSION,
                    group,
                    replica,
                    current_term: min_term,
                    committed_order: 0,
                    committed_term: AuthorityTerm::ZERO,
                },
            };
            let changed = tx.get(META_KEY)?.is_none() || min_term > meta.current_term;
            if min_term > meta.current_term {
                meta.current_term = min_term;
            }
            meta.validate()?;
            if changed {
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Strictly monotonically advance and durably fsync `current_term`. Never decrements.
    pub fn advance_term(&self, new_term: AuthorityTerm) -> Result<ReplMeta> {
        new_term.validate()?;
        self.store.transaction(|tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if new_term > meta.current_term {
                meta.current_term = new_term;
                meta.validate()?;
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Monotonically advance `current_term`, `committed_order`, and `committed_term`.
    pub fn record_committed(
        &self,
        term: AuthorityTerm,
        committed_order: u64,
        committed_term: AuthorityTerm,
    ) -> Result<ReplMeta> {
        term.validate()?;
        if (committed_order == 0) != (committed_term == AuthorityTerm::ZERO)
            || committed_term > term
        {
            return Err(Error::InvalidArgument(
                "invalid committed cursor or term for replication state",
            ));
        }
        self.store.transaction(|tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if term < meta.current_term {
                return Err(Error::Conflict(
                    "cannot record commit under stale authority term".into(),
                ));
            }
            let mut changed = false;
            if term > meta.current_term {
                meta.current_term = term;
                changed = true;
            }
            if committed_order > meta.committed_order {
                meta.committed_order = committed_order;
                meta.committed_term = committed_term;
                changed = true;
            }
            meta.validate()?;
            if changed {
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Load one Tier 2 `StripeManifest` by `SegmentId`.
    pub fn get_stripe_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        segment.validate()?;
        let key = stripe_key(segment);
        let Some(raw) = self.store.get(&key)? else {
            return Ok(None);
        };
        let manifest = decode_manifest(&raw)?;
        if manifest.segment != segment {
            return Err(Error::Corruption(
                "stripe manifest key does not match payload segment ID".into(),
            ));
        }
        Ok(Some(manifest))
    }

    /// Atomically insert or CAS-update a `StripeManifest` in `Store` keyed by `manifest_epoch`.
    ///
    /// - `expected_epoch == None`: fresh creation (`manifest_epoch == 1`), or idempotent if identical.
    /// - `expected_epoch == Some(prev)`: existing manifest MUST have `manifest_epoch == prev` and
    ///   new manifest MUST have `manifest_epoch == prev + 1`.
    pub fn put_stripe_manifest_cas(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        manifest.validate()?;
        let key = stripe_key(manifest.segment);
        let encoded = encode_manifest(manifest)?;
        self.store.transaction(|tx| {
            let existing = match tx.get(&key)? {
                Some(raw) => Some(decode_manifest(&raw)?),
                None => None,
            };
            check_manifest_cas(existing.as_ref(), manifest, expected_epoch)?;
            if existing.as_ref() == Some(manifest) {
                return Ok(());
            }
            tx.put(&key, &encoded)
        })
    }

    /// Delete a `StripeManifest` with optional `expected_epoch` CAS guard.
    pub fn delete_stripe_manifest(
        &self,
        segment: SegmentId,
        expected_epoch: Option<u64>,
    ) -> Result<bool> {
        segment.validate()?;
        let key = stripe_key(segment);
        self.store.transaction(|tx| {
            let Some(raw) = tx.get(&key)? else {
                return Ok(false);
            };
            let existing = decode_manifest(&raw)?;
            if let Some(expected) = expected_epoch
                && existing.manifest_epoch != expected
            {
                return Err(Error::Conflict(
                    "stripe manifest epoch mismatch on delete".into(),
                ));
            }
            tx.delete(&key)?;
            Ok(true)
        })
    }

    /// Bounded lexicographic prefix scan of Tier 2 `StripeManifest` records.
    pub fn list_stripe_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        if let Some(seg) = after {
            seg.validate()?;
        }
        let capped = limit.min(MAX_MANIFEST_SCAN_LIMIT);
        let snap = self.store.snapshot()?;
        list_manifests_in_snapshot(&snap, after, capped)
    }

    /// Count all persisted Tier 2 `StripeManifest` entries in bounded streaming memory.
    pub fn count_stripe_manifests(&self) -> Result<u64> {
        let snap = self.store.snapshot()?;
        let mut export = snap.export(Some(STRIPE_PREFIX))?;
        let mut count = 0u64;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(STRIPE_PREFIX) {
                break;
            }
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}

/// Abstract Tier 1 manifest persistence port used by [`super::SegmentSealer`] and
/// [`super::SelfHealer`].
///
/// Implemented directly by [`ReplState`] (standalone COW store) and by
/// [`crate::approval::Runtime`] (routing through Tier 1 Quorum `b"RPL1"` approval
/// when quorum replication is attached).
pub trait ManifestStore: Send + Sync {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>>;
    fn list_manifests(&self, after: Option<SegmentId>, limit: usize)
    -> Result<Vec<StripeManifest>>;
    fn commit_manifest(&self, manifest: &StripeManifest, expected_epoch: Option<u64>)
    -> Result<()>;
    fn count_manifests(&self) -> Result<u64>;
}

impl ManifestStore for ReplState {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        self.get_stripe_manifest(segment)
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        self.list_stripe_manifests(after, limit)
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        self.put_stripe_manifest_cas(manifest, expected_epoch)
    }

    fn count_manifests(&self) -> Result<u64> {
        self.count_stripe_manifests()
    }
}

impl<T: ManifestStore + ?Sized> ManifestStore for Arc<T> {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        (**self).get_manifest(segment)
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        (**self).list_manifests(after, limit)
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        (**self).commit_manifest(manifest, expected_epoch)
    }

    fn count_manifests(&self) -> Result<u64> {
        (**self).count_manifests()
    }
}

// ---------------------------------------------------------------------------
// Tier 1 Approval Journal projection & checkpoint support for `b"RPL1"`
// ---------------------------------------------------------------------------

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
    manifest: StripeManifest,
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
        let (manifest, _raw, memory) =
            decode_manifest_record(&self.store, &payload, record, &decision)?;
        let row = Arc::new(InstalledManifest {
            incarnation: payload.incarnation(),
            sequence: record.sequence(),
            order: decision.order,
            reader: payload.checkpoint_reader(),
            manifest,
            _memory: memory,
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
                    .filter(|row| row.manifest.segment == segment)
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
            return Ok(Some(row.manifest.clone()));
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
        let mut merged = BTreeMap::<SegmentId, StripeManifest>::new();
        for manifest in list_manifests_in_snapshot(&snapshot, after, capped)? {
            merged.insert(manifest.segment, manifest);
        }
        for row in pending {
            if after.is_some_and(|cursor| row.manifest.segment <= cursor) {
                continue;
            }
            merged.insert(row.manifest.segment, row.manifest.clone());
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
            seen.insert(row.manifest.segment);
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
            latest.insert(row.manifest.segment, row);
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
    let (manifest, raw, _memory) = decode_manifest_record(store, &payload, record, &decision)?;
    let cost = manifest_checkpoint_cost(raw.len());
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    let key = stripe_key(manifest.segment);
    if let Some(existing_raw) = tx.get(&key)? {
        let existing = decode_manifest(&existing_raw)?;
        if existing.manifest_epoch > manifest.manifest_epoch {
            return Err(Error::Corruption(
                "stripe manifest checkpoint epoch regressed".into(),
            ));
        }
    }
    tx.put(&key, &raw)?;
    Ok((tx, true))
}

fn manifest_checkpoint_cost(payload_bytes: usize) -> WriteCost {
    WriteCost {
        operations: 2,
        bytes: STRIPE_PREFIX.len() + 16 + payload_bytes + 128,
    }
}

fn encode_manifest_mutation(segment: SegmentId, manifest_epoch: u64, dst: &mut [u8]) {
    dst[..4].copy_from_slice(MANIFEST_MUTATION_MAGIC);
    dst[4..20].copy_from_slice(&segment.0);
    dst[20..28].copy_from_slice(&manifest_epoch.to_be_bytes());
    dst[28] = OP_PUT_MANIFEST;
}

fn decode_manifest_mutation(mutation: &[u8]) -> Result<(SegmentId, u64)> {
    if mutation.len() != MANIFEST_MUTATION_BYTES
        || !mutation.starts_with(MANIFEST_MUTATION_MAGIC)
        || mutation[28] != OP_PUT_MANIFEST
    {
        return Err(Error::Corruption(
            "invalid RPL1 stripe manifest mutation".into(),
        ));
    }
    let segment = SegmentId(mutation[4..20].try_into().unwrap());
    segment.validate()?;
    let manifest_epoch = u64::from_be_bytes(mutation[20..28].try_into().unwrap());
    if manifest_epoch == 0 {
        return Err(Error::Corruption(
            "RPL1 stripe manifest epoch must be nonzero".into(),
        ));
    }
    Ok((segment, manifest_epoch))
}

fn decode_manifest_record(
    store: &Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<(StripeManifest, Vec<u8>, MemoryLease)> {
    let (segment, manifest_epoch) = decode_manifest_mutation(decision.mutation)?;
    if decision.epoch != manifest_epoch {
        return Err(Error::Corruption(
            "RPL1 decision epoch disagrees with manifest epoch".into(),
        ));
    }
    let len = usize::try_from(record.payload_bytes())
        .ok()
        .filter(|&n| n > 0 && n <= MAX_MANIFEST_JSON_BYTES)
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
    Ok((manifest, raw, memory))
}

fn check_manifest_cas(
    existing: Option<&StripeManifest>,
    next: &StripeManifest,
    expected_epoch: Option<u64>,
) -> Result<()> {
    match (expected_epoch, existing) {
        (None, None) => {
            if next.manifest_epoch != 1 {
                return Err(Error::InvalidArgument(
                    "new stripe manifest must start at manifest_epoch = 1",
                ));
            }
            Ok(())
        }
        (None, Some(prev)) => {
            if prev == next {
                Ok(())
            } else {
                Err(Error::Conflict(
                    "stripe manifest already exists for segment".into(),
                ))
            }
        }
        (Some(expected), Some(prev)) => {
            if prev.manifest_epoch != expected {
                return Err(Error::Conflict(format!(
                    "stripe manifest CAS epoch mismatch: expected {expected}, found {}",
                    prev.manifest_epoch
                )));
            }
            let wanted_next = expected
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
            if next.manifest_epoch != wanted_next {
                return Err(Error::InvalidArgument(
                    "updated stripe manifest must increment manifest_epoch by 1",
                ));
            }
            Ok(())
        }
        (Some(_), None) => Err(Error::NotFound),
    }
}

pub(crate) fn stripe_key(segment: SegmentId) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[..STRIPE_PREFIX.len()].copy_from_slice(STRIPE_PREFIX);
    key[STRIPE_PREFIX.len()..].copy_from_slice(&segment.0);
    key
}

fn decode_stripe_key(key: &[u8]) -> Result<SegmentId> {
    if key.len() != STRIPE_PREFIX.len() + 16 || !key.starts_with(STRIPE_PREFIX) {
        return Err(Error::Corruption("invalid stripe manifest key".into()));
    }
    let seg = SegmentId(key[STRIPE_PREFIX.len()..].try_into().unwrap());
    seg.validate()?;
    Ok(seg)
}

fn list_manifests_in_snapshot(
    snapshot: &volume::Snapshot,
    after: Option<SegmentId>,
    limit: usize,
) -> Result<Vec<StripeManifest>> {
    let cursor = match after {
        Some(seg) => stripe_key(seg).to_vec(),
        None => STRIPE_PREFIX.to_vec(),
    };
    let mut export = volume::Export::from_snapshot(snapshot, Some(&cursor))?;
    let mut out = Vec::new();
    while out.len() < limit {
        let Some(row) = export.next_row()? else {
            break;
        };
        if !row.key().starts_with(STRIPE_PREFIX) {
            break;
        }
        let seg = decode_stripe_key(row.key())?;
        let manifest = decode_manifest(row.value())?;
        if manifest.segment != seg {
            return Err(Error::Corruption(
                "stripe manifest key disagrees with stored segment ID".into(),
            ));
        }
        out.push(manifest);
    }
    Ok(out)
}

fn encode_meta(meta: &ReplMeta) -> Result<Vec<u8>> {
    serde_json::to_vec(meta).map_err(|error| Error::Backend(Box::new(error)))
}

fn decode_meta(bytes: &[u8]) -> Result<ReplMeta> {
    let meta: ReplMeta = serde_json::from_slice(bytes)
        .map_err(|error| Error::Corruption(format!("corrupt replication metadata: {error}")))?;
    meta.validate()?;
    Ok(meta)
}

fn encode_manifest(manifest: &StripeManifest) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(manifest).map_err(|error| Error::Backend(Box::new(error)))?;
    if bytes.len() > MAX_MANIFEST_JSON_BYTES {
        return Err(Error::InvalidArgument(
            "serialized stripe manifest exceeds 64 KiB bound",
        ));
    }
    Ok(bytes)
}

fn decode_manifest(bytes: &[u8]) -> Result<StripeManifest> {
    if bytes.len() > MAX_MANIFEST_JSON_BYTES {
        return Err(Error::Corruption(
            "stripe manifest exceeds 64 KiB bound".into(),
        ));
    }
    let manifest: StripeManifest = serde_json::from_slice(bytes)
        .map_err(|error| Error::Corruption(format!("corrupt stripe manifest: {error}")))?;
    manifest.validate()?;
    Ok(manifest)
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("stripe manifest projection is fenced".into())
}
