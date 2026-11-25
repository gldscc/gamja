//! Durable Tier 1 replication metadata (`\x80repl/meta/v1`) and Tier 2 stripe
//! manifests (`\x80repl/stripes/v1/<seg_id>`) persisted inside `volume::Store`.
//!
//! All keys live under `b"\x80repl/"`, which is preserved untouched by logical GC
//! rewrites (`crates/pool/src/gc/rewrite.rs`).

use contracts::replication::{
    AuthorityTerm, ReplicaGroupId, ReplicaId, SegmentId, ShardKey, StripeManifest,
};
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
pub const PENDING_SHARD_DELETE_PREFIX: &[u8] = b"\x80repl/pending-shard-delete/v1/";
pub const MANIFEST_MUTATION_MAGIC: &[u8; 4] = b"RPL1";
pub const MANIFEST_MUTATION_BYTES: usize = 4 + 16 + 8 + 1;
pub const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_SCAN_LIMIT: usize = 1024;
pub const MAX_PENDING_DELETE_JSON_BYTES: usize = 4 * 1024;
pub const MAX_PENDING_DELETE_SCAN_LIMIT: usize = 4096;

const PENDING_DELETE_KEY_BYTES: usize = PENDING_SHARD_DELETE_PREFIX.len() + 16 + 1 + 16;
const OP_PUT_MANIFEST: u8 = 1;
const OP_DELETE_MANIFEST: u8 = 2;
const LANES: usize = 2;
const WINDOW: usize = LANES * SLOTS as usize;

/// Reason an obsolete Tier 2 shard was queued for grace-windowed deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    /// `SelfHealer` relocated the shard to a replacement failure-domain target.
    HealerRelocated,
    /// Online GC or an operator retired the parent `StripeManifest`.
    StripeRetired,
    /// A newer committed manifest epoch superseded this shard placement or digest.
    ManifestSuperseded,
    /// Local reverse-scrub detected an aged unreferenced shard.
    ReverseScrub,
}

/// Durable entry in `\x80repl/pending-shard-delete/v1/` deferring `DeleteShard`
/// until `grace_until_ms` so in-flight readers referencing prior manifest epochs complete cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingShardDelete {
    pub key: ShardKey,
    pub target_replica: ReplicaId,
    pub enqueued_at_ms: u64,
    pub grace_until_ms: u64,
    pub reason: OrphanReason,
}

impl PendingShardDelete {
    pub fn validate(&self) -> Result<()> {
        self.key.validate()?;
        self.target_replica.validate()?;
        if self.grace_until_ms < self.enqueued_at_ms {
            return Err(Error::InvalidArgument(
                "pending shard delete grace_until_ms precedes enqueued_at_ms",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPendingShardDelete {
    entry: PendingShardDelete,
    #[serde(default)]
    shard_bytes: u64,
}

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

    /// Durably enqueue one obsolete shard for grace-windowed deletion.
    /// Idempotent: preserves the later `grace_until_ms` if already queued.
    pub fn enqueue_pending_shard_delete(&self, entry: &PendingShardDelete) -> Result<()> {
        self.enqueue_pending_shard_delete_with_bytes(entry, 0)
    }

    /// Durably enqueue one obsolete shard with its known payload byte size for telemetry.
    pub fn enqueue_pending_shard_delete_with_bytes(
        &self,
        entry: &PendingShardDelete,
        shard_bytes: u64,
    ) -> Result<()> {
        self.enqueue_pending_shard_deletes_with_bytes(&[(*entry, shard_bytes)])?;
        Ok(())
    }

    /// Atomically enqueue a batch of obsolete shards into `\x80repl/pending-shard-delete/v1/`.
    pub fn enqueue_pending_shard_deletes(&self, entries: &[PendingShardDelete]) -> Result<usize> {
        let sized: Vec<(PendingShardDelete, u64)> = entries.iter().map(|e| (*e, 0)).collect();
        self.enqueue_pending_shard_deletes_with_bytes(&sized)
    }

    /// Atomically enqueue a batch of obsolete shards together with their payload byte sizes.
    pub fn enqueue_pending_shard_deletes_with_bytes(
        &self,
        entries: &[(PendingShardDelete, u64)],
    ) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        for (entry, _) in entries {
            entry.validate()?;
        }
        self.store.transaction(|tx| {
            let mut written = 0usize;
            for &(entry, shard_bytes) in entries {
                let key = pending_delete_key(entry.key, entry.target_replica);
                let merged = match tx.get(&key)? {
                    Some(raw) => {
                        let existing = decode_pending_delete(&raw)?;
                        StoredPendingShardDelete {
                            entry: PendingShardDelete {
                                grace_until_ms: existing
                                    .entry
                                    .grace_until_ms
                                    .max(entry.grace_until_ms),
                                enqueued_at_ms: existing
                                    .entry
                                    .enqueued_at_ms
                                    .min(entry.enqueued_at_ms),
                                ..entry
                            },
                            shard_bytes: existing.shard_bytes.max(shard_bytes),
                        }
                    }
                    None => StoredPendingShardDelete { entry, shard_bytes },
                };
                let encoded = encode_pending_delete(&merged)?;
                tx.put(&key, &encoded)?;
                written += 1;
            }
            Ok(written)
        })
    }

    /// List up to `limit` pending shard deletions in lexicographic order.
    pub fn list_pending_shard_deletes(&self, limit: usize) -> Result<Vec<PendingShardDelete>> {
        Ok(self
            .list_pending_shard_deletes_with_bytes(limit)?
            .into_iter()
            .map(|(entry, _)| entry)
            .collect())
    }

    /// List up to `limit` pending shard deletions along with their recorded payload byte sizes.
    pub(crate) fn list_pending_shard_deletes_with_bytes(
        &self,
        limit: usize,
    ) -> Result<Vec<(PendingShardDelete, u64)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = limit.min(MAX_PENDING_DELETE_SCAN_LIMIT);
        let snap = self.store.snapshot()?;
        let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
        let mut out = Vec::new();
        while out.len() < capped {
            let Some(row) = export.next_row()? else {
                break;
            };
            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                break;
            }
            let (expected_shard, expected_replica) = decode_pending_delete_key(row.key())?;
            let stored = decode_pending_delete(row.value())?;
            if stored.entry.key != expected_shard || stored.entry.target_replica != expected_replica
            {
                return Err(Error::Corruption(
                    "pending shard delete key disagrees with stored payload".into(),
                ));
            }
            out.push((stored.entry, stored.shard_bytes));
        }
        Ok(out)
    }

    /// Remove one completed or superseded entry from `\x80repl/pending-shard-delete/v1/`.
    pub fn remove_pending_shard_delete(
        &self,
        key: ShardKey,
        target_replica: ReplicaId,
    ) -> Result<bool> {
        key.validate()?;
        target_replica.validate()?;
        let db_key = pending_delete_key(key, target_replica);
        self.store.transaction(|tx| {
            if tx.get(&db_key)?.is_none() {
                return Ok(false);
            }
            tx.delete(&db_key)?;
            Ok(true)
        })
    }

    /// Count all persisted pending shard deletions in bounded streaming memory.
    pub fn count_pending_shard_deletes(&self) -> Result<u64> {
        let snap = self.store.snapshot()?;
        let mut export = snap.export(Some(PENDING_SHARD_DELETE_PREFIX))?;
        let mut count = 0u64;
        while let Some(row) = export.next_row()? {
            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                break;
            }
            count = count.saturating_add(1);
        }
        Ok(count)
    }
}

/// Abstract Tier 1 manifest persistence port used by [`super::SegmentSealer`],
/// [`super::AutoSealer`], [`super::SelfHealer`], and [`super::OrphanShardGc`].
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
    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool>;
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

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        self.delete_stripe_manifest(segment, expected_epoch)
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

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        (**self).delete_manifest(segment, expected_epoch)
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

fn encode_manifest_mutation(segment: SegmentId, manifest_epoch: u64, op: u8, dst: &mut [u8]) {
    dst[..4].copy_from_slice(MANIFEST_MUTATION_MAGIC);
    dst[4..20].copy_from_slice(&segment.0);
    dst[20..28].copy_from_slice(&manifest_epoch.to_be_bytes());
    dst[28] = op;
}

fn decode_manifest_mutation(mutation: &[u8]) -> Result<(SegmentId, u64, u8)> {
    if mutation.len() != MANIFEST_MUTATION_BYTES
        || !mutation.starts_with(MANIFEST_MUTATION_MAGIC)
        || !matches!(mutation[28], OP_PUT_MANIFEST | OP_DELETE_MANIFEST)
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
    Ok((segment, manifest_epoch, mutation[28]))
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
    Ok(DecodedManifestRecord {
        segment,
        manifest_epoch,
        manifest: Some(manifest),
        raw,
        memory,
    })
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

fn pending_delete_key(key: ShardKey, target_replica: ReplicaId) -> [u8; PENDING_DELETE_KEY_BYTES] {
    let mut out = [0u8; PENDING_DELETE_KEY_BYTES];
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    out[..p].copy_from_slice(PENDING_SHARD_DELETE_PREFIX);
    out[p..p + 16].copy_from_slice(&key.segment.0);
    out[p + 16] = key.shard_index;
    out[p + 17..p + 33].copy_from_slice(&target_replica.0);
    out
}

fn decode_pending_delete_key(raw: &[u8]) -> Result<(ShardKey, ReplicaId)> {
    if raw.len() != PENDING_DELETE_KEY_BYTES || !raw.starts_with(PENDING_SHARD_DELETE_PREFIX) {
        return Err(Error::Corruption("invalid pending shard delete key".into()));
    }
    let p = PENDING_SHARD_DELETE_PREFIX.len();
    let segment = SegmentId(raw[p..p + 16].try_into().unwrap());
    let shard_index = raw[p + 16];
    let key = ShardKey {
        segment,
        shard_index,
    };
    key.validate()?;
    let target_replica = ReplicaId(raw[p + 17..p + 33].try_into().unwrap());
    target_replica.validate()?;
    Ok((key, target_replica))
}

fn encode_pending_delete(record: &StoredPendingShardDelete) -> Result<Vec<u8>> {
    record.entry.validate()?;
    let bytes = serde_json::to_vec(record).map_err(|error| Error::Backend(Box::new(error)))?;
    if bytes.len() > MAX_PENDING_DELETE_JSON_BYTES {
        return Err(Error::InvalidArgument(
            "serialized pending shard delete exceeds 4 KiB bound",
        ));
    }
    Ok(bytes)
}

fn decode_pending_delete(bytes: &[u8]) -> Result<StoredPendingShardDelete> {
    if bytes.len() > MAX_PENDING_DELETE_JSON_BYTES {
        return Err(Error::Corruption(
            "pending shard delete exceeds 4 KiB bound".into(),
        ));
    }
    let record: StoredPendingShardDelete = serde_json::from_slice(bytes)
        .map_err(|error| Error::Corruption(format!("corrupt pending shard delete: {error}")))?;
    record.entry.validate()?;
    Ok(record)
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("stripe manifest projection is fenced".into())
}
