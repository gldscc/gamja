//! Standalone COW `volume::Store` persistence for Tier 1 metadata, Tier 2 stripe
//! manifests, and pending shard deletions.

use super::{
    MAX_MANIFEST_SCAN_LIMIT, MAX_PENDING_DELETE_SCAN_LIMIT, META_KEY, ManifestStore,
    PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplMeta, STRIPE_PREFIX,
    StoredPendingShardDelete,
    codec::{
        check_manifest_cas, decode_manifest, decode_meta, decode_pending_delete,
        decode_pending_delete_key, decode_stripe_key, encode_manifest, encode_meta,
        encode_pending_delete, pending_delete_key, stripe_key,
    },
};
use crate::WRITE_WAIT;
use contracts::replication::{
    AuthorityTerm, ReplicaGroupId, ReplicaId, SegmentId, ShardKey, StripeManifest,
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Store;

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
        self.store.transaction_wait(WRITE_WAIT, |tx| {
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
                    voted_for: None,
                },
            };
            let fresh = tx.get(META_KEY)?.is_none();
            let changed = meta.observe_term(min_term) || fresh;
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
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if meta.observe_term(new_term) {
                meta.validate()?;
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok(meta)
        })
    }

    /// Durably decide this replica's single vote for `term` in one fsynced COW transaction.
    ///
    /// A strictly higher `term` is adopted first (clearing any earlier vote). The vote is granted
    /// to `candidate` only when `candidate_up_to_date` holds and this replica has not already
    /// granted `term` to a different candidate; re-requests by the same candidate are idempotent.
    /// A stale `term` is never granted. Returns the resulting metadata and the decision.
    pub fn cast_vote(
        &self,
        term: AuthorityTerm,
        candidate: ReplicaId,
        candidate_up_to_date: bool,
    ) -> Result<(ReplMeta, bool)> {
        term.validate()?;
        candidate.validate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if term < meta.current_term {
                return Ok((meta, false));
            }
            let mut changed = meta.observe_term(term);
            let granted =
                candidate_up_to_date && meta.voted_for.is_none_or(|voted| voted == candidate);
            if granted && meta.voted_for.is_none() {
                meta.voted_for = Some(candidate);
                changed = true;
            }
            if changed {
                meta.validate()?;
                let encoded = encode_meta(&meta)?;
                tx.put(META_KEY, &encoded)?;
            }
            Ok((meta, granted))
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
                "invalid committed cursor or term for replication state".into(),
            ));
        }
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let raw = tx
                .get(META_KEY)?
                .ok_or_else(|| Error::Conflict("replication metadata not initialized".into()))?;
            let mut meta = decode_meta(&raw)?;
            if term < meta.current_term {
                return Err(Error::Conflict(
                    "cannot record commit under stale authority term".into(),
                ));
            }
            let mut changed = meta.observe_term(term);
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
        self.store.transaction_wait(WRITE_WAIT, |tx| {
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
        self.store.transaction_wait(WRITE_WAIT, |tx| {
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
    /// Durably enqueue one obsolete shard with its known payload byte size for telemetry.
    pub fn enqueue_pending_shard_delete_with_bytes(
        &self,
        entry: &PendingShardDelete,
        shard_bytes: u64,
    ) -> Result<()> {
        self.enqueue_shard_deletes(&[(*entry, shard_bytes)])?;
        Ok(())
    }

    /// Atomically enqueue a batch of obsolete shards into `\x80repl/pending-shard-delete/v1/`.
    pub fn enqueue_pending_shard_deletes(&self, entries: &[PendingShardDelete]) -> Result<usize> {
        let sized: Vec<(PendingShardDelete, u64)> = entries.iter().map(|e| (*e, 0)).collect();
        self.enqueue_shard_deletes(&sized)
    }

    /// Atomically enqueue a batch of obsolete shards together with their payload byte sizes.
    pub fn enqueue_shard_deletes(&self, entries: &[(PendingShardDelete, u64)]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        for (entry, _) in entries {
            entry.validate()?;
        }
        self.store.transaction_wait(WRITE_WAIT, |tx| {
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
            .list_shard_deletes(limit)?
            .into_iter()
            .map(|(entry, _)| entry)
            .collect())
    }

    /// List up to `limit` pending shard deletions along with their recorded payload byte sizes.
    pub(crate) fn list_shard_deletes(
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
        self.store.transaction_wait(WRITE_WAIT, |tx| {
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

pub fn list_manifests_in_snapshot(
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
