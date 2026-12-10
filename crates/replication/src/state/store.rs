//! Standalone COW `volume::Store` persistence for Tier 1 metadata and pending slab shard
//! deletions.

use super::{
    MAX_PENDING_DELETE_SCAN_LIMIT, META_KEY, PENDING_DELETE_KEY_BYTES, PENDING_SHARD_DELETE_PREFIX,
    PENDING_SHARD_DELETE_PREFIX_END, PendingShardDelete, ReplMeta, StoredPendingShardDelete,
    codec::{
        decode_meta, decode_pending_delete, decode_pending_delete_key, encode_meta,
        encode_pending_delete, pending_delete_key,
    },
};
use crate::WRITE_WAIT;
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    slab::SlabId,
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort, encode_tkv1_ops},
};
use model::{DatasetId, Error, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use volume::{KvGuard, KvOp, Store};

const PENDING_DELETE_CAS_RETRIES: usize = 32;

/// Canonical lexicographic key for `\x80repl/pending-shard-delete/v1/` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingShardDeleteKey {
    pub(crate) slab_id: SlabId,
    pub(crate) shard_index: u8,
    pub(crate) target_replica: ReplicaId,
}

impl PendingShardDeleteKey {
    fn sort_tuple(self) -> (u64, u8, [u8; 16]) {
        (self.slab_id.0, self.shard_index, self.target_replica.0)
    }
}

impl Ord for PendingShardDeleteKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_tuple().cmp(&other.sort_tuple())
    }
}

impl PartialOrd for PendingShardDeleteKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<PendingShardDelete> for PendingShardDeleteKey {
    fn from(entry: PendingShardDelete) -> Self {
        Self {
            slab_id: entry.slab_id,
            shard_index: entry.shard_index,
            target_replica: entry.target_replica,
        }
    }
}

/// Bounded page of pending shard deletes within a finite sweep pass.
pub(crate) struct PendingDeletePage {
    pub(crate) entries: Vec<(PendingShardDelete, u64)>,
    pub(crate) pass_tail: Option<PendingShardDeleteKey>,
    pub(crate) reached_pass_end: bool,
    /// Actual store rows visited to build this page and (when requested) capture `pass_tail`.
    #[cfg(test)]
    pub(crate) rows_visited: usize,
}

/// Durable Tier 1 metadata and pending slab shard deletion queue backed by `volume::Store`.
#[derive(Clone)]
pub struct ReplState {
    store: Arc<Store>,
    durability: Option<Weak<dyn KvDurabilityPort>>,
}

impl ReplState {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            durability: None,
        }
    }

    pub fn with_durability(store: Arc<Store>, durability: Weak<dyn KvDurabilityPort>) -> Self {
        Self {
            store,
            durability: Some(durability),
        }
    }

    fn durability(&self) -> Result<Arc<dyn KvDurabilityPort>> {
        let Some(weak) = &self.durability else {
            return Ok(Arc::new(NoopKvDurabilityPort));
        };
        weak.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown(
                "KvDurabilityPort dropped; cannot commit pending shard delete".into(),
            )
        })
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
            let (mut meta, fresh) = match tx.get(META_KEY)? {
                Some(raw) => {
                    let existing = decode_meta(&raw)?;
                    if existing.group != group || existing.replica != replica {
                        return Err(Error::Conflict(
                            "Store replication metadata belongs to a different group or replica"
                                .into(),
                        ));
                    }
                    (existing, false)
                }
                None => (
                    ReplMeta {
                        version: ReplMeta::VERSION,
                        group,
                        replica,
                        current_term: min_term,
                        committed_order: 0,
                        committed_term: AuthorityTerm::ZERO,
                        voted_for: None,
                    },
                    true,
                ),
            };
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
        self.enqueue_shard_deletes_inner(entries, |_| {})
    }

    #[cfg(test)]
    pub(crate) fn enqueue_shard_deletes_with_hook<F>(
        &self,
        entries: &[(PendingShardDelete, u64)],
        on_before_commit: F,
    ) -> Result<usize>
    where
        F: FnMut(usize),
    {
        self.enqueue_shard_deletes_inner(entries, on_before_commit)
    }

    fn enqueue_shard_deletes_inner<F>(
        &self,
        entries: &[(PendingShardDelete, u64)],
        mut on_before_commit: F,
    ) -> Result<usize>
    where
        F: FnMut(usize),
    {
        if entries.is_empty() {
            return Ok(0);
        }
        for (entry, _) in entries {
            entry.validate()?;
        }
        for attempt in 0..PENDING_DELETE_CAS_RETRIES {
            let durability = self.durability()?;
            durability.before_write(DatasetId::SYSTEM.0)?;
            let snap = self.store.snapshot()?;
            let mut expected_by_key: BTreeMap<_, Option<Vec<u8>>> = BTreeMap::new();
            let mut merged_by_key: BTreeMap<_, StoredPendingShardDelete> = BTreeMap::new();
            for &(entry, shard_bytes) in entries {
                let key =
                    pending_delete_key(entry.slab_id, entry.shard_index, entry.target_replica);
                let existing = if let Some(prev) = merged_by_key.get(&key) {
                    Some(*prev)
                } else {
                    let raw = snap.get(&key)?;
                    let decoded = raw.as_deref().map(decode_pending_delete).transpose()?;
                    expected_by_key.insert(key, raw.as_deref().map(<[u8]>::to_vec));
                    decoded
                };
                let merged = match existing {
                    Some(prev) => StoredPendingShardDelete {
                        entry: PendingShardDelete {
                            grace_until_ms: prev.entry.grace_until_ms.max(entry.grace_until_ms),
                            enqueued_at_ms: prev.entry.enqueued_at_ms.min(entry.enqueued_at_ms),
                            ..entry
                        },
                        shard_bytes: prev.shard_bytes.max(shard_bytes),
                    },
                    None => StoredPendingShardDelete { entry, shard_bytes },
                };
                merged_by_key.insert(key, merged);
            }
            drop(snap);

            on_before_commit(attempt);

            let mut encoded_entries = Vec::with_capacity(merged_by_key.len());
            for (key, merged) in merged_by_key {
                let expected = expected_by_key.remove(&key).flatten();
                encoded_entries.push((key, expected, encode_pending_delete(&merged)?));
            }
            let capacity_hint = encoded_entries.len()
                * (PENDING_DELETE_KEY_BYTES * 2 + super::PENDING_DELETE_BINARY_BYTES * 2 + 16);
            let mut tkv1_ops = Vec::with_capacity(encoded_entries.len() * 2);
            for (k, expected, _) in &encoded_entries {
                match expected.as_deref() {
                    Some(prev_raw) => tkv1_ops.push(KvBatchOp::AssertEq(k.as_slice(), prev_raw)),
                    None => tkv1_ops.push(KvBatchOp::AssertAbsent(k.as_slice())),
                }
            }
            for (k, _, v) in &encoded_entries {
                tkv1_ops.push(KvBatchOp::Put(k.as_slice(), v.as_slice()));
            }
            let encoded = encode_tkv1_ops(tkv1_ops, capacity_hint)?;
            let committed =
                match durability.commit_conditional_kv_ops(DatasetId::SYSTEM.0, &encoded)? {
                    KvCommitStatus::Committed => true,
                    KvCommitStatus::ConditionFailed => false,
                    KvCommitStatus::Unbridged => {
                        let guards: Vec<KvGuard<'_>> = encoded_entries
                            .iter()
                            .map(|(k, expected, _)| match expected.as_deref() {
                                Some(prev_raw) => KvGuard::Equal(k.as_slice(), prev_raw),
                                None => KvGuard::Absent(k.as_slice()),
                            })
                            .collect();
                        let kv_ops: Vec<KvOp<'_>> = encoded_entries
                            .iter()
                            .map(|(k, _, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                            .collect();
                        self.store
                            .commit_kv_ops_checked(&guards, &kv_ops, WRITE_WAIT)?
                    }
                };
            if committed {
                return Ok(entries.len());
            }
        }
        Err(Error::Conflict(
            "concurrent pending shard delete enqueue exceeded retry limit".into(),
        ))
    }

    /// List up to `limit` pending shard deletions in lexicographic order.
    pub fn list_pending_shard_deletes(&self, limit: usize) -> Result<Vec<PendingShardDelete>> {
        Ok(self
            .list_shard_deletes_page(None, None, limit, false)?
            .entries
            .into_iter()
            .map(|(entry, _)| entry)
            .collect())
    }

    /// List up to `limit` pending shard deletions strictly after `after` and at most `until`,
    /// optionally capturing the queue's current tail key from the same snapshot when starting a
    /// new finite sweep pass.
    pub(crate) fn list_shard_deletes_page(
        &self,
        after: Option<PendingShardDeleteKey>,
        until: Option<PendingShardDeleteKey>,
        limit: usize,
        capture_tail: bool,
    ) -> Result<PendingDeletePage> {
        if limit == 0 {
            return Ok(PendingDeletePage {
                entries: Vec::new(),
                pass_tail: until,
                reached_pass_end: false,
                #[cfg(test)]
                rows_visited: 0,
            });
        }
        if let (Some(a), Some(u)) = (after, until)
            && a >= u
        {
            return Ok(PendingDeletePage {
                entries: Vec::new(),
                pass_tail: Some(u),
                reached_pass_end: true,
                #[cfg(test)]
                rows_visited: 0,
            });
        }
        let capped = limit.min(MAX_PENDING_DELETE_SCAN_LIMIT);
        let snap = self.store.snapshot()?;
        #[cfg(test)]
        let mut rows_visited = 0usize;
        // When starting a new finite pass, capture the queue's current tail on this exact
        // snapshot via one O(log N) reverse seek before consuming `snap` into `export`.
        let captured_tail = if until.is_none() && capture_tail {
            let tail_scan = snap.scan_reverse(Some(PENDING_SHARD_DELETE_PREFIX_END), 1)?;
            #[cfg(test)]
            if !tail_scan.entries.is_empty() {
                rows_visited += 1;
            }
            match tail_scan.entries.first() {
                Some((raw_key, _)) if raw_key.starts_with(PENDING_SHARD_DELETE_PREFIX) => {
                    let (slab_id, shard_index, target_replica) =
                        decode_pending_delete_key(raw_key)?;
                    Some(PendingShardDeleteKey {
                        slab_id,
                        shard_index,
                        target_replica,
                    })
                }
                _ => {
                    return Ok(PendingDeletePage {
                        entries: Vec::new(),
                        pass_tail: None,
                        reached_pass_end: true,
                        #[cfg(test)]
                        rows_visited,
                    });
                }
            }
        } else {
            None
        };
        let after_key =
            after.map(|key| pending_delete_key(key.slab_id, key.shard_index, key.target_replica));
        let start = after_key
            .as_ref()
            .map_or(PENDING_SHARD_DELETE_PREFIX, |key| key.as_slice());
        let mut export = snap.export(Some(start))?;
        let mut entries = Vec::new();
        let mut reached_pass_end = false;
        while entries.len() < capped {
            let Some(row) = export.next_row()? else {
                reached_pass_end = true;
                break;
            };
            #[cfg(test)]
            {
                rows_visited += 1;
            }
            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                reached_pass_end = true;
                break;
            }
            let (expected_slab, expected_shard, expected_replica) =
                decode_pending_delete_key(row.key())?;
            let key = PendingShardDeleteKey {
                slab_id: expected_slab,
                shard_index: expected_shard,
                target_replica: expected_replica,
            };
            if until.is_some_and(|bound| key > bound) {
                reached_pass_end = true;
                break;
            }
            let stored = decode_pending_delete(row.value())?;
            if stored.entry.slab_id != expected_slab
                || stored.entry.shard_index != expected_shard
                || stored.entry.target_replica != expected_replica
            {
                return Err(Error::Corruption(
                    "pending shard delete key disagrees with stored payload".into(),
                ));
            }
            entries.push((stored.entry, stored.shard_bytes));
        }

        let pass_tail = if let Some(bound) = until {
            if !reached_pass_end {
                if entries
                    .last()
                    .is_some_and(|(entry, _)| PendingShardDeleteKey::from(*entry) == bound)
                {
                    reached_pass_end = true;
                } else {
                    match export.next_row()? {
                        None => reached_pass_end = true,
                        Some(row) => {
                            #[cfg(test)]
                            {
                                rows_visited += 1;
                            }
                            if !row.key().starts_with(PENDING_SHARD_DELETE_PREFIX) {
                                reached_pass_end = true;
                            } else {
                                let (slab_id, shard_index, target_replica) =
                                    decode_pending_delete_key(row.key())?;
                                let next_key = PendingShardDeleteKey {
                                    slab_id,
                                    shard_index,
                                    target_replica,
                                };
                                if next_key > bound {
                                    reached_pass_end = true;
                                }
                            }
                        }
                    }
                }
            }
            Some(bound)
        } else if capture_tail {
            if reached_pass_end {
                entries
                    .last()
                    .map(|(entry, _)| PendingShardDeleteKey::from(*entry))
            } else {
                match (captured_tail, entries.last()) {
                    (Some(tail), Some((last_entry, _)))
                        if PendingShardDeleteKey::from(*last_entry) >= tail =>
                    {
                        reached_pass_end = true;
                        Some(PendingShardDeleteKey::from(*last_entry))
                    }
                    (Some(tail), _) => Some(tail),
                    (None, last) => {
                        reached_pass_end = true;
                        last.map(|(entry, _)| PendingShardDeleteKey::from(*entry))
                    }
                }
            }
        } else {
            None
        };

        Ok(PendingDeletePage {
            entries,
            pass_tail,
            reached_pass_end,
            #[cfg(test)]
            rows_visited,
        })
    }

    /// Remove one completed or superseded entry from `\x80repl/pending-shard-delete/v1/`.
    pub fn remove_pending_shard_delete(
        &self,
        slab_id: SlabId,
        shard_index: u8,
        target_replica: ReplicaId,
    ) -> Result<bool> {
        if slab_id.0 == 0 {
            return Err(Error::InvalidArgument(
                "pending shard delete slab_id must be nonzero".into(),
            ));
        }
        target_replica.validate()?;
        let durability = self.durability()?;
        durability.before_write(DatasetId::SYSTEM.0)?;
        let db_key = pending_delete_key(slab_id, shard_index, target_replica);
        if self.store.get(&db_key)?.is_none() {
            return Ok(false);
        }
        let encoded = encode_tkv1_ops([KvBatchOp::Delete(&db_key)], PENDING_DELETE_KEY_BYTES + 16)?;
        if !durability.commit_kv_ops(DatasetId::SYSTEM.0, &encoded)? {
            self.store
                .commit_kv_ops(&[KvOp::Delete(&db_key)], WRITE_WAIT)?;
        }
        Ok(true)
    }

    /// Return `true` if any pending shard deletion remains persisted for `slab_id`.
    pub fn has_pending_shard_deletes_for_slab(&self, slab_id: SlabId) -> Result<bool> {
        let mut prefix = [0u8; PENDING_SHARD_DELETE_PREFIX.len() + 8];
        let p = PENDING_SHARD_DELETE_PREFIX.len();
        prefix[..p].copy_from_slice(PENDING_SHARD_DELETE_PREFIX);
        prefix[p..].copy_from_slice(&slab_id.0.to_be_bytes());
        let snap = self.store.snapshot()?;
        let mut export = snap.export(Some(&prefix))?;
        Ok(export
            .next_row()?
            .is_some_and(|row| row.key().starts_with(&prefix)))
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
