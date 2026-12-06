//! Tier 2 orphan shard auto-scrub and grace-windowed `DeleteShard` garbage collector.
//!
//! Protects in-flight readers holding prior `StripeManifest` epochs by deferring remote
//! `DeleteShard` execution and local reverse-scrub deletions past a configurable grace window
//! (default **5 minutes = `300_000 ms`**):
//!
//! 1. **Durable `pending_shard_delete` queue** (`\x80repl/pending-shard-delete/v1/` in [`ReplState`]):
//!    populated by [`super::SelfHealer`] upon shard relocation and by [`OrphanShardGc::retire_stripe`]
//!    upon Online GC / operator stripe retirement.
//! 2. **Remote `DeleteShard` sweep** ([`OrphanShardGc::sweep_pending_deletes`]): executes
//!    `ShardStore::delete_shard` only once `now_ms >= grace_until_ms`; removes queue entries on
//!    `Ok(())` or `Error::NotFound`, and retains entries for retry on transient failures.
//! 3. **Fail-closed local reverse-scrub** ([`OrphanShardGc::reverse_scrub_local`]): scans
//!    [`LocalShardStore::list_local_shards`] against committed Tier 1 `StripeManifest`s and deletes
//!    ONLY shards that are BOTH unreferenced (missing manifest, retired stripe, shard index no
//!    longer assigned to `local_store.replica()`, or BLAKE3/length mismatch with committed manifest)
//!    AND older than `grace_window_ms`. If ANY manifest lookup fails, deletes NOTHING.

use super::{
    LocalShardStore, ManifestStore, OrphanReason, PendingShardDelete, ReplState,
    state::MAX_PENDING_DELETE_SCAN_LIMIT,
};
use contracts::replication::{
    OrphanShardGcStats, ReplicaId, SegmentId, ShardKey, ShardStore, StripeManifest, StripeState,
};
use model::{Error, Result, io};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Default grace window before deleting relocated/retired/orphaned shards (`5 minutes = 300_000 ms`).
pub const DEFAULT_ORPHAN_GRACE_WINDOW_MS: u64 = 300_000;
/// Canonical alias for [`DEFAULT_ORPHAN_GRACE_WINDOW_MS`].
pub const DEFAULT_ORPHAN_DELETE_GRACE_MS: u64 = DEFAULT_ORPHAN_GRACE_WINDOW_MS;
const DEFAULT_MAX_DELETES_PER_SWEEP: usize = 64;
const MAX_GRACE_WINDOW_MS: u64 = 86_400_000;
const MAX_DELETES_PER_SWEEP: usize = 1024;

/// Configuration for [`OrphanShardGc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrphanShardGcConfig {
    /// Minimum grace window in milliseconds before obsolete remote or aged local orphan shards
    /// are deleted (default: `300_000 ms` = 5 minutes).
    pub grace_window_ms: u64,
    /// Maximum remote `DeleteShard` RPCs executed per `sweep_pending_deletes` tick.
    pub max_deletes_per_sweep: usize,
}

impl Default for OrphanShardGcConfig {
    fn default() -> Self {
        Self {
            grace_window_ms: DEFAULT_ORPHAN_GRACE_WINDOW_MS,
            max_deletes_per_sweep: DEFAULT_MAX_DELETES_PER_SWEEP,
        }
    }
}

impl OrphanShardGcConfig {
    pub fn validate(&self) -> Result<()> {
        if self.grace_window_ms > MAX_GRACE_WINDOW_MS
            || self.max_deletes_per_sweep == 0
            || self.max_deletes_per_sweep > MAX_DELETES_PER_SWEEP
        {
            return Err(Error::InvalidArgument(
                "invalid orphan shard GC configuration bounds".into(),
            ));
        }
        Ok(())
    }
}

/// Summary of one [`OrphanShardGc::retire_stripe`] operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetireStripeReport {
    pub retired: bool,
    pub enqueued_shards: u64,
    pub grace_until_ms: u64,
}

/// Summary of one [`OrphanShardGc::sweep_pending_deletes`] sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepPendingDeletesReport {
    pub inspected: u64,
    pub deleted: u64,
    pub cleared_reassigned: u64,
    pub deferred_grace: u64,
    pub retryable_failures: u64,
    pub reclaimed_bytes: u64,
}

/// Summary of one [`OrphanShardGc::reverse_scrub_local`] scrub pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReverseScrubReport {
    pub scanned_shards: u64,
    pub kept_referenced: u64,
    pub deferred_grace: u64,
    pub deleted_orphans: u64,
    pub reclaimed_bytes: u64,
}

/// Grace-windowed Tier 2 orphan shard garbage collector and fail-closed reverse-scrubber.
pub struct OrphanShardGc {
    state: Arc<ReplState>,
    config: OrphanShardGcConfig,
    deleted_remote_shards_total: AtomicU64,
    deleted_local_orphans_total: AtomicU64,
    reclaimed_shard_bytes_total: AtomicU64,
    reverse_scrub_runs_total: AtomicU64,
}

impl OrphanShardGc {
    pub fn new(state: Arc<ReplState>, config: OrphanShardGcConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            state,
            config,
            deleted_remote_shards_total: AtomicU64::new(0),
            deleted_local_orphans_total: AtomicU64::new(0),
            reclaimed_shard_bytes_total: AtomicU64::new(0),
            reverse_scrub_runs_total: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> OrphanShardGcConfig {
        self.config
    }

    pub fn state(&self) -> &Arc<ReplState> {
        &self.state
    }

    /// Return exact orphan shard GC statistics including live durable pending delete count.
    pub fn stats(&self) -> Result<OrphanShardGcStats> {
        let pending_deletes = self.state.count_pending_shard_deletes()?;
        Ok(OrphanShardGcStats {
            pending_deletes,
            deleted_remote_shards_total: self.deleted_remote_shards_total.load(Ordering::Relaxed),
            deleted_local_orphans_total: self.deleted_local_orphans_total.load(Ordering::Relaxed),
            reclaimed_shard_bytes_total: self.reclaimed_shard_bytes_total.load(Ordering::Relaxed),
            reverse_scrub_runs_total: self.reverse_scrub_runs_total.load(Ordering::Relaxed),
        })
    }

    /// Non-failing snapshot helper for lock-free Prometheus metrics rendering.
    pub fn stats_snapshot(&self) -> OrphanShardGcStats {
        let pending_deletes = self.state.count_pending_shard_deletes().unwrap_or(0);
        OrphanShardGcStats {
            pending_deletes,
            deleted_remote_shards_total: self.deleted_remote_shards_total.load(Ordering::Relaxed),
            deleted_local_orphans_total: self.deleted_local_orphans_total.load(Ordering::Relaxed),
            reclaimed_shard_bytes_total: self.reclaimed_shard_bytes_total.load(Ordering::Relaxed),
            reverse_scrub_runs_total: self.reverse_scrub_runs_total.load(Ordering::Relaxed),
        }
    }

    /// Durably enqueue relocated obsolete `(ShardKey, old_replica)` copies into
    /// `\x80repl/pending-shard-delete/v1/` with the configured grace window so
    /// in-flight readers referencing prior manifest epochs complete cleanly.
    pub fn enqueue_relocated_shards(
        &self,
        old_manifest: &StripeManifest,
        relocated: &[(u8, ReplicaId)],
        enqueue_ms: u64,
    ) -> Result<usize> {
        let grace_until_ms = enqueue_ms.saturating_add(self.config.grace_window_ms);
        let mut entries = Vec::new();
        for &(shard_idx, new_replica) in relocated {
            let old_replica = old_manifest.shards[usize::from(shard_idx)].replica;
            if new_replica != old_replica {
                entries.push((
                    PendingShardDelete {
                        key: ShardKey {
                            segment: old_manifest.segment,
                            shard_index: shard_idx,
                        },
                        target_replica: old_replica,
                        enqueued_at_ms: enqueue_ms,
                        grace_until_ms,
                        reason: OrphanReason::HealerRelocated,
                    },
                    old_manifest.shard_bytes,
                ));
            }
        }
        self.state.enqueue_shard_deletes(&entries)
    }

    /// Retire a Tier 2 stripe for Online GC or operator reclamation:
    /// 1. Atomically deletes the committed `StripeManifest` with CAS `Some(manifest_epoch)`.
    /// 2. Durably enqueues every obsolete `(ShardKey, replica)` into `pending_shard_delete`
    ///    with `grace_until_ms = now_ms + grace_window_ms`.
    ///
    /// Manifest deletion executes FIRST so a CAS conflict or failure can never enqueue deletion
    /// of shards belonging to an active manifest; a crash between steps 1 and 2 is recovered
    /// safely by `reverse_scrub_local` after the grace window elapses.
    pub fn retire_stripe(
        &self,
        manifest_store: &dyn ManifestStore,
        segment: SegmentId,
        now_ms: u64,
    ) -> Result<RetireStripeReport> {
        segment.validate()?;
        let Some(manifest) = manifest_store.get_manifest(segment)? else {
            return Ok(RetireStripeReport::default());
        };
        let removed = manifest_store.delete_manifest(segment, Some(manifest.manifest_epoch))?;
        if !removed {
            return Ok(RetireStripeReport::default());
        }
        let grace_until_ms = now_ms.saturating_add(self.config.grace_window_ms);
        let entries: Vec<(PendingShardDelete, u64)> = manifest
            .shards
            .iter()
            .map(|placement| {
                (
                    PendingShardDelete {
                        key: ShardKey {
                            segment,
                            shard_index: placement.shard_index,
                        },
                        target_replica: placement.replica,
                        enqueued_at_ms: now_ms,
                        grace_until_ms,
                        reason: OrphanReason::StripeRetired,
                    },
                    manifest.shard_bytes,
                )
            })
            .collect();
        let count = self.state.enqueue_shard_deletes(&entries)?;
        Ok(RetireStripeReport {
            retired: true,
            enqueued_shards: count as u64,
            grace_until_ms,
        })
    }

    /// Execute `ShardStore::delete_shard` for every durable pending delete entry whose grace
    /// window has elapsed (`now_ms >= grace_until_ms`).
    ///
    /// Removes the durable queue entry on `Ok(())` or `Error::NotFound`, and retains it for
    /// automatic retry on any transient RPC/IO error.
    pub fn sweep_pending_deletes(
        &self,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
        now_ms: u64,
    ) -> Result<SweepPendingDeletesReport> {
        self.sweep_pending_deletes_checked(stores, None, now_ms)
    }

    /// Defense-in-depth variant of [`Self::sweep_pending_deletes`] that also verifies each
    /// matured entry against `manifests` (when provided) before deleting, ensuring a shard
    /// relocated back onto `target_replica` in a newer manifest epoch is never deleted.
    pub fn sweep_pending_deletes_checked(
        &self,
        stores: &BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
        manifests: Option<&dyn ManifestStore>,
        now_ms: u64,
    ) -> Result<SweepPendingDeletesReport> {
        io::with_class(io::Class::Background, || {
            let mut report = SweepPendingDeletesReport::default();
            let pending = self
                .state
                .list_shard_deletes(MAX_PENDING_DELETE_SCAN_LIMIT)?;
            let mut manifest_cache: BTreeMap<SegmentId, Option<StripeManifest>> = BTreeMap::new();
            let mut processed_rpcs = 0usize;

            for (entry, shard_bytes) in pending {
                report.inspected += 1;
                if now_ms < entry.grace_until_ms {
                    report.deferred_grace += 1;
                    continue;
                }
                if processed_rpcs >= self.config.max_deletes_per_sweep {
                    break;
                }

                // Defense-in-depth: if the shard is actively assigned to `target_replica` in the
                // latest committed manifest, drop the obsolete pending-delete entry without
                // touching the live shard. Fail closed on manifest lookup failure!
                if let Some(mstore) = manifests {
                    let manifest_opt = match manifest_cache.entry(entry.key.segment) {
                        std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                        std::collections::btree_map::Entry::Vacant(v) => {
                            let loaded = mstore.get_manifest(entry.key.segment)?;
                            v.insert(loaded)
                        }
                    };
                    let still_assigned = manifest_opt.as_ref().is_some_and(|m| {
                        m.state != StripeState::Retired
                            && m.shards
                                .get(usize::from(entry.key.shard_index))
                                .is_some_and(|p| p.replica == entry.target_replica)
                    });
                    if still_assigned {
                        self.state
                            .remove_pending_shard_delete(entry.key, entry.target_replica)?;
                        report.cleared_reassigned += 1;
                        continue;
                    }
                }

                let Some(store) = stores.get(&entry.target_replica) else {
                    report.retryable_failures += 1;
                    continue;
                };
                processed_rpcs += 1;
                match store.delete_shard(entry.key) {
                    Ok(()) | Err(Error::NotFound) => {
                        self.state
                            .remove_pending_shard_delete(entry.key, entry.target_replica)?;
                        report.deleted += 1;
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(shard_bytes);
                        self.deleted_remote_shards_total
                            .fetch_add(1, Ordering::Relaxed);
                        self.reclaimed_shard_bytes_total
                            .fetch_add(shard_bytes, Ordering::Relaxed);
                    }
                    Err(_) => {
                        report.retryable_failures += 1;
                    }
                }
            }
            Ok(report)
        })
    }

    /// Periodic fail-closed reverse-scrub of [`LocalShardStore`] against committed Tier 1
    /// `StripeManifest`s.
    ///
    /// Executes in two strict phases:
    /// - **Phase 1 (Read-Only Classification)**: verifies EVERY local shard against `manifest_view`.
    ///   If ANY manifest lookup fails, returns `Err` immediately and deletes **NOTHING**.
    /// - **Phase 2 (Deletion)**: deletes ONLY shards that are BOTH unreferenced (missing manifest,
    ///   retired stripe, shard index no longer assigned to `local_store.replica()`, or BLAKE3 /
    ///   length mismatch with committed manifest) AND older than `config.grace_window_ms`
    ///   (`now_ms >= mtime_unix_ms + grace_window_ms`).
    pub fn reverse_scrub_local(
        &self,
        local_store: &LocalShardStore,
        manifest_view: &dyn ManifestStore,
        now_ms: u64,
    ) -> Result<ReverseScrubReport> {
        io::with_class(io::Class::Background, || {
            let entries = local_store.list_local_shards()?;
            let mut report = ReverseScrubReport::default();
            let mut manifest_cache: BTreeMap<SegmentId, Option<StripeManifest>> = BTreeMap::new();
            let mut to_delete = Vec::new();
            let local_replica = local_store.replica();

            // Phase 1: fail-closed classification against committed Tier 1 manifests.
            for entry in entries {
                report.scanned_shards += 1;
                let manifest_opt = match manifest_cache.entry(entry.key.segment) {
                    std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                    std::collections::btree_map::Entry::Vacant(v) => {
                        // Fail-closed: propagate any manifest store lookup error BEFORE any delete!
                        let loaded = manifest_view.get_manifest(entry.key.segment)?;
                        v.insert(loaded)
                    }
                };

                let is_referenced = manifest_opt.as_ref().is_some_and(|manifest| {
                    manifest.state != StripeState::Retired
                        && manifest
                            .shards
                            .get(usize::from(entry.key.shard_index))
                            .is_some_and(|placement| {
                                placement.replica == local_replica
                                    && entry.digest == Some(placement.digest)
                                    && entry.payload_bytes == manifest.shard_bytes
                            })
                });

                if is_referenced {
                    report.kept_referenced += 1;
                    continue;
                }

                // Strictly fail-closed age check: if `now_ms < mtime_unix_ms` (clock skew or
                // concurrently written shard) OR `age < grace_window_ms`, preserve the shard!
                let past_grace = now_ms
                    .checked_sub(entry.mtime_unix_ms)
                    .is_some_and(|age| age >= self.config.grace_window_ms);
                if !past_grace {
                    report.deferred_grace += 1;
                    continue;
                }

                to_delete.push(entry);
            }

            // Phase 2: delete only confirmed aged unreferenced orphan shards.
            for orphan in to_delete {
                local_store.delete_shard(orphan.key)?;
                let reclaimed = if orphan.payload_bytes > 0 {
                    orphan.payload_bytes
                } else {
                    orphan.file_bytes
                };
                report.deleted_orphans += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(reclaimed);
            }

            if report.deleted_orphans > 0 {
                self.deleted_local_orphans_total
                    .fetch_add(report.deleted_orphans, Ordering::Relaxed);
                self.reclaimed_shard_bytes_total
                    .fetch_add(report.reclaimed_bytes, Ordering::Relaxed);
            }
            self.reverse_scrub_runs_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(report)
        })
    }
}
