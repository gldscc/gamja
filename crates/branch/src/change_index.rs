#![forbid(unsafe_code)]
//! Generation-ordered branch history change index (`\x82branch_hgen/`):
//! - Single canonical drift enumeration API ([`changed_since`] / [`changed_since_counted`])
//! - Resumable one-way backfill from pre-existing `\x82branch_hist/` with durable cursor & marker
//! - Atomic `_hist` + `hist_gen/` GC pruning in lockstep

use crate::keys::{self, HistoryChangeKind, OverlayEntry};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, MutexGuard, RwLock};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Snapshot, Store, tree::MAX_SCAN};

const HIST_LOCK_SHARDS: usize = 16;
const HIST_LOCK_SHARD_MASK: usize = HIST_LOCK_SHARDS - 1;

struct HistoryLockEntry {
    mutex: Mutex<()>,
    contended_waiters: AtomicU64,
}

impl HistoryLockEntry {
    fn new() -> Self {
        Self {
            mutex: Mutex::new(()),
            contended_waiters: AtomicU64::new(0),
        }
    }
}

type HistoryLockShard = CachePadded<RwLock<BTreeMap<[u8; 16], Weak<HistoryLockEntry>>>>;

struct HistoryLockRegistry {
    shards: [HistoryLockShard; HIST_LOCK_SHARDS],
}

impl HistoryLockRegistry {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }
}

static HISTORY_LOCK_REGISTRY: OnceLock<HistoryLockRegistry> = OnceLock::new();

#[inline]
fn history_lock_registry() -> &'static HistoryLockRegistry {
    HISTORY_LOCK_REGISTRY.get_or_init(HistoryLockRegistry::new)
}

#[inline]
fn history_lock_shard_index(store_id: [u8; 16]) -> usize {
    (usize::from(store_id[0]) ^ usize::from(store_id[15])) & HIST_LOCK_SHARD_MASK
}

/// Per-store exclusive serialization handle coordinating `\x82branch_hist/` -> `\x82branch_hgen/`
/// backfill and all history GC owners (`pool`, `table`, `rdb`) sharing a `volume::Store`.
///
/// Canonical lock order: caller catalog lock (if any) -> [`HistoryMaintenanceLock`] ->
/// `KvDurabilityPort` / `volume::Store`.
#[derive(Clone)]
pub struct HistoryMaintenanceLock {
    store_id: [u8; 16],
    entry: Arc<HistoryLockEntry>,
}

impl HistoryMaintenanceLock {
    /// Acquire exclusive maintenance access for this backing `volume::Store`.
    pub fn lock(&self) -> HistoryMaintenanceGuard<'_> {
        let guard = match self.entry.mutex.try_lock() {
            Some(g) => g,
            None => {
                self.entry.contended_waiters.fetch_add(1, Ordering::Release);
                self.entry.mutex.lock()
            }
        };
        HistoryMaintenanceGuard {
            store_id: self.store_id,
            _guard: guard,
        }
    }

    /// Monotonic count of maintenance operations that observed contention on this store.
    pub fn contended_waiters(&self) -> u64 {
        self.entry.contended_waiters.load(Ordering::Acquire)
    }
}

/// Active guard proving exclusive history maintenance ownership on a `volume::Store`.
pub struct HistoryMaintenanceGuard<'a> {
    store_id: [u8; 16],
    _guard: MutexGuard<'a, ()>,
}

impl HistoryMaintenanceGuard<'_> {
    /// Return the 16-byte `volume::Store` identifier guarded by this lock.
    pub fn store_id(&self) -> [u8; 16] {
        self.store_id
    }
}

/// Obtain (or initialize) the shared per-store [`HistoryMaintenanceLock`] for `store`.
///
/// Expired `Weak` entries are pruned lazily on insert so closed stores do not leak memory.
pub fn history_maintenance_lock(store: &Store) -> HistoryMaintenanceLock {
    let store_id = store.id();
    let shard = &history_lock_registry().shards[history_lock_shard_index(store_id)];
    if let Some(existing) = shard.read().get(&store_id).and_then(Weak::upgrade) {
        return HistoryMaintenanceLock {
            store_id,
            entry: existing,
        };
    }
    let mut guard = shard.write();
    if let Some(existing) = guard.get(&store_id).and_then(Weak::upgrade) {
        return HistoryMaintenanceLock {
            store_id,
            entry: existing,
        };
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let entry = Arc::new(HistoryLockEntry::new());
    guard.insert(store_id, Arc::downgrade(&entry));
    HistoryMaintenanceLock { store_id, entry }
}

/// Returns `true` when `user_key` belongs to the RDB SQL namespace (`\x83rdb/`, `\x82rdb/`, or
/// `\x83rdb_`). RDB pre-images carry retained TOAST `ExtentPtr`s and must be pruned exclusively by
/// `crates/rdb` alongside its durable release intents.
#[inline]
pub fn is_rdb_owned_history_key(user_key: &[u8]) -> bool {
    user_key.starts_with(contracts::storage::RDB_DATA_PREFIX)
        || user_key.starts_with(contracts::storage::RDB_KEY_PREFIX)
        || user_key.starts_with(contracts::storage::RDB_INTERNAL_PREFIX)
}

/// Non-RDB history owner eligible for index-driven atomic `_hist` + `hist_gen/` pruning.
///
/// RDB history is intentionally unrepresentable here: `crates/rdb` prunes `\x82branch_hist/\x83rdb/`
/// directly so each deleted pre-image's TOAST `ExtentPtr`s are recorded in a durable release intent
/// inside the same atomic batch as its `\x82branch_hgen/` deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneOwner {
    /// Table engine history (`\x82tbl/*`).
    Table,
    /// Pool / block / object / generic branch history (excludes RDB and Table namespaces).
    Pool,
}

impl PruneOwner {
    /// Returns `true` when `user_key` belongs to this prune owner.
    #[inline]
    pub fn owns_key(self, user_key: &[u8]) -> bool {
        match self {
            Self::Table => user_key.starts_with(contracts::storage::TABLE_KEY_PREFIX),
            Self::Pool => {
                !is_rdb_owned_history_key(user_key)
                    && !user_key.starts_with(contracts::storage::TABLE_KEY_PREFIX)
            }
        }
    }
}

/// Canonical retryable error detail for [`BranchHistoryIndexPending`].
pub const BRANCH_HISTORY_INDEX_PENDING_MSG: &str = "BranchHistoryIndexPending: branch history generation index backfill is pending; retry after backfill completes";

/// Maximum entries returned by a single [`changed_since`] scan page.
pub const MAX_CHANGE_SCAN_LIMIT: usize = MAX_SCAN;

/// Default batch size for resumable `_hist` -> `hist_gen/` backfill commits.
pub const DEFAULT_BACKFILL_BATCH: usize = 512;

/// Default batch size (history entries per atomic commit) for `_hist` + `hist_gen/` GC pruning.
pub const DEFAULT_PRUNE_BATCH: usize = 256;

/// Typed domain error marker returned fail-closed by [`changed_since`] until the durable
/// [`keys::HIST_GEN_MARKER`] is committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchHistoryIndexPending;

impl From<BranchHistoryIndexPending> for Error {
    fn from(_: BranchHistoryIndexPending) -> Self {
        Error::ResourceExhausted(Cow::Borrowed(BRANCH_HISTORY_INDEX_PENDING_MSG))
    }
}

/// Construct the canonical retryable `BranchHistoryIndexPending` error (`Error::ResourceExhausted`,
/// HTTP 429 / RPC 503 / `is_backpressure() == true`).
pub fn branch_history_index_pending() -> Error {
    Error::from(BranchHistoryIndexPending)
}

/// Returns `true` when `err` is the canonical retryable [`BranchHistoryIndexPending`] error.
pub fn is_branch_history_index_pending(err: &Error) -> bool {
    matches!(
        err,
        Error::ResourceExhausted(msg) if msg.as_ref() == BRANCH_HISTORY_INDEX_PENDING_MSG
    )
}

/// One generation-ordered main-trunk drift entry returned by [`changed_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEntry {
    pub generation: u64,
    pub key: Vec<u8>,
    pub change: HistoryChangeKind,
}

/// One bounded page of post-base drift returned by [`changed_since`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangePage {
    pub keys: Vec<ChangeEntry>,
    pub next_cursor: Option<Vec<u8>>,
}

/// Read counters collected during a [`changed_since_counted`] range scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChangeScanStats {
    /// Number of underlying `Snapshot::scan_prefix` range seeks executed.
    pub seeks: u64,
    /// Total `\x82branch_hgen/` index keys read from the snapshot.
    pub index_keys_read: u64,
}

/// Owned KV mutation emitted by [`plan_backfill_step`] so callers can commit through either
/// `volume::Store::commit_kv_ops` or their replicated `KvDurabilityPort`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackfillOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// One bounded atomic commit step computed by [`plan_backfill_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackfillPlan {
    pub ops: Vec<BackfillOp>,
    pub indexed_entries: usize,
    pub finished: bool,
}

/// Outcome of a single resumable backfill step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillStepReport {
    pub indexed_entries: usize,
    pub finished: bool,
    pub already_ready: bool,
}

/// Cumulative outcome of running [`backfill_history_index`] to completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillReport {
    pub batches: usize,
    pub indexed_entries: usize,
    pub already_ready: bool,
}

/// One bounded atomic GC deletion batch computed by [`plan_prune_history_batch`].
///
/// Every pruned history entry always contributes both its `\x82branch_hist/` key and its matching
/// `\x82branch_hgen/` key to `delete_keys` so the two prefixes are pruned atomically together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrunePlan {
    pub delete_keys: Vec<Vec<u8>>,
    pub pruned_entries: usize,
    pub next_cursor: Option<Vec<u8>>,
    pub has_more: bool,
}

/// Returns `true` when the durable [`keys::HIST_GEN_MARKER`] is present and matches
/// [`keys::HIST_GEN_FORMAT_VERSION`]. Fails closed with `Error::Corruption` on corrupt markers.
pub fn is_history_index_ready(snap: &Snapshot) -> Result<bool> {
    match snap.get_with(keys::HIST_GEN_MARKER, |raw| {
        if raw.len() != 2 {
            return Err(Error::Corruption(
                "corrupt branch history index marker length".into(),
            ));
        }
        let ver = model::binary::read_u16_be(raw)?;
        if ver != keys::HIST_GEN_FORMAT_VERSION {
            return Err(Error::Corruption(
                format!("unsupported branch history index format version {ver}").into(),
            ));
        }
        Ok(())
    })? {
        Some(()) => Ok(true),
        None => Ok(false),
    }
}

/// Returns `true` when a store has retained history or active branch/timestamp metadata without
/// [`keys::HIST_GEN_MARKER`] and therefore requires resumable backfill on open.
///
/// Unbranched stores with no `_hist`, no `PIN`, and no `TS` return `false` so opening them
/// performs zero extra writes.
pub fn needs_history_index_backfill(snap: &Snapshot) -> Result<bool> {
    if is_history_index_ready(snap)? {
        return Ok(false);
    }
    Ok(snap.may_contain_prefix(keys::HIST)
        || snap.may_contain_prefix(keys::PIN)
        || snap.may_contain_prefix(keys::TS)
        || snap.get_with(keys::HIST_GEN_CURSOR, |_| Ok(()))?.is_some())
}

/// Returns `true` when a fresh branch/history writer should atomically stamp
/// [`keys::HIST_GEN_MARKER`] in its own write batch: no pre-existing `_hist` exists and the marker
/// is not yet set.
///
/// Never returns `true` when `_hist` already contains unbackfilled entries, preventing premature
/// marker stamping before backfill finishes.
pub fn should_stamp_ready_marker(snap: &Snapshot) -> Result<bool> {
    if snap.get_with(keys::HIST_GEN_MARKER, |_| Ok(()))?.is_some() {
        return Ok(false);
    }
    if !snap.may_contain_prefix(keys::HIST) {
        return Ok(true);
    }
    Ok(snap.scan_prefix(keys::HIST, None, 1)?.entries.is_empty())
}

/// Enumerate main-trunk keys changed strictly after `base_generation` (`generation >= base + 1`)
/// via a generation-ordered range scan over `\x82branch_hgen/`.
///
/// - Cost is `O(post-base changes)` + 1 seek, independent of table size and retained pre-base history.
/// - Fails closed with retryable [`BranchHistoryIndexPending`] until [`keys::HIST_GEN_MARKER`] is set.
/// - Optionally filters returned entries to keys starting with `key_prefix` (e.g. a table prefix).
pub fn changed_since(
    snap: &Snapshot,
    key_prefix: Option<&[u8]>,
    base_generation: u64,
    cursor: Option<&[u8]>,
    limit: usize,
) -> Result<ChangePage> {
    Ok(changed_since_counted(snap, key_prefix, base_generation, cursor, limit)?.0)
}

/// Identical to [`changed_since`], also returning [`ChangeScanStats`] (seeks and index keys read).
pub fn changed_since_counted(
    snap: &Snapshot,
    key_prefix: Option<&[u8]>,
    base_generation: u64,
    cursor: Option<&[u8]>,
    limit: usize,
) -> Result<(ChangePage, ChangeScanStats)> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "changed_since limit must be greater than zero".into(),
        ));
    }
    if !is_history_index_ready(snap)? {
        return Err(branch_history_index_pending());
    }
    let Some(seek_start) = keys::branch_hist_gen_seek_after(base_generation) else {
        return Ok((ChangePage::default(), ChangeScanStats::default()));
    };
    let mut scan_after: Vec<u8> = match cursor {
        Some(raw_cursor) => {
            keys::decode_branch_hist_gen_key(raw_cursor).map_err(|_| {
                Error::InvalidArgument("invalid changed_since pagination cursor".into())
            })?;
            if raw_cursor > seek_start.as_slice() {
                raw_cursor.to_vec()
            } else {
                seek_start.to_vec()
            }
        }
        None => seek_start.to_vec(),
    };

    if !snap.may_contain_prefix(keys::HIST_GEN) {
        return Ok((ChangePage::default(), ChangeScanStats::default()));
    }

    let filter = key_prefix.filter(|p| !p.is_empty());
    let target = limit.min(MAX_CHANGE_SCAN_LIMIT);
    let mut entries = Vec::with_capacity(target.min(256));
    let mut stats = ChangeScanStats::default();
    let mut next_cursor: Option<Vec<u8>> = None;

    loop {
        let remaining = target - entries.len();
        let fetch_limit = if filter.is_some() {
            target.clamp(64, MAX_CHANGE_SCAN_LIMIT)
        } else {
            remaining
        };
        let page = snap.scan_prefix(keys::HIST_GEN, Some(&scan_after), fetch_limit)?;
        stats.seeks = stats.seeks.saturating_add(1);
        stats.index_keys_read = stats
            .index_keys_read
            .saturating_add(page.entries.len() as u64);

        if page.entries.is_empty() {
            next_cursor = None;
            break;
        }

        let has_more = page.next_cursor.is_some();
        let mut filled = false;
        for (idx, (raw_key, raw_val)) in page.entries.iter().enumerate() {
            let (generation, user_key) = keys::decode_branch_hist_gen_key(raw_key)?;
            if filter.is_some_and(|pfx| !user_key.starts_with(pfx)) {
                continue;
            }
            let change = keys::decode_history_change_kind(raw_val)?;
            entries.push(ChangeEntry {
                generation,
                key: user_key.to_vec(),
                change,
            });
            if entries.len() == target {
                let more_in_page = idx + 1 < page.entries.len();
                if more_in_page || has_more {
                    next_cursor = Some(raw_key.clone());
                } else {
                    next_cursor = None;
                }
                filled = true;
                break;
            }
        }

        if filled || !has_more {
            break;
        }
        let Some((last_key, _)) = page.entries.last() else {
            break;
        };
        scan_after.clear();
        scan_after.extend_from_slice(last_key);
    }

    Ok((
        ChangePage {
            keys: entries,
            next_cursor,
        },
        stats,
    ))
}

fn decode_change_from_next_preimage(raw: &[u8]) -> Result<HistoryChangeKind> {
    match keys::decode_overlay_value(raw)? {
        OverlayEntry::Live(_) => Ok(HistoryChangeKind::Put),
        OverlayEntry::Tombstone => Ok(HistoryChangeKind::Delete),
    }
}

fn find_next_version_change_kind(
    snap: &Snapshot,
    user_key: &[u8],
    hist_pfx: &[u8],
    first_interleaved_hk: &[u8],
) -> Result<Option<HistoryChangeKind>> {
    let mut current_hk = first_interleaved_hk.to_vec();
    loop {
        // `current_hk` starts with `hist_pfx = \x82branch_hist/<user_key>\0` and decodes to a
        // longer key (`decoded_uk != user_key`), so `rem = &current_hk[hist_pfx.len()..]` has at
        // least 9 bytes (`<8-byte prefix><extra>\0<8-byte gen>`). Any later exact version
        // `hist_pfx || next_gen.to_be_bytes()` strictly greater than `current_hk` must satisfy
        // `next_gen > u64::from_be_bytes(rem[..8])`.
        let rem = &current_hk[hist_pfx.len()..];
        let prefix_gen = model::binary::read_u64_be(&rem[..8])?;
        let Some(min_next_gen) = prefix_gen.checked_add(1) else {
            return Ok(None);
        };
        let candidate = keys::branch_hist_key(user_key, min_next_gen)?;
        if let Some(kind) = snap.get_with(&candidate, decode_change_from_next_preimage)? {
            return Ok(Some(kind));
        }
        let page = snap.scan_prefix(hist_pfx, Some(&candidate), 1)?;
        let Some((next_hk, next_hv)) = page.entries.first() else {
            return Ok(None);
        };
        let (next_uk, _) = keys::decode_branch_hist_key(next_hk)?;
        if next_uk == user_key {
            return decode_change_from_next_preimage(next_hv).map(Some);
        }
        current_hk = next_hk.clone();
    }
}

fn infer_change_kind(
    snap: &Snapshot,
    user_key: &[u8],
    next_entry: Option<&(Vec<u8>, Vec<u8>)>,
) -> Result<HistoryChangeKind> {
    if let Some((next_hk, next_hv)) = next_entry {
        let (next_uk, _) = keys::decode_branch_hist_key(next_hk)?;
        if next_uk == user_key {
            return decode_change_from_next_preimage(next_hv);
        }
        // Longer user keys containing `\0` (starting with `<user_key>\0`) can sort between two
        // versions of `user_key` under the legacy `\x82branch_hist/<user_key>\0<gen>` encoding.
        // Only keys inside `branch_hist_prefix(user_key)` can interleave before a later version.
        let hist_pfx = keys::branch_hist_prefix(user_key)?;
        if next_hk.starts_with(&hist_pfx)
            && let Some(kind) = find_next_version_change_kind(snap, user_key, &hist_pfx, next_hk)?
        {
            return Ok(kind);
        }
    }
    if snap.get_with(user_key, |_| Ok(()))?.is_some() {
        Ok(HistoryChangeKind::Put)
    } else {
        Ok(HistoryChangeKind::Delete)
    }
}

fn finish_empty_backfill(cursor: Option<Vec<u8>>) -> BackfillPlan {
    let mut ops = Vec::with_capacity(2);
    if cursor.is_some() {
        ops.push(BackfillOp::Delete(keys::HIST_GEN_CURSOR.to_vec()));
    }
    ops.push(BackfillOp::Put(
        keys::HIST_GEN_MARKER.to_vec(),
        keys::HIST_GEN_MARKER_VALUE.to_vec(),
    ));
    BackfillPlan {
        ops,
        indexed_entries: 0,
        finished: true,
    }
}

/// Plan one bounded, crash-resumable backfill batch from `\x82branch_hist/` to `\x82branch_hgen/`.
///
/// - Returns `Ok(None)` when [`keys::HIST_GEN_MARKER`] is already set.
/// - Reconstructs the exact `Put | Delete` mutation kind for each `(user_key, write_gen)` from the
///   post-write state (next pre-image for the same key or live snapshot state).
/// - Persists [`keys::HIST_GEN_CURSOR`] atomically with intermediate batches, and deletes the
///   cursor while setting [`keys::HIST_GEN_MARKER`] atomically in the final batch.
pub fn plan_backfill_step(snap: &Snapshot, batch_limit: usize) -> Result<Option<BackfillPlan>> {
    if is_history_index_ready(snap)? {
        return Ok(None);
    }
    let cursor = snap.get_with(keys::HIST_GEN_CURSOR, |raw| Ok(raw.to_vec()))?;
    if let Some(ref c) = cursor {
        keys::decode_branch_hist_key(c)?;
    }

    let limit = batch_limit.clamp(1, MAX_SCAN.saturating_sub(1));
    if !snap.may_contain_prefix(keys::HIST) {
        return Ok(Some(finish_empty_backfill(cursor)));
    }

    let page = snap.scan_prefix(keys::HIST, cursor.as_deref(), limit.saturating_add(1))?;
    if page.entries.is_empty() {
        return Ok(Some(finish_empty_backfill(cursor)));
    }

    let has_in_page_peek = page.entries.len() > limit;
    let process_count = page.entries.len().min(limit);
    let extra_peek = if !has_in_page_peek && page.next_cursor.is_some() {
        let last_hk = &page.entries[process_count - 1].0;
        snap.scan_prefix(keys::HIST, Some(last_hk), 1)?
            .entries
            .first()
            .cloned()
    } else {
        None
    };
    let peek_entry: Option<&(Vec<u8>, Vec<u8>)> = if has_in_page_peek {
        Some(&page.entries[limit])
    } else {
        extra_peek.as_ref()
    };

    let mut ops = Vec::with_capacity(process_count + 2);
    for i in 0..process_count {
        let (hk, _) = &page.entries[i];
        let (user_key, write_gen) = keys::decode_branch_hist_key(hk)?;
        let next_entry = if i + 1 < process_count {
            Some(&page.entries[i + 1])
        } else {
            peek_entry
        };
        let change = infer_change_kind(snap, user_key, next_entry)?;
        let hgk = keys::branch_hist_gen_key(write_gen, user_key)?;
        ops.push(BackfillOp::Put(hgk, change.encode().to_vec()));
    }

    let finished = peek_entry.is_none();
    if finished {
        if cursor.is_some() {
            ops.push(BackfillOp::Delete(keys::HIST_GEN_CURSOR.to_vec()));
        }
        ops.push(BackfillOp::Put(
            keys::HIST_GEN_MARKER.to_vec(),
            keys::HIST_GEN_MARKER_VALUE.to_vec(),
        ));
    } else {
        let last_hk = page.entries[process_count - 1].0.clone();
        ops.push(BackfillOp::Put(keys::HIST_GEN_CURSOR.to_vec(), last_hk));
    }

    Ok(Some(BackfillPlan {
        ops,
        indexed_entries: process_count,
        finished,
    }))
}

fn clamp_backfill_batch_for_store(store: &Store, requested: usize) -> usize {
    let max_ops = store.limits().max_write_operations.saturating_sub(2).max(1);
    requested.clamp(1, max_ops.min(MAX_SCAN.saturating_sub(1)))
}

/// Execute a single resumable backfill batch against `store`, committing via `commit`.
///
/// Serialized with all history GC owners on `store` via [`history_maintenance_lock`] so concurrent
/// GC cannot delete a planned pre-image before backfill commits its index entry or ready marker.
pub fn backfill_history_index_step_with(
    store: &Store,
    batch_limit: usize,
    mut commit: impl FnMut(&[BackfillOp]) -> Result<()>,
) -> Result<BackfillStepReport> {
    let effective = clamp_backfill_batch_for_store(store, batch_limit);
    let hist_lock = history_maintenance_lock(store);
    let _hist_guard = hist_lock.lock();
    let snap = store.snapshot()?;
    let Some(plan) = plan_backfill_step(&snap, effective)? else {
        return Ok(BackfillStepReport {
            indexed_entries: 0,
            finished: true,
            already_ready: true,
        });
    };
    drop(snap);
    commit(&plan.ops)?;
    Ok(BackfillStepReport {
        indexed_entries: plan.indexed_entries,
        finished: plan.finished,
        already_ready: false,
    })
}

/// Run the resumable backfill to completion against `store`, committing each bounded batch via `commit`.
pub fn backfill_history_index_with(
    store: &Store,
    batch_limit: usize,
    mut commit: impl FnMut(&[BackfillOp]) -> Result<()>,
) -> Result<BackfillReport> {
    let mut report = BackfillReport::default();
    loop {
        let step = backfill_history_index_step_with(store, batch_limit, &mut commit)?;
        if step.already_ready {
            if report.batches == 0 {
                report.already_ready = true;
            }
            break;
        }
        report.batches = report.batches.saturating_add(1);
        report.indexed_entries = report.indexed_entries.saturating_add(step.indexed_entries);
        if step.finished {
            break;
        }
    }
    Ok(report)
}

fn commit_backfill_ops_local(store: &Store, ops: &[BackfillOp]) -> Result<()> {
    let kv_ops: Vec<KvOp<'_>> = ops
        .iter()
        .map(|op| match op {
            BackfillOp::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
            BackfillOp::Delete(k) => KvOp::Delete(k.as_slice()),
        })
        .collect();
    store.commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
}

/// Execute a single resumable backfill batch directly against a local `volume::Store`.
pub fn backfill_history_index_step(
    store: &Store,
    batch_limit: usize,
) -> Result<BackfillStepReport> {
    backfill_history_index_step_with(store, batch_limit, |ops| {
        commit_backfill_ops_local(store, ops)
    })
}

/// Run the resumable backfill to completion directly against a local `volume::Store`.
pub fn backfill_history_index(store: &Store, batch_limit: usize) -> Result<BackfillReport> {
    backfill_history_index_with(store, batch_limit, |ops| {
        commit_backfill_ops_local(store, ops)
    })
}

/// Return the lowest `base_generation` pinned by any active branch (`\x82branch_pin/`) in `O(1)`.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    if !snap.may_contain_prefix(keys::PIN) {
        return Ok(None);
    }
    let page = snap.scan_prefix(keys::PIN, None, 1)?;
    let Some((key, _)) = page.entries.first() else {
        return Ok(None);
    };
    let (gen_num, _) = keys::decode_branch_pin_key(key)?;
    Ok(Some(gen_num))
}

/// Return the lowest generation referenced by any retained timestamp (`\x82branch_ts/`).
pub fn min_retained_timestamp_generation(snap: &Snapshot) -> Result<Option<u64>> {
    if !snap.may_contain_prefix(keys::TS) {
        return Ok(None);
    }
    let mut min_gen: Option<u64> = None;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::TS, cursor.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            let (_, gen_num) = keys::decode_branch_ts_key(key)?;
            min_gen = Some(min_gen.map_or(gen_num, |cur| cur.min(gen_num)));
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.entries.last().map(|(k, _)| k.clone());
    }
    Ok(min_gen)
}

/// Return the lowest generation that must be retained to satisfy both active branch pins
/// (`\x82branch_pin/`) and retained timestamps (`\x82branch_ts/`), or `None` when neither exists.
pub fn min_retained_history_generation(snap: &Snapshot) -> Result<Option<u64>> {
    let min_pin = min_active_pin_generation(snap)?;
    let min_ts = min_retained_timestamp_generation(snap)?;
    Ok(match (min_pin, min_ts) {
        (Some(p), Some(t)) => Some(p.min(t)),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    })
}

/// Plan one bounded atomic GC deletion batch removing both `\x82branch_hist/` and `\x82branch_hgen/`
/// entries owned by `owner` with `write_gen <= max_gen_inclusive` (or all retained entries for
/// `owner` when `None`).
///
/// Scans `\x82branch_hgen/` directly and fails closed with [`BranchHistoryIndexPending`] until
/// [`keys::HIST_GEN_MARKER`] is set.
pub fn plan_prune_history_batch(
    snap: &Snapshot,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    batch_limit: usize,
) -> Result<PrunePlan> {
    plan_prune_history_batch_from(snap, owner, max_gen_inclusive, None, batch_limit)
}

/// Resumable cursor-based variant of [`plan_prune_history_batch`] that skips entries belonging to
/// other history owners without re-scanning them across batches.
pub fn plan_prune_history_batch_from(
    snap: &Snapshot,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    cursor: Option<&[u8]>,
    batch_limit: usize,
) -> Result<PrunePlan> {
    if !is_history_index_ready(snap)? {
        return Err(branch_history_index_pending());
    }
    if !snap.may_contain_prefix(keys::HIST_GEN) {
        return Ok(PrunePlan::default());
    }
    if let Some(raw_cursor) = cursor {
        keys::decode_branch_hist_gen_key(raw_cursor).map_err(|_| {
            Error::InvalidArgument("invalid prune history pagination cursor".into())
        })?;
    }
    let limit = batch_limit.clamp(1, MAX_SCAN / 2);
    let end_exclusive = max_gen_inclusive.and_then(keys::branch_hist_gen_seek_after);
    let mut scan_after = cursor.map(ToOwned::to_owned);
    let mut delete_keys = Vec::with_capacity(limit.min(256) * 2);
    let mut pruned_entries = 0usize;
    let mut next_cursor: Option<Vec<u8>> = None;
    let mut has_more = false;

    loop {
        let remaining = limit - pruned_entries;
        let fetch_limit = remaining.clamp(64, MAX_SCAN);
        let page = snap.scan_prefix_until(
            keys::HIST_GEN,
            scan_after.as_deref(),
            end_exclusive.as_ref().map(|b| b.as_slice()),
            fetch_limit,
        )?;
        if page.entries.is_empty() {
            next_cursor = None;
            has_more = false;
            break;
        }
        let page_has_more = page.next_cursor.is_some();
        let mut filled = false;
        for (idx, (hgk, _)) in page.entries.iter().enumerate() {
            let (write_gen, user_key) = keys::decode_branch_hist_gen_key(hgk)?;
            if !owner.owns_key(user_key) {
                continue;
            }
            let hk = keys::branch_hist_key(user_key, write_gen)?;
            delete_keys.push(hk);
            delete_keys.push(hgk.clone());
            pruned_entries += 1;
            if pruned_entries == limit {
                let more_in_page = idx + 1 < page.entries.len();
                if more_in_page || page_has_more {
                    next_cursor = Some(hgk.clone());
                    has_more = true;
                } else {
                    next_cursor = None;
                    has_more = false;
                }
                filled = true;
                break;
            }
        }
        if filled || !page_has_more {
            break;
        }
        let Some((last_key, _)) = page.entries.last() else {
            break;
        };
        scan_after = Some(last_key.clone());
    }

    Ok(PrunePlan {
        delete_keys,
        pruned_entries,
        next_cursor,
        has_more,
    })
}

fn clamp_prune_batch_for_store(store: &Store, requested: usize) -> usize {
    let max_pairs = (store.limits().max_write_operations / 2).max(1);
    requested.clamp(1, max_pairs.min(MAX_SCAN / 2))
}

fn prune_history_loop(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    mut resolve_max_gen: impl FnMut(&Snapshot) -> Result<Option<u64>>,
    mut commit: impl FnMut(&[Vec<u8>]) -> Result<()>,
) -> Result<usize> {
    let effective = clamp_prune_batch_for_store(store, batch_limit);
    let hist_lock = history_maintenance_lock(store);
    let mut total = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let hist_guard = hist_lock.lock();
        let snap = store.snapshot()?;
        let max_gen = resolve_max_gen(&snap)?;
        let plan =
            plan_prune_history_batch_from(&snap, owner, max_gen, cursor.as_deref(), effective)?;
        drop(snap);
        if plan.pruned_entries > 0 {
            commit(&plan.delete_keys)?;
            total = total.saturating_add(plan.pruned_entries);
        }
        drop(hist_guard);
        if !plan.has_more {
            break;
        }
        cursor = plan.next_cursor;
    }
    Ok(total)
}

/// Prune `owner`-owned history entries with `write_gen <= max_gen_inclusive` (or all entries for
/// `owner` when `None`), deleting each `_hist` and matching `hist_gen/` key in the exact same
/// atomic batch via `commit`.
pub fn prune_history_through_with(
    store: &Store,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    batch_limit: usize,
    commit: impl FnMut(&[Vec<u8>]) -> Result<()>,
) -> Result<usize> {
    prune_history_loop(store, owner, batch_limit, |_| Ok(max_gen_inclusive), commit)
}

/// Prune unpinned `owner`-owned history entries (`write_gen <= min_active_pin_generation`, or all
/// entries for `owner` when no active branch pins remain), removing `_hist` and `hist_gen/`
/// atomically together via `commit`.
pub fn prune_unpinned_history_with(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    commit: impl FnMut(&[Vec<u8>]) -> Result<()>,
) -> Result<usize> {
    prune_history_loop(store, owner, batch_limit, min_active_pin_generation, commit)
}

/// Prune `owner`-owned history entries not retained by either active branch pins
/// (`\x82branch_pin/`) or retained timestamps (`\x82branch_ts/`), removing `_hist` and `hist_gen/`
/// atomically together via `commit`.
pub fn prune_unretained_history_with(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    commit: impl FnMut(&[Vec<u8>]) -> Result<()>,
) -> Result<usize> {
    prune_history_loop(
        store,
        owner,
        batch_limit,
        min_retained_history_generation,
        commit,
    )
}

fn commit_delete_keys_local(store: &Store, keys: &[Vec<u8>]) -> Result<()> {
    let ops: Vec<KvOp<'_>> = keys.iter().map(|k| KvOp::Delete(k.as_slice())).collect();
    store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
}

/// Prune all `owner`-owned history entries with `write_gen <= max_gen_inclusive` directly on a
/// local `Store`.
pub fn prune_history_through(
    store: &Store,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
) -> Result<usize> {
    prune_history_through_with(
        store,
        owner,
        max_gen_inclusive,
        DEFAULT_PRUNE_BATCH,
        |keys| commit_delete_keys_local(store, keys),
    )
}

/// Prune all unpinned `owner`-owned history entries directly on a local `Store`.
pub fn prune_unpinned_history(store: &Store, owner: PruneOwner) -> Result<usize> {
    prune_unpinned_history_with(store, owner, DEFAULT_PRUNE_BATCH, |keys| {
        commit_delete_keys_local(store, keys)
    })
}

/// Prune all `owner`-owned history entries not retained by active pins or timestamps directly on a
/// local `Store`.
pub fn prune_unretained_history(store: &Store, owner: PruneOwner) -> Result<usize> {
    prune_unretained_history_with(store, owner, DEFAULT_PRUNE_BATCH, |keys| {
        commit_delete_keys_local(store, keys)
    })
}
