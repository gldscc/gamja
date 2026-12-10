//! Bounded WAL-backed write overlay over an immutable `volume::Snapshot`.

use crate::{Error, Result};
use std::{collections::BTreeMap, ops::Bound, sync::Arc, time::Duration};
use volume::{
    CommitGuard, CommitGuards, KvCommitFailure, KvOp, Snapshot, Store, Value,
    budget::{MemoryLease, WriteCost},
    transaction::OverlayWriteGuard,
    tree,
};

const COMMIT_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_SCAN_LEASE_BYTES: usize = 128;

/// Retained page of merged `staged + snapshot` scan entries.
pub(crate) struct OverlayScan {
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub has_more: bool,
    pub _lease: MemoryLease,
}

/// Shared scan page backing `Range` and `AccessGuard` across both read and write backends.
#[derive(Clone)]
pub(crate) enum ScanBatch {
    Volume(Arc<volume::Scan>),
    Overlay(Arc<OverlayScan>),
}

impl ScanBatch {
    pub fn entries(&self) -> &[(Vec<u8>, Vec<u8>)] {
        match self {
            Self::Volume(scan) => &scan.entries,
            Self::Overlay(scan) => &scan.entries,
        }
    }

    pub fn is_exhausted(&self, batch_limit: usize) -> bool {
        match self {
            Self::Volume(scan) => scan.entries.len() < batch_limit || scan.next_cursor.is_none(),
            Self::Overlay(scan) => scan.entries.len() < batch_limit || !scan.has_more,
        }
    }
}

/// Bounded local write overlay committed atomically via `OverlayWriteGuard::commit_kv_ops`.
pub(crate) struct OverlayWriter<'db> {
    snapshot: Option<Snapshot>,
    store_id: [u8; 16],
    snapshot_generation: u64,
    overlay_guard: OverlayWriteGuard<'db>,
    staged: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    operations: usize,
    logical_bytes: usize,
    write_limit: WriteCost,
    max_result_bytes: usize,
    failed: bool,
    /// Must remain the last field so rollback guards drop after `snapshot` and `overlay_guard`.
    commit_guards: CommitGuards,
}

impl<'db> OverlayWriter<'db> {
    pub fn new(store: &Store, snapshot: Snapshot, overlay_guard: OverlayWriteGuard<'db>) -> Self {
        let limits = store.limits();
        let write_limit = limits.write_limit();
        let max_result_bytes = limits.max_result_bytes;
        let store_id = snapshot.id();
        let snapshot_generation = snapshot.generation();
        Self {
            snapshot: Some(snapshot),
            store_id,
            snapshot_generation,
            overlay_guard,
            staged: BTreeMap::new(),
            operations: 0,
            logical_bytes: 0,
            write_limit,
            max_result_bytes,
            failed: false,
            commit_guards: CommitGuards::new(),
        }
    }

    pub fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        self.commit_guards.push(guard);
    }

    pub fn id(&self) -> [u8; 16] {
        self.store_id
    }

    pub fn generation(&self) -> u64 {
        self.snapshot_generation
    }

    fn snapshot_ref(&self) -> Result<&Snapshot> {
        self.snapshot
            .as_ref()
            .ok_or_else(|| Error::Conflict("overlay read view already released".into()))
    }

    pub fn write_cost(&self) -> WriteCost {
        WriteCost {
            operations: self.operations,
            bytes: self.logical_bytes,
        }
    }

    pub fn write_limit(&self) -> WriteCost {
        self.write_limit
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.snapshot_ref()?.retain_bytes(bytes)
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            let snap = writer.snapshot_ref()?;
            match writer.staged.get(key) {
                Some(Some(value)) => Ok(Some(snap.retain_bytes(value)?)),
                Some(None) => Ok(None),
                None => snap.get(key),
            }
        })
    }

    pub fn get_with<R>(
        &mut self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        self.run(key.len(), |writer| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            match writer.staged.get(key) {
                Some(Some(value)) => f(value).map(Some),
                Some(None) => Ok(None),
                None => writer.snapshot_ref()?.get_with(key, f),
            }
        })
    }

    pub fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        let mut sum = 0i128;
        let mut keys = Vec::new();
        {
            let snap = self.snapshot_ref()?;
            snap.scan_prefix_iter(delta_prefix, crate::database::WRITE_SHARDS)
                .visit(|key, val| {
                    if !self.staged.contains_key(key) {
                        sum += crate::encoding::decode_shard_delta(val)? as i128;
                        keys.push(key.to_vec());
                    }
                    Ok(())
                })?;
        }
        let end = crate::encoding::successor(delta_prefix)?;
        for (key, value) in self.staged.range::<[u8], _>((
            Bound::Included(delta_prefix),
            Bound::Excluded(end.as_slice()),
        )) {
            if let Some(bytes) = value {
                sum += crate::encoding::decode_shard_delta(bytes)? as i128;
                keys.push(key.clone());
            }
        }
        Ok((sum, keys))
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or_else(|| Error::InvalidArgument("raw mutation length overflow".into()))?;
        self.run(bytes, |writer| {
            validate_kv_bounds(key, Some(value))?;
            writer.staged.insert(key.to_vec(), Some(value.to_vec()));
            Ok(())
        })
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.run(key.len(), |writer| {
            validate_kv_bounds(key, None)?;
            writer.staged.insert(key.to_vec(), None);
            Ok(())
        })
    }

    pub fn scan(
        &mut self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch> {
        self.run(cursor.map_or(0, <[u8]>::len), |writer| {
            if writer.staged.is_empty() {
                let snap = writer.snapshot_ref()?;
                let scan = scan_snapshot(snap, prefix, cursor, opposite, reverse, limit)?;
                return Ok(ScanBatch::Volume(Arc::new(scan)));
            }
            writer.scan_merged(prefix, cursor, opposite, reverse, limit)
        })
    }

    /// Commit staged KV mutations atomically via `OverlayWriteGuard::commit_kv_ops`.
    /// Returns `Ok(true)` if at least one mutation was committed.
    pub fn commit(self) -> Result<bool> {
        let Self {
            snapshot,
            overlay_guard,
            staged,
            failed,
            mut commit_guards,
            ..
        } = self;
        // Release the read view pin and memory lease before acquiring WAL commit resources.
        drop(snapshot);
        if failed {
            drop(overlay_guard);
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        if staged.is_empty() {
            commit_guards.disarm_all();
            return Ok(false);
        }
        let ops: Vec<KvOp<'_>> = staged
            .iter()
            .map(|(key, value)| match value {
                Some(bytes) => KvOp::Put(key.as_slice(), bytes.as_slice()),
                None => KvOp::Delete(key.as_slice()),
            })
            .collect();
        match overlay_guard.commit_kv_ops(&ops, COMMIT_TIMEOUT) {
            Ok(()) => {
                commit_guards.disarm_all();
                Ok(true)
            }
            Err(KvCommitFailure::MayBeDurable(error)) => {
                commit_guards.disarm_all();
                Err(error)
            }
            Err(KvCommitFailure::RejectedBeforeDurability(error)) => Err(error),
        }
    }

    fn run<T>(
        &mut self,
        bytes: usize,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.failed {
            return Err(Error::Conflict("raw transaction is already failed".into()));
        }
        let next_ops = self.operations.checked_add(1).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds operation limit".into())
        })?;
        let next_bytes = self.logical_bytes.checked_add(bytes).ok_or_else(|| {
            self.failed = true;
            Error::ResourceExhausted("overlay write batch exceeds byte limit".into())
        })?;
        if next_ops > self.write_limit.operations {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds operation limit".into(),
            ));
        }
        if next_bytes > self.write_limit.bytes {
            self.failed = true;
            return Err(Error::ResourceExhausted(
                "overlay write batch exceeds byte limit".into(),
            ));
        }
        self.operations = next_ops;
        self.logical_bytes = next_bytes;
        let result = operation(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn scan_merged(
        &self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch> {
        let opposite_key = match opposite {
            Bound::Included(key) | Bound::Excluded(key) => Some(key),
            Bound::Unbounded => None,
        };
        if limit == 0
            || prefix.len() > tree::MAX_KEY_BYTES
            || cursor.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
            || opposite_key.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid overlay scan bound/limit".into(),
            ));
        }
        let snap = self.snapshot_ref()?;
        let is_raw = prefix.is_empty() && matches!(opposite, Bound::Unbounded);
        if !is_raw && is_bounded_range_empty(prefix, cursor, opposite, reverse) {
            let lease = snap.reserve_memory(MIN_SCAN_LEASE_BYTES)?;
            return Ok(ScanBatch::Overlay(Arc::new(OverlayScan {
                entries: Vec::new(),
                has_more: false,
                _lease: lease,
            })));
        }
        let mut staged_iter = StagedLiveIter::new(&self.staged, prefix, cursor, opposite, reverse);
        let mut snap_cursor =
            SnapshotCursor::new(snap, &self.staged, prefix, cursor, opposite, reverse, limit);
        let mut staged_next = staged_iter.next();
        let mut snap_next: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut entries = Vec::with_capacity(limit);
        let mut accounted_bytes = 0usize;

        while entries.len() < limit {
            if snap_next.is_none() {
                snap_next = snap_cursor.next_entry()?;
            }
            let entry = match (staged_next, snap_next.take()) {
                (Some((sk, sv)), Some((bk, bv))) => {
                    let take_staged = if reverse {
                        sk > bk.as_slice()
                    } else {
                        sk < bk.as_slice()
                    };
                    if take_staged {
                        snap_next = Some((bk, bv));
                        staged_next = staged_iter.next();
                        (sk.to_vec(), sv.to_vec())
                    } else {
                        (bk, bv)
                    }
                }
                (Some((sk, sv)), None) => {
                    staged_next = staged_iter.next();
                    (sk.to_vec(), sv.to_vec())
                }
                (None, Some(entry)) => entry,
                (None, None) => break,
            };
            let entry_bytes = entry
                .0
                .capacity()
                .saturating_add(entry.1.capacity())
                .saturating_add(std::mem::size_of::<(Vec<u8>, Vec<u8>)>());
            accounted_bytes = accounted_bytes.saturating_add(entry_bytes);
            if accounted_bytes > self.max_result_bytes {
                return Err(Error::ResourceExhausted(
                    "overlay scan result exceeds limit".into(),
                ));
            }
            entries.push(entry);
        }

        // Release the snapshot page lease and any unused lookahead before admitting the merged page.
        let cursor_has_more = snap_cursor.into_has_more();
        let lookahead_has_more = snap_next.take().is_some();
        let has_more = entries.len() == limit
            && (staged_next.is_some() || lookahead_has_more || cursor_has_more);
        let lease = snap.reserve_memory(accounted_bytes.max(MIN_SCAN_LEASE_BYTES))?;
        Ok(ScanBatch::Overlay(Arc::new(OverlayScan {
            entries,
            has_more,
            _lease: lease,
        })))
    }
}

fn scan_snapshot(
    snapshot: &Snapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
    limit: usize,
) -> Result<volume::Scan> {
    if prefix.is_empty() && matches!(opposite, Bound::Unbounded) {
        if reverse {
            snapshot.scan_reverse(cursor, limit)
        } else {
            snapshot.scan(cursor, limit)
        }
    } else {
        snapshot.scan_prefix_bounded(prefix, cursor, opposite, reverse, limit)
    }
}

fn validate_kv_bounds(key: &[u8], value: Option<&[u8]>) -> Result<()> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
    }
    if value.is_some_and(|v| v.len() > tree::MAX_VALUE_BYTES) {
        return Err(Error::InvalidArgument(
            "raw value exceeds tree limit".into(),
        ));
    }
    Ok(())
}

fn is_bounded_range_empty(
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
) -> bool {
    if reverse {
        cursor.is_some_and(|b| b <= prefix)
            || match opposite {
                Bound::Unbounded => false,
                Bound::Included(l) | Bound::Excluded(l) => {
                    (l >= prefix && !l.starts_with(prefix)) || cursor.is_some_and(|b| b <= l)
                }
            }
    } else {
        cursor.is_some_and(|a| a >= prefix && !a.starts_with(prefix))
            || match opposite {
                Bound::Unbounded => false,
                Bound::Excluded(u) => u <= prefix || cursor.is_some_and(|a| a >= u),
                Bound::Included(u) => u < prefix || cursor.is_some_and(|a| a >= u),
            }
    }
}

fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != u8::MAX)?;
    let mut next = prefix[..=last].to_vec();
    next[last] += 1;
    Some(next)
}

struct StagedLiveIter<'a> {
    iter: std::collections::btree_map::Range<'a, Vec<u8>, Option<Vec<u8>>>,
    prefix: &'a [u8],
    reverse: bool,
}

impl<'a> StagedLiveIter<'a> {
    fn new(
        staged: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        prefix: &'a [u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
    ) -> Self {
        let succ = prefix_successor(prefix);
        let bounds = if reverse {
            let lower = match opposite {
                Bound::Included(l) if l >= prefix => Bound::Included(l),
                Bound::Excluded(l) if l >= prefix => Bound::Excluded(l),
                _ => Bound::Included(prefix),
            };
            let upper = match (cursor, succ.as_deref()) {
                (Some(b), Some(s)) => Bound::Excluded(if b <= s { b } else { s }),
                (Some(b), None) => Bound::Excluded(b),
                (None, Some(s)) => Bound::Excluded(s),
                (None, None) => Bound::Unbounded,
            };
            (lower, upper)
        } else {
            let lower = match cursor {
                Some(a) if a >= prefix => Bound::Excluded(a),
                _ => Bound::Included(prefix),
            };
            let upper = match (opposite, succ.as_deref()) {
                (Bound::Unbounded, Some(s)) => Bound::Excluded(s),
                (Bound::Included(u), Some(s)) if u >= s => Bound::Excluded(s),
                (Bound::Excluded(u), Some(s)) if u > s => Bound::Excluded(s),
                (other, _) => other,
            };
            (lower, upper)
        };
        Self {
            iter: staged.range::<[u8], _>(bounds),
            prefix,
            reverse,
        }
    }

    fn next(&mut self) -> Option<(&'a [u8], &'a [u8])> {
        loop {
            let entry = if self.reverse {
                self.iter.next_back()
            } else {
                self.iter.next()
            };
            match entry {
                Some((key, Some(value))) if key.starts_with(self.prefix) => {
                    return Some((key.as_slice(), value.as_slice()));
                }
                Some((key, None)) if key.starts_with(self.prefix) => continue,
                _ => return None,
            }
        }
    }
}

struct SnapshotCursor<'a> {
    snapshot: &'a Snapshot,
    staged: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    prefix: &'a [u8],
    opposite: Bound<&'a [u8]>,
    reverse: bool,
    limit: usize,
    cursor: Option<Vec<u8>>,
    page: Option<volume::Scan>,
    index: usize,
    exhausted: bool,
}

impl<'a> SnapshotCursor<'a> {
    fn new(
        snapshot: &'a Snapshot,
        staged: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        prefix: &'a [u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&'a [u8]>,
        reverse: bool,
        limit: usize,
    ) -> Self {
        Self {
            snapshot,
            staged,
            prefix,
            opposite,
            reverse,
            limit,
            cursor: cursor.map(<[u8]>::to_vec),
            page: None,
            index: 0,
            exhausted: false,
        }
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        loop {
            if self.page.is_none() {
                if self.exhausted {
                    return Ok(None);
                }
                let scan = scan_snapshot(
                    self.snapshot,
                    self.prefix,
                    self.cursor.as_deref(),
                    self.opposite,
                    self.reverse,
                    self.limit,
                )?;
                if scan.entries.len() < self.limit || scan.next_cursor.is_none() {
                    self.exhausted = true;
                }
                let Some((last_key, _)) = scan.entries.last() else {
                    self.exhausted = true;
                    return Ok(None);
                };
                self.cursor = Some(last_key.clone());
                self.page = Some(scan);
                self.index = 0;
            }
            let Some(page) = self.page.as_ref() else {
                return Ok(None);
            };
            while self.index < page.entries.len() {
                let (key, value) = &page.entries[self.index];
                self.index += 1;
                if !self.staged.contains_key(key.as_slice()) {
                    let entry = (key.clone(), value.clone());
                    if self.index >= page.entries.len() {
                        self.page = None;
                    }
                    return Ok(Some(entry));
                }
            }
            self.page = None;
        }
    }

    fn into_has_more(self) -> bool {
        if let Some(page) = self.page.as_ref()
            && page.entries[self.index..]
                .iter()
                .any(|(key, _)| !self.staged.contains_key(key.as_slice()))
        {
            return true;
        }
        !self.exhausted
    }
}
