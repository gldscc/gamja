use std::{fmt, mem::size_of, ops::Deref, sync::Arc, time::Instant};

use super::{Inner, Permit, SnapshotPin, Store, delta_overlay::OverlaySnapshot, fenced};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease, VIEW_BYTES},
    device::{Group, SegmentRef, SnapshotReader},
    page::PageRead,
    tree::{self, Tree},
};
mod cached;

pub(super) const ALLOCATION_OVERHEAD: usize = 128;

pub(super) fn pin_expired() -> Error {
    Error::Conflict("snapshot pin expired; retry on a fresh snapshot".into())
}

pub(super) fn reserve_cursor(inner: &Inner) -> Result<Lease> {
    inner.reserve(
        tree::CURSOR_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        Class::General,
    )
}

/// One immutable root and its committed device bounds. It never holds the writer mutex.
pub struct Snapshot {
    pub(super) reader: SnapshotReader,
    pub(super) tree: Tree,
    pub(super) overlay: Arc<OverlaySnapshot>,
    pub(super) inner: Arc<Inner>,
    pub(super) pin: Arc<SnapshotPin>,
    _view_memory: Lease,
    _permit: Permit,
}

impl Store {
    pub fn snapshot(&self) -> Result<Snapshot> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let (reader, overlay, permit, pin) = self
            .admit_published_view(None)?
            .expect("unconditional view");
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        Ok(self.snapshot_from_reader(permit, memory, reader, overlay, pin))
    }

    /// Return no new value when the caller cached this key at the exact published generation.
    /// Both paths require ordinary read admission. A miss reads from the captured root.
    pub fn get_if_published_generation_changed(
        &self,
        key: &[u8],
        generation: u64,
    ) -> Result<Option<(u64, Option<Value>)>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let Some((reader, overlay, permit, pin)) = self.admit_published_view(Some(generation))?
        else {
            return Ok(None);
        };
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let view = self.snapshot_from_reader(permit, memory, reader, overlay, pin);
        Ok(Some((view.generation(), view.get(key)?)))
    }

    /// Atomically load the published `(SnapshotReader, Arc<OverlaySnapshot>)` pair via wait-free
    /// `ArcSwap` loads and record the pinned generation in `admission.active_views`. Because
    /// publishers commit `published.store(new)` strictly before clearing `delta_overlay`, any
    /// consistent `(overlay1, published, overlay2)` observation with `Arc::ptr_eq(&overlay1, &overlay2)`
    /// is linearizable and never misses flushed entries.
    #[allow(clippy::type_complexity)]
    fn admit_published_view(
        &self,
        skip_if_generation: Option<u64>,
    ) -> Result<
        Option<(
            SnapshotReader,
            Arc<OverlaySnapshot>,
            Permit,
            Arc<SnapshotPin>,
        )>,
    > {
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        if admission.views >= self.limits().max_read_views {
            return Err(Error::ResourceExhausted(
                "raw read-view limit reached".to_owned(),
            ));
        }
        let (reader, overlay) = loop {
            let overlay_before = self.inner.delta_overlay.snapshot();
            let published = self.inner.published.load();
            let reader = published
                .as_ref()
                .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
            let overlay_after = self.inner.delta_overlay.snapshot();
            if Arc::ptr_eq(&overlay_before, &overlay_after) {
                break ((**reader).clone(), overlay_before);
            }
        };
        if overlay.is_empty() && skip_if_generation == Some(reader.generation()) {
            return Ok(None);
        }
        let (view_id, pin) = admission.admit_view(reader.generation(), Instant::now());
        drop(admission);
        Ok(Some((
            reader,
            overlay,
            Permit::new_view(self.inner.clone(), view_id),
            pin,
        )))
    }

    fn snapshot_from_reader(
        &self,
        permit: Permit,
        memory: Lease,
        reader: SnapshotReader,
        overlay: Arc<OverlaySnapshot>,
        pin: Arc<SnapshotPin>,
    ) -> Snapshot {
        let tree = Tree::new(reader.root());
        Snapshot {
            reader,
            tree,
            overlay,
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: permit,
        }
    }
}

impl Inner {
    pub(super) fn published_reader(&self) -> Result<SnapshotReader> {
        if self.fenced.load(std::sync::atomic::Ordering::Acquire) {
            return Err(fenced());
        }
        let view = self.published.load();
        let reader = view
            .as_ref()
            .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
        Ok((**reader).clone())
    }

    // The caller holds the writer mutex. Construct the reader before publishing wait-free via RCU.
    pub(super) fn finish_online_commit<T>(&self, group: &Group, commit: Result<T>) -> Result<T> {
        let result = commit.and_then(|value| {
            let publish = || {
                let view = group.snapshot_reader()?;
                self.published.store(Some(Arc::new(view)));
                Ok::<_, Error>(value)
            };
            publish().map_err(|error| {
                Error::OutcomeUnknown(format!(
                    "durable root could not be published to readers: {error}"
                ))
            })
        });
        if result.is_err() {
            self.fenced
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    // Only after admission has closed and all online users have left.
    pub(super) fn retire_published_reader(&self) {
        self.published.store(None);
    }
}

impl Snapshot {
    /// An admitted view belongs to one owner instance, even when another opens the same Group ID.
    pub fn belongs_to(&self, store: &Store) -> bool {
        Arc::ptr_eq(&self.inner, &store.inner)
    }

    /// True if this snapshot's pin was revoked by the starvation guard under disk pressure.
    pub fn is_pin_revoked(&self) -> bool {
        self.pin.is_revoked()
    }

    pub(crate) fn check_pin(&self) -> Result<()> {
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(())
    }

    pub(super) fn enter_read_epoch(&self) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.inner.read_epoch[super::current_epoch_shard()].0.read();
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(guard)
    }

    pub fn space_stats(&self) -> Result<crate::device::SpaceStats> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.space_stats()
    }

    /// Active append cursor segments (data and metadata) captured by this immutable snapshot.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        self.reader.active_cursor_segments()
    }

    /// Enumerate allocated, non-free, closed physical segments with allocation generation `< allocated_before_gen`.
    pub fn allocated_closed_segments(&self, allocated_before_gen: u64) -> Result<Vec<SegmentRef>> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.allocated_closed_segments(allocated_before_gen)
    }

    /// Return the exact readable payload byte length (`[PAGE_BYTES .. seg_end)`) of a closed,
    /// allocated, non-free physical segment in this snapshot.
    pub fn closed_segment_payload_len(&self, seg: SegmentRef) -> Result<u64> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.closed_segment_payload_len(seg)
    }

    pub(super) fn from_reader(inner: Arc<Inner>, reader: SnapshotReader) -> Result<Self> {
        let memory = inner.reserve(VIEW_BYTES, Class::General)?;
        let mut admission = inner.lock_admission()?;
        if admission.views >= inner.budget.limits().max_read_views {
            return Err(Error::ResourceExhausted(
                "raw read-view limit reached".into(),
            ));
        }
        let (view_id, pin) = admission.admit_view(reader.generation(), Instant::now());
        drop(admission);
        let overlay = inner.delta_overlay.snapshot();
        Ok(Self {
            tree: Tree::new(reader.root()),
            reader,
            overlay,
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(inner.clone(), view_id),
            inner,
        })
    }
    /// Fork this exact protected root, including during an owner drain. Never admits a newer root.
    pub fn try_clone(&self) -> Result<Self> {
        self.check_pin()?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let _epoch = self.enter_read_epoch()?;
        let mut admission = self.inner.lock_admission()?;
        // Re-check under admission lock so a concurrent revocation cannot be bypassed by cloning.
        self.check_pin()?;
        if admission.views >= self.inner.budget.limits().max_read_views {
            return Err(Error::ResourceExhausted(
                "raw read-view limit reached".into(),
            ));
        }
        let (view_id, pin) = admission.admit_view(self.reader.generation(), self.pin.created);
        drop(admission);
        drop(_epoch);
        Ok(Self {
            reader: self.reader.clone(),
            tree: self.tree,
            overlay: self.overlay.clone(),
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(self.inner.clone(), view_id),
        })
    }
    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        retain_value(&self.inner, bytes)
    }
    /// Reserve scratch for this admitted root from its Store budget, including during drain.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.inner.reserve(bytes, Class::General)
    }
    pub fn generation(&self) -> u64 {
        self.reader.generation()
    }
    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }
    pub fn id(&self) -> [u8; 16] {
        self.reader.id()
    }

    /// Stream changed and removed rows strictly below a prefix, using immutable
    /// page addresses and value descriptors to skip shared subtrees and unchanged
    /// payloads. Both views must be pinned in this Store. Callback slices remain
    /// valid only during the call.
    pub fn visit_prefix_changes(
        &self,
        previous: &Self,
        prefix: &[u8],
        visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.check_pin()?;
        previous.check_pin()?;
        if !Arc::ptr_eq(&self.inner, &previous.inner) || previous.generation() > self.generation() {
            return Err(Error::InvalidArgument(
                "delta needs ordered snapshots of the same Store",
            ));
        }
        let _old_cursor = reserve_cursor(&self.inner)?;
        let _new_cursor = reserve_cursor(&self.inner)?;
        let _row = self.reserve_memory(tree::MAX_VALUE_BYTES)?;
        previous
            .tree
            .visit_prefix_changes(previous, &self.tree, self, prefix, visit)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        let started = std::time::Instant::now();
        let result = self.get_measured(key);
        let bytes = result
            .as_ref()
            .ok()
            .and_then(|v| v.as_ref())
            .map_or(0, |v| v.len() as u64);
        self.inner
            .metrics
            .observe(false, bytes, started.elapsed(), result.is_err());
        result
    }
    fn get_measured(&self, key: &[u8]) -> Result<Option<Value>> {
        self.check_pin()?;
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit"));
        }
        if let Some(entry) = self.overlay.get(key) {
            return match entry {
                Some(bytes) => Ok(Some(retain_value(&self.inner, bytes)?)),
                None => Ok(None),
            };
        }
        let _working = self.inner.reserve(
            tree::POINT_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        get_value(&self.tree, self, &self.inner, key)
    }
    /// Read a bounded batch from this root. Values are borrowed for each callback.
    pub fn visit_inline_sorted(
        &self,
        keys: &[&[u8]],
        mut visit: impl FnMut(usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let started = std::time::Instant::now();
        self.check_pin()?;
        let _working = self.inner.reserve(
            Tree::inline_batch_working_bytes(keys.len())? + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        let mut returned = 0;
        let result = self.tree.visit_inline_sorted(self, keys, |i, value| {
            returned += value.map_or(0, |bytes| bytes.len() as u64);
            visit(i, value)
        });
        self.inner
            .metrics
            .observe(false, returned, started.elapsed(), result.is_err());
        result
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            after,
            limit,
            false,
        )
    }
    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            before,
            limit,
            true,
        )
    }
    pub fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.check_pin()?;
        self.inner.journal_segment_bytes(address)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let _epoch = self.enter_read_epoch()?;
        read_payload(&self.inner, &self.reader, address, output)
    }

    pub fn read_bytes_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        let started = std::time::Instant::now();
        let mut total_bytes = 0u64;
        let result = (|| {
            let _epoch = self.enter_read_epoch()?;
            if requests.is_empty() {
                return Ok(());
            }
            let limits = self.inner.budget.limits();
            let max_transfer = limits.max_transfer_bytes;
            let max_chunk_bytes = (limits.memory_bytes / 4)
                .max(max_transfer.saturating_add(PAGE_BYTES))
                .max(PAGE_BYTES);
            let mut batch: Vec<(Address, &mut [u8])> =
                Vec::with_capacity(crate::device::direct_io::MAX_BATCH_OPS);
            let mut batch_aligned_bytes = 0usize;

            for (address, output) in requests.iter_mut() {
                if output.len() > max_transfer {
                    return Err(Error::InvalidArgument(
                        "raw read transfer exceeds configured bound",
                    ));
                }
                if crate::journal::is_segment_address(*address) {
                    let _working = self
                        .inner
                        .reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
                    self.inner.read_journal_segment(*address, output)?;
                    total_bytes = total_bytes.saturating_add(output.len() as u64);
                    continue;
                }
                let aligned_len = if output.is_empty() {
                    0
                } else {
                    let in_page_offset = (address.offset as usize) & (PAGE_BYTES - 1);
                    in_page_offset
                        .checked_add(output.len())
                        .and_then(|n| n.checked_next_multiple_of(PAGE_BYTES))
                        .ok_or(Error::InvalidArgument("batched read alignment overflow"))?
                };
                if !batch.is_empty()
                    && (batch.len() >= crate::device::direct_io::MAX_BATCH_OPS
                        || batch_aligned_bytes.saturating_add(aligned_len) > max_chunk_bytes)
                {
                    let _working = self.inner.reserve(
                        batch_aligned_bytes + PAGE_BYTES + ALLOCATION_OVERHEAD,
                        Class::General,
                    )?;
                    self.reader.read_batch(&mut batch)?;
                    batch.clear();
                    batch_aligned_bytes = 0;
                }
                total_bytes = total_bytes.saturating_add(output.len() as u64);
                batch_aligned_bytes = batch_aligned_bytes.saturating_add(aligned_len);
                batch.push((*address, &mut **output));
            }
            if !batch.is_empty() {
                let _working = self.inner.reserve(
                    batch_aligned_bytes + PAGE_BYTES + ALLOCATION_OVERHEAD,
                    Class::General,
                )?;
                self.reader.read_batch(&mut batch)?;
            }
            Ok(())
        })();
        self.inner.metrics.observe(
            false,
            if result.is_ok() { total_bytes } else { 0 },
            started.elapsed(),
            result.is_err(),
        );
        result
    }
}

pub(super) fn read_payload(
    inner: &Inner,
    reader: &SnapshotReader,
    address: Address,
    output: &mut [u8],
) -> Result<()> {
    let started = std::time::Instant::now();
    let result = (|| {
        if output.len() > inner.budget.limits().max_transfer_bytes {
            return Err(Error::InvalidArgument(
                "raw read transfer exceeds configured bound",
            ));
        }
        let _working = inner.reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
        if crate::journal::is_segment_address(address) {
            return inner.read_journal_segment(address, output);
        }
        reader.read_at(address, output)
    })();
    inner.metrics.observe(
        false,
        if result.is_ok() {
            output.len() as u64
        } else {
            0
        },
        started.elapsed(),
        result.is_err(),
    );
    result
}
impl PageRead for Snapshot {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read_verified(&self.reader, &self.inner.budget, address)
    }
}

pub struct Value {
    bytes: Vec<u8>,
    _lease: Lease,
}
// Locked bytes1.12.1 from_owner uses repr(C) { AtomicUsize, T }. The existing
// result margin covers that requested box layout; it does not bound allocator RSS.
#[repr(C)]
struct SharedValueOwnerLayout {
    _refs: std::sync::atomic::AtomicUsize,
    _value: Value,
}
const _: () = assert!(std::mem::size_of::<SharedValueOwnerLayout>() <= ALLOCATION_OVERHEAD);
const _: () = assert!(std::mem::align_of::<Value>() <= std::mem::align_of::<usize>());
impl Value {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}
impl Deref for Value {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}
impl AsRef<[u8]> for Value {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Value")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Borrow fields through Deref; ownership cannot be extracted while releasing its budget lease.
pub struct Scan {
    pub(super) page: tree::ScanPage,
    pub(super) _lease: Lease,
}
impl Deref for Scan {
    type Target = tree::ScanPage;
    fn deref(&self) -> &Self::Target {
        &self.page
    }
}
impl fmt::Debug for Scan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scan")
            .field("entries", &self.page.entries.len())
            .finish()
    }
}

pub(super) fn get_value(
    tree: &Tree,
    reader: &impl PageRead,
    inner: &Inner,
    key: &[u8],
) -> Result<Option<Value>> {
    if key.len() > tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument("raw key exceeds tree limit"));
    }
    let budget = &inner.budget;
    let mut reserved = None;
    let bytes = tree.get_reserved(reader, key, |length| {
        let charged = value_charge(length, budget.limits().max_result_bytes)?;
        reserved = Some(inner.reserve(charged, Class::General)?);
        Ok(())
    })?;
    match bytes {
        None => Ok(None),
        Some(bytes) => {
            let mut lease = reserved
                .ok_or_else(|| Error::Corruption("missing tree value reservation".into()))?;
            let charged = value_charge(bytes.capacity(), budget.limits().max_result_bytes)?;
            lease.resize(charged)?;
            Ok(Some(Value {
                bytes,
                _lease: lease,
            }))
        }
    }
}

fn value_charge(length: usize, limit: usize) -> Result<usize> {
    length
        .checked_add(ALLOCATION_OVERHEAD)
        .filter(|&charged| charged <= limit)
        .ok_or_else(crate::budget::exhausted)
}

pub(super) fn retain_value(inner: &Inner, bytes: &[u8]) -> Result<Value> {
    if bytes.len() > tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument("retained bytes exceed value limit"));
    }
    let reserved = bytes
        .len()
        .checked_add(ALLOCATION_OVERHEAD)
        .ok_or_else(crate::budget::exhausted)?;
    if reserved > inner.budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    let mut lease = inner.reserve(reserved, Class::General)?;
    let bytes = bytes.to_vec();
    lease.resize(bytes.capacity() + ALLOCATION_OVERHEAD)?;
    Ok(Value {
        bytes,
        _lease: lease,
    })
}

pub(super) fn next_row(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
) -> Result<Option<super::Row>> {
    next_row_where(reader, inner, cursor, |_| true)
}
pub(super) fn next_row_where(
    reader: &impl PageRead,
    inner: &Inner,
    cursor: &mut tree::Cursor,
    include: impl FnMut(&[u8]) -> bool,
) -> Result<Option<super::Row>> {
    let budget = &inner.budget;
    let mut lease = inner.reserve(
        tree::MAX_KEY_BYTES + tree::MAX_VALUE_BYTES + ALLOCATION_OVERHEAD,
        Class::General,
    )?;
    match cursor.next_where(reader, include)? {
        None => Ok(None),
        Some((key, value)) => {
            let charged = key
                .capacity()
                .checked_add(value.capacity())
                .and_then(|bytes| bytes.checked_add(ALLOCATION_OVERHEAD))
                .ok_or_else(crate::budget::exhausted)?;
            if charged > budget.limits().max_result_bytes {
                return Err(crate::budget::exhausted());
            }
            lease.resize(charged)?;
            Ok(Some(super::Row { key, value, lease }))
        }
    }
}

pub(super) fn retain_row(inner: &Inner, key: &[u8], value: &[u8]) -> Result<super::Row> {
    let charged = key
        .len()
        .checked_add(value.len())
        .and_then(|n| n.checked_add(ALLOCATION_OVERHEAD))
        .ok_or_else(crate::budget::exhausted)?;
    if charged > inner.budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    let lease = inner.reserve(charged, Class::General)?;
    Ok(super::Row {
        key: key.to_vec(),
        value: value.to_vec(),
        lease,
    })
}

pub(super) fn collect_scan(
    tree: &Tree,
    overlay: &OverlaySnapshot,
    reader: &impl PageRead,
    inner: &Inner,
    after: Option<&[u8]>,
    limit: usize,
    reverse: bool,
) -> Result<Scan> {
    if limit == 0
        || limit > tree::MAX_SCAN
        || after.is_some_and(|key| key.len() > tree::MAX_KEY_BYTES)
    {
        return Err(Error::InvalidArgument(
            "raw scan must contain 1..=128 entries",
        ));
    }
    let base = size_of::<tree::ScanPage>()
        + limit * size_of::<(Vec<u8>, Vec<u8>)>()
        + tree::MAX_KEY_BYTES
        + ALLOCATION_OVERHEAD;
    let budget = &inner.budget;
    let mut lease = inner.reserve(base, Class::General)?;
    let mut entries = Vec::with_capacity(limit);
    let mut cursor = if reverse {
        tree.cursor_reverse(after)?
    } else {
        tree.cursor(after)?
    };
    let more = if overlay.is_empty() {
        while entries.len() < limit {
            let Some(row) = next_row(reader, inner, &mut cursor)? else {
                break;
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit && next_row(reader, inner, &mut cursor)?.is_some()
    } else {
        let mut overlay_iter = overlay.range_scan(after, reverse);
        let mut overlay_next = overlay_iter.next();
        let mut stored = None;
        while entries.len() < limit {
            if stored.is_none() {
                stored =
                    next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?;
            }
            let take_overlay = match (overlay_next, stored.as_ref()) {
                (Some((key, _)), Some(row)) => {
                    if reverse {
                        key > row.key.as_slice()
                    } else {
                        key < row.key.as_slice()
                    }
                }
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let row = if take_overlay {
                let (key, value) = overlay_next.unwrap();
                let row = retain_row(inner, key, value)?;
                overlay_next = overlay_iter.next();
                row
            } else {
                stored.take().unwrap()
            };
            if lease
                .bytes()
                .checked_sub(tree::MAX_KEY_BYTES)
                .and_then(|bytes| bytes.checked_add(row.lease.bytes()))
                .is_none_or(|bytes| bytes > budget.limits().max_result_bytes)
            {
                return Err(crate::budget::exhausted());
            }
            entries.push((row.key, row.value));
            lease.merge(row.lease);
        }
        entries.len() == limit
            && (overlay_next.is_some()
                || stored.is_some()
                || next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?
                    .is_some())
    };
    let next_cursor = if more {
        entries.last().map(|(key, _)| key.clone())
    } else {
        None
    };
    let actual =
        lease.bytes() - tree::MAX_KEY_BYTES + next_cursor.as_ref().map_or(0, Vec::capacity);
    if actual > budget.limits().max_result_bytes {
        return Err(crate::budget::exhausted());
    }
    lease.resize(actual)?;
    Ok(Scan {
        page: tree::ScanPage {
            entries,
            next_cursor,
        },
        _lease: lease,
    })
}
