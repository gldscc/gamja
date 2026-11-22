use std::{fmt, mem::size_of, ops::Deref, sync::Arc};

use super::{Inner, Kind, Permit, Store, fenced, lock_error};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease, VIEW_BYTES},
    device::{Group, SnapshotReader},
    page::PageRead,
    tree::{self, Tree},
};
mod cached;

pub(super) const ALLOCATION_OVERHEAD: usize = 128;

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
    pub(super) inner: Arc<Inner>,
    _view_memory: Lease,
    _permit: Permit,
}

impl Store {
    pub fn snapshot(&self) -> Result<Snapshot> {
        let permit = self.admit(Kind::View)?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let reader = self.inner.published_reader()?;
        Ok(self.snapshot_from_reader(permit, memory, reader))
    }

    /// Return no new value when the caller cached this key at the exact published generation.
    /// Both paths require ordinary read admission. A miss reads from the captured root.
    pub fn get_if_published_generation_changed(
        &self,
        key: &[u8],
        generation: u64,
    ) -> Result<Option<(u64, Option<Value>)>> {
        let permit = self.admit(Kind::View)?;
        let Some(reader) = self.inner.with_published_reader(|reader| {
            (reader.generation() != generation).then(|| reader.clone())
        })?
        else {
            return Ok(None);
        };
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let view = self.snapshot_from_reader(permit, memory, reader);
        Ok(Some((view.generation(), view.get(key)?)))
    }

    fn snapshot_from_reader(
        &self,
        permit: Permit,
        memory: Lease,
        reader: SnapshotReader,
    ) -> Snapshot {
        let tree = Tree::new(reader.root());
        Snapshot {
            reader,
            tree,
            inner: self.inner.clone(),
            _view_memory: memory,
            _permit: permit,
        }
    }
}

impl Inner {
    pub(super) fn published_reader(&self) -> Result<SnapshotReader> {
        self.with_published_reader(SnapshotReader::clone)
    }

    fn with_published_reader<T>(&self, read: impl FnOnce(&SnapshotReader) -> T) -> Result<T> {
        let view = self.published.lock().map_err(|_| lock_error())?;
        if self.fenced.load(std::sync::atomic::Ordering::Acquire) {
            return Err(fenced());
        }
        let reader = view
            .as_ref()
            .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
        Ok(read(reader))
    }

    // The caller holds the writer mutex. Construct the reader before taking the publication lock.
    pub(super) fn finish_online_commit<T>(&self, group: &Group, commit: Result<T>) -> Result<T> {
        let result = commit.and_then(|value| {
            let publish = || {
                let view = group.snapshot_reader()?;
                *self.published.lock().map_err(|_| lock_error())? = Some(view);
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

    // Only after admission has closed permanently and all online users have left.
    pub(super) fn retire_published_reader(&self) -> Result<()> {
        self.published.lock().map_err(|_| lock_error())?.take();
        Ok(())
    }
}

impl Snapshot {
    /// An admitted view belongs to one owner instance, even when another opens the same Group ID.
    pub fn belongs_to(&self, store: &Store) -> bool {
        Arc::ptr_eq(&self.inner, &store.inner)
    }
    pub fn space_stats(&self) -> Result<crate::device::SpaceStats> {
        self.reader.space_stats()
    }
    pub(super) fn from_reader(inner: Arc<Inner>, reader: SnapshotReader) -> Result<Self> {
        let memory = inner.reserve(VIEW_BYTES, Class::General)?;
        let mut admission = inner.admission.lock().map_err(|_| lock_error())?;
        if admission.views >= inner.budget.limits().max_read_views {
            return Err(Error::ResourceExhausted(
                "raw read-view limit reached".into(),
            ));
        }
        admission.views += 1;
        drop(admission);
        Ok(Self {
            tree: Tree::new(reader.root()),
            reader,
            _view_memory: memory,
            _permit: Permit::new(inner.clone(), Kind::View),
            inner,
        })
    }
    /// Fork this exact protected root, including during an owner drain. Never admits a newer root.
    pub fn try_clone(&self) -> Result<Self> {
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let mut admission = self
            .inner
            .admission
            .lock()
            .map_err(|_| super::lock_error())?;
        if admission.views >= self.inner.budget.limits().max_read_views {
            return Err(Error::ResourceExhausted(
                "raw read-view limit reached".into(),
            ));
        }
        admission.views += 1;
        drop(admission);
        Ok(Self {
            reader: self.reader.clone(),
            tree: self.tree,
            inner: self.inner.clone(),
            _view_memory: memory,
            _permit: Permit::new(self.inner.clone(), Kind::View),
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

    #[cfg(feature = "journal-pipeline-experiment")]
    pub(crate) fn matches_sorted<const N: usize>(
        &self,
        keys: &[&[u8]],
        expected: impl Fn(usize) -> [u8; N],
        matches: &mut [bool],
    ) -> Result<()> {
        let working =
            Tree::inline_batch_working_bytes(keys.len())? + crate::budget::BACKEND_WORKING_BYTES;
        if matches.len() != keys.len() {
            return Err(Error::InvalidArgument("point lookup output length differs"));
        }
        // The bitmap is bounded by MAX_INLINE_LOOKUPS, including repeated keys.
        const _: () = assert!(tree::MAX_INLINE_LOOKUPS <= u64::BITS as usize);
        let mut scalar = u64::MAX;
        match self.inner.reserve(working, Class::General) {
            Ok(_working) => {
                scalar = 0;
                self.tree.visit_sorted(self, keys, |i, value| {
                    matches[i] = match value {
                        tree::SortedValue::Missing => false,
                        tree::SortedValue::Inline(bytes) => {
                            // Match the owned point-read size cap without allocating a Value.
                            value_charge(bytes.len(), self.inner.budget.limits().max_result_bytes)?;
                            bytes == expected(i).as_slice()
                        }
                        tree::SortedValue::Overflow => {
                            scalar |= 1 << i;
                            false
                        }
                    };
                    Ok(())
                })?;
            }
            Err(Error::ResourceExhausted(_)) => {}
            Err(error) => return Err(error),
        }
        // Keep full legacy/packed validation and release sorted traversal scratch first.
        for (i, key) in keys.iter().enumerate() {
            if scalar & (1 << i) != 0 {
                matches[i] = self.get(key)?.as_deref() == Some(expected(i).as_slice());
            }
        }
        Ok(())
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(&self.tree, self, &self.inner, after, limit, false)
    }
    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(&self.tree, self, &self.inner, before, limit, true)
    }
    pub fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.inner.journal_segment_bytes(address)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        read_payload(&self.inner, &self.reader, address, output)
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
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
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

#[cfg(all(test, feature = "journal-pipeline-experiment"))]
mod sorted_match_tests {
    use super::*;
    use crate::{Limits, device::Group};
    use std::os::unix::fs::FileExt;

    #[test]
    fn sorted_matches_verify_packed_and_external_values_after_inline_comparisons() -> Result<()> {
        for packed in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("pool");
            let group = if packed {
                Group::create_image_with_packed_tree_pages(&path, 16 << 20)?
            } else {
                Group::create_image(&path, 16 << 20)?
            };
            let store = Store::new(
                group,
                Limits {
                    max_read_views: 1,
                    cache_bytes: 0,
                    ..Limits::default()
                },
            )?;
            store.transaction(|tx| {
                tx.put(b"inline", &[9; 64])?;
                tx.put(b"large", &[7; crate::PAGE_BYTES])
            })?;
            let snapshot = store.snapshot()?;
            let keys = [b"inline".as_slice(), b"inline", b"large", b"missing"];
            let expected = |index| if index == 0 { [9; 64] } else { [8; 64] };
            let mut matched = [true; 4];
            snapshot.matches_sorted(&keys, expected, &mut matched)?;
            assert_eq!(matched, [true, false, false, false]);
            assert_eq!(store.activity().read_views, 1);

            let root = snapshot.root().unwrap();
            let mut body = None;
            Tree::new(Some(root)).visit_pages(&snapshot, |address| {
                if address != root && body.is_none() {
                    body = Some(address);
                }
                Ok(())
            })?;
            let file = std::fs::OpenOptions::new().write(true).open(path)?;
            file.write_all_at(&[0xff], crate::format::physical(body.unwrap())?)?;
            file.sync_all()?;
            assert!(matches!(
                snapshot.matches_sorted(&keys, expected, &mut matched),
                Err(Error::Corruption(_))
            ));
            drop(snapshot);
            assert_eq!(store.activity().read_views, 0);
        }
        Ok(())
    }

    #[test]
    fn sorted_inline_match_respects_the_ordinary_point_result_cap() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("pool"), 16 << 20)?,
            Limits {
                max_result_bytes: ALLOCATION_OVERHEAD + 63,
                ..Limits::default()
            },
        )?;
        store.transaction(|tx| tx.put(b"inline", &[9; 64]))?;
        let snapshot = store.snapshot()?;
        assert!(matches!(
            snapshot.get(b"inline"),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            snapshot.matches_sorted(&[b"inline"], |_| [9; 64], &mut [false]),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }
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
    reader: &impl PageRead,
    inner: &Inner,
    after: Option<&[u8]>,
    limit: usize,
    reverse: bool,
) -> Result<Scan> {
    if limit == 0 || limit > tree::MAX_SCAN {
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
    let more = entries.len() == limit && next_row(reader, inner, &mut cursor)?.is_some();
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
