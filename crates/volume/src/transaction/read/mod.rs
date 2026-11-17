use std::{fmt, mem::size_of, ops::Deref, sync::Arc};

use super::{Inner, Kind, Permit, Store, lock_error, reserve_working};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, Lease, VIEW_BYTES},
    device::SnapshotReader,
    page::PageRead,
    tree::{self, Tree},
};

pub(super) const ALLOCATION_OVERHEAD: usize = 128;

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
        let group = self.inner.group.lock().map_err(|_| lock_error())?;
        let reader = group.snapshot_reader()?;
        let tree = Tree::new(reader.root());
        drop(group);
        Ok(Snapshot {
            reader,
            tree,
            inner: self.inner.clone(),
            _view_memory: memory,
            _permit: permit,
        })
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
            _permit: Permit {
                inner: inner.clone(),
                kind: Kind::View,
            },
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
            _permit: Permit {
                inner: self.inner.clone(),
                kind: Kind::View,
            },
        })
    }
    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        retain_value(&self.inner, bytes)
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
    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        let _working = reserve_working(&self.inner)?;
        collect_scan(&self.tree, self, &self.inner, after, limit, false)
    }
    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        let _working = reserve_working(&self.inner)?;
        collect_scan(&self.tree, self, &self.inner, before, limit, true)
    }
    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let started = std::time::Instant::now();
        let result = self.read_measured(address, output);
        self.inner.metrics.observe(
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
    fn read_measured(&self, address: Address, output: &mut [u8]) -> Result<()> {
        if output.len() > self.inner.budget.limits().max_transfer_bytes {
            return Err(Error::InvalidArgument(
                "raw read transfer exceeds configured bound",
            ));
        }
        let _working = self
            .inner
            .reserve(PAGE_BYTES + ALLOCATION_OVERHEAD, Class::General)?;
        self.reader.read_at(address, output)
    }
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
        let charged = length
            .checked_add(ALLOCATION_OVERHEAD)
            .ok_or_else(crate::budget::exhausted)?;
        if charged > budget.limits().max_result_bytes {
            return Err(crate::budget::exhausted());
        }
        reserved = Some(inner.reserve(charged, Class::General)?);
        Ok(())
    })?;
    match bytes {
        None => Ok(None),
        Some(bytes) => {
            let mut lease = reserved
                .ok_or_else(|| Error::Corruption("missing tree value reservation".into()))?;
            let charged = bytes
                .capacity()
                .checked_add(ALLOCATION_OVERHEAD)
                .ok_or_else(crate::budget::exhausted)?;
            if charged > budget.limits().max_result_bytes {
                return Err(crate::budget::exhausted());
            }
            lease.resize(charged)?;
            Ok(Some(Value {
                bytes,
                _lease: lease,
            }))
        }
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
