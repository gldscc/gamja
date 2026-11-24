//! 4 KiB-aligned stack and heap buffers charged to `MemoryLease`, plus bounded freelist pooling.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use super::DIRECT_ALIGN;
use crate::{Error, PAGE_BYTES, Result, Store, budget::MemoryLease};
use std::{
    alloc::{self, Layout},
    ops::{Deref, DerefMut},
    ptr::NonNull,
    sync::Mutex,
};

/// 4 KiB-aligned single page buffer on the stack (zero heap allocation, zero `unsafe`).
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPage(pub(crate) [u8; PAGE_BYTES]);

impl AlignedPage {
    pub(crate) const fn zeroed() -> Self {
        Self([0; PAGE_BYTES])
    }

    pub(crate) const fn from_array(bytes: [u8; PAGE_BYTES]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn into_inner(self) -> [u8; PAGE_BYTES] {
        self.0
    }
}

impl Deref for AlignedPage {
    type Target = [u8; PAGE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned contiguous two-page (8 KiB) buffer for dual-copy proofs, witnesses, and metadata pairs.
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPair(pub(crate) [u8; 2 * PAGE_BYTES]);

impl AlignedPair {
    pub(crate) const fn zeroed() -> Self {
        Self([0; 2 * PAGE_BYTES])
    }

    pub(crate) fn from_pair(page: &[u8; PAGE_BYTES]) -> Self {
        let mut pair = Self::zeroed();
        pair.0[..PAGE_BYTES].copy_from_slice(page);
        pair.0[PAGE_BYTES..].copy_from_slice(page);
        pair
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn split_pages(&self) -> (&[u8; PAGE_BYTES], &[u8; PAGE_BYTES]) {
        let (a, b) = self.0.split_at(PAGE_BYTES);
        (a.try_into().unwrap(), b.try_into().unwrap())
    }
}

impl Deref for AlignedPair {
    type Target = [u8; 2 * PAGE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPair {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned heap buffer optionally charged to a `Store::reserve_memory` `MemoryLease`.
pub(crate) struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    capacity: usize,
    _lease: Option<MemoryLease>,
}

// SAFETY: `AlignedBuf` uniquely owns its heap allocation (and optional `MemoryLease`),
// identical to `Box<[u8]>`, with no interior mutability or thread-local affinity.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references `&AlignedBuf` only permit immutable slice reads (`&[u8]`).
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    pub(crate) fn new_zeroed(len: usize, lease: Option<MemoryLease>) -> Result<Self> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple",
            ));
        }
        if lease.as_ref().is_some_and(|l| l.bytes() < len) {
            return Err(Error::InvalidArgument(
                "memory lease is smaller than direct I/O buffer",
            ));
        }
        let layout = Layout::from_size_align(len, DIRECT_ALIGN)
            .map_err(|_| Error::InvalidArgument("direct I/O buffer layout overflow"))?;
        // SAFETY: `layout.size() == len > 0` and `DIRECT_ALIGN == 4096` is a power of two.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            Error::ResourceExhausted("4 KiB aligned buffer allocation failed".into())
        })?;
        Ok(Self {
            ptr,
            len,
            capacity: len,
            _lease: lease,
        })
    }

    pub(crate) fn new_leased(store: &Store, len: usize) -> Result<Self> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple",
            ));
        }
        let lease = store.reserve_memory(len)?;
        Self::new_zeroed(len, Some(lease))
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn set_len(&mut self, len: usize) -> Result<()> {
        if len == 0 || len > self.capacity || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer active length must be a 4 KiB multiple within capacity",
            ));
        }
        self.len = len;
        Ok(())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes uniquely borrowed via `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(self.capacity, DIRECT_ALIGN)
            .expect("validated aligned buffer layout");
        // SAFETY: `self.ptr` was allocated with `alloc::alloc_zeroed(layout)` using the exact same
        // `self.capacity` and `DIRECT_ALIGN` and has not yet been deallocated.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), layout) };
    }
}

/// Lazy bounded freelist of 4 KiB-aligned leased buffers (zero bytes allocated at construction).
pub(crate) struct AlignedPool {
    max_buffers: usize,
    max_bytes: usize,
    state: Mutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    buffers: Vec<AlignedBuf>,
    bytes: usize,
}

impl AlignedPool {
    pub(crate) fn new(max_buffers: usize, max_bytes: usize) -> Self {
        Self {
            max_buffers,
            max_bytes,
            state: Mutex::new(PoolState::default()),
        }
    }

    pub(crate) fn checkout(&self, store: &Store, min_len: usize) -> Result<AlignedBuf> {
        let needed = min_len
            .max(DIRECT_ALIGN)
            .checked_next_multiple_of(DIRECT_ALIGN)
            .ok_or(Error::InvalidArgument("direct I/O buffer size overflow"))?;
        if let Ok(mut state) = self.state.lock()
            && let Some(pos) = state
                .buffers
                .iter()
                .position(|buf| buf.capacity() >= needed)
        {
            let mut buf = state.buffers.swap_remove(pos);
            state.bytes -= buf.capacity();
            buf.set_len(needed)?;
            return Ok(buf);
        }
        AlignedBuf::new_leased(store, needed)
    }

    pub(crate) fn checkin(&self, mut buf: AlignedBuf) {
        let cap = buf.capacity();
        if cap > self.max_bytes || self.max_buffers == 0 {
            return;
        }
        if let Ok(mut state) = self.state.lock()
            && state.buffers.len() < self.max_buffers
            && state.bytes.saturating_add(cap) <= self.max_bytes
        {
            let _ = buf.set_len(cap);
            state.bytes += cap;
            state.buffers.push(buf);
        }
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.buffers.clear();
            state.bytes = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.state.lock().map_or(0, |state| state.bytes)
    }
}

#[inline]
pub(crate) fn is_aligned_ptr(ptr: *const u8) -> bool {
    (ptr as usize).is_multiple_of(DIRECT_ALIGN)
}

#[inline]
pub(crate) fn is_aligned_range(offset: u64, len: usize) -> bool {
    offset.is_multiple_of(DIRECT_ALIGN as u64) && len.is_multiple_of(DIRECT_ALIGN)
}
