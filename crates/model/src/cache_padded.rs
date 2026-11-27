//! Cache-line padding wrapper to prevent false sharing across CPU cores.

#![forbid(unsafe_code)]

use std::ops::{Deref, DerefMut};

/// Target cache-line alignment in bytes (`128` on Apple/ARM64 M-series & modern AArch64,
/// `64` on x86_64 and other architectures).
#[cfg(target_arch = "aarch64")]
pub const CACHE_LINE_ALIGN: usize = 128;

/// Target cache-line alignment in bytes (`128` on AArch64, `64` otherwise).
#[cfg(not(target_arch = "aarch64"))]
pub const CACHE_LINE_ALIGN: usize = 64;

/// Pads and aligns `T` to [`CACHE_LINE_ALIGN`] bytes to eliminate cross-core false sharing
/// on contended atomic counters, sharded locks, and router slots.
#[cfg_attr(target_arch = "aarch64", repr(align(128)))]
#[cfg_attr(not(target_arch = "aarch64"), repr(align(64)))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    /// Wraps `value` in a cache-line-aligned container.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Unwraps the inner value.
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> From<T> for CachePadded<T> {
    #[inline]
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        mem::{align_of, size_of},
        sync::atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn cache_padded_matches_target_cache_line_alignment() {
        assert_eq!(align_of::<CachePadded<AtomicU64>>(), CACHE_LINE_ALIGN);
        assert!(size_of::<CachePadded<AtomicU64>>() >= CACHE_LINE_ALIGN);

        let mut padded = CachePadded::new(AtomicU64::new(7));
        assert_eq!(padded.load(Ordering::Relaxed), 7);
        *padded.get_mut() = 11;
        assert_eq!(padded.into_inner().into_inner(), 11);

        let from_val = CachePadded::from(42u64);
        assert_eq!(*from_val, 42);
    }
}
