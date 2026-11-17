//! Owned record bytes keep their native reservation; no Snapshot or I/O admission escapes.
use super::*;
use std::{io, mem::size_of};
use volume::budget::MemoryLease;

/// Constructed only after the complete inline envelope and body digest are validated.
#[repr(transparent)]
pub(super) struct InlineOwner(pub(super) volume::Value);
const _: () = assert!(size_of::<InlineOwner>() == size_of::<volume::Value>());
const _: () = assert!(std::mem::align_of::<InlineOwner>() == std::mem::align_of::<volume::Value>());
impl AsRef<[u8]> for InlineOwner {
    fn as_ref(&self) -> &[u8] {
        &self.0[42..]
    }
}

pub(super) struct OwnedRecord {
    bytes: Vec<u8>,
    _memory: MemoryLease,
}
// Bytes::from_owner owns one refcounted box. Include its header, alignment and allocation margin.
const OWNER_BYTES: usize = size_of::<OwnedRecord>() + 2 * size_of::<usize>() + 128;
const _: () = assert!(OWNER_BYTES <= 512);
const LOAD_WORK_BYTES: usize = 2048;
#[cfg(test)]
std::thread_local! { static ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(super) fn allocation_attempts() -> usize {
    ALLOCATIONS.with(std::cell::Cell::get)
}
impl AsRef<[u8]> for OwnedRecord {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl OwnedRecord {
    pub(super) fn allocate(store: &Store, length: usize) -> Result<Self> {
        let mut memory = store.reserve_memory(length + OWNER_BYTES + LOAD_WORK_BYTES)?;
        let mut bytes = Vec::new();
        #[cfg(test)]
        if length != 0 {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
        }
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::ResourceExhausted("protocol record allocation failed".into()))?;
        let actual = bytes.capacity() + OWNER_BYTES + LOAD_WORK_BYTES;
        if actual != memory.bytes() {
            memory.resize(actual)?;
        }
        Ok(Self {
            bytes,
            _memory: memory,
        })
    }
    pub(super) fn writer(&mut self, length: usize) -> Bounded<'_> {
        Bounded {
            bytes: &mut self.bytes,
            length,
            overflowed: false,
        }
    }
    pub(super) fn finish(mut self) -> Result<contracts::StateValue> {
        if self.bytes.is_empty() {
            return Ok(contracts::StateValue::new());
        }
        let actual = self.bytes.capacity() + OWNER_BYTES;
        if actual != self._memory.bytes() {
            self._memory.resize(actual)?;
        }
        Ok(contracts::StateValue::from_owner(self))
    }
}
pub(super) struct Bounded<'a> {
    bytes: &'a mut Vec<u8>,
    length: usize,
    overflowed: bool,
}
impl Bounded<'_> {
    pub(super) fn overflowed(&self) -> bool {
        self.overflowed
    }
}
impl io::Write for Bounded<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.length.saturating_sub(self.bytes.len()) {
            self.overflowed = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protocol record exceeds declared length",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
