//! Constant-memory upper bound for a sorted bulk rewrite, including checked overflow pages.
use super::{MAX_KEY_BYTES, MAX_VALUE_BYTES, codec, node::INLINE, overflow};
use crate::{Address, Error, PAGE_BYTES, Result};
#[derive(Debug, Default, Clone, Copy)]
pub struct BulkEstimate {
    entries: u64,
    leaf_bytes: u64,
    overflow_pages: u64,
}
impl BulkEstimate {
    pub fn add(&mut self, key_len: usize, value_len: usize) -> Result<()> {
        if key_len > MAX_KEY_BYTES || value_len > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "bulk estimate input exceeds tree limits".into(),
            ));
        }
        let key = if key_len <= INLINE {
            key_len
        } else {
            self.add_overflow(key_len)?;
            32 + Address::ENCODED_BYTES
        };
        let value = if value_len <= INLINE {
            value_len
        } else if value_len == PAGE_BYTES {
            self.overflow_pages = self.overflow_pages.checked_add(1).ok_or_else(exhausted)?;
            Address::ENCODED_BYTES + 32
        } else {
            self.add_overflow(value_len)?;
            Address::ENCODED_BYTES
        };
        self.add_encoded(3 + key + 5 + value, 0)
    }
    pub(super) fn add_encoded(&mut self, length: usize, copied_pages: usize) -> Result<()> {
        self.entries = self.entries.checked_add(1).ok_or_else(exhausted)?;
        let leaf_entry = (length as u64).checked_add(3).ok_or_else(exhausted)?;
        self.leaf_bytes = self
            .leaf_bytes
            .checked_add(leaf_entry)
            .ok_or_else(exhausted)?;
        self.overflow_pages = self
            .overflow_pages
            .checked_add(copied_pages as u64)
            .ok_or_else(exhausted)?;
        Ok(())
    }
    fn add_overflow(&mut self, len: usize) -> Result<()> {
        self.overflow_pages = self
            .overflow_pages
            .checked_add(len.div_ceil(overflow::DATA) as u64)
            .ok_or_else(exhausted)?;
        Ok(())
    }
    pub fn entries(&self) -> u64 {
        self.entries
    }
    pub fn pages_upper_bound(&self) -> Result<u64> {
        if self.entries == 0 {
            return Ok(0);
        }
        // Every flushed nonfinal leaf fails leaf_encoded_bytes(c + 1, kv + s) > BODY_BYTES,
        // so kv + 3*c > BODY_BYTES - 31 - (max_entry + 3). Branch fanout is at least 14.
        let min_leaf = codec::BODY_BYTES - 31 - (3 + INLINE + 5 + INLINE + 3);
        let mut nodes = self
            .leaf_bytes
            .div_ceil(min_leaf as u64)
            .min(self.entries)
            .max(1);
        let mut pages = self
            .overflow_pages
            .checked_add(nodes)
            .ok_or_else(exhausted)?;
        let min_fanout = codec::BODY_BYTES / (3 + INLINE + Address::ENCODED_BYTES);
        while nodes > 1 {
            nodes = nodes.div_ceil(min_fanout as u64);
            pages = pages.checked_add(nodes).ok_or_else(exhausted)?;
        }
        Ok(pages)
    }
}
fn exhausted() -> Error {
    Error::ResourceExhausted("bulk rewrite estimate overflow".into())
}
