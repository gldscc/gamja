mod read;

use super::super::Inner;
use crate::{
    Error, Result,
    budget::{Class, Lease},
    tree::{self, Mutation},
};
use std::collections::BTreeMap;

// Includes spare map-node capacity/allocation bookkeeping, not only bytes currently in entries.
const BASE_BYTES: usize = 4096;
const ENTRY_BYTES: usize = 256;
pub(super) struct Overlay {
    entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    lease: Lease,
    charged: usize,
}
impl Overlay {
    pub fn new(inner: &Inner) -> Result<Self> {
        Ok(Self {
            entries: BTreeMap::new(),
            lease: inner.reserve(BASE_BYTES, Class::General)?,
            charged: BASE_BYTES,
        })
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn get(&self, key: &[u8]) -> Option<&Option<Vec<u8>>> {
        self.entries.get(key)
    }
    pub(super) fn has_prefix(&self, prefix: &[u8]) -> bool {
        use std::ops::Bound::{Included, Unbounded};

        self.entries
            .range::<[u8], _>((Included(prefix), Unbounded))
            .next()
            .is_some_and(|(key, _)| key.starts_with(prefix))
    }

    pub fn mutations(&self) -> Vec<Mutation<'_>> {
        self.entries
            .iter()
            .map(|(key, value)| Mutation {
                key,
                value: value.as_deref(),
            })
            .collect()
    }
    fn resize(&mut self, inner: &Inner, bytes: usize) -> Result<()> {
        if bytes > self.lease.bytes() {
            self.lease
                .merge(inner.reserve(bytes - self.lease.bytes(), Class::General)?);
        } else {
            self.lease.resize(bytes)?;
        }
        Ok(())
    }
    pub fn set(&mut self, inner: &Inner, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if key.len() > tree::MAX_KEY_BYTES
            || value.is_some_and(|value| value.len() > tree::MAX_VALUE_BYTES)
        {
            return Err(Error::InvalidArgument(
                "raw overlay key/value exceeds tree limits".into(),
            ));
        }
        let old = self.entries.get(key);
        if old.is_some_and(|old| old.as_deref() == value) {
            return Ok(());
        }
        let exists = old.is_some();
        let old_value = old
            .and_then(|value| value.as_ref())
            .map_or(0, Vec::capacity);
        let added_key = if exists { 0 } else { key.len() + ENTRY_BYTES };
        let added_value = value.map_or(0, <[u8]>::len);
        let peak = self
            .charged
            .checked_add(added_key)
            .and_then(|n| n.checked_add(added_value))
            .and_then(|n| n.checked_add(128))
            .ok_or_else(crate::budget::exhausted)?;
        self.resize(inner, peak)?;
        let new_value = value.map(<[u8]>::to_vec);
        let capacity = new_value.as_ref().map_or(0, Vec::capacity);
        if let Some(slot) = self.entries.get_mut(key) {
            let previous = std::mem::replace(slot, new_value);
            drop(previous);
            self.charged = self.charged - old_value + capacity;
        } else {
            let key = key.to_vec();
            self.charged = self
                .charged
                .checked_add(key.capacity() + ENTRY_BYTES + capacity)
                .ok_or_else(crate::budget::exhausted)?;
            self.entries.insert(key, new_value);
        }
        self.resize(inner, self.charged)
    }
}
