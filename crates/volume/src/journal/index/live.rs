//! Store-budgeted latest-key projection for short keys. The journal is authoritative.
use super::{Extent, Record, SLOTS, Shard, corrupt, decode};
use crate::{Error, Result, budget::MemoryLease};
use std::sync::RwLock;

pub(super) const KEY_BYTES: usize = 64;
const MAX_ENTRIES: usize = 2 * SLOTS as usize;

#[derive(Clone, Copy)]
pub(super) struct Key {
    bytes: [u8; KEY_BYTES],
    length: u8,
}

impl Key {
    pub(super) fn new(key: &[u8]) -> Self {
        let mut bytes = [0; KEY_BYTES];
        bytes[..key.len()].copy_from_slice(key);
        Self {
            bytes,
            length: key.len() as u8,
        }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}

struct Entry {
    sequence: u64,
    extent: Option<Extent>,
}

pub(super) struct Live {
    entries: Vec<(Key, Entry)>,
    sequence: u64,
    checkpointed: u64,
    _memory: MemoryLease,
}

impl Live {
    pub(super) fn replay(shard: &Shard) -> Result<RwLock<Self>> {
        let checkpointed = shard.state()?.checkpointed.sequence;
        let mut live = Self::empty(&shard.store, checkpointed)?;
        shard.visit_pending(|record| live.install(record, checkpointed))?;
        Ok(RwLock::new(live))
    }

    pub(super) fn empty(store: &crate::Store, checkpointed: u64) -> Result<Self> {
        // Only the uncheckpointed window is materialized, with no growth on publication.
        let budget = MAX_ENTRIES * size_of::<(Key, Entry)>() + size_of::<RwLock<Self>>();
        let memory = store.reserve_memory(budget)?;
        let mut live = Self {
            entries: Vec::new(),
            sequence: checkpointed,
            checkpointed,
            _memory: memory,
        };
        live.entries
            .try_reserve_exact(MAX_ENTRIES)
            .map_err(|_| Error::ResourceExhausted("live index allocation failed".into()))?;
        Ok(live)
    }

    pub(super) fn install(&mut self, record: &Record, checkpointed: u64) -> Result<()> {
        if self.sequence.checked_add(1) != Some(record.sequence()) {
            return Err(corrupt("out-of-order live index projection"));
        }
        self.prune(checkpointed);
        let edits = decode(record)?;
        let mut added = 0;
        for (key, _) in edits.into_iter().flatten() {
            if key.len() > KEY_BYTES {
                return Err(corrupt("key exceeds live index bound"));
            }
            added += usize::from(self.position(key).is_err());
        }
        if self.entries.len() + added > MAX_ENTRIES {
            return Err(corrupt("live index exceeded publication window"));
        }
        for (key, extent) in edits.into_iter().flatten() {
            let entry = Entry {
                sequence: record.sequence(),
                extent,
            };
            match self.position(key) {
                Ok(at) => self.entries[at].1 = entry,
                Err(at) => self.entries.insert(at, (Key::new(key), entry)),
            }
        }
        self.sequence = record.sequence();
        Ok(())
    }

    pub(super) fn get(&self, key: &[u8]) -> Option<Option<Extent>> {
        self.position(key).ok().map(|at| self.entries[at].1.extent)
    }

    fn position(&self, key: &[u8]) -> std::result::Result<usize, usize> {
        self.entries
            .binary_search_by(|(candidate, _)| candidate.as_slice().cmp(key))
    }

    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn covers(&self, start: u64, end: u64) -> bool {
        self.checkpointed <= start && self.sequence == end
    }

    pub(super) fn latest_after(&self, cut: u64) -> impl Iterator<Item = (Key, Option<Extent>)> {
        self.entries
            .iter()
            .filter(move |(_, entry)| entry.sequence > cut)
            .map(|(key, entry)| (*key, entry.extent))
    }

    pub(super) fn prune(&mut self, cut: u64) {
        if cut > self.checkpointed {
            self.entries.retain(|(_, entry)| entry.sequence > cut);
            self.checkpointed = cut;
        }
    }
}
