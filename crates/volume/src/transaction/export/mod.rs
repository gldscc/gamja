use super::{Snapshot, reserve_working};
use crate::{Result, budget::Lease, tree};

/// A sorted bounded-memory export. Keeps its source root protected until dropped.
/// Values may contain Addresses: copying these bytes is not a self-contained volume rebuild.
pub struct Export {
    cursor: tree::Cursor,
    snapshot: Snapshot,
    _working: Lease,
}
pub struct Row {
    pub(super) key: Vec<u8>,
    pub(super) value: Vec<u8>,
    pub(super) lease: Lease,
}
impl Row {
    pub fn key(&self) -> &[u8] {
        &self.key
    }
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl Snapshot {
    pub fn export(self, after: Option<&[u8]>) -> Result<Export> {
        let working = reserve_working(&self.inner)?;
        let cursor = self.tree.cursor(after)?;
        Ok(Export {
            cursor,
            snapshot: self,
            _working: working,
        })
    }
}
impl Export {
    pub fn generation(&self) -> u64 {
        self.snapshot.generation()
    }
    pub fn next_row(&mut self) -> Result<Option<Row>> {
        super::read::next_row(&self.snapshot, &self.snapshot.inner, &mut self.cursor)
    }
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
}
