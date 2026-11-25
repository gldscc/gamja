use super::{Snapshot, read::reserve_cursor};
use crate::{Result, budget::Lease, tree};
use std::borrow::Borrow;

/// A sorted bounded-memory export. Keeps its source root protected until dropped.
/// Values may contain Addresses: copying these bytes is not a self-contained volume rebuild.
pub struct Export<S = Snapshot> {
    cursor: tree::Cursor,
    snapshot: S,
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
        Export::from_snapshot(self, after)
    }
}

impl<S: Borrow<Snapshot>> Export<S> {
    /// Walk an owned or borrowed admitted view without taking another read permit.
    pub fn from_snapshot(snapshot: S, after: Option<&[u8]>) -> Result<Self> {
        let view = snapshot.borrow();
        view.check_pin()?;
        let working = reserve_cursor(&view.inner)?;
        let cursor = view.tree.cursor(after)?;
        Ok(Self {
            cursor,
            snapshot,
            _working: working,
        })
    }
    pub fn generation(&self) -> u64 {
        self.snapshot().generation()
    }
    pub fn next_row(&mut self) -> Result<Option<Row>> {
        let view = self.snapshot.borrow();
        view.check_pin()?;
        super::read::next_row(view, &view.inner, &mut self.cursor)
    }
    pub fn snapshot(&self) -> &Snapshot {
        self.snapshot.borrow()
    }
}
