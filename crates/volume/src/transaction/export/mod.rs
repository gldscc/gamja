use super::{Snapshot, read::reserve_cursor};
use crate::{Result, budget::Lease, tree};
use std::borrow::Borrow;

/// A sorted bounded-memory export. Keeps its source root protected until dropped.
/// Values may contain Addresses: copying these bytes is not a self-contained volume rebuild.
pub struct Export<S = Snapshot> {
    cursor: tree::Cursor,
    last_overlay_key: Option<Vec<u8>>,
    stored: Option<Row>,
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
            last_overlay_key: after.map(<[u8]>::to_vec),
            stored: None,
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
        if view.overlay.is_empty() {
            return super::read::next_row(view, &view.inner, &mut self.cursor);
        }
        let overlay_next = view
            .overlay
            .range_scan(self.last_overlay_key.as_deref(), false)
            .next();
        if self.stored.is_none() {
            self.stored =
                super::read::next_row_where(view, &view.inner, &mut self.cursor, |key| {
                    !view.overlay.contains_key(key)
                })?;
        }
        match (overlay_next, self.stored.take()) {
            (Some((key, value)), Some(stored_row)) => {
                if key < stored_row.key.as_slice() {
                    self.stored = Some(stored_row);
                    let row = super::read::retain_row(&view.inner, key, value)?;
                    self.last_overlay_key = Some(row.key.clone());
                    Ok(Some(row))
                } else {
                    Ok(Some(stored_row))
                }
            }
            (Some((key, value)), None) => {
                let row = super::read::retain_row(&view.inner, key, value)?;
                self.last_overlay_key = Some(row.key.clone());
                Ok(Some(row))
            }
            (None, Some(stored_row)) => Ok(Some(stored_row)),
            (None, None) => Ok(None),
        }
    }
    pub fn snapshot(&self) -> &Snapshot {
        self.snapshot.borrow()
    }
}
