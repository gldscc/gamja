use super::overlay_tx::{OverlayWriter, ScanBatch};
use crate::{Error, Result};
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};
use volume::budget::WriteCost;

pub(crate) trait KvWriteOps {
    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>>;
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&mut self, key: &[u8]) -> Result<()>;
    fn scan(&mut self, cursor: &[u8], reverse: bool, limit: usize) -> Result<ScanBatch>;
    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value>;
    fn write_budget(&self) -> (WriteCost, WriteCost);
    fn can_reuse_snapshot(
        &self,
        store: &volume::Store,
        generation: u64,
        root: Option<volume::Address>,
        namespace: &[u8],
    ) -> bool;
}

impl KvWriteOps for OverlayWriter<'_> {
    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        OverlayWriter::get(self, key)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        OverlayWriter::put(self, key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        OverlayWriter::delete(self, key)
    }

    fn scan(&mut self, cursor: &[u8], reverse: bool, limit: usize) -> Result<ScanBatch> {
        OverlayWriter::scan(self, cursor, reverse, limit)
    }

    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value> {
        OverlayWriter::retain_bytes(self, bytes)
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        (self.write_cost(), self.write_limit())
    }

    fn can_reuse_snapshot(
        &self,
        store: &volume::Store,
        generation: u64,
        root: Option<volume::Address>,
        namespace: &[u8],
    ) -> bool {
        let snapshot = self.snapshot();
        snapshot.belongs_to(store)
            && snapshot.generation() == generation
            && snapshot.root() == root
            && !self.has_pending_prefix(namespace)
    }
}

impl KvWriteOps for volume::Transaction<'_> {
    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        volume::Transaction::get(self, key)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        volume::Transaction::put(self, key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        volume::Transaction::delete(self, key)
    }

    fn scan(&mut self, cursor: &[u8], reverse: bool, limit: usize) -> Result<ScanBatch> {
        let scan = if reverse {
            volume::Transaction::scan_reverse(self, Some(cursor), limit)?
        } else {
            volume::Transaction::scan(self, Some(cursor), limit)?
        };
        Ok(ScanBatch::Volume(Arc::new(scan)))
    }

    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value> {
        volume::Transaction::retain_bytes(self, bytes)
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        (self.write_cost(), self.limits().write_limit())
    }

    fn can_reuse_snapshot(
        &self,
        store: &volume::Store,
        generation: u64,
        root: Option<volume::Address>,
        namespace: &[u8],
    ) -> bool {
        self.belongs_to(store)
            && self.generation() == generation
            && self.root() == root
            && !self.has_pending_prefix(namespace)
    }
}

pub(crate) enum WriterBackend<'db> {
    Overlay(OverlayWriter<'db>),
    Native(volume::Transaction<'db>),
}

impl<'db> Deref for WriterBackend<'db> {
    type Target = dyn KvWriteOps + 'db;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Overlay(overlay) => overlay,
            Self::Native(tx) => tx,
        }
    }
}

impl<'db> DerefMut for WriterBackend<'db> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Overlay(overlay) => overlay,
            Self::Native(tx) => tx,
        }
    }
}

impl WriterBackend<'_> {
    pub(super) fn abort_failed(self) -> Result<()> {
        if let Self::Native(transaction) = self {
            transaction.abort()?;
        }
        Err(Error::Conflict("native facade transaction failed".into()))
    }

    pub(super) fn commit_backend(self) -> Result<bool> {
        match self {
            Self::Overlay(overlay) => overlay.commit(),
            Self::Native(transaction) => {
                let prev_gen = transaction.generation();
                let next_gen = transaction.commit()?;
                Ok(next_gen != prev_gen)
            }
        }
    }
}
