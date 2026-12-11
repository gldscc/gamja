use super::{
    RawWriter, ReadContext,
    overlay_tx::{OverlayWriter, ScanBatch},
};
use crate::{Error, Result};
use std::{
    cell::Cell,
    ops::{Bound, Deref, DerefMut},
    sync::Arc,
};
use volume::budget::WriteCost;

pub trait RawKv {
    fn store_id(&self) -> [u8; 16];
    fn store_generation(&self) -> u64;
    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>>;
    fn assert_absent(&mut self, key: &[u8]) -> Result<()>;
    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()>;
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&mut self, key: &[u8]) -> Result<()>;
    /// Return a bounded, lease-retaining page. Borrow its entries while the
    /// page is alive and drop it to return its memory budget.
    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<volume::Scan>;
    fn attach_commit_guard(&mut self, guard: Box<dyn volume::CommitGuard>);
}

impl RawKv for OverlayWriter<'_> {
    fn store_id(&self) -> [u8; 16] {
        self.id()
    }

    fn store_generation(&self) -> u64 {
        self.generation()
    }

    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        OverlayWriter::get(self, key)
    }

    fn assert_absent(&mut self, key: &[u8]) -> Result<()> {
        OverlayWriter::assert_absent(self, key)
    }

    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()> {
        OverlayWriter::assert_eq(self, key, expected)
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        OverlayWriter::put(self, key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        OverlayWriter::delete(self, key)
    }

    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<volume::Scan> {
        OverlayWriter::scan(self, &[], after, Bound::Unbounded, false, limit)
    }

    fn attach_commit_guard(&mut self, guard: Box<dyn volume::CommitGuard>) {
        OverlayWriter::attach_commit_guard(self, guard);
    }
}

impl RawKv for volume::Transaction<'_> {
    fn store_id(&self) -> [u8; 16] {
        self.id()
    }

    fn store_generation(&self) -> u64 {
        self.generation()
    }

    fn get(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        volume::Transaction::get(self, key)
    }

    fn assert_absent(&mut self, key: &[u8]) -> Result<()> {
        if volume::Transaction::get(self, key)?.is_some() {
            return Err(Error::Conflict("kv transaction precondition failed".into()));
        }
        Ok(())
    }

    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()> {
        if volume::Transaction::get(self, key)?.as_deref() != Some(expected) {
            return Err(Error::Conflict("kv transaction precondition failed".into()));
        }
        Ok(())
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        volume::Transaction::put(self, key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        volume::Transaction::delete(self, key)
    }

    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<volume::Scan> {
        volume::Transaction::scan(self, after, limit)
    }

    fn attach_commit_guard(&mut self, guard: Box<dyn volume::CommitGuard>) {
        volume::Transaction::attach_commit_guard(self, guard);
    }
}

pub(crate) trait KvWriteOps: RawKv {
    fn scan(
        &mut self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch>;
    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value>;
    fn write_budget(&self) -> (WriteCost, WriteCost);
    fn read_registry(&mut self, key: &[u8]) -> Result<Option<crate::encoding::Registry>>;
    fn read_shard_delta(&mut self, key: &[u8]) -> Result<i64>;
    fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)>;
}

impl KvWriteOps for OverlayWriter<'_> {
    fn scan(
        &mut self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch> {
        OverlayWriter::scan(self, prefix, Some(cursor), opposite, reverse, limit)
            .map(ScanBatch::from)
    }

    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value> {
        OverlayWriter::retain_bytes(self, bytes)
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        (self.write_cost(), self.write_limit())
    }

    fn read_registry(&mut self, key: &[u8]) -> Result<Option<crate::encoding::Registry>> {
        OverlayWriter::get_with(self, key, crate::encoding::Registry::decode)
    }

    fn read_shard_delta(&mut self, key: &[u8]) -> Result<i64> {
        Ok(OverlayWriter::get_with(self, key, crate::encoding::decode_shard_delta)?.unwrap_or(0))
    }

    fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        OverlayWriter::load_shard_deltas(self, delta_prefix)
    }
}

impl KvWriteOps for volume::Transaction<'_> {
    fn scan(
        &mut self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch> {
        let scan = volume::Transaction::scan_prefix_bounded(
            self,
            prefix,
            Some(cursor),
            opposite,
            reverse,
            limit,
        )?;
        Ok(ScanBatch::from(scan))
    }

    fn retain_bytes(&self, bytes: &[u8]) -> Result<volume::Value> {
        volume::Transaction::retain_bytes(self, bytes)
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        (self.write_cost(), self.limits().write_limit())
    }

    fn read_registry(&mut self, key: &[u8]) -> Result<Option<crate::encoding::Registry>> {
        volume::Transaction::get(self, key)?
            .map(|raw| crate::encoding::Registry::decode(raw.as_slice()))
            .transpose()
    }

    fn read_shard_delta(&mut self, key: &[u8]) -> Result<i64> {
        match volume::Transaction::get(self, key)? {
            Some(raw) => crate::encoding::decode_shard_delta(raw.as_slice()),
            None => Ok(0),
        }
    }

    fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        if !volume::Transaction::may_contain_prefix(self, delta_prefix) {
            return Ok((0, Vec::new()));
        }
        let mut sum = 0i128;
        let mut keys = Vec::new();
        volume::PageCursorIter::from_fetcher(
            delta_prefix,
            crate::database::WRITE_SHARDS,
            |after: Option<&[u8]>, limit: usize| {
                volume::Transaction::scan(self, Some(after.unwrap_or(delta_prefix)), limit)
            },
        )
        .visit(|key, val| {
            sum += crate::encoding::decode_shard_delta(val)? as i128;
            keys.push(key.to_vec());
            Ok(())
        })?;
        Ok((sum, keys))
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
    pub(super) fn as_raw_kv_mut(&mut self) -> &mut dyn RawKv {
        match self {
            Self::Overlay(overlay) => overlay,
            Self::Native(tx) => tx,
        }
    }

    pub(super) fn abort_failed(self) -> Result<()> {
        if let Self::Native(transaction) = self {
            transaction.abort()?;
        }
        Err(Error::Conflict("native facade transaction failed".into()))
    }

    pub(super) fn commit_backend_checked(self) -> Result<bool> {
        match self {
            Self::Overlay(overlay) => overlay.commit_checked(),
            Self::Native(transaction) => transaction.commit().map(|_| true),
        }
    }
}

pub(super) struct CallbackGuard<'a> {
    pub(super) failed: &'a Cell<bool>,
    pub(super) armed: bool,
}

impl Drop for CallbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.set(true);
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static SOURCE_SCAN_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn source_scan_calls() -> usize {
    SOURCE_SCAN_CALLS.with(Cell::get)
}

pub(crate) enum Source<'table, 'db> {
    Read(Arc<ReadContext>),
    Write(&'table RawWriter<'db>),
}

impl Source<'_, '_> {
    pub fn get(&self, key: &[u8]) -> Result<Option<volume::Value>> {
        match self {
            Self::Read(context) => context.snapshot.get(key),
            Self::Write(writer) => writer.transaction_ref()?.get(key),
        }
    }

    pub fn scan(
        &self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<ScanBatch> {
        #[cfg(test)]
        SOURCE_SCAN_CALLS.with(|calls| calls.set(calls.get() + 1));
        let batch = match self {
            Self::Read(context) => {
                let scan = context.snapshot.scan_prefix_bounded(
                    prefix,
                    Some(cursor),
                    opposite,
                    reverse,
                    limit,
                )?;
                ScanBatch::from(scan)
            }
            Self::Write(writer) => writer
                .transaction_ref()?
                .scan(prefix, cursor, opposite, reverse, limit)?,
        };
        Ok(batch)
    }

    pub fn retain(&self, bytes: &[u8]) -> Result<volume::Value> {
        match self {
            Self::Read(context) => context.snapshot.retain_bytes(bytes),
            Self::Write(writer) => writer.transaction_ref()?.retain_bytes(bytes),
        }
    }
}
