//! Baseline pre-copy, incremental delta transfer, and bounded batch flushing for COW relocation.

use super::super::*;
use super::CowRelocation;
use contracts::block::{
    BlockImport, MAX_RELOCATION_SECTORS, RelocationChange, RelocationImport, RelocationRow,
    RelocationTicket,
};
use std::cmp::Ordering;
use volume::{Snapshot, budget::MemoryLease};

impl CowRelocation<'_> {
    pub(super) fn copy_baseline(&mut self) -> Result<()> {
        let mut source = Sectors::at(
            &self.source,
            &self.scope,
            self.import.bytes,
            self.baseline.try_clone()?,
        )?;
        let mut rows = TargetRows {
            target: &*self.target,
            import: self.import,
            ticket: &self.ticket,
            after: None,
            rows: Vec::new().into_iter(),
        };
        let mut batch = Batch::new(self)?;
        let mut left = source.next()?;
        let mut right = rows.next()?;
        while left.is_some() || right.is_some() {
            let ordering = match (&left, &right) {
                (Some(a), Some(b)) => a.index.cmp(&b.index),
                (Some(_), None) => Ordering::Less,
                _ => Ordering::Greater,
            };
            match ordering {
                Ordering::Less => {
                    if let Some(sector) = left.take() {
                        batch.push(sector.index, Some(sector.page))?;
                    }
                    left = source.next()?;
                }
                Ordering::Greater => {
                    if let Some(r) = right.take() {
                        batch.push(r.index, None)?;
                    }
                    right = rows.next()?;
                }
                Ordering::Equal => {
                    if let (Some(sector), Some(r)) = (left.take(), right.take())
                        && blake3::hash(&sector.page).as_bytes() != &r.digest
                    {
                        batch.push(sector.index, Some(sector.page))?;
                    }
                    left = source.next()?;
                    right = rows.next()?;
                }
            }
        }
        self.sequence = batch.finish()?;
        self.check_import()
    }

    pub(super) fn apply_delta(&mut self, view: &Snapshot) -> Result<()> {
        let sectors = self.import.bytes / SECTOR_BYTES as u64;
        let mut frames = tier::ReadFrames::default();
        let mut batch = Batch::new(self)?;
        let slab = self.source.slab.as_ref();
        view.visit_prefix_changes(&self.baseline, self.scope.key(), &mut |key: &[u8],
                                                                          value: Option<
            &[u8],
        >| {
            let index = staging::sector_index(key)?;
            if index & tier::FRAME_FLAG != 0 {
                return Ok(());
            }
            if index >= sectors {
                return Err(Error::Corruption(
                    "Block pre-copy sector exceeds capacity".into(),
                ));
            }
            let page = if let Some(value) = value {
                let mut page = [0; SECTOR_BYTES];
                frames.sector(
                    view,
                    tier::SectorRead {
                        slab,
                        scope: &self.scope,
                        index,
                        limit: sectors,
                    },
                    value,
                    &mut page,
                )?;
                Some(page)
            } else {
                None
            };
            batch.push(index, page)
        })?;
        self.sequence = batch.finish()?;
        self.check_import()
    }
}

struct TargetRows<'a> {
    target: &'a dyn BlockImport,
    import: RelocationImport,
    ticket: &'a RelocationTicket,
    after: Option<u64>,
    rows: std::vec::IntoIter<RelocationRow>,
}

impl TargetRows<'_> {
    fn next(&mut self) -> Result<Option<RelocationRow>> {
        if let Some(row) = self.rows.next() {
            return Ok(Some(row));
        }
        if self.ticket.empty {
            return Ok(None);
        }
        let rows = self
            .target
            .import_rows(self.import, self.ticket.revision, self.after)?;
        if rows.len() > self.ticket.batch_sectors
            || rows
                .first()
                .is_some_and(|first| self.after.is_some_and(|after| first.index <= after))
            || rows.windows(2).any(|pair| pair[0].index >= pair[1].index)
            || rows
                .last()
                .is_some_and(|last| last.index >= self.import.bytes / SECTOR_BYTES as u64)
        {
            return Err(Error::Corruption(
                "invalid Block import cursor response".into(),
            ));
        }
        self.after = rows.last().map(|row| row.index);
        self.rows = rows.into_iter();
        Ok(self.rows.next())
    }
}

type Change = (u64, Option<[u8; SECTOR_BYTES]>);

struct Batch<'a> {
    operation: &'a CowRelocation<'a>,
    sequence: u64,
    changes: Vec<Change>,
    limit: usize,
    _budget: MemoryLease,
}

impl<'a> Batch<'a> {
    fn new(operation: &'a CowRelocation<'a>) -> Result<Self> {
        let limit = operation
            .ticket
            .batch_sectors
            .min(operation.source.max_io_bytes() / SECTOR_BYTES);
        if limit == 0 {
            return Err(Error::ResourceExhausted(
                "no Block copy buffer budget".into(),
            ));
        }
        let budget = operation.source.store.reserve_memory(
            limit * (size_of::<Change>() + size_of::<RelocationChange>())
                + operation.ticket.batch_sectors * size_of::<RelocationRow>(),
        )?;
        Ok(Self {
            operation,
            sequence: operation.sequence,
            changes: Vec::with_capacity(limit),
            limit,
            _budget: budget,
        })
    }

    fn push(&mut self, index: u64, page: Option<[u8; SECTOR_BYTES]>) -> Result<()> {
        self.changes.push((index, page));
        if self.changes.len() == self.limit {
            self.flush()?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<u64> {
        self.flush()?;
        Ok(self.sequence)
    }

    fn flush(&mut self) -> Result<()> {
        if !self.changes.is_empty() {
            let changes: Vec<_> = self
                .changes
                .iter()
                .map(|(index, page)| RelocationChange {
                    index: *index,
                    data: page.as_ref(),
                })
                .collect();
            let old_limit = MAX_RELOCATION_SECTORS / 2;
            match self.send(&changes) {
                Ok(sequence) => self.sequence = sequence,
                Err(error @ Error::ResourceExhausted(_)) if changes.len() > old_limit => {
                    // Retry only if durable progress proves the larger batch was not published.
                    let op = self.operation;
                    op.target
                        .check_import(op.import, op.ticket.revision, self.sequence)
                        .map_err(|_| error)?;
                    self.limit = old_limit;
                    for part in changes.chunks(self.limit) {
                        self.sequence = self.send(part)?;
                    }
                }
                Err(error) => return Err(error),
            }
            self.changes.clear();
        }
        Ok(())
    }

    fn send(&self, changes: &[RelocationChange<'_>]) -> Result<u64> {
        let next = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::conflict("Block import sequences exhausted"))?;
        let op = self.operation;
        op.target
            .import_batch(op.import, op.ticket.revision, next, changes)?;
        Ok(next)
    }
}
