//! Pre-copy a checkpointed source and publish only after reconciling its durable fence.
use super::*;
use contracts::block::{
    BlockImport, MAX_RELOCATION_SECTORS, RelocationChange, RelocationImport, RelocationRow,
    RelocationTicket,
};
use std::{cmp::Ordering, ops::Deref};
use volume::{Snapshot, budget::MemoryLease};

pub struct CowRelocation<'a> {
    source: Owner<'a, NativeBlockShard>,
    target: Owner<'a, dyn BlockImport + 'a>,
    runtime: Option<Arc<crate::approval::Runtime>>,
    access: Access,
    scope: Scope,
    import: RelocationImport,
    ticket: RelocationTicket,
    sequence: u64,
    baseline: Snapshot,
}

enum Owner<'a, T: ?Sized> {
    Borrowed(&'a T),
    Shared(Arc<T>),
}

impl<T: ?Sized> Deref for Owner<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Shared(owner) => owner,
        }
    }
}

impl NativeBlockShard {
    /// Prepare a COW destination while the old writer can still serve I/O.
    /// Retrying against the same Pools supersedes the previous copy and reconciles its data.
    pub fn prepare_cow_relocation<'a>(
        &'a self,
        target: &'a dyn BlockImport,
        access: Access,
    ) -> Result<CowRelocation<'a>> {
        self.prepare_cow_at(target, access, || Ok(()))
    }

    pub fn prepare_owned_cow_relocation(
        self: &Arc<Self>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<CowRelocation<'static>> {
        CowRelocation::prepare(
            Owner::Shared(self.clone()),
            Owner::Shared(target),
            None,
            access,
            || Ok(()),
        )
    }

    /// Resolve a lost cutover reply against the retired source and the exact destination.
    pub fn completed_cow_relocation(
        &self,
        target: &dyn BlockImport,
        access: Access,
    ) -> Result<Option<OwnerEpoch>> {
        let epoch = self.relocation_epoch(target, access.owner_epoch)?;
        let scope = self.access_scope(access)?;
        let view = self.store.snapshot()?;
        let state = self.load_state(view.get(scope.key())?)?;
        let outgoing = view.get(&scope.sector(OUTGOING))?;
        check_source(state, access, outgoing.as_deref(), &target.pool_id())?;
        if state.status != Status::Retired {
            return Ok(None);
        }
        match target.verify_relocation(
            access.volume,
            epoch,
            contracts::block::Relocation {
                source_pool: self.store.id(),
                bytes: state.bytes,
                writer_generation: access.attachment.generation,
            },
        ) {
            Ok(()) => Ok(Some(epoch)),
            Err(Error::Conflict(_) | Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn prepare_cow_at<'a>(
        &'a self,
        target: &'a dyn BlockImport,
        access: Access,
        boundary: impl FnOnce() -> Result<()>,
    ) -> Result<CowRelocation<'a>> {
        CowRelocation::prepare(
            Owner::Borrowed(self),
            Owner::Borrowed(target),
            None,
            access,
            boundary,
        )
    }
}

impl<'a> CowRelocation<'a> {
    pub(crate) fn prepare_shared(
        source: Arc<NativeBlockShard>,
        runtime: Arc<crate::approval::Runtime>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<CowRelocation<'static>> {
        CowRelocation::prepare(
            Owner::Shared(source),
            Owner::Shared(target),
            Some(runtime),
            access,
            || Ok(()),
        )
    }

    fn prepare(
        owner: Owner<'a, NativeBlockShard>,
        target: Owner<'a, dyn BlockImport + 'a>,
        runtime: Option<Arc<crate::approval::Runtime>>,
        access: Access,
        boundary: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let successor = owner.relocation_epoch(&*target, access.owner_epoch)?;
        let scope = owner.access_scope(access)?;
        if let Some(runtime) = &runtime {
            runtime.require_healthy()?;
            let shard = owner.shard();
            runtime.settle_pending_bounded(
                || {
                    runtime
                        .bound
                        .shared
                        .block
                        .has_pending_volume(shard, access.volume)
                },
                2 * volume::journal::SLOTS as usize,
            )?;
        }
        let baseline = owner.store.snapshot()?;
        let source = owner.load_state(baseline.get(scope.key())?)?;
        let outgoing = baseline.get(&scope.sector(OUTGOING))?;
        check_source(source, access, outgoing.as_deref(), &target.pool_id())?;
        let import = RelocationImport {
            volume: access.volume,
            epoch: successor,
            source_pool: owner.store.id(),
            bytes: source.bytes,
            attachment: access.attachment,
        };
        let ticket = target.begin_import(import, outgoing.is_some())?;
        if ticket.revision == 0 || !(1..=MAX_RELOCATION_SECTORS).contains(&ticket.batch_sectors) {
            return Err(Error::Corruption("invalid Block import ticket".into()));
        }
        let mut relocation = CowRelocation {
            source: owner,
            target,
            runtime,
            access,
            scope,
            import,
            ticket,
            sequence: 0,
            baseline,
        };
        boundary()?;
        relocation.copy_baseline()?;
        Ok(relocation)
    }
}

fn check_source(
    source: State,
    access: Access,
    outgoing: Option<&[u8]>,
    target: &[u8; 16],
) -> Result<()> {
    let live = matches!(source.status, Status::Attached | Status::Detached);
    if source.owner_epoch != access.owner_epoch
        || source.attachment != access.attachment
        || (live && outgoing.is_some())
        || (!live
            && (!matches!(source.status, Status::MovingOut | Status::Retired)
                || outgoing != Some(target)))
    {
        return Err(Error::conflict(
            "Block pre-copy does not match the source writer or destination",
        ));
    }
    Ok(())
}

impl CowRelocation<'_> {
    /// Once the source is fenced, the prepared copy can only be resumed or completed.
    pub fn check_abort(&self) -> Result<()> {
        if let Some(runtime) = &self.runtime {
            runtime.require_healthy()?;
        }
        let view = self.source.store.snapshot()?;
        let state = self.source.load_state(view.get(self.scope.key())?)?;
        if !matches!(state.status, Status::Attached | Status::Detached) {
            return Err(Error::conflict(
                "Block relocation must finish after fencing the source",
            ));
        }
        Ok(())
    }

    /// A failed pass consumes the handle. A new preparation reconciles committed staging data.
    pub fn catch_up(mut self) -> Result<Self> {
        if let Some(runtime) = &self.runtime {
            runtime.require_healthy()?;
            let shard = self.access.shard;
            let volume = self.access.volume;
            runtime.settle_pending_bounded(
                || runtime.bound.shared.block.has_pending_volume(shard, volume),
                2 * volume::journal::SLOTS as usize,
            )?;
        }
        let view = self.source.store.snapshot()?;
        let source = self.source.load_state(view.get(self.scope.key())?)?;
        let outgoing = view.get(&self.scope.sector(OUTGOING))?;
        check_source(
            source,
            self.access,
            outgoing.as_deref(),
            &self.target.pool_id(),
        )?;
        self.apply_delta(&view)?;
        self.baseline = view;
        Ok(self)
    }

    /// The caller drains the moving lane and its FLUSH obligations before calling finish.
    pub fn finish(self) -> Result<OwnerEpoch> {
        self.finish_at(|| Ok(()))
    }

    pub(super) fn finish_at(
        mut self,
        mut boundary: impl FnMut() -> Result<()>,
    ) -> Result<OwnerEpoch> {
        self.check_import()?;
        let key = self.scope.sector(OUTGOING);
        let dest = self.target.pool_id();
        let final_view = {
            let _barrier = match &self.runtime {
                Some(runtime) => {
                    runtime.require_healthy()?;
                    let guard = runtime.enter_barrier(crate::block::approval::volume_barrier(
                        self.access.shard,
                        self.access.volume,
                    ))?;
                    runtime.settle_pending(|| {
                        runtime
                            .bound
                            .shared
                            .block
                            .has_pending_volume(self.access.shard, self.access.volume)
                    })?;
                    Some(guard)
                }
                None => None,
            };
            self.source.store.transaction_wait(WRITE_WAIT, |tx| {
                let mut state = self.source.load_state(tx.get(self.scope.key())?)?;
                let outgoing = tx.get(&key)?;
                check_source(state, self.access, outgoing.as_deref(), &dest)?;
                if outgoing.is_none() {
                    state.status = Status::MovingOut;
                    tx.put(&key, &dest)?;
                    tx.put(self.scope.key(), &state.encode())?;
                }
                Ok(())
            })?;
            self.source.store.snapshot()?
        };
        boundary()?;
        self.apply_delta(&final_view)?;
        self.source
            .retire_donor(&self.scope, self.access.owner_epoch, dest)?;
        boundary()?;
        if let Err(error) =
            self.target
                .publish_import(self.import, self.ticket.revision, self.sequence)
        {
            self.target
                .verify_relocation(
                    self.import.volume,
                    self.import.epoch,
                    contracts::block::Relocation {
                        source_pool: self.import.source_pool,
                        bytes: self.import.bytes,
                        writer_generation: self.import.attachment.generation,
                    },
                )
                .map_err(|_| error)?;
        }
        Ok(self.import.epoch)
    }

    fn check_import(&self) -> Result<()> {
        self.target
            .check_import(self.import, self.ticket.revision, self.sequence)
    }

    fn copy_baseline(&mut self) -> Result<()> {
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

    fn apply_delta(&mut self, view: &Snapshot) -> Result<()> {
        let sectors = self.import.bytes / SECTOR_BYTES as u64;
        let mut frames = cold::ReadFrames::default();
        let mut batch = Batch::new(self)?;
        view.visit_prefix_changes(&self.baseline, self.scope.key(), &mut |key: &[u8],
                                                                          value: Option<
            &[u8],
        >| {
            let index = staging::sector_index(key)?;
            if index & cold::FRAME_FLAG != 0 {
                return Ok(());
            }
            if index >= sectors {
                return Err(Error::Corruption(
                    "Block pre-copy sector exceeds capacity".into(),
                ));
            }
            let page = if let Some(value) = value {
                let mut page = [0; SECTOR_BYTES];
                frames.sector(view, &self.scope, index, sectors, value, &mut page)?;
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
