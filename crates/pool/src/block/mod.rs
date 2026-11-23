//! A durable Volume-backed block owner. Bind independent shards to independent stores.

mod admin;
mod cold;
mod format;
mod journal;
mod migration;
mod pair;
#[cfg(feature = "journal-pipeline-experiment")]
mod pipeline;
mod scope;
mod selection;

pub use cold::{ColdConfig, ColdStats};
pub use migration::{CowRelocation, RelocationAdmin};
pub use selection::JournalChoice;

use contracts::{
    block::{
        Access, Attachment, BlockOwner, BufferedSectorWrite, MAX_BLOCK_IO_BYTES,
        ReadySectorPairing, ReadySectorWrite, SECTOR_BYTES, VolumeId, checked_end,
    },
    routing::{OwnerEpoch, ShardId},
};
use format::{SCOPE_BYTES, SECTOR_KEY_BYTES, Scope, State, Status, load};
use model::{Error, Result, io::PairApproval};
use std::{
    path::Path,
    sync::{Arc, RwLockWriteGuard},
    time::Duration,
};
use volume::{Store, Transaction, Value};

const WRITE_WAIT: Duration = Duration::from_secs(2);

enum WriterTransition {
    Attach,
    Revoke,
}

pub(crate) fn has_owner_records(store: &Store) -> Result<bool> {
    let page = store.scan(Some(format::PREFIX), 1)?;
    if page
        .entries
        .first()
        .is_some_and(|(key, _)| key.starts_with(format::PREFIX))
    {
        return Ok(true);
    }
    Ok(
        volume::journal::Shard::has_binding(store, journal::LINEAR_BINDING)?
            || volume::journal::Shard::has_binding(store, journal::SEGMENTED_BINDING)?,
    )
}

/// Provisioning and attachment methods are for the trusted control plane.
/// The Store's local lock does not establish ownership across different devices.
pub struct NativeBlockShard {
    store: Arc<Store>,
    shard: ShardId,
    scope_cache: scope::ScopeCache,
    pairs: Option<pair::Lane>,
    journal: Option<journal::Journal>,
    cold: Option<cold::Runtime>,
    standalone_attachment_recovery: bool,
    #[cfg(feature = "journal-pipeline-experiment")]
    pipeline: Option<pipeline::Journal>,
}

impl NativeBlockShard {
    pub fn new(store: Arc<Store>, shard: ShardId) -> Self {
        Self {
            store,
            shard,
            scope_cache: scope::ScopeCache::default(),
            pairs: None,
            journal: None,
            cold: None,
            standalone_attachment_recovery: false,
            #[cfg(feature = "journal-pipeline-experiment")]
            pipeline: None,
        }
    }

    /// Open the owner against the same durable backend for provisioning and serving.
    pub fn open(store: Arc<Store>, shard: ShardId, journal: JournalChoice<'_>) -> Result<Self> {
        let owner = Self::new(store, shard);
        match journal {
            JournalChoice::Direct => Ok(owner),
            JournalChoice::Sector(path) => owner.with_sector_journal(path),
            #[cfg(feature = "journal-pipeline-experiment")]
            JournalChoice::Pipeline(path) => owner.with_pipeline_journal(path),
        }
    }

    pub fn with_cold_storage(mut self, config: ColdConfig) -> Result<Self> {
        if self.uses_journal() {
            return Err(Error::InvalidArgument(
                "Cold Block storage requires a direct COW owner",
            ));
        }
        self.cold = Some(cold::Runtime::new(&self, config)?);
        Ok(self)
    }

    /// The standalone COW server has no concurrent Files or object frontends on this
    /// Store. Its existing background worker may reclaim space after a refused grant.
    pub fn with_standalone_attachment_recovery(mut self) -> Self {
        self.standalone_attachment_recovery = !self.uses_journal();
        self
    }

    pub fn cold_stats(&self) -> Option<ColdStats> {
        self.cold.as_ref().and_then(cold::Runtime::stats)
    }

    pub fn with_coalesced_writes(self) -> Self {
        self.coalesce_ready_writes(false)
    }

    pub fn with_cross_volume_coalescing(self) -> Self {
        self.coalesce_ready_writes(true)
    }

    fn coalesce_ready_writes(mut self, cross_volume: bool) -> Self {
        #[cfg(feature = "journal-pipeline-experiment")]
        if self.pipeline.is_some() {
            return self;
        }
        let cost = volume::budget::WriteCost {
            operations: 3,
            bytes: SCOPE_BYTES + 2 * (SECTOR_KEY_BYTES + SECTOR_BYTES),
        };
        if self.journal.as_ref().map_or_else(
            || cost.fits(self.store.limits().write_limit()),
            journal::Journal::supports_pair,
        ) && self.max_io_bytes() >= SECTOR_BYTES
        {
            let cross_volume = cross_volume
                && self.journal.is_none()
                && (volume::budget::WriteCost {
                    operations: 4,
                    bytes: 2 * (SCOPE_BYTES + SECTOR_KEY_BYTES + SECTOR_BYTES),
                })
                .fits(self.store.limits().write_limit());
            self.pairs = Some(pair::Lane::new(cross_volume));
        }
        self
    }

    pub fn with_sector_journal(mut self, path: &Path) -> Result<Self> {
        if self.uses_journal() {
            return Err(Error::InvalidArgument(
                "block journal is already configured",
            ));
        }
        if self.cold.is_some() {
            return Err(Error::InvalidArgument(
                "Cold Block storage requires a direct COW owner",
            ));
        }
        self.journal = Some(journal::Journal::open(
            self.store.clone(),
            self.shard,
            path,
        )?);
        self.pairs = None;
        Ok(self)
    }

    pub fn with_pipeline_journal(self, path: &Path) -> Result<Self> {
        if self.cold.is_some() {
            return Err(Error::InvalidArgument(
                "Cold Block storage requires a direct COW owner",
            ));
        }
        #[cfg(feature = "journal-pipeline-experiment")]
        {
            let mut owner = self;
            if owner.uses_journal() {
                return Err(Error::InvalidArgument(
                    "block journal is already configured",
                ));
            }
            owner.pipeline = Some(pipeline::Journal::open(
                owner.store.clone(),
                owner.shard,
                path,
            )?);
            owner.pairs = None;
            Ok(owner)
        }
        #[cfg(not(feature = "journal-pipeline-experiment"))]
        {
            let _ = path;
            Err(Error::InvalidArgument(selection::PIPELINE_FEATURE_REQUIRED))
        }
    }

    fn uses_journal(&self) -> bool {
        #[cfg(feature = "journal-pipeline-experiment")]
        if self.pipeline.is_some() {
            return true;
        }
        self.journal.is_some()
    }

    pub fn with_projected_checkpoint(mut self) -> Self {
        if let Some(journal) = &mut self.journal {
            journal.projected_checkpoint = true;
        }
        self
    }

    pub fn with_background_checkpoint(mut self) -> Self {
        if let Some(journal) = &mut self.journal {
            journal.projected_checkpoint = true;
            journal.background_checkpoint = true;
        }
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &mut self.pipeline {
            journal.background_checkpoint = journal.uses_grouped_approvals();
        }
        self
    }

    pub fn try_sector_publication_sequences(&self) -> Option<(u64, u64)> {
        self.journal.as_ref()?.index.try_publication_sequences()
    }

    pub fn ordered_checkpoint_preparations(&self) -> u64 {
        self.journal
            .as_ref()
            .map_or(0, |journal| journal.index.ordered_checkpoint_preparations())
    }

    pub fn pipeline_transitions(&self) -> u64 {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.transitions();
        }
        0
    }

    pub fn pipeline_reuse_status(&self) -> Option<volume::journal::PipelineReuseStatus> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.reuse_status();
        }
        None
    }

    fn admin_gate(&self) -> Result<Option<RwLockWriteGuard<'_, ()>>> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.write_gate().map(Some);
        }
        self.journal
            .as_ref()
            .map(journal::Journal::write_gate)
            .transpose()
    }

    pub fn reclaim_sector_segments(&self) -> Result<u64> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if self.pipeline.is_some() {
            return Err(Error::InvalidArgument(
                "pipeline journal reuses the file at the cycle boundary",
            ));
        }
        self.journal
            .as_ref()
            .ok_or(Error::InvalidArgument("block journal is disabled"))?
            .reclaim()
    }

    fn load_state(&self, value: Option<Value>) -> Result<State> {
        let state = load(value)?;
        if state.journal != self.uses_journal() {
            return Err(Error::Conflict(
                "block volume requires its original storage mode".into(),
            ));
        }
        Ok(state)
    }

    /// Register logical capacity on this owner. Physical reservation belongs to the caller.
    pub fn create_volume(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        bytes: u64,
    ) -> Result<()> {
        if owner_epoch.0 == 0 || bytes == 0 || !bytes.is_multiple_of(SECTOR_BYTES as u64) {
            return Err(Error::InvalidArgument(
                "invalid block shard size or owner epoch",
            ));
        }
        let scope = Scope::new(self.shard, volume)?;
        let _gate = self.admin_gate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            if let Some(value) = tx.get(scope.key())? {
                let state = self.load_state(Some(value))?;
                state.check_owner(owner_epoch)?;
                return if state.bytes == bytes {
                    Ok(())
                } else {
                    Err(Error::Conflict(
                        "block shard capacity already registered".into(),
                    ))
                };
            }
            tx.put(
                scope.key(),
                &State::new(owner_epoch, bytes, self.uses_journal()).encode(),
            )
        })
    }

    /// Idempotent grant for this shard. Every relevant previous grant must be fenced first.
    pub fn attach(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        attachment: Attachment,
    ) -> Result<()> {
        attachment.validate()?;
        self.change_state(
            volume,
            owner_epoch,
            WriterTransition::Attach,
            |state, scope, tx| {
                if state.status == Status::Attached && state.attachment == attachment {
                    return Ok(false);
                }
                if state.status == Status::Attached
                    || attachment.generation <= state.attachment.generation
                {
                    return Err(Error::Conflict("block attachment is live or stale".into()));
                }
                state.status = Status::Attached;
                state.attachment = attachment;
                migration::revoke_live_activation(tx, scope)?;
                Ok(true)
            },
        )
    }

    /// The fence and all writes share the same durable writer boundary.
    pub fn detach(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        attachment: Attachment,
    ) -> Result<()> {
        attachment.validate()?;
        self.change_state(
            volume,
            owner_epoch,
            WriterTransition::Revoke,
            |state, scope, tx| {
                if state.attachment != attachment {
                    return Err(Error::Unauthorized);
                }
                migration::revoke_live_activation(tx, scope)?;
                if state.status == Status::Detached {
                    return Ok(false);
                }
                state.status = Status::Detached;
                Ok(true)
            },
        )
    }

    /// Permanently revoke this local owner after detaching its writer.
    pub fn retire_volume(&self, volume: VolumeId, owner_epoch: OwnerEpoch) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        self.retire(&scope, owner_epoch, false)
    }

    fn retire(&self, scope: &Scope, owner_epoch: OwnerEpoch, deleting: bool) -> Result<()> {
        let _gate = self.admin_gate()?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            if deleting && tx.get(&scope.sector(migration::OUTGOING))?.is_some() {
                return Err(Error::Conflict("Block move source must be retained".into()));
            }
            if state.owner_epoch != owner_epoch
                || !matches!(state.status, Status::Detached | Status::Retired)
            {
                return Err(Error::Conflict(
                    "block owner epoch is stale or attached".into(),
                ));
            }
            if state.status == Status::Retired {
                return Ok(());
            }
            state.status = Status::Retired;
            tx.put(scope.key(), &state.encode())
        })
    }

    fn change_state(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        transition: WriterTransition,
        update: impl FnOnce(&mut State, &Scope, &mut Transaction<'_>) -> Result<bool>,
    ) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        let _gate = self.admin_gate()?;
        let change = |tx: &mut Transaction<'_>| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            state.check_owner(owner_epoch)?;
            if update(&mut state, &scope, tx)? {
                tx.put(scope.key(), &state.encode())?;
            }
            Ok(())
        };
        match transition {
            WriterTransition::Attach => self.store.transaction_wait(WRITE_WAIT, change),
            WriterTransition::Revoke => self
                .store
                .transaction_writer_revocation_wait(WRITE_WAIT, change),
        }
    }

    fn access_scope(&self, access: Access) -> Result<Scope> {
        if access.shard != self.shard {
            return Err(Error::Conflict(
                "block request reached a different shard".into(),
            ));
        }
        access.attachment.validate()?;
        Scope::new(self.shard, access.volume)
    }

    fn check_transfer(&self, bytes: usize) -> Result<()> {
        if bytes > self.max_io_bytes() {
            return Err(Error::InvalidArgument("block transfer exceeds owner limit"));
        }
        Ok(())
    }

    fn record_access(&self, access: Access, offset: u64, bytes: usize) {
        if let Some(cold) = &self.cold {
            cold.access(access.volume, offset, bytes);
        }
    }

    fn mutate(
        &self,
        access: Access,
        offset: u64,
        bytes: usize,
        apply: impl FnOnce(&Scope, &mut Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        let scope = self.access_scope(access)?;
        self.check_transfer(bytes)?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let state = self.load_state(tx.get(scope.key())?)?;
            state.check_access(access)?;
            checked_end(state.bytes, offset, bytes)?;
            self.record_access(access, offset, bytes);
            apply(&scope, tx)
        })
    }
}

impl BlockOwner for NativeBlockShard {
    fn background_checkpoint_interval(&self) -> Option<Duration> {
        self.cold.as_ref().map(|_| cold::SCAN_INTERVAL)
    }

    fn has_background_checkpoint(&self) -> bool {
        if self.cold.is_some() {
            return true;
        }
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.background_checkpoint;
        }
        self.journal
            .as_ref()
            .is_some_and(|journal| journal.background_checkpoint)
    }

    fn checkpoint_background(&self) -> Result<()> {
        if let Some(cold) = &self.cold {
            return model::io::with_class(model::io::Class::Background, || cold.step(self));
        }
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return if journal.background_checkpoint {
                journal.checkpoint_background()
            } else {
                Ok(())
            };
        }
        if let Some(journal) = &self.journal
            && journal.background_checkpoint
        {
            journal.checkpoint_background()?;
        }
        Ok(())
    }

    fn background_checkpoint_due(&self) -> bool {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.background_checkpoint && journal.background_checkpoint_due();
        }
        self.journal.as_ref().is_some_and(|journal| {
            journal.background_checkpoint && journal.background_checkpoint_due()
        })
    }

    fn coalesces_sector_writes(&self) -> bool {
        self.pairs.is_some()
    }

    fn ready_sector_pairing(&self) -> ReadySectorPairing {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return ReadySectorPairing::AtDispatch {
                cross_volume: journal.uses_grouped_approvals(),
            };
        }
        if self.journal.is_none()
            && self
                .pairs
                .as_ref()
                .is_some_and(pair::Lane::same_volume_only)
        {
            ReadySectorPairing::AtWriter
        } else {
            ReadySectorPairing::Disabled
        }
    }

    fn try_write_ready_pair(
        &self,
        pair: [ReadySectorWrite<'_>; 2],
        first_done: &mut dyn FnMut(),
    ) -> Result<PairApproval> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.pair(self, pair, first_done);
        }
        let _ = (pair, first_done);
        Ok(PairApproval::Declined)
    }

    fn write_and_claim_ready_peer(
        &self,
        first: BufferedSectorWrite,
        take: &mut dyn FnMut() -> Option<BufferedSectorWrite>,
    ) -> (Result<()>, Option<Result<()>>) {
        let scope = if self.ready_sector_pairing() == ReadySectorPairing::AtWriter {
            self.access_scope(first.access)
        } else {
            Err(Error::InvalidArgument(
                "Block owner does not pair sectors at writer acquisition",
            ))
        };
        pair::write_cow_offered(self, scope, first, take)
    }

    fn write_buffered(&self, access: Access, offset: u64, input: bytes::Bytes) -> Result<()> {
        match &self.pairs {
            Some(lane) if input.len() == SECTOR_BYTES => lane.write(self, access, offset, input),
            _ => self.write(access, offset, &input),
        }
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        // Prior writes have completed and each native write becomes durable while
        // its authoritative attachment is still protected.
        self.write(access, offset, input)
    }

    fn write_buffered_and_flush(
        &self,
        access: Access,
        offset: u64,
        input: bytes::Bytes,
    ) -> Result<()> {
        self.write_buffered(access, offset, input)
    }

    fn max_io_bytes(&self) -> usize {
        let limits = self.store.limits();
        let key_overhead = self
            .journal
            .as_ref()
            .map_or(0, journal::Journal::key_overhead);
        #[cfg(feature = "journal-pipeline-experiment")]
        let key_overhead = if self.pipeline.is_some() {
            volume::journal::PipelinePageIndex::key_overhead()
        } else {
            key_overhead
        };
        let transaction_sectors = limits.max_write_operations.saturating_sub(1).min(
            limits.max_write_bytes.saturating_sub(SCOPE_BYTES)
                / (SECTOR_BYTES + SECTOR_KEY_BYTES + key_overhead),
        );
        (limits.max_transfer_bytes.min(MAX_BLOCK_IO_BYTES) / SECTOR_BYTES).min(transaction_sectors)
            * SECTOR_BYTES
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.read(self, access, offset, output);
        }
        if let Some(journal) = &self.journal {
            return journal.read(self, access, offset, output);
        }
        let scope = self.access_scope(access)?;
        self.check_transfer(output.len())?;
        let view = self.store.snapshot()?;
        let state = self.load_state(view.get(scope.key())?)?;
        state.check_access(access)?;
        checked_end(state.bytes, offset, output.len())?;
        if let Some(cold) = &self.cold {
            cold.read_access(access.volume, offset, output.len());
        }
        let mut cold = cold::ReadFrames::default();
        let first = offset / SECTOR_BYTES as u64;
        let limit = state.bytes / SECTOR_BYTES as u64;
        for (index, sector) in output
            .as_chunks_mut::<SECTOR_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            let index = first + index as u64;
            match view.get(&scope.sector(index))? {
                Some(data) if data.len() == SECTOR_BYTES => sector.copy_from_slice(&data),
                Some(data) => cold.sector(&view, &scope, index, limit, &data, sector)?,
                None => sector.fill(0),
            }
        }
        Ok(())
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.mutate(self, access, offset, input.len(), Some(input));
        }
        if let Some(journal) = &self.journal {
            return journal.mutate(self, access, offset, input.len(), Some(input));
        }
        self.mutate(access, offset, input.len(), |scope, tx| {
            for (index, sector) in input.as_chunks::<SECTOR_BYTES>().0.iter().enumerate() {
                let key = scope.sector(offset / SECTOR_BYTES as u64 + index as u64);
                write_sector(tx, &key, sector)?;
            }
            Ok(())
        })
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.mutate(self, access, offset, bytes, None);
        }
        if let Some(journal) = &self.journal {
            return journal.mutate(self, access, offset, bytes, None);
        }
        self.mutate(access, offset, bytes, |scope, tx| {
            let first = offset / SECTOR_BYTES as u64;
            for sector in first..first + (bytes / SECTOR_BYTES) as u64 {
                tx.delete(&scope.sector(sector))?;
            }
            Ok(())
        })
    }

    fn flush(&self, access: Access) -> Result<()> {
        #[cfg(feature = "journal-pipeline-experiment")]
        if let Some(journal) = &self.pipeline {
            return journal.flush(self, access);
        }
        if let Some(journal) = &self.journal {
            return journal.flush(self, access);
        }
        let scope = self.access_scope(access)?;
        // Callers finish earlier shard requests first. Their durable commits precede this view.
        let view = self.store.snapshot()?;
        self.load_state(view.get(scope.key())?)?
            .check_access(access)
    }
}

fn write_sector(tx: &mut Transaction<'_>, key: &[u8], sector: &[u8]) -> Result<()> {
    if sector.iter().all(|&byte| byte == 0) {
        tx.delete(key)
    } else {
        tx.put_if_changed(key, sector)
    }
}

#[cfg(test)]
mod tests;
