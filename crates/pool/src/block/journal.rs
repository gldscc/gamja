//! Sector approvals and attachment transitions share this owner's gate.
use super::{
    Access, NativeBlockShard, SECTOR_BYTES, SECTOR_KEY_BYTES, WRITE_WAIT, checked_end,
    pair::Follower,
};
use contracts::routing::ShardId;
use model::{Error, Result};
use std::{
    path::Path,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use volume::{
    Store,
    journal::{Extent, Index, ProjectedCheckpoint, SLOTS, Shard},
};

pub(super) const LINEAR_BINDING: u16 = u16::MAX;
// S3's original and direct journals own 0 through 3.
pub(super) const SEGMENTED_BINDING: u16 = 4;
const OWNER_KEY: &[u8] = b"\x80pool/block-sector-journal-owner";
const BACKGROUND_WRITER_WAIT: Duration = Duration::from_millis(5);

pub(super) struct Journal {
    pub(super) index: Index,
    request_gate: RwLock<()>,
    checkpoint_gate: Mutex<Option<ProjectedCheckpoint>>,
    key_overhead: usize,
    checkpoint_batch: usize,
    supports_pair: bool,
    pub(super) sector_dsync: bool,
    pub(super) projected_checkpoint: bool,
    pub(super) background_checkpoint: bool,
    pub(super) checkpoint_with_s3: bool,
    shared_checkpoints: AtomicU64,
    shared_checkpoint_budget_skips: AtomicU64,
}

impl Journal {
    pub(super) fn open(store: Arc<Store>, shard: ShardId, path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::InvalidArgument(
                "block journal directory must be absolute",
            ));
        }
        bind_store(&store, shard)?;
        let shard = match (
            Shard::has_binding(&store, LINEAR_BINDING)?,
            Shard::has_binding(&store, SEGMENTED_BINDING)?,
        ) {
            (true, false) => Shard::open(path, store.clone(), LINEAR_BINDING)?,
            (false, true) => Shard::open(path, store.clone(), SEGMENTED_BINDING)?,
            (false, false) => Shard::create_segmented(path, store.clone(), SEGMENTED_BINDING)?,
            (true, true) => {
                return Err(Error::Corruption("ambiguous block journal binding".into()));
            }
        };
        let cursor = shard.checkpoint_cost();
        let index = Index::with_live_projection(shard)?;
        index.page_payload_segments_full()?;
        let limits = store.limits();
        let checkpoint_keys = limits
            .max_write_operations
            .saturating_sub(cursor.operations)
            .min(
                limits.max_write_bytes.saturating_sub(cursor.bytes)
                    / (index.page_key_overhead() + SECTOR_KEY_BYTES + Extent::ENCODED_BYTES),
            );
        if checkpoint_keys == 0 {
            return Err(Error::InvalidArgument(
                "Store budget cannot checkpoint a sector",
            ));
        }
        Ok(Self {
            key_overhead: index.page_key_overhead(),
            index,
            request_gate: RwLock::new(()),
            checkpoint_gate: Mutex::new(None),
            // Reopen can encounter a two-key approval even if coalescing is disabled.
            checkpoint_batch: (checkpoint_keys / 2).clamp(1, 32),
            supports_pair: checkpoint_keys >= 2,
            sector_dsync: false,
            projected_checkpoint: false,
            background_checkpoint: false,
            checkpoint_with_s3: false,
            shared_checkpoints: AtomicU64::new(0),
            shared_checkpoint_budget_skips: AtomicU64::new(0),
        })
    }

    pub(super) fn key_overhead(&self) -> usize {
        self.key_overhead
    }

    pub(super) fn supports_pair(&self) -> bool {
        self.supports_pair
    }

    pub(super) fn write_gate(&self) -> Result<RwLockWriteGuard<'_, ()>> {
        self.request_gate.write().map_err(|_| broken())
    }

    fn read_gate(&self) -> Result<RwLockReadGuard<'_, ()>> {
        self.request_gate.read().map_err(|_| broken())
    }

    pub(super) fn read(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        owner.check_transfer(out.len())?;
        let _request = self.read_gate()?;
        let (scope, bytes) = owner.checked_journal_scope(access)?;
        checked_end(bytes, offset, out.len())?;
        let start = offset / SECTOR_BYTES as u64;
        for (n, page) in out.as_chunks_mut().0.iter_mut().enumerate() {
            if !self
                .index
                .read_page_value(&scope.sector(start + n as u64), page)?
            {
                page.fill(0);
            }
        }
        Ok(())
    }

    pub(super) fn mutate(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        bytes: usize,
        input: Option<&[u8]>,
    ) -> Result<()> {
        owner.check_transfer(bytes)?;
        let _request = self.write_gate()?;
        let (scope, capacity) = owner.checked_journal_scope(access)?;
        checked_end(capacity, offset, bytes)?;
        let start = offset / SECTOR_BYTES as u64;
        if bytes == SECTOR_BYTES {
            return self.write_sector(&scope.sector(start), input);
        }
        // Materialize older locators before a wide write, then update all pages atomically.
        self.checkpoint_all()?;
        self.index.update_checkpointed_pages(|put| {
            for n in 0..bytes / SECTOR_BYTES {
                let page = input
                    .map(|input| &input.as_chunks::<SECTOR_BYTES>().0[n])
                    .filter(|page| page.iter().any(|&byte| byte != 0));
                put(&scope.sector(start + n as u64), page)?;
            }
            Ok(())
        })
    }

    fn write_sector(&self, key: &[u8], input: Option<&[u8]>) -> Result<()> {
        let index = &self.index;
        self.ensure_window()?;
        if let Some(page) = input.filter(|page| page.iter().any(|&byte| byte != 0)) {
            let page = <&[u8; SECTOR_BYTES]>::try_from(page)
                .map_err(|_| Error::InvalidArgument("sector journal requires a full page"))?;
            if index.rolls_payload_segment(SECTOR_BYTES)? && index.page_payload_segments_full()? {
                self.checkpoint_all()?;
                index.reclaim_empty_page_segments()?;
                if index.page_payload_segments_full()? {
                    return Err(Error::ResourceExhausted(
                        "block journal has no reclaimable segment".into(),
                    ));
                }
            }
            if self.sector_dsync {
                index.put_page(key, page)?;
            } else {
                index.put(key, page)?;
            }
        } else {
            index.delete(key)?;
        }
        Ok(())
    }

    fn ensure_window(&self) -> Result<()> {
        let threshold = if self.projected_checkpoint && !self.background_checkpoint {
            self.checkpoint_batch as u64
        } else {
            SLOTS
        };
        let mut pending = self.index.pending_approvals()?;
        if pending >= threshold {
            if threshold == SLOTS && !self.background_checkpoint {
                self.checkpoint_full()?;
            } else {
                self.checkpoint()?;
            }
            if self.background_checkpoint {
                pending = self.index.pending_approvals()?;
            }
        }
        if self.background_checkpoint
            && (self.background_watermark()..=self.checkpoint_batch as u64).contains(&pending)
        {
            self.stage_checkpoint()?;
        }
        Ok(())
    }

    pub(super) fn write_offered(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        body: &[u8],
        take_follower: impl FnOnce() -> Option<Follower>,
    ) -> Result<()> {
        let _request = self.write_gate()?;
        let (scope, capacity) = match owner.checked_journal_scope(access) {
            Ok(checked) => checked,
            Err(error) => {
                let decision = Err(error);
                if let Some(follower) = take_follower() {
                    follower.reply_shared(&decision);
                }
                return decision;
            }
        };
        let key = scope.sector(offset / SECTOR_BYTES as u64);
        let first = checked_end(capacity, offset, SECTOR_BYTES);
        let Some(follower) = take_follower() else {
            first?;
            return self.write_sector(&key, Some(body));
        };
        let next_key = scope.sector(follower.offset / SECTOR_BYTES as u64);
        let next = checked_end(capacity, follower.offset, SECTOR_BYTES);
        // Keep rollover/reclamation and zero-sector deletion on the established path.
        if first.is_ok()
            && next.is_ok()
            && body.iter().any(|&byte| byte != 0)
            && follower.body.iter().any(|&byte| byte != 0)
            && !self.index.rolls_payload_segment(2 * SECTOR_BYTES)?
        {
            let decision = self.ensure_window().and_then(|()| {
                self.index
                    .put_pair([(&key, body), (&next_key, &follower.body)])
                    .map(|_| ())
            });
            follower.reply_shared(&decision);
            return decision;
        }
        let Follower {
            body: second, done, ..
        } = follower;
        let first = first.and_then(|_| self.write_sector(&key, Some(body)));
        let next = next.and_then(|_| self.write_sector(&next_key, Some(&second)));
        let _ = done.send(next);
        first
    }

    pub(super) fn flush(&self, owner: &NativeBlockShard, access: Access) -> Result<()> {
        let _request = self.read_gate()?;
        owner.checked_journal_scope(access)?;
        self.index.pending_approvals()?;
        Ok(())
    }

    pub(super) fn checkpoint_all(&self) -> Result<()> {
        while self.checkpoint()? != 0 {}
        Ok(())
    }

    fn checkpoint(&self) -> Result<usize> {
        let mut checkpoint = self.checkpoint_gate.lock().map_err(|_| broken())?;
        if checkpoint.is_some() {
            return self.commit_staged(&mut checkpoint, WRITE_WAIT);
        }
        if self.projected_checkpoint {
            self.index.checkpoint_projected(self.checkpoint_batch)
        } else {
            self.index.checkpoint(self.checkpoint_batch)
        }
    }

    fn checkpoint_full(&self) -> Result<()> {
        let _checkpoint = self.checkpoint_gate.lock().map_err(|_| broken())?;
        if self.index.pending_approvals()? == SLOTS
            && self.index.try_checkpoint_full_window()?.is_none()
        {
            self.index.checkpoint(self.checkpoint_batch)?;
        }
        Ok(())
    }

    fn stage_checkpoint(&self) -> Result<()> {
        let mut checkpoint = match self.checkpoint_gate.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Poisoned(_)) => return Err(broken()),
        };
        if checkpoint.is_none() {
            match self
                .index
                .prepare_projected_checkpoint(self.checkpoint_batch)
            {
                Ok(plan) => *checkpoint = plan,
                Err(Error::ResourceExhausted(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn commit_staged(
        &self,
        checkpoint: &mut Option<ProjectedCheckpoint>,
        wait: Duration,
    ) -> Result<usize> {
        let Some(plan) = checkpoint.as_ref() else {
            return Ok(0);
        };
        let count = self.index.commit_projected_checkpoint(plan, wait)?;
        *checkpoint = None;
        Ok(count)
    }

    pub(super) fn checkpoint_background(&self) -> Result<()> {
        if self.checkpoint_with_s3 && self.index.pending_approvals()? < SLOTS - 4 {
            return Ok(());
        }
        let mut checkpoint = match self.checkpoint_gate.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Poisoned(_)) => return Err(broken()),
        };
        if checkpoint.is_none() && self.index.pending_approvals()? >= self.background_watermark() {
            *checkpoint = self
                .index
                .prepare_checkpoint_prefix(self.checkpoint_batch)?;
        }
        self.commit_staged(&mut checkpoint, BACKGROUND_WRITER_WAIT)?;
        Ok(())
    }

    fn background_watermark(&self) -> u64 {
        self.checkpoint_batch.saturating_sub(4).max(1) as u64
    }

    pub(super) fn background_checkpoint_due(&self) -> bool {
        if self.checkpoint_with_s3
            && !self
                .index
                .pending_approvals()
                .is_ok_and(|pending| pending >= SLOTS - 4)
        {
            return false;
        }
        match self.checkpoint_gate.try_lock() {
            Ok(checkpoint) => {
                checkpoint.is_some()
                    || self
                        .index
                        .pending_approvals()
                        .is_ok_and(|pending| pending >= self.background_watermark())
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Poisoned(_)) => false,
        }
    }

    pub(super) fn shared_checkpoint_count(&self) -> u64 {
        self.shared_checkpoints.load(Ordering::Relaxed)
    }

    pub(super) fn shared_checkpoint_budget_skips(&self) -> u64 {
        self.shared_checkpoint_budget_skips.load(Ordering::Relaxed)
    }

    pub(super) fn shared_checkpoint_cost(&self) -> volume::budget::WriteCost {
        if !self.checkpoint_with_s3 {
            return volume::budget::WriteCost::default();
        }
        self.checkpoint_gate
            .try_lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(ProjectedCheckpoint::write_cost))
            .unwrap_or_default()
    }

    pub(super) fn checkpoint_with_object(
        &self,
        materialize: impl Fn(&dyn Fn(&mut volume::Transaction<'_>) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        let mut checkpoint = match self.checkpoint_gate.try_lock() {
            Ok(checkpoint) => checkpoint,
            Err(TryLockError::WouldBlock) => return materialize(&|_| Ok(())),
            Err(TryLockError::Poisoned(_)) => return Err(broken()),
        };
        let Some(plan) = checkpoint.as_ref() else {
            drop(checkpoint);
            return materialize(&|_| Ok(()));
        };
        match self.index.join_projected_checkpoint(plan, &materialize) {
            Ok(true) => {
                *checkpoint = None;
                self.shared_checkpoints.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Ok(false) => {
                self.shared_checkpoint_budget_skips
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => {
                drop(checkpoint);
                materialize(&|_| Ok(()))
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn reclaim(&self) -> Result<u64> {
        let _request = self.write_gate()?;
        self.checkpoint_all()?;
        self.index.reclaim_empty_page_segments()
    }
}

pub(super) fn bind_store(store: &Store, shard: ShardId) -> Result<()> {
    store.transaction_wait(WRITE_WAIT, |tx| {
        if !owner_matches(tx.get(OWNER_KEY)?.as_deref(), shard)? {
            tx.put(OWNER_KEY, &shard.0.to_be_bytes())?;
        }
        Ok(())
    })
}

#[cfg(feature = "journal-pipeline-experiment")]
pub(super) fn require_store_binding(store: &Store, shard: ShardId) -> Result<()> {
    if !owner_matches(store.get(OWNER_KEY)?.as_deref(), shard)? {
        return Err(Error::Conflict("Pool has no block journal owner".into()));
    }
    Ok(())
}

fn owner_matches(owner: Option<&[u8]>, shard: ShardId) -> Result<bool> {
    match owner {
        Some(owner) if owner == shard.0.to_be_bytes() => Ok(true),
        Some(_) => Err(Error::Conflict(
            "Pool sector journal belongs to a different block shard".into(),
        )),
        None => Ok(false),
    }
}

fn broken() -> Error {
    Error::OutcomeUnknown("block journal owner gate poisoned".into())
}
