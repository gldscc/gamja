//! A durable Volume-backed block owner. Bind independent shards to independent stores.

mod admin;
pub mod approval;
pub mod branch;
mod cold;
mod format;
mod io;
mod lifecycle;
mod migration;
mod pair;
mod scope;

pub use branch::{
    BlockBranchVolume, clone_volume_cow_branch, get_block_volume, list_block_volumes,
    open_volume_cow_branch, restore_volume_cow_branch,
};
pub use cold::{ColdConfig, ColdStats};
pub use migration::{CowRelocation, RelocationAdmin};

use crate::WRITE_WAIT;
use contracts::{
    block::{
        Access, Attachment, BlockOwner, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeId, checked_end,
    },
    routing::{OwnerEpoch, ShardId},
};
use format::{SCOPE_BYTES, SECTOR_KEY_BYTES, Scope, State, Status, load};
use io::write_sector;
use model::{CachePadded, Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use volume::{Store, Transaction, Value};

enum WriterTransition {
    Attach,
    Revoke,
}

pub(crate) fn has_owner_records(store: &Store) -> Result<bool> {
    let page = store.scan(Some(format::PREFIX), 1)?;
    Ok(page
        .entries
        .first()
        .is_some_and(|(key, _)| key.starts_with(format::PREFIX)))
}

/// Provisioning and attachment methods are for the trusted control plane.
/// The Store's local lock does not establish ownership across different devices.
pub struct NativeBlockShard {
    store: Arc<Store>,
    shard: ShardId,
    scope_cache: scope::ScopeCache,
    pin_cache: Arc<crate::branch::BranchPinPresenceCache>,
    pairs: Option<pair::Lane>,
    cold: Option<cold::Runtime>,
    standalone_attachment_recovery: CachePadded<AtomicBool>,
}

impl NativeBlockShard {
    pub fn new(store: Arc<Store>, shard: ShardId) -> Self {
        let pin_cache = crate::branch::pin_cache_for_store(store.id());
        Self {
            store,
            shard,
            scope_cache: scope::ScopeCache::default(),
            pin_cache,
            pairs: None,
            cold: None,
            standalone_attachment_recovery: CachePadded::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn pin_cache(&self) -> &Arc<crate::branch::BranchPinPresenceCache> {
        &self.pin_cache
    }

    pub fn with_cold_storage(mut self, config: ColdConfig) -> Result<Self> {
        self.cold = Some(cold::Runtime::new(&self, config)?);
        Ok(self)
    }

    /// The standalone COW server has no concurrent Files or object frontends on this
    /// Store. Its existing background worker may reclaim space after a refused grant.
    pub fn with_standalone_attachment_recovery(self) -> Self {
        self.enable_standalone_attachment_recovery();
        self
    }

    pub(crate) fn enable_standalone_attachment_recovery(&self) {
        self.standalone_attachment_recovery
            .store(true, Ordering::Release);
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
        let cost = volume::budget::WriteCost {
            operations: 3,
            bytes: SCOPE_BYTES + 2 * (SECTOR_KEY_BYTES + SECTOR_BYTES),
        };
        if cost.fits(self.store.limits().write_limit()) && self.max_io_bytes() >= SECTOR_BYTES {
            let cross_volume = cross_volume
                && (volume::budget::WriteCost {
                    operations: 4,
                    bytes: 2 * (SCOPE_BYTES + SECTOR_KEY_BYTES + SECTOR_BYTES),
                })
                .fits(self.store.limits().write_limit());
            self.pairs = Some(pair::Lane::new(cross_volume));
        }
        self
    }

    fn load_state(&self, value: Option<Value>) -> Result<State> {
        load(value)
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
            return Err(Error::InvalidArgument(
                "block transfer exceeds owner limit".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn record_access(&self, access: Access, offset: u64, bytes: usize) {
        if let Some(cold) = &self.cold {
            cold.access(access.volume, offset, bytes);
        }
    }

    pub(crate) fn record_read_access(&self, access: Access, offset: u64, bytes: usize) {
        if let Some(cold) = &self.cold {
            cold.read_access(access.volume, offset, bytes);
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

#[cfg(test)]
mod tests;
