//! A durable Volume-backed block owner. Bind independent shards to independent stores.

mod admin;
pub mod approval;
pub mod branch;
mod format;
mod io;
mod lifecycle;
mod migration;
mod pair;
mod scope;
pub(crate) mod tier;

pub use branch::{
    BlockBranchVolume, clone_volume_cow_branch, get_block_volume, list_block_volumes,
    open_volume_cow_branch, restore_volume_cow_branch,
};
pub use migration::{CowRelocation, RelocationAdmin};
pub use tier::{ColdConfig, ColdStats};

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
use std::{
    collections::BTreeMap,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{Store, Transaction, Value};

const VOLUME_LOCK_SHARDS: usize = 64;
const VOLUME_LOCK_MASK: usize = VOLUME_LOCK_SHARDS - 1;
const LOCK_REGISTRY_SHARDS: usize = 16;
const LOCK_REGISTRY_MASK: usize = LOCK_REGISTRY_SHARDS - 1;

type VolumeLockShard = CachePadded<parking_lot::RwLock<()>>;
type VolumeLocksRegistryShard =
    CachePadded<parking_lot::RwLock<BTreeMap<[u8; 16], Weak<VolumeLocks>>>>;

pub(super) struct VolumeLocks {
    shards: [VolumeLockShard; VOLUME_LOCK_SHARDS],
}

impl VolumeLocks {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(parking_lot::RwLock::new(()))),
        }
    }

    #[inline]
    pub(super) fn shard_index(volume: VolumeId) -> usize {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &byte in &volume.0 {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        ((hash ^ (hash >> 32) ^ (hash >> 6)) as usize) & VOLUME_LOCK_MASK
    }

    #[inline]
    pub(super) fn read(&self, volume: VolumeId) -> parking_lot::RwLockReadGuard<'_, ()> {
        self.shards[Self::shard_index(volume)].read()
    }

    #[inline]
    pub(super) fn try_read_if_distinct(
        &self,
        volume: VolumeId,
        already_locked: VolumeId,
    ) -> Option<Option<parking_lot::RwLockReadGuard<'_, ()>>> {
        let idx = Self::shard_index(volume);
        if idx == Self::shard_index(already_locked) {
            Some(None)
        } else {
            self.shards[idx].try_read().map(Some)
        }
    }

    #[inline]
    pub(super) fn read_pair(
        &self,
        first: VolumeId,
        second: VolumeId,
    ) -> (
        parking_lot::RwLockReadGuard<'_, ()>,
        Option<parking_lot::RwLockReadGuard<'_, ()>>,
    ) {
        let idx_a = Self::shard_index(first);
        let idx_b = Self::shard_index(second);
        if idx_a == idx_b {
            (self.shards[idx_a].read(), None)
        } else if idx_a < idx_b {
            (self.shards[idx_a].read(), Some(self.shards[idx_b].read()))
        } else {
            // Acquire lower shard index first so cross-volume pairs share a strict total order.
            let second_guard = self.shards[idx_b].read();
            let first_guard = self.shards[idx_a].read();
            (first_guard, Some(second_guard))
        }
    }

    #[inline]
    pub(super) fn write(&self, volume: VolumeId) -> parking_lot::RwLockWriteGuard<'_, ()> {
        self.shards[Self::shard_index(volume)].write()
    }
}

static VOLUME_LOCK_REGISTRY: OnceLock<[VolumeLocksRegistryShard; LOCK_REGISTRY_SHARDS]> =
    OnceLock::new();

pub(super) fn volume_locks_for_store(store_id: [u8; 16]) -> Arc<VolumeLocks> {
    let registry = VOLUME_LOCK_REGISTRY.get_or_init(|| {
        std::array::from_fn(|_| CachePadded::new(parking_lot::RwLock::new(BTreeMap::new())))
    });
    let idx = (usize::from(store_id[0]) ^ usize::from(store_id[15])) & LOCK_REGISTRY_MASK;
    let shard = &registry[idx];
    if let Some(existing) = shard.read().get(&store_id).and_then(Weak::upgrade) {
        return existing;
    }
    let mut guard = shard.write();
    if let Some(existing) = guard.get(&store_id).and_then(Weak::upgrade) {
        return existing;
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let locks = Arc::new(VolumeLocks::new());
    guard.insert(store_id, Arc::downgrade(&locks));
    locks
}

#[derive(Clone, Copy)]
enum CoalescePairing {
    SameVolume,
    CrossVolume,
}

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
    slab: Arc<dyn contracts::slab::SlabPort>,
    shard: ShardId,
    scope_cache: model::CachePadded<model::cache::ShardedCache<VolumeId, scope::ScopeEntry>>,
    pin_cache: Arc<crate::branch::BranchPinPresenceCache>,
    volume_locks: Arc<VolumeLocks>,
    pairing: Option<CoalescePairing>,
    cold: Option<tier::Runtime>,
    standalone_attachment_recovery: CachePadded<AtomicBool>,
}

impl NativeBlockShard {
    pub fn new(
        store: Arc<Store>,
        shard: ShardId,
        slab: Arc<dyn contracts::slab::SlabPort>,
    ) -> Self {
        let pin_cache = crate::branch::pin_cache_for_store(store.id());
        let volume_locks = volume_locks_for_store(store.id());
        Self {
            store,
            slab,
            shard,
            scope_cache: scope::new_scope_cache(),
            pin_cache,
            volume_locks,
            pairing: None,
            cold: None,
            standalone_attachment_recovery: CachePadded::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(store: Arc<Store>, shard: ShardId) -> Self {
        let slab = tier::test_slab_port_for_store(&store);
        Self::new(store, shard, slab)
    }

    pub fn with_slab_port(mut self, slab: Arc<dyn contracts::slab::SlabPort>) -> Self {
        self.slab = slab;
        self
    }

    pub fn slab_port(&self) -> &Arc<dyn contracts::slab::SlabPort> {
        &self.slab
    }

    #[cfg(test)]
    pub(crate) fn pin_cache(&self) -> &Arc<crate::branch::BranchPinPresenceCache> {
        &self.pin_cache
    }

    pub fn with_cold_storage(mut self, config: ColdConfig) -> Result<Self> {
        self.cold = Some(tier::Runtime::new(&self, config)?);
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
        self.cold.as_ref().and_then(tier::Runtime::stats)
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
            self.pairing = Some(if cross_volume {
                CoalescePairing::CrossVolume
            } else {
                CoalescePairing::SameVolume
            });
        }
        self
    }

    fn has_any_pins(&self, snap: &volume::Snapshot) -> Result<bool> {
        self.pin_cache.has_any_pins_with(|| snap_has_pins(snap))
    }

    fn has_any_pins_fast(&self) -> Result<bool> {
        self.pin_cache.has_any_pins_with(|| {
            let snap = self.store.snapshot()?;
            snap_has_pins(&snap)
        })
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

    fn mutate_locked(
        &self,
        scope: &Scope,
        access: Access,
        offset: u64,
        bytes: usize,
        apply: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let state = self.load_state(tx.get(scope.key())?)?;
            state.check_access(access)?;
            checked_end(state.bytes, offset, bytes)?;
            self.record_access(access, offset, bytes);
            apply(tx)
        })
    }
}

fn snap_has_pins(snap: &volume::Snapshot) -> Result<bool> {
    if !snap.may_contain_prefix(::branch::keys::PIN) {
        return Ok(false);
    }
    let scan = snap.scan_prefix(::branch::keys::PIN, None, 1)?;
    Ok(!scan.entries.is_empty())
}

#[cfg(test)]
mod tests;
