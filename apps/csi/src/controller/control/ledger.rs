//! Bounded in-memory capacity accounting and tombstone index synchronized with
//! [`PlatformTableCsiStore`] under the single CSI controller ledger lock.

use super::{
    super::store::{
        Attachment, DELETED_TOMBSTONE_TTL_MS, LanePhase, MAX_DELETED_TOMBSTONES, Phase,
        PlatformTableCsiStore, Volume,
    },
    Control,
};
use contracts::routing::ShardId;
use model::{Error, Result};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
struct Tombstone {
    deleted_at_ms: u64,
    lanes: usize,
}

/// Synchronized wrapper over [`PlatformTableCsiStore`] that maintains O(1)
/// per-pool reserved bytes, active volume count, and a bounded deleted
/// tombstone index without full table or witness scans during admission.
pub(super) struct Ledger {
    store: PlatformTableCsiStore,
    volumes: BTreeMap<String, Vec<(String, u64)>>,
    pool_used: BTreeMap<String, u64>,
    tombstones: BTreeMap<String, Tombstone>,
}

impl Ledger {
    /// Reconcile durable CSI state once at controller startup/restart:
    /// purge expired/overflow tombstones, validate all active routes and
    /// owner-publication witnesses via [`PlatformTableCsiStore::visit`], and
    /// populate the bounded in-memory capacity & tombstone ledgers.
    pub(super) fn open(
        store: PlatformTableCsiStore,
        mut on_active: impl FnMut(&Volume) -> Result<()>,
    ) -> Result<Self> {
        store.purge_deleted(
            model::time::now_ms(),
            DELETED_TOMBSTONE_TTL_MS,
            MAX_DELETED_TOMBSTONES,
        )?;
        let mut ledger = Self {
            store,
            volumes: BTreeMap::new(),
            pool_used: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        };
        let mut loaded = Vec::new();
        ledger.store.visit(|volume| {
            if volume.phase != Phase::Deleted {
                on_active(&volume)?;
            }
            loaded.push(volume);
            Ok(())
        })?;
        for volume in &loaded {
            let next_allocs = Self::volume_allocations(volume)?;
            ledger.apply_accounting(volume, next_allocs)?;
        }
        Ok(ledger)
    }

    pub(super) fn find(&self, id: &str) -> Result<Option<Volume>> {
        self.store.find(id)
    }

    pub(super) fn find_verified(&self, id: &str) -> Result<Option<Volume>> {
        self.store.find_verified(id)
    }

    pub(super) fn active_count(&self) -> usize {
        self.volumes.len()
    }

    pub(super) fn pool_used(&self) -> &BTreeMap<String, u64> {
        &self.pool_used
    }

    pub(super) fn pool_bytes(&self, pool: &str) -> u64 {
        self.pool_used.get(pool).copied().unwrap_or(0)
    }

    pub(super) fn save(&mut self, record: &Volume) -> Result<()> {
        let next_allocs = Self::volume_allocations(record)?;
        self.store.save(record)?;
        self.apply_accounting(record, next_allocs)
    }

    pub(super) fn publish_relocation(
        &mut self,
        record: &Volume,
        lane: usize,
        owner: placement::PublishedOwner,
    ) -> Result<()> {
        let next_allocs = Self::volume_allocations(record)?;
        self.store.publish_relocation(record, lane, owner)?;
        self.apply_accounting(record, next_allocs)
    }

    /// Purge expired or overflow tombstones tracked in memory without issuing
    /// full table range queries.
    pub(super) fn purge_tombstones(
        &mut self,
        now_ms: u64,
        ttl_ms: u64,
        max_tombstones: usize,
    ) -> Result<usize> {
        if self.tombstones.is_empty() {
            return Ok(0);
        }
        let mut to_purge: Vec<(String, usize)> = Vec::new();
        let mut retained: Vec<(u64, String, usize)> = Vec::new();
        for (id, tombstone) in &self.tombstones {
            if now_ms.saturating_sub(tombstone.deleted_at_ms) >= ttl_ms {
                to_purge.push((id.clone(), tombstone.lanes));
            } else {
                retained.push((tombstone.deleted_at_ms, id.clone(), tombstone.lanes));
            }
        }
        if retained.len() > max_tombstones {
            retained.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let overflow = retained.len() - max_tombstones;
            for (_, id, lanes) in retained.into_iter().take(overflow) {
                to_purge.push((id, lanes));
            }
        }
        if to_purge.is_empty() {
            return Ok(0);
        }
        for (id, lanes) in &to_purge {
            self.store.delete_tombstone(id, *lanes)?;
            self.tombstones.remove(id);
        }
        Ok(to_purge.len())
    }

    fn volume_allocations(record: &Volume) -> Result<Option<Vec<(String, u64)>>> {
        if record.phase == Phase::Deleted {
            return Ok(None);
        }
        let layout = Control::layout(record)?;
        let staging = match &record.attachment {
            Attachment::MovingLane { request, phase } if *phase != LanePhase::Published => {
                Some(&request.intent.change.destination)
            }
            _ => None,
        };
        let mut allocs = Vec::with_capacity(record.routes.len() + usize::from(staging.is_some()));
        for route in record.routes.iter().chain(staging) {
            let shard_bytes = layout
                .shard_bytes(ShardId(route.shard))
                .ok_or_else(|| Error::Corruption("CSI volume layout missing shard".into()))?;
            allocs.push((route.pool.clone(), shard_bytes));
        }
        Ok(Some(allocs))
    }

    fn apply_accounting(
        &mut self,
        record: &Volume,
        next_allocs: Option<Vec<(String, u64)>>,
    ) -> Result<()> {
        let mut deltas: BTreeMap<String, i128> = BTreeMap::new();
        if let Some(old_allocs) = self.volumes.get(&record.id) {
            for (pool, bytes) in old_allocs {
                *deltas.entry(pool.clone()).or_default() -= i128::from(*bytes);
            }
        }
        if let Some(new_allocs) = &next_allocs {
            for (pool, bytes) in new_allocs {
                *deltas.entry(pool.clone()).or_default() += i128::from(*bytes);
            }
        }
        let mut updated_pools: Vec<(String, u64)> = Vec::with_capacity(deltas.len());
        for (pool, delta) in deltas {
            let current = i128::from(self.pool_used.get(&pool).copied().unwrap_or(0));
            let next = current + delta;
            if next < 0 {
                return Err(Error::Corruption("CSI reservations underflow".into()));
            }
            let next_u64 = u64::try_from(next)
                .map_err(|_| Error::Corruption("CSI reservations overflow".into()))?;
            updated_pools.push((pool, next_u64));
        }
        for (pool, next) in updated_pools {
            if next == 0 {
                self.pool_used.remove(&pool);
            } else {
                self.pool_used.insert(pool, next);
            }
        }
        match next_allocs {
            Some(allocs) => {
                self.volumes.insert(record.id.clone(), allocs);
                self.tombstones.remove(&record.id);
            }
            None => {
                self.volumes.remove(&record.id);
                self.tombstones.insert(
                    record.id.clone(),
                    Tombstone {
                        deleted_at_ms: record.deleted_at_ms.unwrap_or(0),
                        lanes: record.routes.len(),
                    },
                );
            }
        }
        Ok(())
    }
}
