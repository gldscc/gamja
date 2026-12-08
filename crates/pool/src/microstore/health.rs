//! Per-shard fencing state and healthy routing queries for [`super::MicroStoreRouter`].
#![forbid(unsafe_code)]

use super::{MicroStoreRouter, MicroStoreShard, rendezvous_select};
use contracts::replication::ReplicaId;
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Fail-closed per-shard health & fence state tracked independently of sibling shards.
pub(crate) struct ShardHealthState {
    fenced: AtomicBool,
    reason: Mutex<Option<String>>,
}

impl ShardHealthState {
    pub(crate) fn new() -> Self {
        Self {
            fenced: AtomicBool::new(false),
            reason: Mutex::new(None),
        }
    }

    pub(crate) fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    pub(crate) fn fence(&self, reason: &str) -> bool {
        if self.fenced.swap(true, Ordering::AcqRel) {
            return false;
        }
        *self.reason.lock() = Some(reason.to_owned());
        true
    }

    pub(crate) fn reason(&self) -> Option<String> {
        self.reason.lock().clone()
    }
}

impl MicroStoreShard {
    /// Return `true` when this shard or its backing `Store` has been fenced.
    pub fn is_fenced(&self) -> bool {
        self.health.is_fenced() || self.store.is_fenced()
    }

    /// Fence this shard independently of sibling shards; returns `true` on transition.
    pub fn fence(&self, reason: &str) -> bool {
        self.health.fence(reason)
    }

    /// Recorded fencing reason if this shard has been fenced.
    pub fn fence_reason(&self) -> Option<String> {
        self.health.reason()
    }

    /// Fail closed with `Error::Conflict` if this shard (or its `Store`) is fenced.
    pub fn check_healthy(&self) -> Result<()> {
        if self.is_fenced() {
            let msg = self
                .fence_reason()
                .unwrap_or_else(|| "micro-store shard is fenced".into());
            return Err(Error::Conflict(msg.into()));
        }
        Ok(())
    }
}

impl MicroStoreRouter {
    /// Fence every shard belonging to `disk_id` without affecting sibling disks.
    pub fn fence_disk(&self, disk_id: &str, reason: &str) -> Vec<ReplicaId> {
        let shards = self.shards.load();
        let mut fenced = Vec::new();
        for shard in shards.iter() {
            if shard.disk_id == disk_id {
                shard.fence(reason);
                fenced.push(shard.replica_id);
            }
        }
        fenced
    }

    /// Fence the single shard matching `replica_id`; returns `true` if newly transitioned.
    pub fn fence_replica(&self, replica_id: ReplicaId, reason: &str) -> bool {
        let shards = self.shards.load();
        shards
            .iter()
            .find(|s| s.replica_id == replica_id)
            .is_some_and(|s| s.fence(reason))
    }

    /// Lookup a mounted shard by its [`ReplicaId`].
    pub fn shard_by_replica(&self, replica_id: ReplicaId) -> Option<Arc<MicroStoreShard>> {
        self.shards
            .load()
            .iter()
            .find(|s| s.replica_id == replica_id)
            .cloned()
    }

    /// Snapshot all currently unfenced [`MicroStoreShard`]s.
    pub fn healthy_shards(&self) -> Vec<Arc<MicroStoreShard>> {
        self.shards
            .load()
            .iter()
            .filter(|s| !s.is_fenced())
            .cloned()
            .collect()
    }

    /// Return `true` when every mounted [`MicroStoreShard`] is fenced (or no shards exist).
    pub fn all_shards_fenced(&self) -> bool {
        let shards = self.shards.load();
        shards.is_empty() || shards.iter().all(|s| s.is_fenced())
    }

    /// Return `true` when at least one mounted [`MicroStoreShard`] is fenced.
    pub fn any_shard_fenced(&self) -> bool {
        self.shards.load().iter().any(|s| s.is_fenced())
    }

    /// Return the number of currently fenced [`MicroStoreShard`]s.
    pub fn fenced_shard_count(&self) -> usize {
        self.shards.load().iter().filter(|s| s.is_fenced()).count()
    }

    /// Return `true` when every mounted [`MicroStoreShard`] `Store` is draining.
    pub fn all_shards_draining(&self) -> bool {
        let shards = self.shards.load();
        !shards.is_empty() && shards.iter().all(|s| s.store.is_draining())
    }

    /// Return `true` when any mounted [`MicroStoreShard`] `Store` is draining.
    pub fn any_shard_draining(&self) -> bool {
        self.shards.load().iter().any(|s| s.store.is_draining())
    }

    /// Route a [`DatasetId`] across currently healthy (unfenced) shards only.
    pub fn shard_for_dataset_healthy(&self, id: DatasetId) -> Result<Arc<MicroStoreShard>> {
        let shards = self.shards.load();
        rendezvous_select(
            shards.iter().filter(|s| !s.is_fenced()),
            b"gamja/microstore/dataset/v1",
            &id.0.to_be_bytes(),
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }

    /// Route an arbitrary `key` across currently healthy (unfenced) shards only.
    pub fn shard_for_key_healthy(&self, key: &[u8]) -> Result<Arc<MicroStoreShard>> {
        let shards = self.shards.load();
        rendezvous_select(
            shards.iter().filter(|s| !s.is_fenced()),
            b"gamja/microstore/key/v1",
            key,
        )
        .ok_or_else(|| Error::ResourceExhausted("all local micro-store shards are fenced".into()))
    }
}
