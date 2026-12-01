//! Backend port trait and StateStore / InMemory strategies for `UserOpsService`.

use crate::{
    shared::state_store::load_state_entries,
    user_volumes_hooks::{StoredVolumeRecord, VolumeSnapshot},
};
use contracts::StateStore;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const TABLE_OWNER_PREFIX: &str = "cu/table-owner/";
const VOLUMES_PREFIX: &str = "cu/volumes/";

/// Persistence port for User Space table ownership, volumes, and snapshots.
pub(crate) trait UserStateBackend: Send + Sync {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>>;
    fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>>;
    fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()>;
    fn load_snapshots(&self, volume_id: &str) -> Result<Vec<VolumeSnapshot>>;
    fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()>;
    fn next_snapshot_seq(&self) -> u64;
}

/// Durable `StateStore`-backed User Space metadata backend.
pub(crate) struct StateStoreUserStateBackend {
    state: Arc<dyn StateStore>,
    next_snap_seq: AtomicU64,
}

impl StateStoreUserStateBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self {
            state,
            next_snap_seq: AtomicU64::new(0),
        }
    }
}

impl UserStateBackend for StateStoreUserStateBackend {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        load_state_entries(
            Some(self.state.as_ref()),
            TABLE_OWNER_PREFIX,
            8,
            |key, raw| {
                if let Some(name) = key.strip_prefix(TABLE_OWNER_PREFIX)
                    && let Ok(owner) = std::str::from_utf8(raw)
                {
                    map.insert(name.to_owned(), owner.to_owned());
                }
            },
        );
        Ok(map)
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .save(&format!("{TABLE_OWNER_PREFIX}{table}"), owner.as_bytes())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.remove(&format!("{TABLE_OWNER_PREFIX}{table}"))
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        let mut map = BTreeMap::new();
        load_state_entries(Some(self.state.as_ref()), VOLUMES_PREFIX, 8, |_, raw| {
            if let Ok(rec) = serde_json::from_slice::<StoredVolumeRecord>(raw) {
                map.insert(rec.volume.id.clone(), rec);
            }
        });
        Ok(map.into_values().collect())
    }

    fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        let Some(raw) = self.state.load(&format!("{VOLUMES_PREFIX}{volume_id}"))? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice::<StoredVolumeRecord>(&raw).ok())
    }

    fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        let bytes = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        self.state
            .save(&format!("{VOLUMES_PREFIX}{}", rec.volume.id), &bytes)
    }

    fn load_snapshots(&self, volume_id: &str) -> Result<Vec<VolumeSnapshot>> {
        let mut map = BTreeMap::new();
        let prefix = format!("cu/snapshots/{volume_id}/");
        load_state_entries(Some(self.state.as_ref()), &prefix, 8, |_, raw| {
            if let Ok(snap) = serde_json::from_slice::<VolumeSnapshot>(raw) {
                map.insert(snap.snap_id.clone(), snap);
            }
        });
        let mut list: Vec<VolumeSnapshot> = map.into_values().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        Ok(list)
    }

    fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        let bytes = serde_json::to_vec(snap).map_err(|e| Error::Backend(Box::new(e)))?;
        self.state.save(
            &format!("cu/snapshots/{}/{}", snap.volume_id, snap.snap_id),
            &bytes,
        )
    }

    fn next_snapshot_seq(&self) -> u64 {
        self.next_snap_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }
}

#[derive(Default)]
struct InMemoryUserState {
    table_owners: BTreeMap<String, String>,
    volumes: BTreeMap<String, StoredVolumeRecord>,
    snapshots: BTreeMap<String, BTreeMap<String, VolumeSnapshot>>,
}

/// Standalone / test in-memory User Space metadata backend.
#[derive(Default)]
pub(crate) struct InMemoryUserStateBackend {
    state: Mutex<InMemoryUserState>,
    next_snap_seq: AtomicU64,
}

impl InMemoryUserStateBackend {
    fn lock_state(
        &self,
        msg: &'static str,
    ) -> Result<std::sync::MutexGuard<'_, InMemoryUserState>> {
        self.state
            .lock()
            .map_err(|_| Error::ResourceExhausted(msg.into()))
    }
}

impl UserStateBackend for InMemoryUserStateBackend {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self
            .lock_state("table owner lock poisoned")?
            .table_owners
            .clone())
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.lock_state("table owner lock poisoned")?
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.lock_state("table owner lock poisoned")?
            .table_owners
            .remove(table);
        Ok(())
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        Ok(self
            .lock_state("volume lock poisoned")?
            .volumes
            .values()
            .cloned()
            .collect())
    }

    fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        Ok(self
            .lock_state("volume lock poisoned")?
            .volumes
            .get(volume_id)
            .cloned())
    }

    fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        self.lock_state("volume lock poisoned")?
            .volumes
            .insert(rec.volume.id.clone(), rec.clone());
        Ok(())
    }

    fn load_snapshots(&self, volume_id: &str) -> Result<Vec<VolumeSnapshot>> {
        let mut list: Vec<VolumeSnapshot> = self
            .lock_state("snapshot lock poisoned")?
            .snapshots
            .get(volume_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        Ok(list)
    }

    fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        self.lock_state("snapshot lock poisoned")?
            .snapshots
            .entry(snap.volume_id.clone())
            .or_default()
            .insert(snap.snap_id.clone(), snap.clone());
        Ok(())
    }

    fn next_snapshot_seq(&self) -> u64 {
        self.next_snap_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }
}
