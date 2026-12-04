//! Backend port trait and StateStore / Unavailable strategies for `UserOpsService`.

use crate::{
    shared::{controller_unavailable, state_store::load_state_entries},
    user_volumes_hooks::{StoredVolumeRecord, VolumeSnapshot},
};
use contracts::StateStore;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const TABLE_OWNER_PREFIX: &str = "cu/table-owner/";
const BRANCH_OWNER_PREFIX: &str = "cu/branch-owner/";
const AUTORAG_OWNER_PREFIX: &str = "cu/autorag-owner/";
const VOLUMES_PREFIX: &str = "cu/volumes/";

/// Persistence port for User Space table/branch/autorag ownership, volumes, and snapshots.
pub(crate) trait UserStateBackend: Send + Sync {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()>;
    fn remove_branch_owner(&self, branch_id: &str) -> Result<()>;
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()>;
    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()>;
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

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        load_state_entries(
            Some(self.state.as_ref()),
            BRANCH_OWNER_PREFIX,
            8,
            |key, raw| {
                if let Some(hex_id) = key.strip_prefix(BRANCH_OWNER_PREFIX)
                    && let Ok(bytes) = model::hex::decode_vec(hex_id)
                    && let Ok(branch_id) = String::from_utf8(bytes)
                    && let Ok(owner) = std::str::from_utf8(raw)
                {
                    map.insert(branch_id, owner.to_owned());
                }
            },
        );
        Ok(map)
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        let hex_id = model::hex::encode(branch_id.as_bytes());
        self.state
            .save(&format!("{BRANCH_OWNER_PREFIX}{hex_id}"), owner.as_bytes())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        let hex_id = model::hex::encode(branch_id.as_bytes());
        self.state.remove(&format!("{BRANCH_OWNER_PREFIX}{hex_id}"))
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        load_state_entries(
            Some(self.state.as_ref()),
            AUTORAG_OWNER_PREFIX,
            8,
            |key, raw| {
                if let Some(hex_id) = key.strip_prefix(AUTORAG_OWNER_PREFIX)
                    && let Ok(bytes) = model::hex::decode_vec(hex_id)
                    && let Ok(policy_id) = String::from_utf8(bytes)
                    && let Ok(owner) = std::str::from_utf8(raw)
                {
                    map.insert(policy_id, owner.to_owned());
                }
            },
        );
        Ok(map)
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        let hex_id = model::hex::encode(policy_id.as_bytes());
        self.state
            .save(&format!("{AUTORAG_OWNER_PREFIX}{hex_id}"), owner.as_bytes())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        let hex_id = model::hex::encode(policy_id.as_bytes());
        self.state
            .remove(&format!("{AUTORAG_OWNER_PREFIX}{hex_id}"))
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
        let bytes = serde_json::to_vec(rec).map_err(Error::backend)?;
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
        let bytes = serde_json::to_vec(snap).map_err(Error::backend)?;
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

/// Fail-closed User Space metadata backend used when no durable `StateStore` is configured.
#[derive(Default)]
pub(crate) struct UnavailableUserStateBackend;

impl UserStateBackend for UnavailableUserStateBackend {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_table_owner(&self, _table: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_table_owner(&self, _table: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_branch_owner(&self, _branch_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_branch_owner(&self, _branch_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_autorag_owner(&self, _policy_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_autorag_owner(&self, _policy_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        Err(controller_unavailable())
    }

    fn find_volume(&self, _volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        Err(controller_unavailable())
    }

    fn save_volume(&self, _rec: &StoredVolumeRecord) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_snapshots(&self, _volume_id: &str) -> Result<Vec<VolumeSnapshot>> {
        Err(controller_unavailable())
    }

    fn save_snapshot(&self, _snap: &VolumeSnapshot) -> Result<()> {
        Err(controller_unavailable())
    }

    fn next_snapshot_seq(&self) -> u64 {
        0
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryUserState {
    table_owners: BTreeMap<String, String>,
    branch_owners: BTreeMap<String, String>,
    autorag_owners: BTreeMap<String, String>,
    volumes: BTreeMap<String, StoredVolumeRecord>,
    snapshots: BTreeMap<String, BTreeMap<String, VolumeSnapshot>>,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryUserStateBackend {
    state: parking_lot::Mutex<InMemoryUserState>,
    next_snap_seq: AtomicU64,
}

#[cfg(test)]
impl UserStateBackend for InMemoryUserStateBackend {
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().table_owners.clone())
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.lock().table_owners.remove(table);
        Ok(())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().branch_owners.clone())
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .branch_owners
            .insert(branch_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.state.lock().branch_owners.remove(branch_id);
        Ok(())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().autorag_owners.clone())
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .autorag_owners
            .insert(policy_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.state.lock().autorag_owners.remove(policy_id);
        Ok(())
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        Ok(self.state.lock().volumes.values().cloned().collect())
    }

    fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        Ok(self.state.lock().volumes.get(volume_id).cloned())
    }

    fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        self.state
            .lock()
            .volumes
            .insert(rec.volume.id.clone(), rec.clone());
        Ok(())
    }

    fn load_snapshots(&self, volume_id: &str) -> Result<Vec<VolumeSnapshot>> {
        let mut list: Vec<VolumeSnapshot> = self
            .state
            .lock()
            .snapshots
            .get(volume_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        Ok(list)
    }

    fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        self.state
            .lock()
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
