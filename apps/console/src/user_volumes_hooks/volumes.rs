//! Tenant-isolated User Block Volume and COW snapshot operations.

use super::{CreateVolumeSnapshotRequest, StoredVolumeRecord, UserVolumesResponse, VolumeSnapshot};
use crate::{
    encode_hex,
    http_router::user_routes::UserHttpAuth,
    shared::state_store::load_state_entries,
    user_ops::{ApiResult, UserApiError, UserOpsService, now_ms, validate_segment},
    user_tables_ops::eval_effective_rules,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

impl UserOpsService {
    pub async fn list_volumes(&self, auth: &UserHttpAuth) -> ApiResult<UserVolumesResponse> {
        let rbac = self.is_rbac_configured().await?;
        let records = self.load_volumes()?;
        let volumes = records
            .into_iter()
            .filter(|rec| can_access_volume(auth, rbac, rec, "get"))
            .map(|rec| rec.volume)
            .collect();
        Ok(UserVolumesResponse {
            volumes,
            storage_classes: vec!["gamja-block".to_owned(), "gamja-nvme-hot".to_owned()],
        })
    }

    pub async fn list_volume_snapshots(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
    ) -> ApiResult<Vec<VolumeSnapshot>> {
        validate_segment(volume_id, "invalid volume id")?;
        let rbac = self.is_rbac_configured().await?;
        let vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "get") {
            return Err(UserApiError::Forbidden("volume snapshot access denied"));
        }
        self.load_snapshots(volume_id)
    }

    pub async fn create_volume_snapshot(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
        req: CreateVolumeSnapshotRequest,
    ) -> ApiResult<VolumeSnapshot> {
        validate_segment(volume_id, "invalid volume id")?;
        let snap_name = req.name.trim();
        validate_segment(snap_name, "invalid snapshot name")?;
        let rbac = self.is_rbac_configured().await?;
        let vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "snapshot") {
            return Err(UserApiError::Forbidden("volume snapshot creation denied"));
        }
        let seq = {
            let mut guard = self
                .fallback
                .lock()
                .map_err(|_| Error::ResourceExhausted("volume lock poisoned".into()))?;
            guard.next_snap_seq = guard.next_snap_seq.saturating_add(1);
            guard.next_snap_seq
        };
        let mut rnd = [0u8; 4];
        getrandom::fill(&mut rnd).map_err(|e| Error::Backend(Box::new(e)))?;
        let snap = VolumeSnapshot {
            snap_id: format!("snap-{seq:04}-{}", encode_hex(&rnd)),
            volume_id: volume_id.to_owned(),
            name: Some(snap_name.to_owned()),
            size_bytes: vol.volume.used_bytes.or(Some(vol.volume.capacity_bytes)),
            state: Some("ready".to_owned()),
            created_at_ms: Some(now_ms()),
        };
        self.save_snapshot(&snap)?;
        Ok(snap)
    }

    pub async fn restore_volume_snapshot(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
        snap_id: &str,
    ) -> ApiResult<Value> {
        validate_segment(volume_id, "invalid volume id")?;
        validate_segment(snap_id, "invalid snapshot id")?;
        let rbac = self.is_rbac_configured().await?;
        let mut vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "restore") {
            return Err(UserApiError::Forbidden("volume restore denied"));
        }
        let snaps = self.load_snapshots(volume_id)?;
        let snap = snaps
            .into_iter()
            .find(|s| s.snap_id == snap_id && s.volume_id == volume_id)
            .ok_or(Error::NotFound)?;
        vol.generation = vol.generation.saturating_add(1);
        vol.restored_from_snap_id = Some(snap.snap_id);
        if let Some(sz) = snap.size_bytes {
            vol.volume.used_bytes = Some(sz);
        }
        self.save_volume(&vol)?;
        Ok(serde_json::json!({
            "ok": true,
            "volume_id": volume_id,
            "snap_id": snap_id,
            "generation": vol.generation,
            "restored_at_ms": now_ms(),
        }))
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        let mut map = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("volume lock poisoned".into()))?
            .volumes
            .clone();
        load_state_entries(self.state.as_deref(), "cu/volumes/", 8, |_, raw| {
            if let Ok(rec) = serde_json::from_slice::<StoredVolumeRecord>(raw) {
                map.insert(rec.volume.id.clone(), rec);
            }
        });
        Ok(map.into_values().collect())
    }

    pub(crate) fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        if let Some(state) = &self.state
            && let Ok(Some(raw)) = state.load(&format!("cu/volumes/{volume_id}"))
            && let Ok(rec) = serde_json::from_slice::<StoredVolumeRecord>(&raw)
        {
            return Ok(Some(rec));
        }
        Ok(self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("volume lock poisoned".into()))?
            .volumes
            .get(volume_id)
            .cloned())
    }

    pub(crate) fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        let bytes = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            state.save(&format!("cu/volumes/{}", rec.volume.id), &bytes)?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("volume lock poisoned".into()))?;
        guard.volumes.insert(rec.volume.id.clone(), rec.clone());
        Ok(())
    }

    fn load_snapshots(&self, volume_id: &str) -> ApiResult<Vec<VolumeSnapshot>> {
        let mut map: BTreeMap<String, VolumeSnapshot> = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("snapshot lock poisoned".into()))?
            .snapshots
            .get(volume_id)
            .cloned()
            .unwrap_or_default();
        let prefix = format!("cu/snapshots/{volume_id}/");
        load_state_entries(self.state.as_deref(), &prefix, 8, |_, raw| {
            if let Ok(snap) = serde_json::from_slice::<VolumeSnapshot>(raw) {
                map.insert(snap.snap_id.clone(), snap);
            }
        });
        let mut list: Vec<VolumeSnapshot> = map.into_values().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        Ok(list)
    }

    pub(crate) fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        let bytes = serde_json::to_vec(snap).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            state.save(
                &format!("cu/snapshots/{}/{}", snap.volume_id, snap.snap_id),
                &bytes,
            )?;
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("snapshot lock poisoned".into()))?;
        guard
            .snapshots
            .entry(snap.volume_id.clone())
            .or_default()
            .insert(snap.snap_id.clone(), snap.clone());
        Ok(())
    }
}

fn can_access_volume(
    auth: &UserHttpAuth,
    rbac: bool,
    rec: &StoredVolumeRecord,
    action: &str,
) -> bool {
    if auth.is_admin {
        if rbac
            && !auth.effective_rules().is_empty()
            && !eval_effective_rules(auth.effective_rules(), "volumes", action, &rec.volume.id)
        {
            return false;
        }
        return true;
    }
    let owner_matches = rec.owner.as_deref() == Some(auth.principal.as_str());
    let ns_matches = rec.volume.namespace.as_deref() == Some(auth.principal.as_str());
    if let Some(owner) = rec.owner.as_deref()
        && owner != auth.principal
    {
        return false;
    }
    if rbac {
        let rules = auth.effective_rules();
        if eval_effective_rules(rules, "volumes", action, &rec.volume.id) {
            return true;
        }
        if let Some(ns) = rec.volume.namespace.as_deref()
            && eval_effective_rules(rules, "volumes", action, &format!("{ns}/{}", rec.volume.id))
        {
            return true;
        }
    }
    owner_matches || ns_matches
}
