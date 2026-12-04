//! Tenant-isolated User Block Volume and COW snapshot operations.

use super::{CreateVolumeSnapshotRequest, StoredVolumeRecord, UserVolumesResponse, VolumeSnapshot};
use crate::{
    encode_hex,
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService, now_ms},
    user_tables_ops::eval_effective_rules,
};
use contracts::validation::{MAX_IDENTIFIER_BYTES, validate_identifier};
use model::{Error, Result};
use serde_json::Value;

impl UserOpsService {
    pub async fn list_volumes(&self, auth: &UserHttpAuth) -> ApiResult<UserVolumesResponse> {
        let rbac = self.is_rbac_configured().await?;
        let records = self.user_state.load_volumes()?;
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
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        let rbac = self.is_rbac_configured().await?;
        let vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "get") {
            return Err(UserApiError::Forbidden("volume snapshot access denied"));
        }
        Ok(self.user_state.load_snapshots(volume_id)?)
    }

    pub async fn create_volume_snapshot(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
        req: CreateVolumeSnapshotRequest,
    ) -> ApiResult<VolumeSnapshot> {
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        let snap_name = req.name.trim();
        validate_identifier(snap_name, MAX_IDENTIFIER_BYTES, "invalid snapshot name")?;
        let rbac = self.is_rbac_configured().await?;
        let vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "snapshot") {
            return Err(UserApiError::Forbidden("volume snapshot creation denied"));
        }
        let seq = self.user_state.next_snapshot_seq();
        let mut rnd = [0u8; 4];
        getrandom::fill(&mut rnd).map_err(Error::backend)?;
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
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        validate_identifier(snap_id, MAX_IDENTIFIER_BYTES, "invalid snapshot id")?;
        let rbac = self.is_rbac_configured().await?;
        let mut vol = self.find_volume(volume_id)?.ok_or(Error::NotFound)?;
        if !can_access_volume(auth, rbac, &vol, "restore") {
            return Err(UserApiError::Forbidden("volume restore denied"));
        }
        let snaps = self.user_state.load_snapshots(volume_id)?;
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

    pub(crate) fn find_volume(&self, volume_id: &str) -> Result<Option<StoredVolumeRecord>> {
        self.user_state.find_volume(volume_id)
    }

    pub(crate) fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        self.user_state.save_volume(rec)
    }

    pub(crate) fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        self.user_state.save_snapshot(snap)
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
