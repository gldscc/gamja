#![forbid(unsafe_code)]
//! Tenant-isolated Block Volume / COW Snapshot and Webhook / DLQ operations for User Space.

use crate::{
    encode_hex,
    http_router::user_routes::UserHttpAuth,
    ops_proxy::HookTestRequest,
    user_ops::{ApiResult, UserApiError, UserOpsService, now_ms, validate_segment},
    user_tables_ops::eval_effective_rules,
};
use contracts::{
    StateStore,
    events::{HookConfig, HookDlqEntry, HookEventFilter, HookUpsertRequest},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

const USER_ALLOWED_EVENT_PREFIXES: &[&str] = &[
    "object.",
    "s3.",
    "file.",
    "files.",
    "table.",
    "registry.",
    "volume.",
    "snapshot.",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserVolume {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pvc_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub capacity_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    pub mount_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_modes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredVolumeRecord {
    #[serde(flatten)]
    pub volume: UserVolume,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub restored_from_snap_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UserVolumesResponse {
    pub volumes: Vec<UserVolume>,
    pub storage_classes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VolumeSnapshot {
    pub snap_id: String,
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVolumeSnapshotRequest {
    pub name: String,
}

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
        vol.restored_from_snap_id = Some(snap.snap_id.clone());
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

    pub async fn list_webhooks(&self, auth: &UserHttpAuth) -> ApiResult<Vec<HookConfig>> {
        let prefix = user_hook_prefix(&auth.principal);
        let ops = Arc::clone(&self.ops);
        let list = tokio::task::spawn_blocking(move || ops.list_hooks())
            .await
            .map_err(|_| Error::ResourceExhausted("list hooks failed".into()))??;
        Ok(list
            .into_iter()
            .filter_map(|mut h| {
                let raw = h.id.strip_prefix(&prefix)?.to_owned();
                h.id = raw;
                Some(h)
            })
            .collect())
    }

    pub async fn upsert_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookUpsertRequest,
    ) -> ApiResult<HookConfig> {
        if req.id.starts_with("u.") {
            return Err(UserApiError::Forbidden("reserved user hook id prefix"));
        }
        if !auth.is_admin {
            validate_user_hook_filter(&req.filter)?;
        }
        let raw_id = req.id.clone();
        req.id = scope_hook_id(&auth.principal, &raw_id)?;
        let ops = Arc::clone(&self.ops);
        let mut saved = tokio::task::spawn_blocking(move || ops.upsert_hook(req))
            .await
            .map_err(|_| Error::ResourceExhausted("upsert hook failed".into()))??;
        saved.id = raw_id;
        Ok(saved)
    }

    pub async fn test_webhook(
        &self,
        auth: &UserHttpAuth,
        mut req: HookTestRequest,
    ) -> ApiResult<Value> {
        if let Some(id) = req.hook_id.as_deref() {
            if id.starts_with("u.") {
                return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
            }
            req.hook_id = Some(scope_hook_id(&auth.principal, id)?);
        }
        if let Some(hook) = req.hook.as_mut() {
            if hook.id.starts_with("u.") {
                return Err(UserApiError::Forbidden("reserved user hook id prefix"));
            }
            if !auth.is_admin {
                validate_user_hook_filter(&hook.filter)?;
            }
            hook.id = scope_hook_id(&auth.principal, &hook.id)?;
        }
        Ok(self.ops.test_hook(req).await?)
    }

    pub async fn delete_webhook(&self, auth: &UserHttpAuth, id: &str) -> ApiResult<Value> {
        if id.starts_with("u.") {
            return Err(UserApiError::Forbidden("cross-tenant hook access denied"));
        }
        let scoped = scope_hook_id(&auth.principal, id)?;
        let ops = Arc::clone(&self.ops);
        let scoped_check = scoped.clone();
        let exists = tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(ops.list_hooks()?.into_iter().any(|h| h.id == scoped_check))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("hook lookup failed".into()))??;
        if !exists {
            return Err(Error::NotFound.into());
        }
        let ops = Arc::clone(&self.ops);
        let _ = tokio::task::spawn_blocking(move || ops.delete_hook(&scoped))
            .await
            .map_err(|_| Error::ResourceExhausted("delete hook failed".into()))??;
        Ok(serde_json::json!({ "deleted": true, "hook_id": id }))
    }

    pub async fn list_webhook_dlq(&self, auth: &UserHttpAuth) -> ApiResult<Vec<HookDlqEntry>> {
        let prefix = user_hook_prefix(&auth.principal);
        let ops = Arc::clone(&self.ops);
        let entries = tokio::task::spawn_blocking(move || ops.list_hook_dlq())
            .await
            .map_err(|_| Error::ResourceExhausted("list hook dlq failed".into()))??;
        Ok(entries
            .into_iter()
            .filter_map(|mut e| {
                let raw = e.hook_id.strip_prefix(&prefix)?.to_owned();
                e.hook_id = raw;
                Some(e)
            })
            .collect())
    }

    pub async fn replay_webhook_dlq(
        &self,
        auth: &UserHttpAuth,
        entry_id: &str,
    ) -> ApiResult<Value> {
        let prefix = user_hook_prefix(&auth.principal);
        let ops = Arc::clone(&self.ops);
        let target_id = entry_id.to_owned();
        let matched = tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(
                ops.list_hook_dlq()?
                    .into_iter()
                    .find(|e| e.entry_id == target_id),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("dlq lookup failed".into()))??;
        let Some(entry) = matched else {
            return Err(Error::NotFound.into());
        };
        if !entry.hook_id.starts_with(&prefix) {
            return Err(UserApiError::Forbidden("cross-tenant DLQ replay denied"));
        }
        let mut record = self.ops.replay_hook_dlq(entry_id).await?;
        if let Some(raw) = record.hook_id.strip_prefix(&prefix) {
            record.hook_id = raw.to_owned();
        }
        Ok(serde_json::to_value(record).map_err(|e| Error::Backend(Box::new(e)))?)
    }

    fn load_volumes(&self) -> Result<Vec<StoredVolumeRecord>> {
        let mut map = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("volume lock poisoned".into()))?
            .volumes
            .clone();
        if let Some(state) = &self.state {
            let mut after: Option<String> = None;
            for _ in 0..8 {
                let Ok(page) = state.list(
                    "cu/volumes/",
                    after.as_deref(),
                    contracts::state::MAX_STATE_BATCH,
                ) else {
                    break;
                };
                for key in page.keys {
                    if let Ok(Some(raw)) = state.load(&key)
                        && let Ok(rec) = serde_json::from_slice::<StoredVolumeRecord>(&raw)
                    {
                        map.insert(rec.volume.id.clone(), rec);
                    }
                }
                if page.next_cursor.is_none() {
                    break;
                }
                after = page.next_cursor;
            }
        }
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

    fn save_volume(&self, rec: &StoredVolumeRecord) -> Result<()> {
        let bytes = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            let _ = state.save(&format!("cu/volumes/{}", rec.volume.id), &bytes);
        }
        if let Ok(mut guard) = self.fallback.lock() {
            guard.volumes.insert(rec.volume.id.clone(), rec.clone());
        }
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
        if let Some(state) = &self.state {
            let prefix = format!("cu/snapshots/{volume_id}/");
            let mut after: Option<String> = None;
            for _ in 0..8 {
                let Ok(page) =
                    state.list(&prefix, after.as_deref(), contracts::state::MAX_STATE_BATCH)
                else {
                    break;
                };
                for key in page.keys {
                    if let Ok(Some(raw)) = state.load(&key)
                        && let Ok(snap) = serde_json::from_slice::<VolumeSnapshot>(&raw)
                    {
                        map.insert(snap.snap_id.clone(), snap);
                    }
                }
                if page.next_cursor.is_none() {
                    break;
                }
                after = page.next_cursor;
            }
        }
        let mut list: Vec<VolumeSnapshot> = map.into_values().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        Ok(list)
    }

    fn save_snapshot(&self, snap: &VolumeSnapshot) -> Result<()> {
        let bytes = serde_json::to_vec(snap).map_err(|e| Error::Backend(Box::new(e)))?;
        if let Some(state) = &self.state {
            let _ = state.save(
                &format!("cu/snapshots/{}/{}", snap.volume_id, snap.snap_id),
                &bytes,
            );
        }
        if let Ok(mut guard) = self.fallback.lock() {
            guard
                .snapshots
                .entry(snap.volume_id.clone())
                .or_default()
                .insert(snap.snap_id.clone(), snap.clone());
        }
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

fn user_hook_prefix(principal: &str) -> String {
    let digest = Sha256::digest(principal.as_bytes());
    let tag = encode_hex(&digest[..8]);
    format!("u.{tag}.")
}

fn scope_hook_id(principal: &str, raw_id: &str) -> Result<String> {
    validate_segment(raw_id, "invalid hook identifier")?;
    let scoped = format!("{}{raw_id}", user_hook_prefix(principal));
    if scoped.len() > 128 {
        return Err(Error::InvalidArgument("hook identifier exceeds 109 chars"));
    }
    Ok(scoped)
}

fn validate_user_hook_filter(filter: &HookEventFilter) -> ApiResult<()> {
    filter.validate()?;
    if filter.event_types.is_empty() {
        return Err(UserApiError::Forbidden(
            "non-admin webhooks must specify user-space event_types",
        ));
    }
    for pat in &filter.event_types {
        if !USER_ALLOWED_EVENT_PREFIXES
            .iter()
            .any(|prefix| pat.starts_with(prefix))
        {
            return Err(UserApiError::Forbidden(
                "admin-only or wildcard event filter rejected for non-admin tenant",
            ));
        }
    }
    for subj in &filter.subjects {
        if subj == "*"
            || subj.starts_with("node:")
            || subj.starts_with("cluster:")
            || subj.starts_with("controller:")
            || subj.starts_with("admin:")
        {
            return Err(UserApiError::Forbidden(
                "admin-only subject filter rejected for non-admin tenant",
            ));
        }
    }
    Ok(())
}
