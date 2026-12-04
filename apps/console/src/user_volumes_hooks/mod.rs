#![forbid(unsafe_code)]
//! Tenant-isolated Block Volume / COW Snapshot and Webhook / DLQ operations for User Space.

pub(crate) mod block_client;
pub(crate) mod volumes;
mod webhooks;

use contracts::block::BlockVolumeInfo;
use serde::{Deserialize, Serialize};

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

/// Optional Console-side ownership & Kubernetes display annotations for a real block volume.
///
/// Never used to fabricate standalone volumes: every volume must exist in `gamja-agent`'s
/// real `pool::block` storage engine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct VolumeOwnerMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pvc_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_modes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<u64>,
}

/// Real block volume from `gamja-agent` enriched with optional Console ownership metadata.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedVolume {
    pub info: BlockVolumeInfo,
    pub volume: UserVolume,
    pub owner: Option<String>,
}

impl ResolvedVolume {
    pub(crate) fn from_storage(info: BlockVolumeInfo, meta: Option<VolumeOwnerMeta>) -> Self {
        let meta = meta.unwrap_or_default();
        let volume = UserVolume {
            id: info.volume_id.clone(),
            pvc_name: meta.pvc_name,
            namespace: meta.namespace,
            capacity_bytes: info.capacity_bytes,
            used_bytes: None,
            tier: meta.tier.unwrap_or_else(|| "block".to_owned()),
            storage_class: meta.storage_class,
            mount_state: info.status.as_mount_state().to_owned(),
            attached_node: meta.attached_node,
            volume_mode: meta.volume_mode.or_else(|| Some("Block".to_owned())),
            access_modes: meta.access_modes,
            created_at_ms: meta.created_at_ms,
        };
        Self {
            info,
            volume,
            owner: meta.owner,
        }
    }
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
