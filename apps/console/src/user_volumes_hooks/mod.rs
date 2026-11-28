#![forbid(unsafe_code)]
//! Tenant-isolated Block Volume / COW Snapshot and Webhook / DLQ operations for User Space.

mod volumes;
mod webhooks;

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
