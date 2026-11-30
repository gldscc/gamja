//! Configuration schema types and default values for `gamja-console`.

use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};
pub(super) use transport::{
    default_agent_wait_secs, default_drain_secs, default_metrics_bind, default_nfs_host,
    default_nfs_port, default_public_origin,
};
use transport::{default_true, loopback_addr};

pub(super) const fn default_bind() -> SocketAddr {
    loopback_addr(8080)
}
pub(super) fn default_upload_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-console-uploads")
}
pub(super) const fn default_interval_secs() -> u64 {
    5
}
pub(super) const fn default_history_samples() -> usize {
    120
}
pub(super) const fn default_max_upload_bytes() -> u64 {
    1 << 40
}
pub(super) const fn default_max_pending_upload_bytes() -> u64 {
    2 << 40
}
pub(super) const fn default_max_upload_sessions() -> usize {
    1024
}
pub(super) const fn default_upload_ttl_secs() -> u64 {
    86_400
}

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcFileSettings;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryGrant {
    pub repository: String,
    #[serde(default)]
    pub pull: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub delete: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRole {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub subjects_any: Vec<String>,
    #[serde(default)]
    pub groups_any: Vec<String>,
    #[serde(default)]
    pub roles_any: Vec<String>,
    #[serde(default)]
    pub catalog: bool,
    #[serde(default)]
    pub repositories: Vec<RepositoryGrant>,
}

pub type SamlSettings = auth::SamlFileSettings;

pub type ScimSettings = auth::ScimFileSettings;

pub type AuthSettings = auth::AuthFileSettings;
