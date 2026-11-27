//! Configuration schema types and default values for `gamja-console`.

use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};

pub(super) fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))
}
pub(super) fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
pub(super) fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}
pub(super) fn default_nfs_host() -> String {
    "localhost".to_owned()
}
pub(super) const fn default_nfs_port() -> u16 {
    2049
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
pub(super) const fn default_drain_secs() -> u64 {
    30
}
pub(super) const fn default_agent_wait_secs() -> u64 {
    30
}
const fn default_session_ttl_secs() -> u64 {
    3600
}
const fn default_credential_ttl_secs() -> u64 {
    3600
}
const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_seeds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub client_secret_post: bool,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
}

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SamlSettings {
    pub entity_id: String,
    pub sso_url: String,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    #[serde(default)]
    pub idp_certificate_pem: Option<String>,
    #[serde(default)]
    pub idp_certificate_file: Option<PathBuf>,
    #[serde(default)]
    pub groups_attribute: Option<String>,
    #[serde(default)]
    pub roles_attribute: Option<String>,
    #[serde(default)]
    pub email_attribute: Option<String>,
    #[serde(default)]
    pub name_attribute: Option<String>,
    #[serde(default)]
    pub clock_skew_seconds: Option<u64>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScimSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bearer_token_env: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    #[serde(default)]
    pub rbac: Option<auth::rbac::Settings>,
    #[serde(default)]
    pub oidc: Option<OidcSettings>,
    #[serde(default)]
    pub saml: Option<SamlSettings>,
    #[serde(default)]
    pub scim: Option<ScimSettings>,
    #[serde(default)]
    pub bootstrap_admin_password_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_admin_password_file: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub bootstrap_admin_password: Option<String>,
    #[serde(default)]
    pub mapping_files: Vec<PathBuf>,
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_seconds: u64,
    #[serde(default = "default_credential_ttl_secs")]
    pub credential_max_ttl_seconds: u64,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            rbac: None,
            oidc: None,
            saml: None,
            scim: None,
            bootstrap_admin_password_env: None,
            bootstrap_admin_password_file: None,
            bootstrap_admin_password: None,
            mapping_files: Vec::new(),
            session_ttl_seconds: default_session_ttl_secs(),
            credential_max_ttl_seconds: default_credential_ttl_secs(),
        }
    }
}
