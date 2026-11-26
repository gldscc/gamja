//! Configuration for stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 128 * 1024;

fn default_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}
fn default_nfs_host() -> String {
    "localhost".to_owned()
}
const fn default_nfs_port() -> u16 {
    2049
}
fn default_upload_work_dir() -> PathBuf {
    std::env::temp_dir().join("gamja-console-uploads")
}
const fn default_interval_secs() -> u64 {
    5
}
const fn default_history_samples() -> usize {
    120
}
const fn default_max_upload_bytes() -> u64 {
    1 << 40
}
const fn default_max_pending_upload_bytes() -> u64 {
    2 << 40
}
const fn default_max_upload_sessions() -> usize {
    1024
}
const fn default_upload_ttl_secs() -> u64 {
    86_400
}
const fn default_drain_secs() -> u64 {
    30
}
const fn default_agent_wait_secs() -> u64 {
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

/// Top-level configuration for stateless `gamja-console`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default = "default_nfs_host")]
    pub nfs_public_host: String,
    #[serde(default = "default_nfs_port")]
    pub nfs_public_port: u16,
    #[serde(default)]
    pub registry_endpoint: Option<String>,
    #[serde(default)]
    pub registry_roles: Vec<RegistryRole>,
    #[serde(default = "default_upload_work_dir")]
    pub upload_work_directory: PathBuf,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(default = "default_max_pending_upload_bytes")]
    pub max_pending_upload_bytes: u64,
    #[serde(default = "default_max_upload_sessions")]
    pub max_upload_sessions: usize,
    #[serde(default = "default_upload_ttl_secs")]
    pub upload_ttl_seconds: u64,
    #[serde(default = "default_interval_secs")]
    pub interval_seconds: u64,
    #[serde(default = "default_history_samples")]
    pub history_samples: usize,
    /// Allow guarded admin ops to execute directly against `GAMJA_AGENT` in direct bypass mode.
    #[serde(default)]
    pub allow_direct_admin: bool,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            metrics_bind: default_metrics_bind(),
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            s3_endpoint: None,
            nfs_public_host: default_nfs_host(),
            nfs_public_port: default_nfs_port(),
            registry_endpoint: None,
            registry_roles: Vec::new(),
            upload_work_directory: default_upload_work_dir(),
            max_upload_bytes: default_max_upload_bytes(),
            max_pending_upload_bytes: default_max_pending_upload_bytes(),
            max_upload_sessions: default_max_upload_sessions(),
            upload_ttl_seconds: default_upload_ttl_secs(),
            interval_seconds: default_interval_secs(),
            history_samples: default_history_samples(),
            allow_direct_admin: false,
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            auth: AuthSettings::default(),
            bootstrap: None,
        }
    }
}

impl ConsoleConfig {
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-console config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-console config must be UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-console TOML config"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if !cfg.upload_work_directory.is_absolute() {
            cfg.upload_work_directory = base.join(&cfg.upload_work_directory);
        }
        for mapping in &mut cfg.auth.mapping_files {
            if !mapping.is_absolute() {
                *mapping = base.join(&*mapping);
            }
        }
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_BIND") {
            self.bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_CONSOLE_BIND"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_METRICS_BIND") {
            if matches!(v.as_str(), "off" | "none" | "disabled") {
                self.metrics_bind = None;
            } else {
                self.metrics_bind = Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND"))?,
                );
            }
        }
        if let Some(v) = non_empty(&get, "GAMJA_PUBLIC_ORIGIN") {
            self.public_origin = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_ALLOW_INSECURE_LOOPBACK") {
            self.allow_insecure_loopback = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_IPS") {
            self.trusted_proxy_ips = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_TRUSTED_PROXY_IPS"))
                })
                .collect::<Result<_>>()?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_TRUSTED_PROXY_CIDRS") {
            self.trusted_proxy_cidrs = v
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_S3_ENDPOINT") {
            self.s3_endpoint = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_HOST") {
            self.nfs_public_host = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_PORT") {
            self.nfs_public_port = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_PORT"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_REGISTRY_ENDPOINT") {
            self.registry_endpoint = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_UPLOAD_WORK_DIR") {
            self.upload_work_directory = PathBuf::from(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_ALLOW_DIRECT_ADMIN") {
            self.allow_direct_admin = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_INTERVAL_SECS") {
            self.interval_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_CONSOLE_INTERVAL_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_HISTORY_SAMPLES") {
            self.history_samples = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_CONSOLE_HISTORY_SAMPLES"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONSOLE_REGISTRY_ROLES_JSON") {
            self.registry_roles = serde_json::from_str(&v)
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_CONSOLE_REGISTRY_ROLES_JSON"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_ADMIN_BOOTSTRAP_PASSWORD") {
            if non_empty(&get, "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE").is_some() {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD and GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE are mutually exclusive",
                ));
            }
            self.auth.bootstrap_admin_password = Some(v);
        } else if let Some(v) = non_empty(&get, "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
            let path = PathBuf::from(v);
            if !path.is_absolute() {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE must be an absolute path",
                ));
            }
            self.auth.bootstrap_admin_password_file = Some(path);
        }
        if let Some(v) = non_empty(&get, "GAMJA_RBAC_POLICY_CSV") {
            let scopes = non_empty(&get, "GAMJA_RBAC_SCOPES")
                .map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_owned())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["groups".to_owned()]);
            let default_role = non_empty(&get, "GAMJA_RBAC_DEFAULT_ROLE");
            self.auth.rbac = Some(auth::rbac::Settings {
                scopes,
                default_role,
                policy_csv: v,
            });
        }
        if let Some(entity_id) = non_empty(&get, "GAMJA_SAML_ENTITY_ID")
            && let Some(sso_url) = non_empty(&get, "GAMJA_SAML_SSO_URL")
        {
            let cert_file = non_empty(&get, "GAMJA_SAML_IDP_CERT_FILE").map(PathBuf::from);
            let cert_pem = non_empty(&get, "GAMJA_SAML_IDP_CERT_PEM");
            self.auth.saml = Some(SamlSettings {
                entity_id,
                sso_url,
                sp_entity_id: non_empty(&get, "GAMJA_SAML_SP_ENTITY_ID"),
                idp_certificate_pem: cert_pem,
                idp_certificate_file: cert_file,
                groups_attribute: non_empty(&get, "GAMJA_SAML_GROUPS_ATTR"),
                roles_attribute: non_empty(&get, "GAMJA_SAML_ROLES_ATTR"),
                email_attribute: non_empty(&get, "GAMJA_SAML_EMAIL_ATTR"),
                name_attribute: non_empty(&get, "GAMJA_SAML_NAME_ATTR"),
                clock_skew_seconds: None,
                label: non_empty(&get, "GAMJA_SAML_LABEL"),
            });
        }
        if let Some(v) = non_empty(&get, "GAMJA_SCIM_ENABLED") {
            let enabled = parse_bool(&v)?;
            let env_name = non_empty(&get, "GAMJA_SCIM_BEARER_TOKEN_ENV");
            self.auth.scim = Some(ScimSettings {
                enabled,
                bearer_token_env: env_name,
            });
        }
        if let Some(v) = non_empty(&get, "GAMJA_DRAIN_TIMEOUT_SECS") {
            self.drain_timeout_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_DRAIN_TIMEOUT_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_WAIT_SECS") {
            self.agent_wait_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT_WAIT_SECS"))?;
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(from_bootstrap_config(boot));
        }
        Ok(())
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let mut cfg = auth::Config::new(&self.public_origin)?;
        cfg.allow_insecure_loopback = self.allow_insecure_loopback;
        cfg.s3_endpoint = self.s3_endpoint.clone();
        cfg.trusted_proxy_ips = self.trusted_proxy_ips.clone();
        cfg.trusted_proxy_cidrs = self
            .trusted_proxy_cidrs
            .iter()
            .map(|c| {
                c.parse()
                    .map_err(|_| Error::InvalidArgument("invalid trusted proxy CIDR"))
            })
            .collect::<Result<_>>()?;
        cfg.session_ttl = Duration::from_secs(self.auth.session_ttl_seconds);
        cfg.credential_max_ttl = Duration::from_secs(self.auth.credential_max_ttl_seconds);
        cfg.rbac = self
            .auth
            .rbac
            .as_ref()
            .map(|s| auth::rbac::Policy::new(s.clone()))
            .transpose()?
            .map(std::sync::Arc::new);
        if let Some(oidc) = &self.auth.oidc {
            let mut o = auth::OidcConfig::new(&oidc.issuer, &oidc.client_id);
            o.client_secret_post = oidc.client_secret_post;
            o.approved_endpoint_origins = oidc.approved_endpoint_origins.clone();
            if !oidc.scopes.is_empty() {
                o.scopes = oidc.scopes.clone();
            }
            if !oidc.allowed_algorithms.is_empty() {
                o.allowed_algorithms = oidc
                    .allowed_algorithms
                    .iter()
                    .map(|a| match a.as_str() {
                        "RS256" => Ok(auth::oidc::JwtAlgorithm::RS256),
                        "ES256" => Ok(auth::oidc::JwtAlgorithm::ES256),
                        "EdDSA" => Ok(auth::oidc::JwtAlgorithm::EdDSA),
                        _ => Err(Error::InvalidArgument("unsupported OIDC algorithm")),
                    })
                    .collect::<Result<_>>()?;
            }
            if let Some(env_name) = &oidc.client_secret_env
                && let Ok(secret) = std::env::var(env_name)
                && !secret.is_empty()
            {
                o.client_secret = Some(Zeroizing::new(secret));
            }
            cfg.oidc = Some(o);
        }
        if let Some(saml) = &self.auth.saml {
            let pem = if let Some(inline) = &saml.idp_certificate_pem {
                inline.clone()
            } else if let Some(path) = &saml.idp_certificate_file {
                let mut raw = Vec::new();
                File::open(path)?
                    .take(32 * 1024 + 1)
                    .read_to_end(&mut raw)?;
                if raw.len() > 32 * 1024 {
                    return Err(Error::InvalidArgument("SAML certificate exceeds 32 KiB"));
                }
                String::from_utf8(raw)
                    .map_err(|_| Error::InvalidArgument("SAML certificate must be UTF-8"))?
            } else {
                return Err(Error::InvalidArgument(
                    "SAML requires idp_certificate_pem or idp_certificate_file",
                ));
            };
            cfg.saml = Some(auth::SamlConfig {
                entity_id: saml.entity_id.clone(),
                sso_url: saml.sso_url.clone(),
                sp_entity_id: saml.sp_entity_id.clone(),
                idp_certificate_pem: pem,
                groups_attribute: saml
                    .groups_attribute
                    .clone()
                    .unwrap_or_else(|| "groups".into()),
                roles_attribute: saml
                    .roles_attribute
                    .clone()
                    .unwrap_or_else(|| "roles".into()),
                email_attribute: saml
                    .email_attribute
                    .clone()
                    .unwrap_or_else(|| "email".into()),
                name_attribute: saml
                    .name_attribute
                    .clone()
                    .unwrap_or_else(|| "displayName".into()),
                clock_skew_secs: saml.clock_skew_seconds.unwrap_or(60),
                label: saml.label.clone(),
            });
        }
        if let Some(scim) = &self.auth.scim {
            cfg.scim.enabled = scim.enabled;
            if let Some(env_name) = &scim.bearer_token_env
                && let Ok(secret) = std::env::var(env_name)
                && !secret.is_empty()
            {
                cfg.scim.static_bearer_token = Some(Zeroizing::new(secret));
            }
        }
        if let Some(pw) = &self.auth.bootstrap_admin_password
            && !pw.is_empty()
        {
            cfg.bootstrap_admin_password = Some(Zeroizing::new(pw.clone()));
        } else if let Some(path) = &self.auth.bootstrap_admin_password_file {
            if path.is_file() {
                let mut raw = Zeroizing::new(Vec::new());
                File::open(path)?.take(4097).read_to_end(&mut raw)?;
                if raw.len() > 4096 {
                    return Err(Error::InvalidArgument(
                        "bootstrap admin password file exceeds 4 KiB",
                    ));
                }
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| Error::InvalidArgument("bootstrap password file must be UTF-8"))?;
                let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
                if !trimmed.is_empty() {
                    cfg.bootstrap_admin_password = Some(Zeroizing::new(trimmed.to_owned()));
                }
            }
        } else if let Some(env_name) = &self.auth.bootstrap_admin_password_env
            && let Ok(secret) = std::env::var(env_name)
            && !secret.is_empty()
        {
            cfg.bootstrap_admin_password = Some(Zeroizing::new(secret));
        }
        for path in &self.auth.mapping_files {
            let mut bytes = Vec::new();
            File::open(path)?
                .take(60 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 60 * 1024 {
                return Err(Error::InvalidArgument("identity mapping exceeds 60 KiB"));
            }
            let mapping: auth::Mapping = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid identity mapping JSON"))?;
            cfg.initial_mappings.push(mapping);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        let Some(boot) = &self.bootstrap else {
            return BootstrapConfig::from_env();
        };
        let has_ctrl = !boot.controller_seeds.is_empty();
        let has_agent = boot.agent_addr.is_some();
        match (has_ctrl, has_agent) {
            (true, true) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive",
            )),
            (false, false) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT",
            )),
            (true, false) => Ok(BootstrapConfig {
                mode: BootstrapMode::Cluster {
                    controller_seeds: boot.controller_seeds.clone(),
                    join_token: boot.join_token.as_ref().map(|t| Zeroizing::new(t.clone())),
                    pki_dir: boot
                        .pki_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(transport::DEFAULT_PKI_DIR)),
                    node_id: boot
                        .node_id
                        .clone()
                        .unwrap_or_else(|| "gamja-console".to_owned()),
                    dns_names: Vec::new(),
                    ip_addrs: Vec::new(),
                    renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                    discover_wait_ms: 10_000,
                    background_poll_interval: Duration::from_secs(5),
                },
            }),
            (false, true) => {
                let agent_addr = boot.agent_addr.clone().expect("checked");
                let _ = transport::bootstrap::parse_direct_agent_endpoint(&agent_addr)?;
                let bearer_token = if let Some(tok) = &boot.agent_token {
                    Some(Zeroizing::new(tok.clone()))
                } else if let Some(file) = &boot.agent_token_file {
                    Some(Zeroizing::new(transport::control::read_token(file)?))
                } else {
                    None
                };
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr,
                        tls_dir: boot.tls_dir.clone(),
                        bearer_token,
                    },
                })
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        let auth_cfg = self.build_auth_config()?;
        if !self.bind.ip().is_loopback()
            && (auth_cfg.public_origin.scheme() != "https"
                || (auth_cfg.trusted_proxy_ips.is_empty()
                    && auth_cfg.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "non-loopback gamja-console requires HTTPS public_origin and trusted proxy networks",
            ));
        }
        if !(1..=60).contains(&self.interval_seconds)
            || !(1..=120).contains(&self.history_samples)
            || self.max_upload_bytes == 0
            || self.max_pending_upload_bytes < self.max_upload_bytes
            || !(1..=8192).contains(&self.max_upload_sessions)
            || !(60..=30 * 86_400).contains(&self.upload_ttl_seconds)
            || !(5..=600).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-console resource or sampling bounds",
            ));
        }
        if let Some(metrics) = self.metrics_bind
            && metrics.port() != 0
            && self.bind.port() != 0
            && metrics.port() == self.bind.port()
            && (metrics.ip() == self.bind.ip()
                || metrics.ip().is_unspecified()
                || self.bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "console bind and metrics_bind cannot share a port",
            ));
        }
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config()?;
        }
        Ok(())
    }
}

fn from_bootstrap_config(boot: BootstrapConfig) -> BootstrapSettings {
    match boot.mode {
        BootstrapMode::Cluster {
            controller_seeds,
            join_token,
            pki_dir,
            node_id,
            ..
        } => BootstrapSettings {
            controller_seeds,
            join_token: join_token.map(|t| t.to_string()),
            pki_dir: Some(pki_dir),
            node_id: Some(node_id),
            agent_addr: None,
            tls_dir: None,
            agent_token: None,
            agent_token_file: None,
        },
        BootstrapMode::DirectAgent {
            agent_addr,
            tls_dir,
            bearer_token,
        } => BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent_addr),
            tls_dir,
            agent_token: bearer_token.map(|t| t.to_string()),
            agent_token_file: None,
        },
    }
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_saml_and_scim_settings_from_toml() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvQ==\n-----END CERTIFICATE-----";
        let toml_cfg = format!(
            r#"
allow_insecure_loopback = true
public_origin = "http://localhost:8080/"

[auth.saml]
entity_id = "https://idp.example.com/saml"
sso_url = "https://idp.example.com/sso"
idp_certificate_pem = """{pem}"""
label = "Corp SAML"

[auth.scim]
enabled = true
"#
        );
        let cfg: ConsoleConfig = toml::from_str(&toml_cfg).unwrap();
        assert_eq!(
            cfg.auth.saml.as_ref().unwrap().label.as_deref(),
            Some("Corp SAML")
        );
        assert!(cfg.auth.scim.as_ref().unwrap().enabled);
    }
}
