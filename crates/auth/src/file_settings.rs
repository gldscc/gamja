//! Shared serializable authentication file-settings schemas and [`Config`] builders.

use crate::{Config, Mapping, OidcConfig, SamlConfig, WorkloadOidcConfig, oidc, rbac};
use contracts::ops::WorkloadOidcIssuerConfig;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};
use zeroize::Zeroizing;

const MAX_SAML_CERT_BYTES: usize = 32 * 1024;
const MAX_BOOTSTRAP_PASSWORD_BYTES: usize = 4096;
const MAX_MAPPING_BYTES: usize = 60 * 1024;

fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}

const fn default_session_ttl_secs() -> u64 {
    3600
}

const fn default_credential_ttl_secs() -> u64 {
    3600
}

/// Top-level origin and reverse-proxy trust inputs passed by gateways whose
/// `public_origin` / `trusted_proxy_*` fields sit outside `[auth]`.
#[derive(Clone, Copy, Debug)]
pub struct AuthOriginContext<'a> {
    pub public_origin: &'a str,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: &'a [IpAddr],
    pub trusted_proxy_cidrs: &'a [String],
    pub s3_endpoint: Option<&'a str>,
}

impl<'a> AuthOriginContext<'a> {
    pub fn new(public_origin: &'a str) -> Self {
        Self {
            public_origin,
            allow_insecure_loopback: false,
            trusted_proxy_ips: &[],
            trusted_proxy_cidrs: &[],
            s3_endpoint: None,
        }
    }
}

/// Minimal OIDC token-verification settings for resource-server gateways (`gw-registry`, `gw-webdav`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcVerifierSettings {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
}

/// Interactive OIDC client settings (`console` / full [`AuthFileSettings`]).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcFileSettings {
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

/// File-based SAML 2.0 Service Provider settings.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SamlFileSettings {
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

/// File-based SCIM 2.0 provisioning settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScimFileSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bearer_token_env: Option<String>,
}

/// Self-contained `[auth]` settings block carrying origin and trusted-proxy fields
/// directly inside `[auth]` (`gw-s3`, `gw-table`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OriginAuthFileSettings {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub rbac: Option<rbac::Settings>,
    #[serde(default)]
    pub mapping_files: Vec<PathBuf>,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
}

impl Default for OriginAuthFileSettings {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            rbac: None,
            mapping_files: Vec::new(),
            workload_oidc_issuers: Vec::new(),
        }
    }
}

impl OriginAuthFileSettings {
    /// Validate and build a [`Config`] from this self-contained `[auth]` block.
    pub fn to_auth_config(&self) -> Result<Config> {
        build_auth_config_inner(
            AuthOriginContext {
                public_origin: &self.public_origin,
                allow_insecure_loopback: self.allow_insecure_loopback,
                trusted_proxy_ips: &self.trusted_proxy_ips,
                trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
                s3_endpoint: None,
            },
            AuthConfigParts {
                rbac: self.rbac.as_ref(),
                mapping_files: &self.mapping_files,
                workload_oidc_issuers: &self.workload_oidc_issuers,
                ..Default::default()
            },
        )
    }
}

/// `[auth]` settings block for `gw-registry` (RBAC + verifier OIDC).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAuthFileSettings {
    #[serde(default)]
    pub rbac: Option<rbac::Settings>,
    #[serde(default)]
    pub oidc: Option<OidcVerifierSettings>,
}

impl RegistryAuthFileSettings {
    /// Validate and build a [`Config`] using top-level gateway origin/proxy settings.
    pub fn to_auth_config(&self, origin: AuthOriginContext<'_>) -> Result<Config> {
        build_auth_config_inner(
            origin,
            AuthConfigParts {
                rbac: self.rbac.as_ref(),
                oidc: self.oidc.as_ref().map(OidcBuildInput::from_verifier),
                ..Default::default()
            },
        )
    }
}

/// `[auth]` settings block for `gw-webdav` (RBAC + verifier OIDC + bootstrap admin env).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavAuthFileSettings {
    #[serde(default)]
    pub rbac: Option<rbac::Settings>,
    #[serde(default)]
    pub oidc: Option<OidcVerifierSettings>,
    #[serde(default)]
    pub bootstrap_admin_password_env: Option<String>,
}

impl WebdavAuthFileSettings {
    /// Validate and build a [`Config`] using top-level gateway origin/proxy settings.
    pub fn to_auth_config(&self, origin: AuthOriginContext<'_>) -> Result<Config> {
        build_auth_config_inner(
            origin,
            AuthConfigParts {
                rbac: self.rbac.as_ref(),
                oidc: self.oidc.as_ref().map(OidcBuildInput::from_verifier),
                bootstrap_admin_password_env: self.bootstrap_admin_password_env.as_deref(),
                ..Default::default()
            },
        )
    }
}

/// Canonical full `[auth]` file settings (OIDC client, SAML, SCIM, RBAC, bootstrap admin,
/// identity mappings, and session/credential TTL bounds).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFileSettings {
    #[serde(default)]
    pub rbac: Option<rbac::Settings>,
    #[serde(default)]
    pub oidc: Option<OidcFileSettings>,
    #[serde(default)]
    pub saml: Option<SamlFileSettings>,
    #[serde(default)]
    pub scim: Option<ScimFileSettings>,
    #[serde(default)]
    pub bootstrap_admin_password_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_admin_password_file: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub bootstrap_admin_password: Option<String>,
    #[serde(default)]
    pub mapping_files: Vec<PathBuf>,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_seconds: u64,
    #[serde(default = "default_credential_ttl_secs")]
    pub credential_max_ttl_seconds: u64,
}

impl Default for AuthFileSettings {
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
            workload_oidc_issuers: Vec::new(),
            session_ttl_seconds: default_session_ttl_secs(),
            credential_max_ttl_seconds: default_credential_ttl_secs(),
        }
    }
}

impl AuthFileSettings {
    /// Validate and build a [`Config`] using top-level gateway origin/proxy settings.
    pub fn to_auth_config(&self, origin: AuthOriginContext<'_>) -> Result<Config> {
        build_auth_config_inner(
            origin,
            AuthConfigParts {
                rbac: self.rbac.as_ref(),
                oidc: self.oidc.as_ref().map(OidcBuildInput::from_client),
                saml: self.saml.as_ref(),
                scim: self.scim.as_ref(),
                bootstrap_admin_password: self.bootstrap_admin_password.as_deref(),
                bootstrap_admin_password_file: self.bootstrap_admin_password_file.as_ref(),
                bootstrap_admin_password_env: self.bootstrap_admin_password_env.as_deref(),
                mapping_files: &self.mapping_files,
                workload_oidc_issuers: &self.workload_oidc_issuers,
                session_ttl_seconds: Some(self.session_ttl_seconds),
                credential_max_ttl_seconds: Some(self.credential_max_ttl_seconds),
            },
        )
    }
}

#[derive(Default)]
struct AuthConfigParts<'a> {
    rbac: Option<&'a rbac::Settings>,
    oidc: Option<OidcBuildInput<'a>>,
    saml: Option<&'a SamlFileSettings>,
    scim: Option<&'a ScimFileSettings>,
    bootstrap_admin_password: Option<&'a str>,
    bootstrap_admin_password_file: Option<&'a PathBuf>,
    bootstrap_admin_password_env: Option<&'a str>,
    mapping_files: &'a [PathBuf],
    workload_oidc_issuers: &'a [WorkloadOidcIssuerConfig],
    session_ttl_seconds: Option<u64>,
    credential_max_ttl_seconds: Option<u64>,
}

struct OidcBuildInput<'a> {
    issuer: &'a str,
    client_id: &'a str,
    client_secret_env: Option<&'a str>,
    client_secret_post: bool,
    allowed_algorithms: &'a [String],
    scopes: &'a [String],
    approved_endpoint_origins: &'a [String],
}

impl<'a> OidcBuildInput<'a> {
    fn from_verifier(v: &'a OidcVerifierSettings) -> Self {
        Self {
            issuer: &v.issuer,
            client_id: &v.client_id,
            client_secret_env: None,
            client_secret_post: false,
            allowed_algorithms: &v.allowed_algorithms,
            scopes: &[],
            approved_endpoint_origins: &v.approved_endpoint_origins,
        }
    }

    fn from_client(c: &'a OidcFileSettings) -> Self {
        Self {
            issuer: &c.issuer,
            client_id: &c.client_id,
            client_secret_env: c.client_secret_env.as_deref(),
            client_secret_post: c.client_secret_post,
            allowed_algorithms: &c.allowed_algorithms,
            scopes: &c.scopes,
            approved_endpoint_origins: &c.approved_endpoint_origins,
        }
    }
}

fn build_auth_config_inner(
    origin: AuthOriginContext<'_>,
    parts: AuthConfigParts<'_>,
) -> Result<Config> {
    let mut cfg = Config::new(origin.public_origin)?;
    cfg.allow_insecure_loopback = origin.allow_insecure_loopback;
    cfg.s3_endpoint = origin.s3_endpoint.map(str::to_owned);
    cfg.trusted_proxy_ips = origin.trusted_proxy_ips.to_vec();
    cfg.trusted_proxy_cidrs = origin
        .trusted_proxy_cidrs
        .iter()
        .map(|c| {
            c.parse()
                .map_err(|e| Error::invalid_input("invalid trusted proxy CIDR", e))
        })
        .collect::<Result<_>>()?;
    if let Some(secs) = parts.session_ttl_seconds {
        cfg.session_ttl = Duration::from_secs(secs);
    }
    if let Some(secs) = parts.credential_max_ttl_seconds {
        cfg.credential_max_ttl = Duration::from_secs(secs);
    }
    cfg.rbac = parts
        .rbac
        .map(|s| rbac::Policy::new(s.clone()))
        .transpose()?
        .map(Arc::new);
    if let Some(oidc) = parts.oidc {
        cfg.oidc = Some(build_oidc_config(oidc)?);
    }
    cfg.workload_oidc = parts
        .workload_oidc_issuers
        .iter()
        .map(WorkloadOidcConfig::try_from)
        .collect::<Result<_>>()?;
    if let Some(saml) = parts.saml {
        cfg.saml = Some(build_saml_config(saml)?);
    }
    if let Some(scim) = parts.scim {
        cfg.scim.enabled = scim.enabled;
        if let Some(env_name) = &scim.bearer_token_env
            && let Ok(secret) = std::env::var(env_name)
            && !secret.is_empty()
        {
            cfg.scim.static_bearer_token = Some(Zeroizing::new(secret));
        }
    }
    cfg.bootstrap_admin_password = resolve_bootstrap_admin_password(
        parts.bootstrap_admin_password,
        parts.bootstrap_admin_password_file,
        parts.bootstrap_admin_password_env,
    )?;
    for path in parts.mapping_files {
        let mut bytes = Vec::new();
        File::open(path)?
            .take((MAX_MAPPING_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_MAPPING_BYTES {
            return Err(Error::InvalidArgument("identity mapping exceeds 60 KiB"));
        }
        let mapping: Mapping = serde_json::from_slice(&bytes)
            .map_err(|e| Error::invalid_input("invalid identity mapping JSON", e))?;
        cfg.initial_mappings.push(mapping);
    }
    cfg.validate()?;
    Ok(cfg)
}

fn build_oidc_config(input: OidcBuildInput<'_>) -> Result<OidcConfig> {
    let mut cfg = OidcConfig::new(input.issuer, input.client_id);
    cfg.client_secret_post = input.client_secret_post;
    cfg.approved_endpoint_origins = input.approved_endpoint_origins.to_vec();
    if !input.scopes.is_empty() {
        cfg.scopes = input.scopes.to_vec();
    }
    if !input.allowed_algorithms.is_empty() {
        cfg.allowed_algorithms = input
            .allowed_algorithms
            .iter()
            .map(|a| oidc::parse_oidc_algorithm(a))
            .collect::<Result<_>>()?;
    }
    if let Some(env_name) = input.client_secret_env
        && let Ok(secret) = std::env::var(env_name)
        && !secret.is_empty()
    {
        cfg.client_secret = Some(Zeroizing::new(secret));
    }
    Ok(cfg)
}

fn build_saml_config(saml: &SamlFileSettings) -> Result<SamlConfig> {
    let pem = if let Some(inline) = &saml.idp_certificate_pem {
        inline.clone()
    } else if let Some(path) = &saml.idp_certificate_file {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_SAML_CERT_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_SAML_CERT_BYTES {
            return Err(Error::InvalidArgument("SAML certificate exceeds 32 KiB"));
        }
        String::from_utf8(raw)
            .map_err(|e| Error::invalid_input("SAML certificate must be UTF-8", e))?
    } else {
        return Err(Error::InvalidArgument(
            "SAML requires idp_certificate_pem or idp_certificate_file",
        ));
    };
    Ok(SamlConfig {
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
    })
}

fn resolve_bootstrap_admin_password(
    inline: Option<&str>,
    file: Option<&PathBuf>,
    env_name: Option<&str>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(pw) = inline
        && !pw.is_empty()
    {
        return Ok(Some(Zeroizing::new(pw.to_owned())));
    }
    if let Some(path) = file {
        if path.is_file() {
            let mut raw = Zeroizing::new(Vec::new());
            File::open(path)?
                .take((MAX_BOOTSTRAP_PASSWORD_BYTES + 1) as u64)
                .read_to_end(&mut raw)?;
            if raw.len() > MAX_BOOTSTRAP_PASSWORD_BYTES {
                return Err(Error::InvalidArgument(
                    "bootstrap admin password file exceeds 4 KiB",
                ));
            }
            let text = std::str::from_utf8(&raw)
                .map_err(|_| Error::InvalidArgument("bootstrap password file must be UTF-8"))?;
            let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                return Ok(Some(Zeroizing::new(trimmed.to_owned())));
            }
        }
        return Ok(None);
    }
    if let Some(env_name) = env_name
        && let Ok(secret) = std::env::var(env_name)
        && !secret.is_empty()
    {
        return Ok(Some(Zeroizing::new(secret)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_defaults_and_to_auth_config_validation() -> Result<()> {
        assert!(serde_json::from_str::<OriginAuthFileSettings>(r#"{"unknown": true}"#).is_err());
        assert!(serde_json::from_str::<RegistryAuthFileSettings>(r#"{"saml": {}}"#).is_err());
        assert!(
            serde_json::from_str::<WebdavAuthFileSettings>(r#"{"mapping_files": []}"#).is_err()
        );
        assert!(serde_json::from_str::<AuthFileSettings>(r#"{"unknown": 1}"#).is_err());
        assert!(
            serde_json::from_str::<OidcVerifierSettings>(
                r#"{"issuer":"https://idp","client_id":"c","client_secret_post":true}"#
            )
            .is_err()
        );

        let origin_def: OriginAuthFileSettings = serde_json::from_str("{}").unwrap();
        let full_def: AuthFileSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(origin_def.public_origin, "https://gamja.local");
        assert_eq!(
            (
                full_def.session_ttl_seconds,
                full_def.credential_max_ttl_seconds
            ),
            (3600, 3600)
        );
        assert_eq!(
            origin_def.to_auth_config()?.public_origin.as_str(),
            "https://gamja.local/"
        );

        let reg = RegistryAuthFileSettings {
            rbac: None,
            oidc: Some(OidcVerifierSettings {
                issuer: "https://idp.example.com".into(),
                client_id: "gamja-reg".into(),
                allowed_algorithms: vec!["ES256".into()],
                approved_endpoint_origins: Vec::new(),
            }),
        };
        assert_eq!(
            reg.to_auth_config(AuthOriginContext::new("https://registry.gamja.local"))?
                .oidc
                .unwrap()
                .allowed_algorithms,
            vec![oidc::JwtAlgorithm::ES256]
        );
        assert!(
            OriginAuthFileSettings {
                trusted_proxy_cidrs: vec!["not-a-cidr".into()],
                ..Default::default()
            }
            .to_auth_config()
            .is_err()
        );

        let full = AuthFileSettings {
            bootstrap_admin_password: Some("console-test-password-123".into()),
            session_ttl_seconds: 1800,
            credential_max_ttl_seconds: 900,
            workload_oidc_issuers: vec![WorkloadOidcIssuerConfig {
                name: "gha".into(),
                issuer_url: "https://token.actions.githubusercontent.com".into(),
                audiences: vec!["sts.gamja.internal".into()],
                allowed_algorithms: vec!["RS256".into()],
                jwks_uri_override: None,
                enabled: true,
            }],
            ..Default::default()
        };
        let mut ctx = AuthOriginContext::new("https://console.gamja.local");
        ctx.s3_endpoint = Some("https://s3.gamja.local");
        let cfg = full.to_auth_config(ctx)?;
        assert_eq!(
            (cfg.session_ttl.as_secs(), cfg.credential_max_ttl.as_secs()),
            (1800, 900)
        );
        assert_eq!(cfg.s3_endpoint.as_deref(), Some("https://s3.gamja.local"));
        assert_eq!(
            cfg.bootstrap_admin_password.as_deref().map(String::as_str),
            Some("console-test-password-123")
        );
        assert_eq!(
            cfg.workload_oidc[0].allowed_algorithms,
            vec![oidc::JwtAlgorithm::RS256]
        );

        let origin_wl: OriginAuthFileSettings = serde_json::from_str(r#"{"public_origin":"https://s3.gamja.local","workload_oidc_issuers":[{"name":"k8s-prod","issuer_url":"https://kubernetes.default.svc.cluster.local","audiences":["sts.gamja.internal"],"jwks_uri_override":"https://10.96.0.1:443/openid/v1/jwks","enabled":true}]}"#).unwrap();
        let wl_cfg = origin_wl.to_auth_config()?;
        assert_eq!(
            wl_cfg.workload_oidc[0].allowed_algorithms,
            WorkloadOidcConfig::default_algorithms()
        );
        assert_eq!(
            wl_cfg.workload_oidc[0].jwks_uri_override.as_deref(),
            Some("https://10.96.0.1:443/openid/v1/jwks")
        );

        let mk_wl = |i: usize, alg: Vec<String>| WorkloadOidcIssuerConfig {
            name: format!("issuer-{i}"),
            issuer_url: format!("https://issuer-{i}.example.com"),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: alg,
            jwks_uri_override: None,
            enabled: true,
        };
        let too_many = OriginAuthFileSettings {
            workload_oidc_issuers: (0..17).map(|i| mk_wl(i, vec![])).collect(),
            ..Default::default()
        };
        let bad_alg = OriginAuthFileSettings {
            workload_oidc_issuers: vec![mk_wl(0, vec!["HS256".into()])],
            ..Default::default()
        };
        assert!(too_many.to_auth_config().is_err() && bad_alg.to_auth_config().is_err());
        Ok(())
    }

    #[test]
    fn config_parse_errors_preserve_underlying_causes() -> Result<()> {
        let bad_mapping = std::env::temp_dir().join(format!(
            "gamja-auth-bad-mapping-{}.json",
            std::process::id()
        ));
        std::fs::write(&bad_mapping, b"{not json")?;

        let settings = AuthFileSettings {
            mapping_files: vec![bad_mapping.clone()],
            ..Default::default()
        };
        let err = settings
            .to_auth_config(AuthOriginContext {
                public_origin: "http://127.0.0.1:8080",
                allow_insecure_loopback: true,
                s3_endpoint: None,
                trusted_proxy_ips: &[],
                trusted_proxy_cidrs: &[],
            })
            .err()
            .expect("invalid mapping JSON must fail");
        let _ = std::fs::remove_file(&bad_mapping);
        assert!(matches!(err, Error::InvalidInput(_)));
        let msg = err.to_string();
        assert!(msg.contains("invalid identity mapping JSON"), "{msg}");
        assert!(msg.contains("line 1"), "{msg}");

        let cidr_err = AuthFileSettings::default()
            .to_auth_config(AuthOriginContext {
                public_origin: "http://127.0.0.1:8080",
                allow_insecure_loopback: true,
                s3_endpoint: None,
                trusted_proxy_ips: &[],
                trusted_proxy_cidrs: &["not-a-cidr".into()],
            })
            .err()
            .expect("invalid CIDR must fail");
        assert!(matches!(cidr_err, Error::InvalidInput(_)));
        assert!(
            cidr_err.to_string().contains("invalid trusted proxy CIDR:"),
            "{cidr_err}"
        );

        let saml_cfg = SamlConfig {
            entity_id: "https://idp.example.com".into(),
            sso_url: "://bad-url".into(),
            sp_entity_id: None,
            idp_certificate_pem: String::new(),
            groups_attribute: "groups".into(),
            roles_attribute: "roles".into(),
            email_attribute: "email".into(),
            name_attribute: "displayName".into(),
            clock_skew_secs: 60,
            label: None,
        };
        let saml_err = saml_cfg.validate(true).unwrap_err();
        assert!(matches!(saml_err, Error::InvalidInput(_)));
        assert!(
            saml_err.to_string().contains("invalid SAML sso_url:"),
            "{saml_err}"
        );
        Ok(())
    }
}
