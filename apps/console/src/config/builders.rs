//! Downstream `auth::Config` and `transport::BootstrapConfig` builders for [`ConsoleConfig`].

use super::ConsoleConfig;
use model::{Error, Result};
use std::{fs::File, io::Read, path::PathBuf, time::Duration};
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

impl ConsoleConfig {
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
        match (
            !boot.controller_seeds.is_empty(),
            boot.agent_addr.as_deref(),
        ) {
            (true, Some(_)) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive",
            )),
            (false, None) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT",
            )),
            (true, None) => Ok(BootstrapConfig {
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
            (false, Some(agent_addr)) => {
                let agent_addr = agent_addr.to_owned();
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
}
