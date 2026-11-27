//! Environment variable overrides for [`ConsoleConfig`].

use super::{
    ConsoleConfig,
    types::{BootstrapSettings, SamlSettings, ScimSettings},
};
use model::{Error, Result};
use std::path::PathBuf;
use transport::{BootstrapConfig, BootstrapMode};

impl ConsoleConfig {
    pub(super) fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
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
        if let Some(v) = non_empty(&get, "GAMJA_TABLE_ENDPOINT") {
            self.table_endpoint = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_WEBDAV_ENDPOINT") {
            self.webdav_endpoint = Some(v);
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
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_URL") {
            self.autopilot_url = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_API_TOKEN") {
            self.autopilot_api_token = Some(v);
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() || non_empty(&get, "GAMJA_AGENT").is_some()
        {
            let boot = BootstrapConfig::from_env_with(&get)?;
            self.bootstrap = Some(from_bootstrap_config(boot));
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
