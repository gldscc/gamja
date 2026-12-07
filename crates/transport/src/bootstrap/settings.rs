use super::{BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR, parse_direct_agent_endpoint};
use crate::control::read_token;
use contracts::secret::REDACTED;
use model::{Error, Result};
use pki::DEFAULT_RENEW_BEFORE_SECS;
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

/// Optional file-based bootstrap settings (`GAMJA_CONTROLLER` / `GAMJA_AGENT` env takes precedence).
#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_seeds: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    pub join_token: Option<contracts::SecretString>,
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

impl fmt::Debug for BootstrapSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapSettings")
            .field("controller_seeds", &self.controller_seeds)
            .field("join_token", &self.join_token.as_ref().map(|_| REDACTED))
            .field("pki_dir", &self.pki_dir)
            .field("node_id", &self.node_id)
            .field("agent_addr", &self.agent_addr)
            .field("tls_dir", &self.tls_dir)
            .field("agent_token", &self.agent_token.as_ref().map(|_| REDACTED))
            .field("agent_token_file", &self.agent_token_file)
            .finish()
    }
}

impl BootstrapSettings {
    /// Resolve optional file bootstrap settings into [`BootstrapConfig`], falling back to
    /// [`BootstrapConfig::from_env`] when `settings` is `None`.
    pub fn resolve(settings: Option<&Self>, default_node_id: &str) -> Result<BootstrapConfig> {
        match settings {
            Some(boot) => boot.to_bootstrap_config(default_node_id),
            None => BootstrapConfig::from_env(),
        }
    }

    /// Validate and convert these file settings into [`BootstrapConfig`].
    pub fn to_bootstrap_config(&self, default_node_id: &str) -> Result<BootstrapConfig> {
        match (
            !self.controller_seeds.is_empty(),
            self.agent_addr.as_deref(),
        ) {
            (true, Some(_)) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive".into(),
            )),
            (false, None) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT".into(),
            )),
            (true, None) => Ok(BootstrapConfig {
                mode: BootstrapMode::Cluster {
                    controller_seeds: self.controller_seeds.clone(),
                    join_token: self
                        .join_token
                        .as_ref()
                        .map(|t| Zeroizing::new(t.expose_secret().to_owned())),
                    pki_dir: self
                        .pki_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR)),
                    node_id: self
                        .node_id
                        .clone()
                        .unwrap_or_else(|| default_node_id.to_owned()),
                    dns_names: Vec::new(),
                    ip_addrs: Vec::new(),
                    renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                    discover_wait_ms: 10_000,
                    background_poll_interval: Duration::from_secs(5),
                },
            }),
            (false, Some(agent_addr)) => {
                let _ = parse_direct_agent_endpoint(agent_addr)?;
                let bearer_token = if let Some(tok) = &self.agent_token {
                    Some(Zeroizing::new(tok.clone()))
                } else if let Some(file) = &self.agent_token_file {
                    Some(Zeroizing::new(read_token(file)?))
                } else {
                    None
                };
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr: agent_addr.to_owned(),
                        tls_dir: self.tls_dir.clone(),
                        bearer_token,
                    },
                })
            }
        }
    }

    /// Convert a [`BootstrapConfig`] back into serializable [`BootstrapSettings`].
    pub fn from_bootstrap_config(boot: BootstrapConfig) -> Self {
        match boot.mode {
            BootstrapMode::Cluster {
                controller_seeds,
                join_token,
                pki_dir,
                node_id,
                ..
            } => Self {
                controller_seeds,
                join_token: join_token.map(|t| contracts::SecretString::new(t.as_str())),
                pki_dir: Some(pki_dir),
                node_id: Some(node_id),
                agent_addr: None,
                tls_dir: None,
                agent_token: None,
                agent_token_file: None,
            },
            BootstrapMode::ClusterK8s {
                controller_seeds,
                pki_dir,
                node_id,
                ..
            } => Self {
                controller_seeds,
                join_token: None,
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
            } => Self {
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
}

impl From<BootstrapConfig> for BootstrapSettings {
    fn from(boot: BootstrapConfig) -> Self {
        Self::from_bootstrap_config(boot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_rejects_unknown_fields_and_skips_empty_defaults() {
        let bad = serde_json::from_str::<BootstrapSettings>(r#"{"unknown": 1}"#);
        assert!(bad.is_err());

        let parsed: BootstrapSettings =
            serde_json::from_str(r#"{"agent_addr": "127.0.0.1:7000"}"#).unwrap();
        assert_eq!(parsed.agent_addr.as_deref(), Some("127.0.0.1:7000"));
        assert!(parsed.controller_seeds.is_empty());

        let serialized = serde_json::to_string(&parsed).unwrap();
        assert_eq!(serialized, r#"{"agent_addr":"127.0.0.1:7000"}"#);
    }

    #[test]
    fn to_bootstrap_config_validates_modes_and_applies_defaults() -> Result<()> {
        // Neither set -> error.
        assert!(
            BootstrapSettings::default()
                .to_bootstrap_config("gw")
                .is_err()
        );

        // Both set -> mutually exclusive error.
        let both = BootstrapSettings {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            agent_addr: Some("127.0.0.1:7000".into()),
            ..Default::default()
        };
        assert!(both.to_bootstrap_config("gw").is_err());

        // Cluster defaults.
        let cluster = BootstrapSettings {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("tok".into()),
            ..Default::default()
        };
        let cfg = BootstrapSettings::resolve(Some(&cluster), "gamja-gw-s3")?;
        match &cfg.mode {
            BootstrapMode::Cluster {
                controller_seeds,
                pki_dir,
                node_id,
                ..
            } => {
                assert_eq!(controller_seeds, &vec!["https://127.0.0.1:7443".to_owned()]);
                assert_eq!(pki_dir, &PathBuf::from(DEFAULT_PKI_DIR));
                assert_eq!(node_id, "gamja-gw-s3");
            }
            BootstrapMode::DirectAgent { .. } | BootstrapMode::ClusterK8s { .. } => {
                panic!("expected cluster mode")
            }
        }
        let roundtrip = BootstrapSettings::from_bootstrap_config(cfg);
        assert_eq!(roundtrip.node_id.as_deref(), Some("gamja-gw-s3"));
        assert_eq!(roundtrip.pki_dir, Some(PathBuf::from(DEFAULT_PKI_DIR)));

        // Direct agent mode + roundtrip.
        let direct = BootstrapSettings {
            agent_addr: Some("127.0.0.1:7000".into()),
            agent_token: Some("secret".into()),
            ..Default::default()
        };
        let cfg = direct.to_bootstrap_config("gamja-gw-s3")?;
        assert!(matches!(cfg.mode, BootstrapMode::DirectAgent { .. }));
        let roundtrip = BootstrapSettings::from(cfg);
        assert_eq!(roundtrip.agent_addr.as_deref(), Some("127.0.0.1:7000"));
        assert_eq!(roundtrip.agent_token.as_deref(), Some("secret"));

        Ok(())
    }

    #[test]
    fn debug_redacts_join_token_and_agent_token() {
        let settings = BootstrapSettings {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.secret.join.token.value".into()),
            agent_token: Some("agent-bearer-secret-9999".into()),
            ..Default::default()
        };
        let dbg = format!("{settings:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("gjt1.secret.join.token.value"));
        assert!(!dbg.contains("agent-bearer-secret-9999"));
    }
}
