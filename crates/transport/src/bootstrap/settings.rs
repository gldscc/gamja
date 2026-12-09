use super::{BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR, parse_direct_agent_endpoint};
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
    /// Leaf DNS SANs requested at enrollment/renewal (`GAMJA_CERT_DNS` overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_dns: Vec<String>,
    /// Leaf IP SANs requested at enrollment/renewal (`GAMJA_CERT_IPS` overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_ips: Vec<String>,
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
            .field("cert_dns", &self.cert_dns)
            .field("cert_ips", &self.cert_ips)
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
            (true, None) => {
                for ip in &self.cert_ips {
                    ip.parse::<std::net::IpAddr>()
                        .map_err(|e| Error::invalid_input("invalid bootstrap cert IP SAN", e))?;
                }
                Ok(BootstrapConfig {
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
                        dns_names: self.cert_dns.clone(),
                        ip_addrs: self.cert_ips.clone(),
                        renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                        discover_wait_ms: 10_000,
                        background_poll_interval: Duration::from_secs(5),
                    },
                })
            }
            (false, Some(agent_addr)) => {
                let _ = parse_direct_agent_endpoint(agent_addr)?;
                let tls_dir = self.tls_dir.clone().ok_or(Error::InvalidArgument(
                    "direct agent_addr requires tls_dir (mTLS certificates)".into(),
                ))?;
                if !tls_dir.is_absolute() {
                    return Err(Error::InvalidArgument(
                        "tls_dir must be an absolute path".into(),
                    ));
                }
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr: agent_addr.to_owned(),
                        tls_dir,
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
                dns_names,
                ip_addrs,
                ..
            } => Self {
                controller_seeds,
                join_token: join_token.map(|t| contracts::SecretString::new(t.as_str())),
                pki_dir: Some(pki_dir),
                node_id: Some(node_id),
                agent_addr: None,
                tls_dir: None,
                cert_dns: dns_names,
                cert_ips: ip_addrs,
            },
            BootstrapMode::ClusterK8s {
                controller_seeds,
                pki_dir,
                node_id,
                dns_names,
                ip_addrs,
                ..
            } => Self {
                controller_seeds,
                join_token: None,
                pki_dir: Some(pki_dir),
                node_id: Some(node_id),
                agent_addr: None,
                tls_dir: None,
                cert_dns: dns_names,
                cert_ips: ip_addrs,
            },
            BootstrapMode::DirectAgent {
                agent_addr,
                tls_dir,
            } => Self {
                controller_seeds: Vec::new(),
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent_addr),
                tls_dir: Some(tls_dir),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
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
    fn cert_sans_round_trip_through_file_settings() -> Result<()> {
        let settings = BootstrapSettings {
            controller_seeds: vec!["https://ctrl:7443".to_owned()],
            cert_dns: vec!["gamja-gw-sqs".to_owned()],
            cert_ips: vec!["10.0.0.7".to_owned()],
            ..BootstrapSettings::default()
        };
        let boot = settings.to_bootstrap_config("gw-sqs")?;
        let BootstrapMode::Cluster {
            ref dns_names,
            ref ip_addrs,
            ..
        } = boot.mode
        else {
            panic!("expected cluster mode");
        };
        assert_eq!(dns_names, &["gamja-gw-sqs".to_owned()]);
        assert_eq!(ip_addrs, &["10.0.0.7".to_owned()]);
        let round_trip = BootstrapSettings::from(boot);
        assert_eq!(round_trip.cert_dns, settings.cert_dns);
        assert_eq!(round_trip.cert_ips, settings.cert_ips);

        let bad_ip = BootstrapSettings {
            cert_ips: vec!["not-an-ip".to_owned()],
            ..settings
        };
        assert!(bad_ip.to_bootstrap_config("gw-sqs").is_err());
        Ok(())
    }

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

        // Direct agent mode requires absolute tls_dir + roundtrip.
        assert!(
            BootstrapSettings {
                agent_addr: Some("127.0.0.1:7000".into()),
                ..Default::default()
            }
            .to_bootstrap_config("gamja-gw-s3")
            .is_err()
        );
        let direct = BootstrapSettings {
            agent_addr: Some("127.0.0.1:7000".into()),
            tls_dir: Some(PathBuf::from("/etc/gamja/tls")),
            ..Default::default()
        };
        let cfg = direct.to_bootstrap_config("gamja-gw-s3")?;
        assert!(matches!(cfg.mode, BootstrapMode::DirectAgent { .. }));
        let roundtrip = BootstrapSettings::from(cfg);
        assert_eq!(roundtrip.agent_addr.as_deref(), Some("127.0.0.1:7000"));
        assert_eq!(roundtrip.tls_dir, Some(PathBuf::from("/etc/gamja/tls")));

        Ok(())
    }

    #[test]
    fn debug_redacts_join_token() {
        let settings = BootstrapSettings {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.secret.join.token.value".into()),
            ..Default::default()
        };
        let dbg = format!("{settings:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("gjt1.secret.join.token.value"));
    }
}
