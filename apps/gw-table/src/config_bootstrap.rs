//! Bootstrap settings and `BootstrapConfig` conversion for `gamja-gw-table`.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};
use transport::{BootstrapConfig, BootstrapMode, pki::DEFAULT_RENEW_BEFORE_SECS};
use zeroize::Zeroizing;

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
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

pub(super) fn build_bootstrap_config(
    bootstrap: Option<&BootstrapSettings>,
) -> Result<BootstrapConfig> {
    let Some(boot) = bootstrap else {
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
                    .unwrap_or_else(|| "gamja-gw-table".to_owned()),
                dns_names: Vec::new(),
                ip_addrs: Vec::new(),
                renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                discover_wait_ms: 10_000,
                background_poll_interval: Duration::from_secs(5),
            },
        }),
        (false, Some(agent_addr)) => {
            let _ = transport::bootstrap::parse_direct_agent_endpoint(agent_addr)?;
            let bearer_token = if let Some(tok) = &boot.agent_token {
                Some(Zeroizing::new(tok.clone()))
            } else if let Some(file) = &boot.agent_token_file {
                Some(Zeroizing::new(transport::control::read_token(file)?))
            } else {
                None
            };
            Ok(BootstrapConfig {
                mode: BootstrapMode::DirectAgent {
                    agent_addr: agent_addr.to_owned(),
                    tls_dir: boot.tls_dir.clone(),
                    bearer_token,
                },
            })
        }
    }
}

pub(super) fn from_bootstrap_config(boot: BootstrapConfig) -> BootstrapSettings {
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
