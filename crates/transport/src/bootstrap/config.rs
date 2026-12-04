use super::{DEFAULT_PKI_DIR, parse_direct_agent_endpoint, parse_https_origin};
use crate::control::read_token;
use contracts::controller::MAX_DISCOVER_WAIT_MS;
use model::{Error, Result, env};
use pki::DEFAULT_RENEW_BEFORE_SECS;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

/// Operating mode selected exclusively by `GAMJA_CONTROLLER` (Cluster) or `GAMJA_AGENT` (Direct).
#[derive(Clone)]
pub enum BootstrapMode {
    /// Mode A (Cluster): auto-enroll with `GAMJA_JOIN_TOKEN` + pinned CA, renew certs in background,
    /// and dynamically watch controller discovery to hot-update [`crate::AgentPool`].
    Cluster {
        controller_seeds: Vec<String>,
        join_token: Option<Zeroizing<String>>,
        pki_dir: PathBuf,
        node_id: String,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
        renew_before_secs: u64,
        discover_wait_ms: u64,
        background_poll_interval: Duration,
    },
    /// Mode B (Direct Single-Node Bypass): connect directly to a single `gamja-agent:7000`
    /// without any `gamja-controller` dependency.
    DirectAgent {
        agent_addr: String,
        tls_dir: Option<PathBuf>,
        bearer_token: Option<Zeroizing<String>>,
    },
}

impl std::fmt::Debug for BootstrapMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cluster {
                controller_seeds,
                pki_dir,
                node_id,
                ..
            } => f
                .debug_struct("Cluster")
                .field("controller_seeds", controller_seeds)
                .field("pki_dir", pki_dir)
                .field("node_id", node_id)
                .finish_non_exhaustive(),
            Self::DirectAgent {
                agent_addr,
                tls_dir,
                ..
            } => f
                .debug_struct("DirectAgent")
                .field("agent_addr", agent_addr)
                .field("tls_dir", tls_dir)
                .finish_non_exhaustive(),
        }
    }
}

/// Top-level bootstrap configuration loaded from environment variables or constructed programmatically.
#[derive(Clone, Debug)]
pub struct BootstrapConfig {
    pub mode: BootstrapMode,
}

impl BootstrapConfig {
    /// Parse bootstrap settings from process environment variables.
    ///
    /// Fails closed if BOTH `GAMJA_CONTROLLER` and `GAMJA_AGENT` are set, or if NEITHER is set.
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Deterministic environment parser for unit and integration testing without global env mutation.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let controller_raw = get(env::CONTROLLER).filter(|v| !v.trim().is_empty());
        let agent_raw = get(env::AGENT).filter(|v| !v.trim().is_empty());

        match (controller_raw, agent_raw) {
            (Some(_), Some(_)) => Err(Error::InvalidArgument(
                "GAMJA_CONTROLLER and GAMJA_AGENT are mutually exclusive; set only one".into(),
            )),
            (None, None) => Err(Error::InvalidArgument(
                "must set either GAMJA_CONTROLLER (cluster mode) or GAMJA_AGENT (direct mode)"
                    .into(),
            )),
            (Some(seeds_raw), None) => {
                let controller_seeds: Vec<String> = seeds_raw
                    .split(',')
                    .map(|s| s.trim().trim_end_matches('/').to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if controller_seeds.is_empty() {
                    return Err(Error::InvalidArgument(
                        "GAMJA_CONTROLLER contains no valid URLs".into(),
                    ));
                }
                for seed in &controller_seeds {
                    parse_https_origin(seed)?;
                }
                let join_token = get(env::JOIN_TOKEN)
                    .filter(|v| !v.trim().is_empty())
                    .map(|v| Zeroizing::new(v.trim().to_owned()));
                let pki_dir = PathBuf::from(
                    get(env::PKI_DIR)
                        .filter(|v| !v.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_PKI_DIR.to_owned()),
                );
                if !pki_dir.is_absolute() {
                    return Err(Error::InvalidArgument(
                        "GAMJA_PKI_DIR must be an absolute path".into(),
                    ));
                }
                let node_id = get(env::NODE_ID)
                    .or_else(|| get("HOSTNAME"))
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "gamja-node".to_owned());
                pki::validate_node_id(&node_id)?;
                let dns_names = split_csv(get(env::CERT_DNS));
                let ip_addrs = split_csv(get(env::CERT_IPS));
                for ip in &ip_addrs {
                    ip.parse::<IpAddr>()
                        .map_err(|e| Error::invalid_input("invalid IP in GAMJA_CERT_IPS", e))?;
                }
                let renew_before_secs = match get(env::RENEW_BEFORE_SECS) {
                    Some(v) if !v.trim().is_empty() => v
                        .trim()
                        .parse::<u64>()
                        .map_err(|e| Error::invalid_input("invalid GAMJA_RENEW_BEFORE_SECS", e))?,
                    _ => DEFAULT_RENEW_BEFORE_SECS,
                };
                let discover_wait_ms = match get(env::DISCOVER_WAIT_MS) {
                    Some(v) if !v.trim().is_empty() => {
                        let ms = v.trim().parse::<u64>().map_err(|e| {
                            Error::invalid_input("invalid GAMJA_DISCOVER_WAIT_MS", e)
                        })?;
                        if ms > MAX_DISCOVER_WAIT_MS {
                            return Err(Error::InvalidArgument(
                                "invalid GAMJA_DISCOVER_WAIT_MS".into(),
                            ));
                        }
                        ms
                    }
                    _ => 10_000,
                };
                Ok(Self {
                    mode: BootstrapMode::Cluster {
                        controller_seeds,
                        join_token,
                        pki_dir,
                        node_id,
                        dns_names,
                        ip_addrs,
                        renew_before_secs,
                        discover_wait_ms,
                        background_poll_interval: Duration::from_secs(5),
                    },
                })
            }
            (None, Some(agent_str)) => {
                let target = agent_str.trim();
                let (host, port) = parse_direct_agent_endpoint(target)?;
                let is_loopback =
                    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
                let tls_dir = get(env::TLS_DIR)
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from);
                if let Some(dir) = &tls_dir
                    && !dir.is_absolute()
                {
                    return Err(Error::InvalidArgument(
                        "GAMJA_TLS_DIR must be an absolute path".into(),
                    ));
                }
                if tls_dir.is_none() && !is_loopback {
                    return Err(Error::InvalidArgument(
                        "non-loopback GAMJA_AGENT requires GAMJA_TLS_DIR".into(),
                    ));
                }
                let bearer_token =
                    if let Some(tok) = get(env::AGENT_TOKEN).filter(|v| !v.trim().is_empty()) {
                        Some(Zeroizing::new(tok.trim().to_owned()))
                    } else if let Some(file) =
                        get(env::AGENT_TOKEN_FILE).filter(|v| !v.trim().is_empty())
                    {
                        Some(Zeroizing::new(read_token(Path::new(file.trim()))?))
                    } else {
                        None
                    };
                let normalized = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                Ok(Self {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr: normalized,
                        tls_dir,
                        bearer_token,
                    },
                })
            }
        }
    }
}

fn split_csv(raw: Option<String>) -> Vec<String> {
    raw.map(|v| {
        v.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}
