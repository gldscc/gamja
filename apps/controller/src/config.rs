//! `gamja-controller` configuration and 1-node / 3-node cluster PKI bootstrap helpers.

use crate::ca::CaRootRecord;
use contracts::{
    controller::{PeerRole, validate_cluster_id, validate_node_id},
    replication::{ReplicaGroupId, ReplicaId, quorum_size},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
use transport::{
    bootstrap::write_pki_files_atomic,
    pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, unix_now_secs},
};

pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 300;
pub const DEFAULT_ELECTION_TIMEOUT_MIN_MS: u64 = 1_200;
pub const DEFAULT_ELECTION_TIMEOUT_MAX_MS: u64 = 2_400;
pub const DEFAULT_FAILOVER_GRACE_MS: u64 = 15_000;
pub const DEFAULT_FAILOVER_CHECK_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_STATE_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_STATE_CAPACITY_BYTES: u64 = 4 * 1024 * 1024;

/// Peer controller endpoint descriptor in a 3-node (or 5/7-node) quorum ensemble.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerPeerConfig {
    pub replica_id: ReplicaId,
    pub node_id: String,
    /// HTTPS origin (e.g. `https://127.0.0.1:7444` or `https://ctrl-2.gamja.internal:7443`).
    pub addr: String,
}

impl ControllerPeerConfig {
    pub fn validate(&self) -> Result<()> {
        self.replica_id.validate()?;
        validate_node_id(&self.node_id)?;
        if !self.addr.starts_with("https://") || self.addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "controller peer addr must be an https:// origin",
            ));
        }
        Ok(())
    }
}

/// Full HA configuration for a single `gamja-controller` instance (`r=1` or `r=3/5/7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub cluster_id: String,
    pub group_id: ReplicaGroupId,
    pub replica_id: ReplicaId,
    pub node_id: String,
    pub bind: SocketAddr,
    pub advertise_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_bind: Option<SocketAddr>,
    pub state_dir: PathBuf,
    #[serde(default)]
    pub peers: Vec<ControllerPeerConfig>,
    #[serde(default)]
    pub cert_dns_names: Vec<String>,
    #[serde(default)]
    pub cert_ip_addrs: Vec<String>,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_election_min_ms")]
    pub election_timeout_min_ms: u64,
    #[serde(default = "default_election_max_ms")]
    pub election_timeout_max_ms: u64,
    /// Grace window before declaring a Primary `gamja-agent` unreachable for Tier 1 auto-failover.
    /// Set to `0` to disable automatic Tier 1 failover; default `15_000` ms.
    #[serde(default = "default_failover_grace_ms")]
    pub failover_grace_ms: u64,
    /// Background Tier 1 failover reconciler check interval in milliseconds (default `1_000` ms).
    #[serde(default = "default_failover_check_interval_ms")]
    pub failover_check_interval_ms: u64,
    /// Configurable sparse `ControllerStore` capacity in bytes (default 64 MiB).
    #[serde(default = "default_state_capacity_bytes")]
    pub state_capacity_bytes: u64,
}

const fn default_heartbeat_ms() -> u64 {
    DEFAULT_HEARTBEAT_INTERVAL_MS
}

const fn default_election_min_ms() -> u64 {
    DEFAULT_ELECTION_TIMEOUT_MIN_MS
}

const fn default_election_max_ms() -> u64 {
    DEFAULT_ELECTION_TIMEOUT_MAX_MS
}

const fn default_failover_grace_ms() -> u64 {
    DEFAULT_FAILOVER_GRACE_MS
}

const fn default_failover_check_interval_ms() -> u64 {
    DEFAULT_FAILOVER_CHECK_INTERVAL_MS
}

const fn default_state_capacity_bytes() -> u64 {
    DEFAULT_STATE_CAPACITY_BYTES
}

impl ControllerConfig {
    pub fn total_replicas(&self) -> usize {
        1 + self.peers.len()
    }

    pub fn quorum(&self) -> usize {
        quorum_size(self.total_replicas())
    }

    pub fn pki_dir(&self) -> PathBuf {
        self.state_dir.join("pki")
    }

    pub fn ca_seed_path(&self) -> PathBuf {
        self.pki_dir().join("ca-seed.json")
    }

    pub fn validate(&self) -> Result<()> {
        validate_cluster_id(&self.cluster_id)?;
        self.group_id.validate()?;
        self.replica_id.validate()?;
        validate_node_id(&self.node_id)?;
        if !self.state_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "controller state_dir must be an absolute path",
            ));
        }
        if !self.advertise_addr.starts_with("https://") || self.advertise_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "controller advertise_addr must be an https:// origin",
            ));
        }
        let total = self.total_replicas();
        if !matches!(total, 1 | 3 | 5 | 7) {
            return Err(Error::InvalidArgument(
                "controller ensemble size must be 1, 3, 5, or 7",
            ));
        }
        let mut seen = BTreeSet::new();
        seen.insert(self.replica_id);
        for peer in &self.peers {
            peer.validate()?;
            if !seen.insert(peer.replica_id) {
                return Err(Error::InvalidArgument(
                    "duplicate replica_id in controller peers",
                ));
            }
        }
        for ip in &self.cert_ip_addrs {
            ip.parse::<IpAddr>()
                .map_err(|e| Error::invalid_input("invalid IP in cert_ip_addrs", e))?;
        }
        if self.heartbeat_interval_ms == 0
            || self.election_timeout_min_ms <= self.heartbeat_interval_ms
            || self.election_timeout_max_ms <= self.election_timeout_min_ms
        {
            return Err(Error::InvalidArgument(
                "invalid controller heartbeat/election timeout bounds",
            ));
        }
        if (self.failover_grace_ms != 0 && !(200..=600_000).contains(&self.failover_grace_ms))
            || !(50..=60_000).contains(&self.failover_check_interval_ms)
        {
            return Err(Error::InvalidArgument(
                "invalid controller failover grace or check interval bounds",
            ));
        }
        if self.state_capacity_bytes < MIN_STATE_CAPACITY_BYTES {
            return Err(Error::InvalidArgument(
                "controller state_capacity_bytes must be >= 4 MiB",
            ));
        }
        Ok(())
    }

    /// Apply process environment overrides (`GAMJA_CTRL_FAILOVER_GRACE_MS`, `GAMJA_CTRL_FAILOVER_CHECK_MS`, `GAMJA_CTRL_STATE_CAPACITY_BYTES`).
    pub fn apply_env(&mut self) -> Result<()> {
        self.apply_env_with(|key| std::env::var(key).ok())
    }

    /// Deterministic environment override parser for unit testing without global env mutation.
    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(raw) = get("GAMJA_CTRL_FAILOVER_GRACE_MS")
            && !raw.trim().is_empty()
        {
            self.failover_grace_ms = raw
                .trim()
                .parse::<u64>()
                .map_err(|e| Error::invalid_input("invalid GAMJA_CTRL_FAILOVER_GRACE_MS", e))?;
        }
        if let Some(raw) = get("GAMJA_CTRL_FAILOVER_CHECK_MS")
            && !raw.trim().is_empty()
        {
            self.failover_check_interval_ms = raw
                .trim()
                .parse::<u64>()
                .map_err(|e| Error::invalid_input("invalid GAMJA_CTRL_FAILOVER_CHECK_MS", e))?;
        }
        if let Some(raw) = get("GAMJA_CTRL_STATE_CAPACITY_BYTES")
            && !raw.trim().is_empty()
        {
            self.state_capacity_bytes = raw
                .trim()
                .parse::<u64>()
                .map_err(|e| Error::invalid_input("invalid GAMJA_CTRL_STATE_CAPACITY_BYTES", e))?;
        }
        self.validate()
    }

    /// Return all controller seed URLs (self + peers) in deterministic order.
    pub fn all_seeds(&self) -> Vec<String> {
        let mut seeds = Vec::with_capacity(1 + self.peers.len());
        seeds.push(self.advertise_addr.clone());
        for peer in &self.peers {
            if !seeds.contains(&peer.addr) {
                seeds.push(peer.addr.clone());
            }
        }
        seeds
    }
}

/// Output of [`init_cluster`]: cluster CA SHA-256 pin plus an optional initial CLI admin bundle.
#[derive(Clone, Debug)]
pub struct ClusterInitOutput {
    pub ca_cert_pem: String,
    pub ca_sha256_pin: [u8; 32],
    pub admin_cert_pem: String,
    pub admin_key_pem: String,
}

/// Initialize Root CA + controller leaf certificates for a 1-node or N-node ensemble.
///
/// Writes `{ca.crt, tls.crt, tls.key, ca-seed.json}` atomically into every controller's
/// `<state_dir>/pki/` directory (`0600` on private keys and `ca-seed.json`), and returns
/// the Root CA bundle + an initial `PeerRole::CliAdmin` mTLS client cert for operator bootstrap.
pub fn init_cluster(configs: &[ControllerConfig]) -> Result<ClusterInitOutput> {
    if configs.is_empty() {
        return Err(Error::InvalidArgument(
            "init_cluster requires at least one controller config",
        ));
    }
    let cluster_id = &configs[0].cluster_id;
    for cfg in configs {
        cfg.validate()?;
        if &cfg.cluster_id != cluster_id {
            return Err(Error::InvalidArgument(
                "all controllers in an ensemble must share cluster_id",
            ));
        }
    }

    let now = unix_now_secs();
    let (ca_mat, ca_auth) = CaAuthority::generate(cluster_id, now)?;
    let mut next_serial: u64 = 2;

    // Issue each controller's server+client leaf certificate.
    let mut issued_controllers = Vec::with_capacity(configs.len());
    for cfg in configs {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let mut ips = Vec::new();
        for raw in &cfg.cert_ip_addrs {
            ips.push(
                raw.parse::<IpAddr>()
                    .map_err(|e| Error::invalid_input("invalid IP SAN", e))?,
            );
        }
        if !cfg.bind.ip().is_unspecified() && !ips.contains(&cfg.bind.ip()) {
            ips.push(cfg.bind.ip());
        }
        if ips.is_empty() {
            ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let mut dns = cfg.cert_dns_names.clone();
        if !dns.iter().any(|d| d == "localhost") {
            dns.push("localhost".to_owned());
        }
        let serial = next_serial;
        next_serial += 1;
        let leaf = ca_auth.sign_leaf(&LeafCertSpec {
            serial,
            role: PeerRole::Controller,
            node_id: &cfg.node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        // Include Root CA in server cert chain so enrolling clients with PinnedCaVerifier
        // can cryptographically verify the pinned CA during first-boot TLS handshake.
        let full_chain_pem = format!("{}{}", leaf.cert_pem, ca_mat.cert_pem);
        issued_controllers.push((cfg, full_chain_pem, kp.key_pem));
    }

    // Issue an initial CliAdmin operator cert so admins can immediately issue join tokens.
    let admin_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let admin_serial = next_serial;
    next_serial += 1;
    let admin_leaf = ca_auth.sign_leaf(&LeafCertSpec {
        serial: admin_serial,
        role: PeerRole::CliAdmin,
        node_id: "bootstrap-admin",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &admin_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    let seed = CaRootRecord {
        cluster_id: cluster_id.clone(),
        root_cert_pem: ca_mat.cert_pem.clone(),
        root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
        ski: ca_mat.ski,
        ca_sha256_pin: ca_mat.sha256_pin,
        next_serial,
    };
    let seed_json = serde_json::to_vec_pretty(&seed).map_err(|e| Error::Backend(Box::new(e)))?;

    for (cfg, full_chain_pem, key_pem) in issued_controllers {
        let pki_dir = cfg.pki_dir();
        write_pki_files_atomic(
            &pki_dir,
            ca_mat.cert_pem.as_bytes(),
            full_chain_pem.as_bytes(),
            key_pem.as_bytes(),
        )?;
        write_secret_file(&cfg.ca_seed_path(), &seed_json)?;
    }

    Ok(ClusterInitOutput {
        ca_cert_pem: ca_mat.cert_pem,
        ca_sha256_pin: ca_mat.sha256_pin,
        admin_cert_pem: admin_leaf.cert_pem,
        admin_key_pem: admin_kp.key_pem.to_string(),
    })
}

/// Ensure a single-node (`r = 1`) controller has PKI material ready on first boot.
pub fn ensure_single_node_pki(cfg: &ControllerConfig) -> Result<Option<ClusterInitOutput>> {
    let pki = cfg.pki_dir();
    if pki.join("ca.crt").is_file()
        && pki.join("tls.crt").is_file()
        && pki.join("tls.key").is_file()
    {
        return Ok(None);
    }
    if !cfg.peers.is_empty() {
        return Err(Error::InvalidArgument(
            "multi-node controller requires initialized PKI (run `gamja-controller init` first)",
        ));
    }
    Ok(Some(init_cluster(std::slice::from_ref(cfg))?))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let tmp = path.with_extension("tmp");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_config_preserves_ip_and_env_parse_causes() {
        let mut cfg = ControllerConfig {
            cluster_id: "cluster-1".into(),
            group_id: ReplicaGroupId([1; 16]),
            replica_id: ReplicaId([1; 16]),
            node_id: "ctrl-1".into(),
            bind: "127.0.0.1:7443".parse().unwrap(),
            advertise_addr: "https://127.0.0.1:7443".into(),
            metrics_bind: None,
            state_dir: PathBuf::from("/tmp/ctrl-state"),
            peers: Vec::new(),
            cert_dns_names: Vec::new(),
            cert_ip_addrs: vec!["not-an-ip".into()],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        };
        let ip_err = cfg.validate().unwrap_err();
        assert!(matches!(ip_err, Error::InvalidInput(_)));
        assert!(
            ip_err.to_string().contains("invalid IP in cert_ip_addrs:"),
            "{ip_err}"
        );

        cfg.cert_ip_addrs.clear();
        let env_err = cfg
            .apply_env_with(|k| match k {
                "GAMJA_CTRL_FAILOVER_GRACE_MS" => Some("not-a-number".into()),
                _ => None,
            })
            .unwrap_err();
        assert!(matches!(env_err, Error::InvalidInput(_)));
        assert!(
            env_err
                .to_string()
                .contains("invalid GAMJA_CTRL_FAILOVER_GRACE_MS:"),
            "{env_err}"
        );
    }
}
