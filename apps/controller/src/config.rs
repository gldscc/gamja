//! `gamja-controller` configuration and 1-node / 3-node cluster PKI bootstrap helpers.

use crate::{
    ca::CaRootRecord,
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
};
use contracts::{
    controller::{PeerRole, validate_cluster_id, validate_node_id},
    replication::{ReplicaGroupId, ReplicaId, quorum_size},
};
use model::{Error, Result};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path, PathBuf},
};
use transport::bootstrap::write_pki_files_atomic;

pub const DEFAULT_FAILOVER_GRACE_MS: u64 = 15_000;
pub const DEFAULT_FAILOVER_CHECK_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_STATE_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_STATE_CAPACITY_BYTES: u64 = 16 * 1024 * 1024;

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
                "controller peer addr must be an https:// origin".into(),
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
    /// Background Tier 1 failover reconciler check interval in milliseconds.
    /// Set to `0` to disable the background reconciler loop (manual reconcile mode); default `1_000` ms.
    #[serde(default = "default_failover_check_interval_ms")]
    pub failover_check_interval_ms: u64,
    /// Configurable sparse `ControllerStore` capacity in bytes (default 64 MiB).
    #[serde(default = "default_state_capacity_bytes")]
    pub state_capacity_bytes: u64,
    /// Explicitly permit loopback (`127.0.0.1` / `::1` / `localhost`) webhook targets for
    /// local development or mock integration tests; must remain `false` in production.
    #[serde(default)]
    pub allow_loopback_hooks: bool,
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

    /// Whether the background `FailoverReconciler` loop should be spawned on startup.
    pub fn background_failover_reconciler_enabled(&self) -> bool {
        self.failover_grace_ms != 0 && self.failover_check_interval_ms != 0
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
                "controller state_dir must be an absolute path".into(),
            ));
        }
        if !self.advertise_addr.starts_with("https://") || self.advertise_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "controller advertise_addr must be an https:// origin".into(),
            ));
        }
        let total = self.total_replicas();
        if !matches!(total, 1 | 3 | 5 | 7) {
            return Err(Error::InvalidArgument(
                "controller ensemble size must be 1, 3, 5, or 7".into(),
            ));
        }
        let mut seen_replicas = BTreeSet::new();
        let mut seen_nodes = BTreeSet::new();
        let mut seen_addrs = BTreeSet::new();
        seen_replicas.insert(self.replica_id);
        seen_nodes.insert(self.node_id.as_str());
        seen_addrs.insert(self.advertise_addr.as_str());
        for peer in &self.peers {
            peer.validate()?;
            if !seen_replicas.insert(peer.replica_id) {
                return Err(Error::InvalidArgument(
                    "duplicate replica_id in controller peers".into(),
                ));
            }
            if !seen_nodes.insert(peer.node_id.as_str()) {
                return Err(Error::InvalidArgument(
                    "duplicate node_id in controller peers".into(),
                ));
            }
            if !seen_addrs.insert(peer.addr.as_str()) {
                return Err(Error::InvalidArgument(
                    "duplicate addr in controller peers".into(),
                ));
            }
        }
        for ip in &self.cert_ip_addrs {
            ip.parse::<IpAddr>()
                .map_err(|e| Error::invalid_input("invalid IP in cert_ip_addrs", e))?;
        }
        crate::election_timing::validate(self)?;
        if (self.failover_grace_ms != 0 && !(200..=600_000).contains(&self.failover_grace_ms))
            || (self.failover_check_interval_ms != 0
                && !(50..=60_000).contains(&self.failover_check_interval_ms))
        {
            return Err(Error::InvalidArgument(
                "invalid controller failover grace or check interval bounds".into(),
            ));
        }
        if self.state_capacity_bytes < MIN_STATE_CAPACITY_BYTES {
            return Err(Error::InvalidArgument(
                "controller state_capacity_bytes must be >= 4 MiB".into(),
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

/// Validate that a slice of controller configs describes one consistent quorum ensemble.
///
/// Enforces allowed ensemble sizes (`1`, `3`, `5`, or `7`), shared `cluster_id` and `group_id`,
/// unique `replica_id`, `node_id`, `advertise_addr`, concrete `bind` addresses, and `state_dir`
/// across all entries, and verifies that each controller's `peers` list describes the exact set
/// of the other supplied controllers with matching `replica_id`, `node_id`, and `advertise_addr`.
pub fn validate_ensemble(configs: &[ControllerConfig]) -> Result<()> {
    if !matches!(configs.len(), 1 | 3 | 5 | 7) {
        return Err(Error::InvalidArgument(
            "controller ensemble size must be 1, 3, 5, or 7".into(),
        ));
    }
    let cluster_id = &configs[0].cluster_id;
    let group_id = configs[0].group_id;
    let mut by_replica: BTreeMap<ReplicaId, &ControllerConfig> = BTreeMap::new();
    let mut seen_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut seen_addrs: BTreeSet<&str> = BTreeSet::new();
    let mut seen_binds: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut seen_state_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_pki_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for cfg in configs {
        cfg.validate()?;
        if &cfg.cluster_id != cluster_id {
            return Err(Error::InvalidArgument(
                "all controllers in an ensemble must share cluster_id".into(),
            ));
        }
        if cfg.group_id != group_id {
            return Err(Error::InvalidArgument(
                "all controllers in an ensemble must share group_id".into(),
            ));
        }
        if by_replica.insert(cfg.replica_id, cfg).is_some() {
            return Err(Error::InvalidArgument(
                "duplicate replica_id in controller ensemble".into(),
            ));
        }
        if !seen_nodes.insert(cfg.node_id.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate node_id in controller ensemble".into(),
            ));
        }
        if !seen_addrs.insert(cfg.advertise_addr.as_str()) {
            return Err(Error::InvalidArgument(
                "duplicate advertise_addr in controller ensemble".into(),
            ));
        }
        if !cfg.bind.ip().is_unspecified() && cfg.bind.port() != 0 && !seen_binds.insert(cfg.bind) {
            return Err(Error::InvalidArgument(
                "duplicate bind address in controller ensemble".into(),
            ));
        }
        let eff_state_dir = resolve_effective_path(&cfg.state_dir)?;
        if seen_pki_dirs.contains(&eff_state_dir) {
            return Err(Error::InvalidArgument(
                "controller state_dir overlaps with another controller pki directory".into(),
            ));
        }
        if !seen_state_dirs.insert(eff_state_dir) {
            return Err(Error::InvalidArgument(
                "duplicate state_dir in controller ensemble".into(),
            ));
        }
        let eff_pki_dir = resolve_effective_path(&cfg.pki_dir())?;
        if seen_state_dirs.contains(&eff_pki_dir) {
            return Err(Error::InvalidArgument(
                "controller pki directory overlaps with a controller state_dir".into(),
            ));
        }
        if !seen_pki_dirs.insert(eff_pki_dir) {
            return Err(Error::InvalidArgument(
                "duplicate effective pki directory in controller ensemble".into(),
            ));
        }
    }

    let expected_peers = configs.len() - 1;
    for cfg in configs {
        if cfg.peers.len() != expected_peers {
            return Err(Error::InvalidArgument(
                "controller peers list must describe all other ensemble members".into(),
            ));
        }
        for peer in &cfg.peers {
            if peer.replica_id == cfg.replica_id {
                return Err(Error::InvalidArgument(
                    "controller peers list must not contain self".into(),
                ));
            }
            let other = by_replica.get(&peer.replica_id).ok_or_else(|| {
                Error::InvalidArgument(
                    "controller peer references replica_id not present in ensemble".into(),
                )
            })?;
            if other.node_id != peer.node_id {
                return Err(Error::InvalidArgument(
                    "controller peer node_id does not match ensemble member".into(),
                ));
            }
            if other.advertise_addr != peer.addr {
                return Err(Error::InvalidArgument(
                    "controller peer addr does not match ensemble member advertise_addr".into(),
                ));
            }
        }
    }

    Ok(())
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
    validate_ensemble(configs)?;
    let cluster_id = &configs[0].cluster_id;

    let now = now_secs();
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
    let seed_json = serde_json::to_vec_pretty(&seed).map_err(Error::backend)?;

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
            "multi-node controller requires initialized PKI (run `gamja-controller init` first)"
                .into(),
        ));
    }
    Ok(Some(init_cluster(std::slice::from_ref(cfg))?))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        model::fs::ensure_dir(parent, "secret parent path is not a directory")?;
    }
    model::fs::atomic_write(path, bytes, Some(0o600))
}

/// Resolve a directory destination to its effective filesystem identity by canonicalizing
/// existing directory prefixes, following symlinks (with loop protection), and lexically
/// normalizing `.` / `..`. Fails closed on any non-`NotFound` inspection error or existing
/// non-directory component.
fn resolve_effective_path(path: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_DEPTH: usize = 40;
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| Error::invalid_input("failed to resolve current directory", e))?
            .join(path)
    };
    resolve_effective_path_depth(&base, 0, MAX_SYMLINK_DEPTH)
}

fn resolve_effective_path_depth(path: &Path, depth: usize, max_depth: usize) -> Result<PathBuf> {
    if depth > max_depth {
        return Err(Error::InvalidArgument(
            "too many levels of symbolic links in controller state_dir".into(),
        ));
    }
    let mut resolved = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                match std::fs::symlink_metadata(&resolved) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(Error::invalid_input(
                            "controller destination path could not be inspected",
                            err,
                        ));
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let target = std::fs::read_link(&resolved).map_err(|e| {
                            Error::invalid_input(
                                "failed to read symlink in controller state_dir",
                                e,
                            )
                        })?;
                        let next = if target.is_absolute() {
                            target
                        } else {
                            resolved
                                .parent()
                                .map_or_else(|| target.clone(), |p| p.join(&target))
                        };
                        resolved = resolve_effective_path_depth(&next, depth + 1, max_depth)?;
                    }
                    Ok(meta) if meta.is_dir() => {
                        resolved = std::fs::canonicalize(&resolved).map_err(|e| {
                            Error::invalid_input(
                                "failed to canonicalize controller destination directory",
                                e,
                            )
                        })?;
                    }
                    Ok(_) => {
                        return Err(Error::InvalidArgument(
                            "controller destination path component is not a directory".into(),
                        ));
                    }
                }
            }
        }
    }
    Ok(resolved)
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
            allow_loopback_hooks: false,
        };
        let ip_err = cfg.validate().unwrap_err();
        assert!(matches!(ip_err, Error::InvalidArgument(_)));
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
        assert!(matches!(env_err, Error::InvalidArgument(_)));
        assert!(
            env_err
                .to_string()
                .contains("invalid GAMJA_CTRL_FAILOVER_GRACE_MS:"),
            "{env_err}"
        );
    }

    fn make_cfg(
        root: &Path,
        cluster_id: &str,
        group_byte: u8,
        id_byte: u8,
        port: u16,
        peers: Vec<ControllerPeerConfig>,
    ) -> ControllerConfig {
        let node_id = format!("ctrl-{id_byte}");
        ControllerConfig {
            cluster_id: cluster_id.into(),
            group_id: ReplicaGroupId([group_byte; 16]),
            replica_id: ReplicaId([id_byte; 16]),
            node_id: node_id.clone(),
            bind: format!("127.0.0.1:{port}").parse().unwrap(),
            advertise_addr: format!("https://127.0.0.1:{port}"),
            metrics_bind: None,
            state_dir: root.join(node_id),
            peers,
            cert_dns_names: vec!["localhost".into()],
            cert_ip_addrs: vec!["127.0.0.1".into()],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
            allow_loopback_hooks: false,
        }
    }

    fn make_three_node_ensemble(root: &Path, cluster_id: &str) -> Vec<ControllerConfig> {
        let specs = [
            (1u8, 17441u16, "ctrl-1"),
            (2u8, 17442u16, "ctrl-2"),
            (3u8, 17443u16, "ctrl-3"),
        ];
        specs
            .iter()
            .enumerate()
            .map(|(i, &(id, port, _))| {
                let peers = specs
                    .iter()
                    .enumerate()
                    .filter(|&(j, _)| j != i)
                    .map(|(_, &(pid, pport, pname))| ControllerPeerConfig {
                        replica_id: ReplicaId([pid; 16]),
                        node_id: pname.into(),
                        addr: format!("https://127.0.0.1:{pport}"),
                    })
                    .collect();
                make_cfg(root, cluster_id, 7, id, port, peers)
            })
            .collect()
    }

    fn assert_no_pki_written(configs: &[ControllerConfig]) {
        for cfg in configs {
            assert!(
                !cfg.pki_dir().exists(),
                "expected no PKI directory to be created at {}",
                cfg.pki_dir().display()
            );
        }
    }

    #[test]
    fn valid_one_node_and_three_node_ensembles_pass_validation_and_init() {
        let dir1 = tempfile::tempdir().unwrap();
        let one = vec![make_cfg(dir1.path(), "cluster-1", 1, 1, 17441, vec![])];
        validate_ensemble(&one).unwrap();
        init_cluster(&one).unwrap();
        assert!(one[0].pki_dir().join("ca.crt").is_file());
        assert!(one[0].ca_seed_path().is_file());

        let dir3 = tempfile::tempdir().unwrap();
        let mut three = make_three_node_ensemble(dir3.path(), "cluster-3");
        // Unspecified bind addresses (e.g. 0.0.0.0:7443 in Docker/K8s) are allowed to repeat.
        for cfg in &mut three {
            cfg.bind = "0.0.0.0:7443".parse().unwrap();
        }
        validate_ensemble(&three).unwrap();
        init_cluster(&three).unwrap();
        for cfg in &three {
            assert!(cfg.pki_dir().join("ca.crt").is_file());
            assert!(cfg.pki_dir().join("tls.crt").is_file());
            assert!(cfg.pki_dir().join("tls.key").is_file());
            assert!(cfg.ca_seed_path().is_file());
        }
    }

    #[test]
    fn two_standalone_configs_with_same_cluster_id_rejected_before_pki_write() {
        let dir = tempfile::tempdir().unwrap();
        let cfgs = vec![
            make_cfg(dir.path(), "shared-cluster", 1, 1, 17441, vec![]),
            make_cfg(dir.path(), "shared-cluster", 1, 2, 17442, vec![]),
        ];
        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);
    }

    #[test]
    fn invalid_ensemble_memberships_rejected_before_pki_write() {
        // Empty array
        assert!(matches!(
            validate_ensemble(&[]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(init_cluster(&[]), Err(Error::InvalidArgument(_))));

        // Missing peer (3-node array where node 0 is configured as standalone)
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-missing");
        cfgs[0].peers.clear();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Extra unknown peer (node 0 points to replica 4 instead of replica 3)
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-extra");
        cfgs[0].peers[1].replica_id = ReplicaId([4; 16]);
        cfgs[0].peers[1].node_id = "ctrl-4".into();
        cfgs[0].peers[1].addr = "https://127.0.0.1:17444".into();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Self-peer
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-self");
        cfgs[0].peers[0] = ControllerPeerConfig {
            replica_id: cfgs[0].replica_id,
            node_id: cfgs[0].node_id.clone(),
            addr: cfgs[0].advertise_addr.clone(),
        };
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate peer in one config's peers list
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-peer");
        cfgs[0].peers[1] = cfgs[0].peers[0].clone();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate controller replica_id across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-rid");
        cfgs[2].replica_id = cfgs[1].replica_id;
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate controller node_id across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-nid");
        cfgs[2].node_id = cfgs[1].node_id.clone();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate state_dir across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-dir");
        cfgs[2].state_dir = cfgs[1].state_dir.clone();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate advertise_addr across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-adv");
        cfgs[2].advertise_addr = cfgs[1].advertise_addr.clone();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Duplicate concrete bind address across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dup-bind");
        cfgs[2].bind = cfgs[1].bind;
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Mismatched group_id across ensemble
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-group");
        cfgs[2].group_id = ReplicaGroupId([9; 16]);
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Mismatched peer node_id
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-peer-nid");
        cfgs[0].peers[0].node_id = "ctrl-wrong".into();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // Mismatched peer address
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-peer-addr");
        cfgs[0].peers[0].addr = "https://127.0.0.1:19999".into();
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);
    }

    #[test]
    fn lexically_aliased_state_dirs_and_overlapping_pki_dirs_preserve_existing_pki() {
        // Lexical alias: `<root>/./dummy/../ctrl-1` vs `<root>/ctrl-1`
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-lexical-alias");
        let sentinel_dir = cfgs[0].pki_dir();
        model::fs::ensure_dir(&sentinel_dir, "test pki dir").unwrap();
        let sentinel_ca = sentinel_dir.join("ca.crt");
        model::fs::atomic_write(&sentinel_ca, b"PRE-EXISTING-CA", None).unwrap();

        cfgs[1].state_dir = dir.path().join(".").join("dummy").join("..").join("ctrl-1");
        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            model::fs::read_text(&sentinel_ca, 1024).unwrap(),
            "PRE-EXISTING-CA"
        );
        assert!(!sentinel_dir.join("tls.crt").exists());
        assert!(!cfgs[2].pki_dir().exists());

        // Overlap: ctrl-2 state_dir equals ctrl-1 pki_dir
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-state-pki-overlap");
        cfgs[1].state_dir = cfgs[0].pki_dir();
        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_aliased_state_dirs_and_pki_subdirs_rejected_and_preserve_existing_pki() {
        use std::os::unix::fs::symlink;

        // 1. Symlink-aliased state_dir pointing to existing ctrl-1 with pre-existing PKI.
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-symlink-state");
        let existing_pki = cfgs[0].pki_dir();
        model::fs::ensure_dir(&existing_pki, "existing pki").unwrap();
        let existing_ca = existing_pki.join("ca.crt");
        model::fs::atomic_write(&existing_ca, b"SENTINEL-CA-1", None).unwrap();

        let alias_state = dir.path().join("ctrl-2-link");
        symlink(&cfgs[0].state_dir, &alias_state).unwrap();
        cfgs[1].state_dir = alias_state;

        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            model::fs::read_text(&existing_ca, 1024).unwrap(),
            "SENTINEL-CA-1"
        );
        assert!(!existing_pki.join("tls.crt").exists());
        assert!(!cfgs[2].pki_dir().exists());

        // 2. Dangling symlink-aliased state_dir pointing to not-yet-created ctrl-1.
        let dir = tempfile::tempdir().unwrap();
        let mut cfgs = make_three_node_ensemble(dir.path(), "c-dangling-state");
        let dangling_alias = dir.path().join("ctrl-2-dangling");
        symlink(&cfgs[0].state_dir, &dangling_alias).unwrap();
        cfgs[1].state_dir = dangling_alias;

        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_no_pki_written(&cfgs);

        // 3. Distinct state_dirs whose pki/ subdirectories resolve to the same directory.
        let dir = tempfile::tempdir().unwrap();
        let cfgs = make_three_node_ensemble(dir.path(), "c-symlink-pki");
        model::fs::ensure_dir(&cfgs[0].pki_dir(), "ctrl-1 pki").unwrap();
        model::fs::ensure_dir(&cfgs[1].state_dir, "ctrl-2 state").unwrap();
        let shared_ca = cfgs[0].pki_dir().join("ca.crt");
        model::fs::atomic_write(&shared_ca, b"SENTINEL-SHARED-PKI", None).unwrap();
        symlink(cfgs[0].pki_dir(), cfgs[1].pki_dir()).unwrap();

        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            model::fs::read_text(&shared_ca, 1024).unwrap(),
            "SENTINEL-SHARED-PKI"
        );
        assert!(!cfgs[0].pki_dir().join("tls.crt").exists());
        assert!(!cfgs[2].pki_dir().exists());
    }

    #[test]
    fn unusable_destination_on_later_controller_fails_closed_before_writing_earlier_pki() {
        // 1. Existing regular file at ctrl-3's state_dir; ctrl-1 has a pre-existing CA file,
        //    ctrl-2 has no PKI dir yet. Neither may be modified.
        let dir = tempfile::tempdir().unwrap();
        let cfgs = make_three_node_ensemble(dir.path(), "c-file-state");
        model::fs::ensure_dir(&cfgs[0].pki_dir(), "ctrl-1 pki").unwrap();
        let ctrl1_ca = cfgs[0].pki_dir().join("ca.crt");
        model::fs::atomic_write(&ctrl1_ca, b"UNTOUCHED-CA", None).unwrap();
        model::fs::atomic_write(&cfgs[2].state_dir, b"not-a-directory", None).unwrap();

        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            model::fs::read_text(&ctrl1_ca, 1024).unwrap(),
            "UNTOUCHED-CA"
        );
        assert!(!cfgs[0].pki_dir().join("tls.crt").exists());
        assert!(!cfgs[1].pki_dir().exists());

        // 2. Existing regular file at ctrl-3's pki_dir(); earlier controllers remain untouched.
        let dir = tempfile::tempdir().unwrap();
        let cfgs = make_three_node_ensemble(dir.path(), "c-file-pki");
        model::fs::ensure_dir(&cfgs[2].state_dir, "ctrl-3 state").unwrap();
        model::fs::atomic_write(&cfgs[2].pki_dir(), b"not-a-directory", None).unwrap();

        assert!(matches!(
            validate_ensemble(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            init_cluster(&cfgs),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!cfgs[0].pki_dir().exists());
        assert!(!cfgs[1].pki_dir().exists());
        assert_eq!(
            model::fs::read_text(&cfgs[2].pki_dir(), 1024).unwrap(),
            "not-a-directory"
        );

        // 3. Symlink loop and symlink-to-file on a later controller fail closed before any writes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let dir = tempfile::tempdir().unwrap();
            let cfgs = make_three_node_ensemble(dir.path(), "c-symlink-loop");
            symlink(&cfgs[2].state_dir, &cfgs[2].state_dir).unwrap();
            assert!(matches!(
                init_cluster(&cfgs),
                Err(Error::InvalidArgument(_))
            ));
            assert!(!cfgs[0].pki_dir().exists());
            assert!(!cfgs[1].pki_dir().exists());

            let dir = tempfile::tempdir().unwrap();
            let cfgs = make_three_node_ensemble(dir.path(), "c-symlink-file");
            let blocking_file = dir.path().join("blocking-file");
            model::fs::atomic_write(&blocking_file, b"regular-file", None).unwrap();
            model::fs::ensure_dir(&cfgs[2].state_dir, "ctrl-3 state").unwrap();
            symlink(&blocking_file, cfgs[2].pki_dir()).unwrap();
            assert!(matches!(
                init_cluster(&cfgs),
                Err(Error::InvalidArgument(_))
            ));
            assert!(!cfgs[0].pki_dir().exists());
            assert!(!cfgs[1].pki_dir().exists());
        }
    }
}
