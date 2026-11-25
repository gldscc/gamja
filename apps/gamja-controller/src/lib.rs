//! `gamja-controller`: embedded 3-node quorum HA authority, ECDSA P-256 CA,
//! one-time `GAMJA_JOIN_TOKEN` enrollment, dynamic agent discovery, and BLAKE3 immutable audit log.
//!
//! Data-plane I/O never queries `gamja-controller`, preserving the `control_outage` failure boundary.

pub mod admin_proxy;
pub mod api;
pub mod audit;
pub mod ca;
pub mod config;
pub mod consensus;
pub mod failover;
pub mod store;
mod topology;

use config::{ControllerConfig, ensure_single_node_pki, init_cluster};
use consensus::{ConsensusEngine, ConsensusRole};
use contracts::{
    agent::NodeState,
    controller::{JoinTokenSpec, PeerRole},
};
use failover::FailoverReconciler;
use model::{Error, Result};
use serde::Deserialize;
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use store::ControllerStore;
use transport::{
    ControllerClient, MetricsServerHandle, MetricsSnapshot, MultiplexServices, ServerConfig,
    ServerHandle,
    control::{self, Client, Request, TlsFiles},
    start_controller_tls, start_metrics_server,
};

/// Legacy single-node `control-plane` settings (preserved for `control_outage` and CLI compat).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySettings {
    bind: SocketAddr,
    state: PathBuf,
    token_file: PathBuf,
    admin_token_file: PathBuf,
    tls: Option<TlsFiles>,
}

/// Running `gamja-controller` node handle (`:7443` mTLS + optional `:9090` probes/metrics + consensus).
pub struct ControllerNode {
    config: ControllerConfig,
    store: Arc<ControllerStore>,
    consensus: Arc<ConsensusEngine>,
    failover: Option<FailoverReconciler>,
    server: Option<ServerHandle>,
    metrics: Option<MetricsServerHandle>,
}

impl ControllerNode {
    /// Start a live `gamja-controller` node (`r=1` or `r=3/5/7`) with `:7443` mTLS listener,
    /// `/v1/repl/quorum/*` replication, `/v1/ctrl/*` API, and optional `:9090` probes/metrics.
    pub fn start(config: ControllerConfig) -> Result<Self> {
        config.validate()?;
        let _ = ensure_single_node_pki(&config)?;
        let pki_dir = config.pki_dir();
        let ca_pem = control::read_file(&pki_dir.join("ca.crt"), 128 * 1024)?.to_vec();
        let cert_pem = control::read_file(&pki_dir.join("tls.crt"), 128 * 1024)?.to_vec();
        let key_pem = control::read_file(&pki_dir.join("tls.key"), 128 * 1024)?;

        let store = Arc::new(ControllerStore::open(
            &config.state_dir,
            config.group_id,
            config.replica_id,
        )?);
        let consensus = ConsensusEngine::new(
            config.clone(),
            store.clone(),
            ca_pem.clone(),
            cert_pem.clone(),
            key_pem.clone(),
        )?;

        let mut server_cfg = ServerConfig::mtls(config.bind);
        server_cfg.max_connections = 128;
        server_cfg.max_workers = 8;
        server_cfg.request_timeout = Duration::from_secs(20);

        let services = MultiplexServices::default()
            .with_quorum(consensus.clone())
            .with_controller_api(api::build_handler(consensus.clone()));
        let server = start_controller_tls(server_cfg, services, &cert_pem, &key_pem, &ca_pem)?;

        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let rpc_metrics = server.rpc_metrics();
            let consensus_ref = consensus.clone();
            let handle = start_metrics_server(
                metrics_bind,
                Arc::new(move || {
                    let ready = consensus_ref.has_active_quorum();
                    MetricsSnapshot {
                        ready,
                        fenced: !ready,
                        node_state: NodeState::Active,
                        telemetry: None,
                        rpc: Some(rpc_metrics.snapshot()),
                    }
                }),
            )?;
            handle.set_ready(true);
            Some(handle)
        } else {
            None
        };

        consensus.start_background()?;
        let failover = Some(FailoverReconciler::start(consensus.clone())?);

        Ok(Self {
            config,
            store,
            consensus,
            failover,
            server: Some(server),
            metrics,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.server
            .as_ref()
            .map_or(self.config.bind, ServerHandle::address)
    }

    pub fn advertise_addr(&self) -> &str {
        &self.config.advertise_addr
    }

    pub fn metrics_address(&self) -> Option<SocketAddr> {
        self.metrics.as_ref().map(MetricsServerHandle::address)
    }

    pub fn role(&self) -> ConsensusRole {
        self.consensus.role()
    }

    pub fn is_leader(&self) -> bool {
        self.consensus.is_leader()
    }

    pub fn has_active_quorum(&self) -> bool {
        self.consensus.has_active_quorum()
    }

    pub fn store(&self) -> &Arc<ControllerStore> {
        &self.store
    }

    pub fn consensus(&self) -> &Arc<ConsensusEngine> {
        &self.consensus
    }

    pub fn is_finished(&self) -> bool {
        self.server.as_ref().is_none_or(ServerHandle::is_finished)
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> Result<()> {
        if let Some(failover) = self.failover.take() {
            failover.shutdown();
        }
        self.consensus.shutdown();
        if let Some(metrics) = self.metrics.take() {
            let _ = metrics.shutdown();
        }
        if let Some(server) = self.server.take() {
            server.shutdown()?;
        }
        Ok(())
    }
}

impl Drop for ControllerNode {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [op, inventory] if op == "plan" => {
            println!("{}", placement::plan_json(Path::new(inventory))?);
            Ok(())
        }
        [op, inventory] if op == "plan-quorum" => {
            println!(
                "{}",
                placement::replication::plan_quorum_json(Path::new(inventory))?
            );
            Ok(())
        }
        [op, inventory] if op == "plan-stripe" => {
            println!(
                "{}",
                placement::replication::plan_stripe_json(Path::new(inventory))?
            );
            Ok(())
        }
        [op, config] if op == "init" => init_cli(Path::new(config)),
        [op, config] if op == "check-config" => check_config_cli(Path::new(config)),
        [op, config] if op == "serve" => serve(Path::new(config)),
        [op, target] if op == "probe" => {
            if let Some(url) = target.to_str()
                && url.starts_with("http://")
            {
                transport::probe_loopback(url)
            } else {
                Client::load(Path::new(target))?.call(&Request::Probe)
            }
        }
        [op, config, record, admin] if op == "register" || op == "place" => {
            let client = Client::load(Path::new(config))?;
            let admin = control::read_token(Path::new(admin))?;
            let record = control::read_file(Path::new(record), 16 * 1024)?;
            let invalid = |_| Error::InvalidArgument("invalid control topology record");
            let request = if op == "register" {
                Request::Register {
                    owner: serde_json::from_slice(&record).map_err(invalid)?,
                    admin,
                }
            } else {
                Request::Place {
                    placement: serde_json::from_slice(&record).map_err(invalid)?,
                    admin,
                }
            };
            client.call(&request)
        }
        [op, sub, rest @ ..] if op == "join-token" => run_join_token_cli(sub, rest),
        _ => Err(Error::InvalidArgument(
            "gamja-controller plan|plan-quorum|plan-stripe <inventory.json> | init <config.json> | check-config <config.json> | serve <config.json> | probe <http://127.0.0.1:9090/readyz|client.json> | register|place <client.json> <record.json> <admin-token-file> | join-token issue|list|revoke ...",
        )),
    }
}

fn check_config_cli(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let configs: Vec<ControllerConfig> = if let Ok(single) = serde_json::from_slice(&raw) {
        vec![single]
    } else {
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid controller JSON configuration"))?
    };
    if configs.is_empty() {
        return Err(Error::InvalidArgument(
            "controller configuration array must not be empty",
        ));
    }
    let cluster_id = &configs[0].cluster_id;
    for cfg in &configs {
        cfg.validate()?;
        if &cfg.cluster_id != cluster_id {
            return Err(Error::InvalidArgument(
                "all controllers in an ensemble must share cluster_id",
            ));
        }
    }
    println!(
        "gamja-controller configuration is valid ({} node(s)).",
        configs.len()
    );
    Ok(())
}

fn init_cli(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let configs: Vec<ControllerConfig> = if let Ok(single) = serde_json::from_slice(&raw) {
        vec![single]
    } else {
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid controller init configuration"))?
    };
    let out = init_cluster(&configs)?;
    let mut pin_hex = String::with_capacity(64);
    for byte in out.ca_sha256_pin {
        pin_hex.push_str(&format!("{byte:02x}"));
    }
    println!(
        "{}",
        serde_json::json!({
            "initialized": configs.len(),
            "ca_sha256_pin": pin_hex,
        })
    );
    Ok(())
}

fn run_join_token_cli(sub: &OsString, rest: &[OsString]) -> Result<()> {
    let sub_str = sub
        .to_str()
        .ok_or(Error::InvalidArgument("invalid join-token subcommand"))?;
    match (sub_str, rest) {
        ("issue", [seeds_raw, pki_dir, role_raw, tail @ ..]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let role: PeerRole = role_raw
                .to_str()
                .ok_or(Error::InvalidArgument("invalid role"))?
                .parse()?;
            let node_hint = tail
                .first()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && *s != "-")
                .map(str::to_owned);
            let ttl_secs = tail
                .get(1)
                .and_then(|s| s.to_str())
                .map(|s| s.parse::<u64>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid ttl_secs"))?
                .unwrap_or(3_600);
            let max_uses = tail
                .get(2)
                .and_then(|s| s.to_str())
                .map(|s| s.parse::<u32>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid max_uses"))?
                .unwrap_or(1);
            let issued = client.issue_join_token(&JoinTokenSpec {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&issued).map_err(|e| Error::Backend(Box::new(e)))?
            );
            Ok(())
        }
        ("list", [seeds_raw, pki_dir]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let list = client.list_join_tokens()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(|e| Error::Backend(Box::new(e)))?
            );
            Ok(())
        }
        ("revoke", [seeds_raw, pki_dir, token_id_hex]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let hex = token_id_hex
                .to_str()
                .ok_or(Error::InvalidArgument("invalid token_id hex"))?;
            let token_id = parse_hex16(hex)?;
            client.revoke_join_token(token_id)?;
            println!("{{\"revoked\":true}}");
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "join-token issue <seeds> <pki-dir> <role> [node_hint|-] [ttl_secs] [max_uses] | list <seeds> <pki-dir> | revoke <seeds> <pki-dir> <token_id_hex>",
        )),
    }
}

fn connect_cli_client(seeds_raw: &OsString, pki_dir: &Path) -> Result<ControllerClient> {
    let seeds_str = seeds_raw
        .to_str()
        .ok_or(Error::InvalidArgument("invalid controller seeds"))?;
    let seeds = seeds_str
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    ControllerClient::connect_mtls_files(seeds, pki_dir)
}

fn parse_hex16(hex: &str) -> Result<[u8; 16]> {
    let raw = hex.as_bytes();
    if raw.len() != 32 {
        return Err(Error::InvalidArgument(
            "token_id must be 32 lowercase hex digits",
        ));
    }
    let mut out = [0u8; 16];
    let (pairs, _) = raw.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return Err(Error::InvalidArgument("invalid hex digit")),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return Err(Error::InvalidArgument("invalid hex digit")),
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn serve(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    if let Ok(ha_config) = serde_json::from_slice::<ControllerConfig>(&raw) {
        return serve_ha(ha_config);
    }
    let legacy: LegacySettings = serde_json::from_slice(&raw)
        .map_err(|_| Error::InvalidArgument("invalid control server configuration"))?;
    serve_legacy(legacy)
}

fn serve_ha(mut config: ControllerConfig) -> Result<()> {
    config.apply_env()?;
    let node = ControllerNode::start(config)?;
    eprintln!("gamja-controller listening on {}", node.address());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                result = tokio::signal::ctrl_c() => { result?; break; }
                _ = terminate.recv() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if node.is_finished() {
                        return node.shutdown().and(Err(Error::OutcomeUnknown("controller listener stopped".into())));
                    }
                }
            }
        }
        node.shutdown()
    })
}

fn serve_legacy(config: LegacySettings) -> Result<()> {
    let token = control::read_token(&config.token_file)?;
    let admin = control::read_token(&config.admin_token_file)?;
    if token == admin {
        return Err(Error::InvalidArgument(
            "control admin and peer tokens must differ",
        ));
    }
    let topology = topology::Topology::open(&config.state, &admin)?;
    let mut server_config = ServerConfig::loopback(config.bind.port(), token);
    server_config.bind = config.bind;
    server_config.max_workers = 2;
    server_config.request_timeout = Duration::from_secs(3);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let server = control::start(
            server_config,
            config.tls.as_ref(),
            Arc::new(move |request| topology.handle(request)),
        )?;
        eprintln!("storage control listening on {}", server.address());
        loop {
            tokio::select! {
                result = tokio::signal::ctrl_c() => { result?; break; }
                _ = terminate.recv() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if server.is_finished() {
                        return server.shutdown().and(Err(Error::OutcomeUnknown("control listener stopped".into())));
                    }
                }
            }
        }
        server.shutdown()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("gamja-cp-test-{}-{seq}-{name}", std::process::id()));
            std::fs::write(&path, contents).expect("write temp inventory");
            Self(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn sample_targets() -> serde_json::Value {
        serde_json::json!([
            {
                "replica": "00000000000000000000000000000001",
                "pool": "00000000000000000000000000000001",
                "node": "node-a",
                "rack": "rack-1",
                "backing_devices": ["nvme-a"],
                "capacity_bytes": 10737418240u64,
                "unavailable_bytes": 0
            },
            {
                "replica": "00000000000000000000000000000002",
                "pool": "00000000000000000000000000000002",
                "node": "node-b",
                "rack": "rack-2",
                "backing_devices": ["nvme-b"],
                "capacity_bytes": 10737418240u64,
                "unavailable_bytes": 0
            },
            {
                "replica": "00000000000000000000000000000003",
                "pool": "00000000000000000000000000000003",
                "node": "node-c",
                "rack": "rack-3",
                "backing_devices": ["nvme-c"],
                "capacity_bytes": 10737418240u64,
                "unavailable_bytes": 0
            }
        ])
    }

    #[test]
    fn plan_quorum_and_plan_stripe_cli_commands_succeed() -> Result<()> {
        let quorum_json = serde_json::json!({
            "group": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "replica_count": 3,
            "required_bytes": 1048576,
            "targets": sample_targets(),
        })
        .to_string();
        let quorum_file = TempFile::new("quorum.json", &quorum_json);
        run(&[
            OsString::from("plan-quorum"),
            quorum_file.0.as_os_str().to_owned(),
        ])?;

        let stripe_json = serde_json::json!({
            "segment": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "scheme": { "kind": "rs", "data_shards": 2, "parity_shards": 1 },
            "segment_bytes": 67108864,
            "targets": sample_targets(),
        })
        .to_string();
        let stripe_file = TempFile::new("stripe.json", &stripe_json);
        run(&[
            OsString::from("plan-stripe"),
            stripe_file.0.as_os_str().to_owned(),
        ])?;

        // Invalid JSON fails closed with InvalidArgument.
        let bad_file = TempFile::new("bad.json", "{not-json");
        assert!(matches!(
            run(&[
                OsString::from("plan-quorum"),
                bad_file.0.as_os_str().to_owned(),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            run(&[
                OsString::from("plan-stripe"),
                bad_file.0.as_os_str().to_owned(),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }
}
