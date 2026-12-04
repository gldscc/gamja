#![forbid(unsafe_code)]
//! `gamja-controller`: embedded 3-node quorum HA authority, ECDSA P-256 CA,
//! one-time `GAMJA_JOIN_TOKEN` enrollment, dynamic agent discovery, and BLAKE3 immutable audit log.
//!
//! Data-plane I/O never queries `gamja-controller`, preserving the `control_outage` failure boundary.

mod admin_proxy;
pub mod api;
mod api_pki;
pub mod audit;
mod ca;
pub mod config;
pub mod consensus;
pub mod failover;
pub mod liveness;
mod ops_api;
mod ops_telemetry;
pub mod planes;
mod service_ctx;
pub mod store;
pub mod svc;
mod table_api;
mod table_split;
mod tree;

pub use planes::{
    DurableControlPlane, EphemeralControlPlane, EphemeralRuntime, PeerHealth, PeerHealthTable,
    SelfReplicaView,
};

use config::{ControllerConfig, ensure_single_node_pki, init_cluster};
use consensus::{ConsensusEngine, ConsensusRole};
use contracts::{
    agent::NodeState,
    controller::{JoinTokenSpec, PeerRole},
    validation::MAX_PEM_BYTES,
};
use failover::FailoverReconciler;
use gateway_kit::SupervisedWorker;
use model::{Error, Result};
use std::{ffi::OsString, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use store::ControllerStore;
use transport::{
    ControllerClient, MetricsServerHandle, MetricsSnapshot, MultiplexServices, ServerConfig,
    ServerHandle, control, control::Client, control::Request, start_controller_tls,
    start_metrics_server,
};

/// Running `gamja-controller` node handle (`:7443` mTLS + optional `:9090` probes/metrics + consensus).
pub struct ControllerNode {
    config: ControllerConfig,
    store: Arc<ControllerStore>,
    ephemeral: Arc<EphemeralRuntime>,
    consensus: Arc<ConsensusEngine>,
    failover: Option<FailoverReconciler>,
    hooks_worker: Option<SupervisedWorker>,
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
        let ca_pem = control::read_file(&pki_dir.join("ca.crt"), MAX_PEM_BYTES)?.to_vec();
        let cert_pem = control::read_file(&pki_dir.join("tls.crt"), MAX_PEM_BYTES)?.to_vec();
        let key_pem = control::read_file(&pki_dir.join("tls.key"), MAX_PEM_BYTES)?;

        let store = Arc::new(ControllerStore::open_with_capacity(
            &config.state_dir,
            config.group_id,
            config.replica_id,
            config.state_capacity_bytes,
        )?);
        store.set_allow_loopback_hooks(config.allow_loopback_hooks);
        let leader_grace_ms = config.heartbeat_interval_ms.saturating_mul(2);
        let ephemeral = Arc::new(EphemeralRuntime::new(
            leader_grace_ms,
            &config.peers,
            &store,
        )?);
        let ephemeral_port: Arc<dyn EphemeralControlPlane> = ephemeral.clone();
        let consensus = ConsensusEngine::with_ephemeral(
            config.clone(),
            store.clone(),
            ephemeral_port,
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
                        table: None,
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
        let hooks_worker = Some(svc::hooks::start_outbox_dispatcher(
            consensus.clone(),
            server.runtime_handle().clone(),
        )?);

        Ok(Self {
            config,
            store,
            ephemeral,
            consensus,
            failover,
            hooks_worker,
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

    /// Explicit [`DurableControlPlane`] facade for Raft-replicated state and proposals.
    pub fn durable(&self) -> &dyn DurableControlPlane {
        self.consensus.as_ref()
    }

    /// Explicit [`EphemeralControlPlane`] facade for volatile heartbeats, peer health, and telemetry.
    pub fn ephemeral(&self) -> &dyn EphemeralControlPlane {
        self.ephemeral.as_ref()
    }

    /// Access the concrete in-memory [`EphemeralRuntime`] owned by this controller node.
    pub fn ephemeral_runtime(&self) -> &Arc<EphemeralRuntime> {
        &self.ephemeral
    }

    pub fn is_finished(&self) -> bool {
        self.server.as_ref().is_none_or(ServerHandle::is_finished)
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> Result<()> {
        let mut stop_all = || -> Result<()> {
            if let Some(failover) = self.failover.take() {
                failover.shutdown();
            }
            if let Some(hooks_worker) = self.hooks_worker.take() {
                let _ = hooks_worker.shutdown();
            }
            self.consensus.shutdown();
            if let Some(metrics) = self.metrics.take() {
                let _ = metrics.shutdown();
            }
            if let Some(server) = self.server.take() {
                server.shutdown()?;
            }
            Ok(())
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(stop_all)
            }
            _ => stop_all(),
        }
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
            let invalid = |_| Error::InvalidArgument("invalid control topology record".into());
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
            "gamja-controller plan|plan-quorum|plan-stripe <inventory.json> | init <config.json> | check-config <config.json> | serve <config.json> | probe <http://127.0.0.1:9090/readyz|client.json> | register|place <client.json> <record.json> <admin-token-file> | join-token issue|list|revoke ...".into(),
        )),
    }
}

fn check_config_cli(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let configs: Vec<ControllerConfig> = if let Ok(single) = serde_json::from_slice(&raw) {
        vec![single]
    } else {
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid controller JSON configuration".into()))?
    };
    if configs.is_empty() {
        return Err(Error::InvalidArgument(
            "controller configuration array must not be empty".into(),
        ));
    }
    let cluster_id = &configs[0].cluster_id;
    for cfg in &configs {
        cfg.validate()?;
        if &cfg.cluster_id != cluster_id {
            return Err(Error::InvalidArgument(
                "all controllers in an ensemble must share cluster_id".into(),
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
            .map_err(|_| Error::InvalidArgument("invalid controller init configuration".into()))?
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
    let sub_str = sub.to_str().ok_or(Error::InvalidArgument(
        "invalid join-token subcommand".into(),
    ))?;
    match (sub_str, rest) {
        ("issue", [seeds_raw, pki_dir, role_raw, tail @ ..]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let role: PeerRole = role_raw
                .to_str()
                .ok_or(Error::InvalidArgument("invalid role".into()))?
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
                .map_err(|_| Error::InvalidArgument("invalid ttl_secs".into()))?
                .unwrap_or(3_600);
            let max_uses = tail
                .get(2)
                .and_then(|s| s.to_str())
                .map(|s| s.parse::<u32>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid max_uses".into()))?
                .unwrap_or(1);
            let issued = client.issue_join_token(&JoinTokenSpec {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&issued).map_err(Error::backend)?
            );
            Ok(())
        }
        ("list", [seeds_raw, pki_dir]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let list = client.list_join_tokens()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(Error::backend)?
            );
            Ok(())
        }
        ("revoke", [seeds_raw, pki_dir, token_id_hex]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let hex = token_id_hex
                .to_str()
                .ok_or(Error::InvalidArgument("invalid token_id hex".into()))?;
            let token_id = model::hex::decode_array_lower::<16>(
                hex,
                "token_id must be 32 lowercase hex digits",
            )?;
            client.revoke_join_token(token_id)?;
            println!("{{\"revoked\":true}}");
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "join-token issue <seeds> <pki-dir> <role> [node_hint|-] [ttl_secs] [max_uses] | list <seeds> <pki-dir> | revoke <seeds> <pki-dir> <token_id_hex>".into(),
        )),
    }
}

fn connect_cli_client(seeds_raw: &OsString, pki_dir: &Path) -> Result<ControllerClient> {
    let seeds_str = seeds_raw
        .to_str()
        .ok_or(Error::InvalidArgument("invalid controller seeds".into()))?;
    let seeds = seeds_str
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    ControllerClient::connect_mtls_files(seeds, pki_dir)
}

fn serve(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let config: ControllerConfig = serde_json::from_slice(&raw)
        .map_err(|_| Error::InvalidArgument("invalid controller JSON configuration".into()))?;
    serve_ha(config)
}

fn serve_ha(mut config: ControllerConfig) -> Result<()> {
    config.apply_env()?;
    let node = ControllerNode::start(config)?;
    model::log::info(
        "gamja-controller",
        &format!("listening on {}", node.address()),
        &[model::log::Field::display("addr", &node.address())],
    );
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = node.shutdown();
            return Err(err.into());
        }
    };
    let signal_result = runtime.block_on(wait_for_controller_shutdown(&node));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = node.shutdown();
    shutdown_result.and(signal_result)
}

async fn wait_for_controller_shutdown(node: &ControllerNode) -> Result<()> {
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = gateway_kit::wait_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            result = &mut shutdown => return result,
            _ = watch.tick() => {
                if node.is_finished() {
                    return Err(Error::OutcomeUnknown("controller listener stopped".into()));
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn cli_plan_quorum_stripe_serve_and_check_config() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let write = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, body).unwrap();
            p.into_os_string()
        };
        let targets = r#"[{"replica":"00000000000000000000000000000001","pool":"00000000000000000000000000000001","node":"node-a","rack":"rack-1","backing_devices":["nvme-a"],"capacity_bytes":10737418240,"unavailable_bytes":0},{"replica":"00000000000000000000000000000002","pool":"00000000000000000000000000000002","node":"node-b","rack":"rack-2","backing_devices":["nvme-b"],"capacity_bytes":10737418240,"unavailable_bytes":0},{"replica":"00000000000000000000000000000003","pool":"00000000000000000000000000000003","node":"node-c","rack":"rack-3","backing_devices":["nvme-c"],"capacity_bytes":10737418240,"unavailable_bytes":0}]"#;
        let q = write(
            "q.json",
            &format!(
                r#"{{"group":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","replica_count":3,"required_bytes":1048576,"targets":{targets}}}"#
            ),
        );
        let s = write(
            "s.json",
            &format!(
                r#"{{"segment":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","scheme":{{"kind":"rs","data_shards":2,"parity_shards":1}},"segment_bytes":67108864,"targets":{targets}}}"#
            ),
        );
        let bad = write("bad.json", "{not-json");
        let inv = write(
            "inv.json",
            r#"{"bind":"127.0.0.1:7443","state":"/tmp/x","token_file":"/tmp/t","admin_token_file":"/tmp/a"}"#,
        );
        let ha = write(
            "ha.json",
            r#"{"cluster_id":"c1","group_id":"00000000000000000000000000000001","replica_id":"00000000000000000000000000000001","node_id":"ctrl-1","bind":"127.0.0.1:7443","advertise_addr":"https://127.0.0.1:7443","state_dir":"/tmp/gamja-ctrl"}"#,
        );

        for (cmd, file, ok) in [
            ("plan-quorum", &q, true),
            ("plan-stripe", &s, true),
            ("plan-quorum", &bad, false),
            ("plan-stripe", &bad, false),
            ("serve", &inv, false),
            ("check-config", &inv, false),
            ("check-config", &ha, true),
        ] {
            let res = run(&[OsString::from(cmd), file.clone()]);
            if ok {
                assert!(res.is_ok(), "{cmd}: {res:?}");
            } else {
                assert!(
                    matches!(res, Err(Error::InvalidArgument(_))),
                    "{cmd}: {res:?}"
                );
            }
        }
        Ok(())
    }
}
