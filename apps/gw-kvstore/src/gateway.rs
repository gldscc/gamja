//! Live stateless `gamja-gw-kvstore` runtime (`:6379` TCP/TLS RESP2/RESP3 + `:9090` probes).

use crate::{
    auth::{KvAuthVerifier, KvAuthVerifierConfig},
    config::{KvGatewayConfig, KvTlsMode},
    control_api::{ControlApiApp, ControlApiConfig, serve_control_api},
    resp_server::{PreAuthMemoryBudget, RespServer, RespServerLimits, serve_resp},
    tls::resolve_tls_acceptor,
};
use contracts::table::platform_specs::kvstore_platform_table_specs;
use gateway_kit::{
    ExtraMetricsProvider, GatewayDrainSpec, bootstrap_gateway_mtls_async, drain_async_gateway,
    open_gateway_authority, remaining_drain, start_gateway_metrics_with_extra,
};
use kvstore::{KvEngine, KvstoreControlStore, PubSubBroker, PubSubConfig};
use model::{Error, Result, time::SystemClock};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-kvstore";

/// Running stateless `gamja-gw-kvstore` server handle.
pub struct KvGatewayNode {
    resp_addr: SocketAddr,
    api_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    pubsub: Arc<PubSubBroker>,
    preauth_budget: Arc<PreAuthMemoryBudget>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl KvGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent`, ensure `_gamja.kvstore.*`
    /// platform tables, and start `:6379` RESP2/RESP3 + `:9090` probes.
    pub async fn start(config: KvGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let (bootstrap_handle, cluster_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let tls_acceptor = resolve_tls_acceptor(&config.tls, cluster_tls.clone())?;

        let platform_tables = pool.platform_tables();
        let table_ids = tokio::task::spawn_blocking({
            let pt = platform_tables.clone();
            move || pt.ensure_tables(&kvstore_platform_table_specs())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("kvstore platform table bootstrap failed".into())
        })??;
        let (data_table_id, pubsub_table_id, clusters_table_id) = match table_ids.as_slice() {
            [data_id, pubsub_id, clusters_id] => (*data_id, *pubsub_id, *clusters_id),
            _ => {
                return Err(Error::backend_message(
                    "unexpected kvstore platform table id count",
                ));
            }
        };

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (authority, sync_tracker) = open_gateway_authority(
            &pool,
            config.authz.security_max_staleness_secs,
            |tables| async move { auth::Authority::open_readonly(tables, auth_cfg).await },
        )
        .await?;

        let clock = Arc::new(SystemClock);
        let table_port = Arc::clone(platform_tables.tables());
        let engine = Arc::new(KvEngine::new(
            data_table_id,
            Arc::clone(&table_port),
            clock.clone(),
            None,
        ));
        let pod_id = config
            .pod_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(generate_pod_id);
        let mut pubsub_cfg = PubSubConfig::new(pod_id, pubsub_table_id);
        pubsub_cfg.poll_interval = Duration::from_millis(config.pubsub_poll_interval_ms);
        let pubsub = PubSubBroker::new(pubsub_cfg, Arc::clone(&table_port), clock.clone());
        let control_store = Arc::new(KvstoreControlStore::new(
            clusters_table_id,
            table_port,
            clock,
        ));

        let auth_verifier = Arc::new(KvAuthVerifier::new(
            KvAuthVerifierConfig {
                region: config.region.clone(),
                cluster: config.cluster.clone(),
                role_claim: config.authz.role_claim.clone(),
                max_clock_skew_secs: config.max_clock_skew_seconds,
                allow_loopback_plaintext_auth: config.auth.allow_insecure_loopback,
            },
            Arc::clone(&authority),
            Arc::clone(&sync_tracker),
        ));

        let limits = RespServerLimits::new(
            config.preauth_memory_budget_bytes,
            config.max_pipeline_commands,
            config.max_pipeline_bytes,
            Duration::from_secs(config.handshake_timeout_seconds),
            Duration::from_secs(config.idle_timeout_seconds),
        );
        let preauth_budget = Arc::clone(&limits.preauth_memory_budget);
        let resp_server = RespServer::new(
            engine,
            Arc::clone(&pubsub),
            auth_verifier,
            config.cluster.clone(),
            tls_acceptor,
            limits,
        );

        let listener = TcpListener::bind(config.bind).await?;
        let resp_addr = listener.local_addr()?;
        let api_listener = TcpListener::bind(config.api_bind).await?;
        let api_addr = api_listener.local_addr()?;

        let control_app = ControlApiApp::new(
            control_store,
            Arc::clone(&authority),
            Arc::clone(&sync_tracker),
            ControlApiConfig {
                region: config.region.clone(),
                role_claim: config.authz.role_claim.clone(),
                max_clock_skew_secs: config.max_clock_skew_seconds,
                max_active_requests: config.max_connections,
                default_endpoint_host: resp_addr.ip().to_string(),
                default_endpoint_port: resp_addr.port(),
                default_tls_enabled: config.tls.mode != KvTlsMode::Direct,
            },
        );

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = Some(gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        ));

        let max_conns = config.max_connections;
        let drain = Duration::from_secs(config.drain_timeout_seconds);
        let header_timeout = Duration::from_secs(config.handshake_timeout_seconds);
        let stop_resp = stopping.clone();
        let stop_api = stopping;
        let task = tokio::spawn(async move {
            let resp_fut = serve_resp(listener, resp_server, max_conns, drain, stop_resp);
            let api_fut = serve_control_api(
                api_listener,
                cluster_tls,
                control_app,
                max_conns,
                header_timeout,
                drain,
                stop_api,
            );
            let (resp_res, api_res) = tokio::join!(resp_fut, api_fut);
            let _ = exited_tx.send(());
            resp_res.and(api_res)
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) = start_gateway_metrics_with_extra(
            config.metrics_bind,
            Arc::clone(&ready),
            pool,
            Some(pubsub_metrics(Arc::clone(&pubsub))),
        )?;

        Ok(Self {
            resp_addr,
            api_addr,
            metrics_addr,
            drain_timeout: drain,
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            pubsub,
            preauth_budget,
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn resp_addr(&self) -> SocketAddr {
        self.resp_addr
    }

    pub fn api_addr(&self) -> SocketAddr {
        self.api_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn pubsub(&self) -> &Arc<PubSubBroker> {
        &self.pubsub
    }

    /// Process-wide pre-auth memory budget shared by every unauthenticated connection.
    pub fn preauth_budget(&self) -> &Arc<PreAuthMemoryBudget> {
        &self.preauth_budget
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "KVStore gateway listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener & Pub/Sub pollers,
    /// quiesce `Authority`, and stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let pubsub = Arc::clone(&self.pubsub);
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "KVStore gateway listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                pubsub.shutdown().await;
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}

fn generate_pod_id() -> String {
    let mut rand = [0u8; 8];
    let _ = getrandom::fill(&mut rand);
    format!("gw-kvstore-{}", model::hex::encode(&rand))
}

/// OpenMetrics counters for cross-pod Pub/Sub window enforcement and slow consumers.
fn pubsub_metrics(pubsub: Arc<PubSubBroker>) -> ExtraMetricsProvider {
    use std::fmt::Write as _;
    Arc::new(move || {
        let c = pubsub.counters();
        let mut out = String::new();
        for (name, help, value) in [
            (
                "gamja_kvstore_pubsub_skew_dropped_total",
                "Cross-pod rows that became visible beyond the clock-skew bound and were not delivered.",
                c.skew_dropped,
            ),
            (
                "gamja_kvstore_pubsub_window_overflows_total",
                "Stripe windows that exceeded the row cap (failed activation or stripe reset).",
                c.window_overflows,
            ),
            (
                "gamja_kvstore_pubsub_window_gaps_total",
                "Stripe resets because part of the delivery window went unobserved.",
                c.window_gaps,
            ),
            (
                "gamja_kvstore_pubsub_slow_consumer_evictions_total",
                "Subscribers disconnected for overflowing their outbound queue caps.",
                c.slow_consumer_evictions,
            ),
        ] {
            let _ = write!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            );
        }
        out
    })
}
