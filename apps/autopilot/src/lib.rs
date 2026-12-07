//! Standalone AI Ops Autopilot MSA service (`gamja-autopilot`, `:8082` API + `:9090` probes/metrics).
#![forbid(unsafe_code)]

mod ask_confirm;
mod backend;
mod config;
mod dto;
mod read_snapshot;
mod server;
mod service;
mod subscriber;

pub use backend::ControllerBackend;
pub use config::{AutopilotAppConfig, AutopilotTokenConfig};
pub use service::{AskRequest, AutopilotService, SetModeRequest};

use autopilot::PlatformTableAutopilotStore;
use contracts::table::PlatformTableClient;
use gateway_kit::{CliSpec, GatewayConfig, GatewayRuntime};
use model::{Error, Result};
use server::{AutopilotHttpServer, start_api_server, start_ops_server};
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use subscriber::EventSubscriberHandle;
use transport::{BootstrapHandle, ControllerClient, MetricsServerHandle, bootstrap};

static REPLICA_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

const USAGE: &str = "Usage:
  gamja-autopilot serve [config.toml]
  gamja-autopilot check-config [config.toml]
  gamja-autopilot probe <http://127.0.0.1:9090/readyz|livez>

Standalone Gamja AI Ops Autopilot (:8082 HTTP API + :9090 OpenMetrics/probes).
Sole component holding GAMJA_AI_API_KEY and external LLM egress.";

const CLI_SPEC: CliSpec = CliSpec::new("gamja-autopilot", USAGE)
    .with_subcommand_usages(
        "usage: gamja-autopilot serve [config.toml]",
        "usage: gamja-autopilot check-config [config.toml]",
        "usage: gamja-autopilot probe <http://127.0.0.1:9090/readyz|livez>",
    )
    .with_help_on_empty(true);

impl GatewayConfig for AutopilotAppConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

/// Execute the `gamja-autopilot` CLI (`serve` | `check-config` | `probe`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: AutopilotAppConfig) -> Result<()> {
    gateway_kit::run_async_gateway(
        GatewayRuntime::multi_thread(2),
        || async move {
            let node = AutopilotNode::start(config).await?;
            model::log::info(
                "gamja-autopilot",
                &format!("listening on http://{}", node.http_addr()),
                &[model::log::Field::display("http", &node.http_addr())],
            );
            if let Some(metrics) = node.metrics_addr() {
                model::log::info(
                    "gamja-autopilot",
                    &format!("probes/metrics listening on http://{metrics}"),
                    &[model::log::Field::display("metrics", &metrics)],
                );
            }
            Ok(node)
        },
        AutopilotNode::shutdown,
    )
}

/// Running standalone `gamja-autopilot` node handle.
pub struct AutopilotNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    service: Arc<AutopilotService>,
    api_server: Option<AutopilotHttpServer>,
    ops_server: Option<MetricsServerHandle>,
    subscriber: Option<EventSubscriberHandle>,
    state_store: Option<Arc<PlatformTableAutopilotStore>>,
    bootstrap: Option<BootstrapHandle>,
}

impl AutopilotNode {
    /// Start `gamja-autopilot` from `config`, bootstrapping controller mTLS if configured.
    pub async fn start(mut config: AutopilotAppConfig) -> Result<Self> {
        config.ai.apply_process_decision_ai_env().map_err(|_| {
            Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration".into())
        })?;
        config.validate()?;
        let (bootstrap, controller, platform_tables) = match config.build_bootstrap_config()? {
            Some(boot_cfg) => {
                let boot_res = tokio::task::spawn_blocking(move || bootstrap(boot_cfg, None))
                    .await
                    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?;
                match boot_res {
                    Ok(handle) => {
                        let ctrl = handle.controller().cloned();
                        let pt = handle.agent_pool().platform_tables();
                        (Some(handle), ctrl, Some(pt))
                    }
                    Err(Error::NotFound) if config.join_token.is_none() => {
                        if let Some(dir) = &config.tls_dir {
                            let ctrl = ControllerClient::connect_mtls_files(
                                config.controller_endpoints.clone(),
                                dir,
                            )?;
                            (None, Some(ctrl), None)
                        } else {
                            return Err(Error::NotFound);
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (None, None, None),
        };
        Self::start_internal(config, controller, platform_tables, bootstrap).await
    }

    async fn start_internal(
        config: AutopilotAppConfig,
        controller: Option<ControllerClient>,
        platform_tables: Option<PlatformTableClient>,
        bootstrap: Option<BootstrapHandle>,
    ) -> Result<Self> {
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let poll_interval = Duration::from_millis(config.event_poll_interval_ms);
        let state_store = match platform_tables {
            Some(pt) => {
                let seq = REPLICA_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
                let holder_id = format!("{}-pid{}-{seq}", config.node_id, std::process::id());
                let ttl_ms = config.replica_lease_ttl_ms;
                let store = tokio::task::spawn_blocking(move || -> Result<_> {
                    let store = Arc::new(PlatformTableAutopilotStore::open(pt, holder_id, ttl_ms)?);
                    store
                        .try_become_leader(autopilot::now_ms())
                        .map_err(Error::backend_message)?;
                    Ok(store)
                })
                .await
                .map_err(|_| Error::ResourceExhausted("autopilot store init failed".into()))??;
                Some(store)
            }
            None => None,
        };
        let backend = Arc::new(ControllerBackend::new(controller.clone()));
        let ai_cfg = config.ai;
        let store_for_svc = state_store.clone();
        let service = tokio::task::spawn_blocking(move || {
            AutopilotService::new_with_store(ai_cfg, backend, store_for_svc).map(Arc::new)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("autopilot service init failed".into()))??;

        let api_server = start_api_server(
            config.listen_addr,
            Arc::clone(&service),
            config.ingest_token,
            config.operator_token,
            drain_timeout,
        )
        .await?;
        let http_addr = api_server.local_addr();

        let (ops_server, metrics_addr) = if let Some(bind) = config.metrics_addr {
            let srv = start_ops_server(bind, Arc::clone(service.metrics()))?;
            let addr = srv.address();
            (Some(srv), Some(addr))
        } else {
            (None, None)
        };

        let subscriber = EventSubscriberHandle::start(
            controller,
            Arc::clone(&service),
            poll_interval,
            state_store.clone(),
        )
        .await;
        service.metrics().set_ready(true);

        Ok(Self {
            http_addr,
            metrics_addr,
            service,
            api_server: Some(api_server),
            ops_server,
            subscriber: Some(subscriber),
            state_store,
            bootstrap,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn service(&self) -> &Arc<AutopilotService> {
        &self.service
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.service.metrics().set_ready(false);
        if let Some(sub) = self.subscriber.take() {
            sub.shutdown().await;
        }
        if let Some(store) = self.state_store.take() {
            let _ = tokio::task::spawn_blocking(move || store.release_lease()).await;
        }
        let mut first_err: Option<Error> = None;
        if let Some(api) = self.api_server.take()
            && let Err(e) = api.shutdown().await
        {
            first_err = Some(e);
        }
        gateway_kit::shutdown_runtime_async(
            self.bootstrap.take(),
            self.ops_server.take(),
            &mut first_err,
        )
        .await;
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}
