//! Standalone AI Ops Autopilot MSA service (`gamja-autopilot`, `:8082` API + `:9090` probes/metrics).
#![forbid(unsafe_code)]

pub mod ask_confirm;
pub mod backend;
mod backend_ops;
mod backend_shield;
pub mod config;
pub mod dto;
pub mod server;
pub mod service;
pub mod subscriber;

pub use ask_confirm::AskResponse;

pub use backend::AutopilotControllerBackend;
pub use config::AutopilotAppConfig;
pub use server::{AutopilotHttpServer, start_api_server, start_ops_server};
pub use service::{
    ApproveRequest, AskRequest, AutopilotMetrics, AutopilotService, AutopilotStatusReply,
    DecideRequest, PrescriptionsReply, RejectRequest, SetModeReply, SetModeRequest,
    TicketIngestPayload,
};
pub use subscriber::EventSubscriberHandle;

use model::{Error, Result};
use std::{ffi::OsString, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use transport::{
    BootstrapHandle, ControllerClient, GatewayCliSpec, GatewayConfig, GatewayRuntime,
    MetricsServerHandle, bootstrap,
};

const USAGE: &str = "Usage:
  gamja-autopilot serve [config.toml|config.json]
  gamja-autopilot check-config [config.toml|config.json]
  gamja-autopilot probe <http://127.0.0.1:9090/readyz|livez>

Standalone Gamja AI Ops Autopilot (:8082 HTTP API + :9090 OpenMetrics/probes).
Sole component holding GAMJA_AI_API_KEY and external LLM egress.";

const CLI_SPEC: GatewayCliSpec = GatewayCliSpec::new("gamja-autopilot", USAGE)
    .with_subcommand_usages(
        "usage: gamja-autopilot serve [config.toml|config.json]",
        "usage: gamja-autopilot check-config [config.toml|config.json]",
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
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: AutopilotAppConfig) -> Result<()> {
    transport::run_async_gateway(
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
    bootstrap: Option<BootstrapHandle>,
}

impl AutopilotNode {
    /// Start `gamja-autopilot` from `config`, bootstrapping controller mTLS if configured.
    pub async fn start(mut config: AutopilotAppConfig) -> Result<Self> {
        config
            .ai
            .apply_process_decision_ai_env()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration"))?;
        config.validate()?;
        let (bootstrap, controller) = match config.build_bootstrap_config()? {
            Some(boot_cfg) => {
                let boot_res = tokio::task::spawn_blocking(move || bootstrap(boot_cfg, None))
                    .await
                    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?;
                match boot_res {
                    Ok(handle) => {
                        let ctrl = handle.controller().cloned();
                        (Some(handle), ctrl)
                    }
                    Err(Error::NotFound) if config.join_token.is_none() => {
                        if let Some(dir) = &config.tls_dir {
                            let ctrl = ControllerClient::connect_mtls_files(
                                config.controller_endpoints.clone(),
                                dir,
                            )?;
                            (None, Some(ctrl))
                        } else {
                            return Err(Error::NotFound);
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
            None => (None, None),
        };
        Self::start_internal(config, controller, bootstrap).await
    }

    /// Start `gamja-autopilot` with an explicitly constructed `ControllerClient` (useful in tests).
    pub async fn start_with_controller(
        mut config: AutopilotAppConfig,
        controller: Option<ControllerClient>,
    ) -> Result<Self> {
        config
            .ai
            .apply_process_decision_ai_env()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration"))?;
        config.validate()?;
        Self::start_internal(config, controller, None).await
    }

    async fn start_internal(
        config: AutopilotAppConfig,
        controller: Option<ControllerClient>,
        bootstrap: Option<BootstrapHandle>,
    ) -> Result<Self> {
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let poll_interval = Duration::from_millis(config.event_poll_interval_ms);
        let backend = Arc::new(AutopilotControllerBackend::new(controller.clone()));
        let service = Arc::new(AutopilotService::new(config.ai, backend)?);

        let api_server = start_api_server(
            config.listen_addr,
            Arc::clone(&service),
            config.api_token,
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

        let subscriber =
            EventSubscriberHandle::start(controller, Arc::clone(&service), poll_interval);
        service.metrics().set_ready(true);

        Ok(Self {
            http_addr,
            metrics_addr,
            service,
            api_server: Some(api_server),
            ops_server,
            subscriber: Some(subscriber),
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
        let mut first_err: Option<Error> = None;
        if let Some(api) = self.api_server.take()
            && let Err(e) = api.shutdown().await
        {
            first_err = Some(e);
        }
        transport::shutdown_bootstrap_and_metrics_async(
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
