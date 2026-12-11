//! Stateless `gamja-gw-kvstore` gateway (`:6379` TCP/TLS RESP2/RESP3 + pipelining +
//! Hybrid Bounded Pub/Sub + `auth::Authority` IAM/OIDC `AUTH` tenant isolation + `:9090` probes).
#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod control_api;
pub mod executor;
pub mod gateway;
pub mod plane;
pub mod resp_server;
pub mod tls;

pub use config::{KvGatewayConfig, KvTlsMode, KvTlsSettings};
pub use gateway::KvGatewayNode;
pub use resp_server::{
    DEFAULT_MAX_OUTPUT_BUFFER_BYTES, DEFAULT_MAX_PIPELINE_BYTES, DEFAULT_MAX_PIPELINE_COMMANDS,
    DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES, PREAUTH_MAX_REQUEST_BYTES, PREAUTH_MIN_CONN_CHARGE,
    PreAuthLease, PreAuthMemoryBudget, RespServer, RespServerConfig, RespServerLimits,
};

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for KvGatewayConfig {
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

const CLI_SPEC: CliSpec = CliSpec::new(
    "gamja-gw-kvstore",
    "usage: gamja-gw-kvstore <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-kvstore serve [config.toml]",
    "usage: gamja-gw-kvstore check-config [config.toml]",
    "usage: gamja-gw-kvstore probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-kvstore` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<KvGatewayNode>,
    )
}

impl AsyncGateway for KvGatewayNode {
    type Config = KvGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-kvstore";
    const ENDPOINT_LABEL: &'static str = "resp";

    fn runtime(config: &KvGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(config: KvGatewayConfig) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.resp_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn exit_future(&mut self) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        self.exit_future()
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}
