//! Stateless AWS Lambda REST-JSON gateway.
#![forbid(unsafe_code)]

mod auth_sigv4;
mod config;
pub mod gateway;
mod s3_code;

pub use config::FunctionGatewayConfig;
use gateway::FunctionGatewayNode;

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path, pin::Pin};

impl GatewayConfig for FunctionGatewayConfig {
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
    "gamja-gw-function",
    "usage: gamja-gw-function <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-function serve [config.toml]",
    "usage: gamja-gw-function check-config [config.toml]",
    "usage: gamja-gw-function probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-function` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<FunctionGatewayNode>,
    )
}

impl AsyncGateway for FunctionGatewayNode {
    type Config = FunctionGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-function";
    const ENDPOINT_LABEL: &'static str = "http";

    fn runtime(config: &FunctionGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(None, config.max_blocking_workers)
    }

    fn start(
        config: FunctionGatewayConfig,
    ) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.http_addr()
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

#[cfg(test)]
mod readiness_tests;
