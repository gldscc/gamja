//! Stateless `gamja-gw-table` DynamoDB JSON 1.0 + Vector HTTP gateway (`:8000` + `:9090`).
#![forbid(unsafe_code)]

pub mod admission;
pub mod auth_sigv4;
pub mod branch;
pub mod config;
pub mod coordinator_2pc;
pub mod dynamo_json;
pub mod error;
pub mod gateway;
pub mod mapper;
pub mod vector_http;

#[cfg(test)]
mod branch_tests;
#[cfg(test)]
mod hybrid_tests;
#[cfg(test)]
mod lru_tests;
#[cfg(test)]
mod sts_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub use config::TableGatewayConfig;
pub use gateway::TableGatewayNode;

use model::Result;
use std::{ffi::OsString, path::Path};
use transport::{GatewayCliSpec, GatewayConfig, GatewayRuntime};

impl GatewayConfig for TableGatewayConfig {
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

const CLI_SPEC: GatewayCliSpec = GatewayCliSpec::new(
    "gamja-gw-table",
    "usage: gamja-gw-table <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-table serve [config.toml]",
    "usage: gamja-gw-table check-config [config.toml]",
    "usage: gamja-gw-table probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-table` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn runtime_for_config(config: &TableGatewayConfig) -> GatewayRuntime {
    GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
}

fn serve_blocking(config: TableGatewayConfig) -> Result<()> {
    let runtime = runtime_for_config(&config);
    transport::run_async_gateway_with_exit(
        runtime,
        || async move {
            let node = TableGatewayNode::start(config).await?;
            let http_addr = node.http_addr();
            let metrics_addr = node.metrics_addr();
            model::log::info(
                "gamja-gw-table",
                "ready",
                &[
                    model::log::Field::display("http", &http_addr),
                    model::log::Field::debug("metrics", &metrics_addr),
                ],
            );
            Ok(node)
        },
        TableGatewayNode::exit_future,
        TableGatewayNode::shutdown,
    )
}

#[cfg(test)]
mod lib_runtime_tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = TableGatewayConfig::default();
        assert!(matches!(
            runtime_for_config(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads,
                max_blocking_workers: Some(_),
                ..
            } if worker_threads >= 1
        ));

        cfg.io_worker_threads = Some(5);
        assert!(matches!(
            runtime_for_config(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads: 5,
                max_blocking_workers: Some(_),
                ..
            }
        ));
    }
}
