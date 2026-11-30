#![forbid(unsafe_code)]
//! Stateless `gamja-gw-s3` S3 HTTP gateway (`:9000` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), with ZERO `pool`/`volume`/`kv`/`filesystem` deps.

pub mod branch;
pub mod config;
pub mod gateway;
pub mod outbox;
pub mod shield;
mod shield_auth;

pub use config::S3GatewayConfig;
pub use gateway::S3GatewayNode;

use model::Result;
use std::{ffi::OsString, path::Path};
use transport::{GatewayCliSpec, GatewayConfig, GatewayRuntime};

impl GatewayConfig for S3GatewayConfig {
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
    "gamja-gw-s3",
    "usage: gamja-gw-s3 <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-s3 serve [config.toml]",
    "usage: gamja-gw-s3 check-config [config.toml]",
    "usage: gamja-gw-s3 probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-s3` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn runtime_for_config(config: &S3GatewayConfig) -> GatewayRuntime {
    match config.io_worker_threads {
        Some(workers) => {
            GatewayRuntime::multi_thread_with_blocking(workers, Some(config.max_blocking_workers))
        }
        None => GatewayRuntime::auto_multi_thread(Some(config.max_blocking_workers)),
    }
}

fn serve_blocking(config: S3GatewayConfig) -> Result<()> {
    let runtime = runtime_for_config(&config);
    transport::run_async_gateway_with_exit(
        runtime,
        || async move {
            let node = S3GatewayNode::start(config).await?;
            eprintln!(
                "gamja-gw-s3 ready: s3={} metrics={:?}",
                node.s3_addr(),
                node.metrics_addr()
            );
            Ok(node)
        },
        S3GatewayNode::exit_future,
        S3GatewayNode::shutdown,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = S3GatewayConfig::default();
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
