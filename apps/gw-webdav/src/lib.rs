#![forbid(unsafe_code)]
//! Stateless `gamja-gw-webdav` WebDAV HTTP gateway (`:8081` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), implementing `auth::user::storage::Storage` over
//! `FilesClient` + `CatalogClient` alongside `StateClient(webdav-locks)` and
//! `auth::Authority(StateClient(identity))`, with ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`nfs`/`registry`/`dashboard` deps.

pub mod config;
pub mod gateway;
pub mod storage;

pub use config::WebdavGatewayConfig;
pub use gateway::WebdavGatewayNode;
pub use storage::RemoteFilesStorage;

use model::Result;
use std::{ffi::OsString, path::Path};
use transport::{GatewayCliSpec, GatewayConfig, GatewayRuntime};

impl GatewayConfig for WebdavGatewayConfig {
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
    "gamja-gw-webdav",
    "usage: gamja-gw-webdav <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-webdav serve [config.toml]",
    "usage: gamja-gw-webdav check-config [config.toml]",
    "usage: gamja-gw-webdav probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-webdav` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn runtime_for_config(config: &WebdavGatewayConfig) -> GatewayRuntime {
    GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
}

fn serve_blocking(config: WebdavGatewayConfig) -> Result<()> {
    let runtime = runtime_for_config(&config);
    transport::run_async_gateway(
        runtime,
        || async move {
            let node = WebdavGatewayNode::start(config).await?;
            let webdav_addr = node.webdav_addr();
            let metrics_addr = node.metrics_addr();
            model::log::info(
                "gamja-gw-webdav",
                "ready",
                &[
                    model::log::Field::display("webdav", &webdav_addr),
                    model::log::Field::debug("metrics", &metrics_addr),
                ],
            );
            Ok(node)
        },
        WebdavGatewayNode::shutdown,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = WebdavGatewayConfig::default();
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
