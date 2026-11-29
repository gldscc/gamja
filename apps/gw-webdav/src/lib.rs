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

fn serve_blocking(config: WebdavGatewayConfig) -> Result<()> {
    let runtime = GatewayRuntime::current_thread(Some(config.max_blocking_workers));
    transport::run_async_gateway(
        runtime,
        || async move {
            let node = WebdavGatewayNode::start(config).await?;
            eprintln!(
                "gamja-gw-webdav ready: webdav={} metrics={:?}",
                node.webdav_addr(),
                node.metrics_addr()
            );
            Ok(node)
        },
        WebdavGatewayNode::shutdown,
    )
}
