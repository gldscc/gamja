#![forbid(unsafe_code)]
//! Stateful-lease `gamja-gw-nfs` NFSv4.0 gateway (`:2049` TCP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), routing exports through `nfs::remote::RemoteExports`
//! over `FilesClient` + `CatalogClient` + `StateClient(nfs-<dataset>)`, with explicit CIDR
//! `allowed_peers` enforcement and ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`auth` deps.

pub mod config;
pub mod gateway;
pub mod projection;

pub use config::NfsGatewayConfig;
pub use contracts::QuarantineSet;
pub use gateway::NfsGatewayNode;
pub use projection::ProjectionMountContext;

use model::Result;
use std::{ffi::OsString, path::Path};
use transport::{GatewayCliSpec, GatewayConfig};

impl GatewayConfig for NfsGatewayConfig {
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
    "gamja-gw-nfs",
    "usage: gamja-gw-nfs <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-nfs serve [config.toml]",
    "usage: gamja-gw-nfs check-config [config.toml]",
    "usage: gamja-gw-nfs probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-nfs` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: NfsGatewayConfig) -> Result<()> {
    transport::run_sync_gateway(
        || {
            let node = NfsGatewayNode::start(config, None)?;
            let nfs_addr = node.nfs_addr();
            let metrics_addr = node.metrics_addr();
            model::log::info(
                "gamja-gw-nfs",
                "ready",
                &[
                    model::log::Field::display("nfs", &nfs_addr),
                    model::log::Field::debug("metrics", &metrics_addr),
                ],
            );
            Ok(node)
        },
        NfsGatewayNode::shutdown,
    )
}
