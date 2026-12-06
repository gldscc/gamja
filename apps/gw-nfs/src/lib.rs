#![forbid(unsafe_code)]
//! Stateful-lease `gamja-gw-nfs` NFSv4.0 gateway (`:2049` TCP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), routing exports through `nfs::remote::RemoteExports`
//! over `FilesClient` + `CatalogClient` + `StateClient(nfs-<dataset>)`, with explicit CIDR
//! `allowed_peers` enforcement and ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`auth` deps.

pub mod config;
mod gateway;
mod projection;
mod quarantine;

pub use config::NfsGatewayConfig;
pub use gateway::NfsGatewayNode;
pub use projection::{PROJECTION_STATE_NS, ProjectionMountContext};
pub use quarantine::{DEFAULT_NFS_PRINCIPAL, ROOT_NFS_PRINCIPAL};

use gateway_kit::{CliSpec, GatewayConfig, SyncGateway};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path};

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

const CLI_SPEC: CliSpec = CliSpec::new(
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
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_sync_gateway::<NfsGatewayNode>,
    )
}

impl SyncGateway for NfsGatewayNode {
    type Config = NfsGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-nfs";
    const ENDPOINT_LABEL: &'static str = "nfs";

    fn start(config: NfsGatewayConfig) -> Result<Self> {
        Self::start(config, None)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.nfs_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn shutdown(self) -> Result<()> {
        self.shutdown()
    }
}
