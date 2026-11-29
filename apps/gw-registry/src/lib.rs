#![forbid(unsafe_code)]
//! Stateless `gamja-gw-registry` OCI Distribution HTTP gateway (`:5000` HTTP + `:9090` probes).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), using `ObjectClient(protocol:registry)`,
//! `StateClient(registry)`, and `auth::Authority(StateClient(identity))` with ZERO
//! `pool`/`volume`/`kv`/`filesystem`/`s3`/`nfs`/`webdav`/`dashboard` dependencies.

pub mod config;
pub mod gateway;
pub mod identity;

pub use config::{RegistryGatewayConfig, RegistryRole, RepositoryGrant};
pub use gateway::RegistryGatewayNode;

use model::Result;
use std::{ffi::OsString, path::Path};
use transport::{GatewayCliSpec, GatewayConfig, GatewayRuntime};

impl GatewayConfig for RegistryGatewayConfig {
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
    "gamja-gw-registry",
    "usage: gamja-gw-registry <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-registry serve [config.toml]",
    "usage: gamja-gw-registry check-config [config.toml]",
    "usage: gamja-gw-registry probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-registry` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    transport::run_gateway_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: RegistryGatewayConfig) -> Result<()> {
    let runtime = GatewayRuntime::current_thread(Some(config.max_blocking_workers));
    transport::run_async_gateway_with_exit(
        runtime,
        || async move {
            let node = RegistryGatewayNode::start(config).await?;
            eprintln!(
                "gamja-gw-registry ready: registry={} metrics={:?}",
                node.registry_addr(),
                node.metrics_addr()
            );
            Ok(node)
        },
        RegistryGatewayNode::exit_future,
        RegistryGatewayNode::shutdown,
    )
}
