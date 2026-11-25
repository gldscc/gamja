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

use model::{Error, Result};
use std::{ffi::OsString, path::Path, time::Duration};

/// Execute the `gamja-gw-registry` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => RegistryGatewayConfig::read(Path::new(path))?,
                None => RegistryGatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-registry serve [config.toml]",
                    ));
                }
            };
            serve_blocking(config)
        }
        Some("check-config") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => RegistryGatewayConfig::read(Path::new(path))?,
                None => RegistryGatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-registry check-config [config.toml]",
                    ));
                }
            };
            config.validate()?;
            println!("gamja-gw-registry configuration is valid.");
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(
                    "usage: gamja-gw-registry probe <http://127.0.0.1:9090/readyz|livez>",
                ));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            transport::probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja-gw-registry <serve [config.toml] | check-config [config.toml] | probe <url>>",
        )),
    }
}

fn serve_blocking(config: RegistryGatewayConfig) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(config.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(async move {
        let mut node = RegistryGatewayNode::start(config).await?;
        eprintln!(
            "gamja-gw-registry ready: registry={} metrics={:?}",
            node.registry_addr(),
            node.metrics_addr()
        );
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let signal_result = tokio::select! {
            _ = tokio::signal::ctrl_c() => Ok(()),
            _ = terminate.recv() => Ok(()),
            res = node.wait_exit() => res,
        };
        let drain_result = node.shutdown().await;
        signal_result.and(drain_result)
    });
    runtime.shutdown_timeout(Duration::from_secs(10));
    result
}
