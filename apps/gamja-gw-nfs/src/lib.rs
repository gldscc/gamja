//! Stateful-lease `gamja-gw-nfs` NFSv4.0 gateway (`:2049` TCP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), routing exports through `nfs::remote::RemoteExports`
//! over `FilesClient` + `CatalogClient` + `StateClient(nfs-<dataset>)`, with explicit CIDR
//! `allowed_peers` enforcement and ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`auth` deps.

pub mod config;
pub mod gateway;

pub use config::NfsGatewayConfig;
pub use gateway::NfsGatewayNode;

use model::{Error, Result};
use std::{ffi::OsString, path::Path, time::Duration};

/// Execute the `gamja-gw-nfs` CLI (`serve [config.toml]` | `check-config <config.toml>`).
pub fn run(args: &[OsString]) -> Result<()> {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => NfsGatewayConfig::read(Path::new(path))?,
                None => NfsGatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-nfs serve [config.toml]",
                    ));
                }
            };
            serve_blocking(config)
        }
        Some("check-config") => {
            let [_, path] = args else {
                return Err(Error::InvalidArgument(
                    "usage: gamja-gw-nfs check-config <config.toml>",
                ));
            };
            let config = NfsGatewayConfig::read(Path::new(path))?;
            config.validate()?;
            println!("ok");
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja-gw-nfs <serve [config.toml] | check-config <config.toml>>",
        )),
    }
}

fn serve_blocking(config: NfsGatewayConfig) -> Result<()> {
    let node = NfsGatewayNode::start(config, None)?;
    eprintln!(
        "gamja-gw-nfs ready: nfs={} metrics={:?}",
        node.nfs_addr(),
        node.metrics_addr()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_result = runtime.block_on(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = node.shutdown();
    signal_result.and(shutdown_result)
}
