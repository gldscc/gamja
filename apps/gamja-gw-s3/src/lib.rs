//! Stateless `gamja-gw-s3` S3 HTTP gateway (`:9000` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), with ZERO `pool`/`volume`/`kv`/`filesystem` deps.

pub mod config;
pub mod gateway;

pub use config::S3GatewayConfig;
pub use gateway::S3GatewayNode;

use model::{Error, Result};
use std::{ffi::OsString, path::Path, time::Duration};

/// Execute the `gamja-gw-s3` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => S3GatewayConfig::read(Path::new(path))?,
                None => S3GatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-s3 serve [config.toml]",
                    ));
                }
            };
            serve_blocking(config)
        }
        Some("check-config") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => S3GatewayConfig::read(Path::new(path))?,
                None => S3GatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-s3 check-config [config.toml]",
                    ));
                }
            };
            config.validate()?;
            println!("gamja-gw-s3 configuration is valid.");
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(
                    "usage: gamja-gw-s3 probe <http://127.0.0.1:9090/readyz|livez>",
                ));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            transport::probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja-gw-s3 <serve [config.toml] | check-config [config.toml] | probe <url>>",
        )),
    }
}

fn serve_blocking(config: S3GatewayConfig) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(config.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(async move {
        let mut node = S3GatewayNode::start(config).await?;
        eprintln!(
            "gamja-gw-s3 ready: s3={} metrics={:?}",
            node.s3_addr(),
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
