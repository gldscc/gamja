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

use model::{Error, Result};
use std::{ffi::OsString, path::Path, time::Duration};

/// Execute the `gamja-gw-webdav` CLI (`serve [config.toml]` | `check-config <config.toml>`).
pub fn run(args: &[OsString]) -> Result<()> {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => WebdavGatewayConfig::read(Path::new(path))?,
                None => WebdavGatewayConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-gw-webdav serve [config.toml]",
                    ));
                }
            };
            serve_blocking(config)
        }
        Some("check-config") => {
            let [_, path] = args else {
                return Err(Error::InvalidArgument(
                    "usage: gamja-gw-webdav check-config <config.toml>",
                ));
            };
            let config = WebdavGatewayConfig::read(Path::new(path))?;
            config.validate()?;
            println!("ok");
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja-gw-webdav <serve [config.toml] | check-config <config.toml>>",
        )),
    }
}

fn serve_blocking(config: WebdavGatewayConfig) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(config.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(async move {
        let node = WebdavGatewayNode::start(config).await?;
        eprintln!(
            "gamja-gw-webdav ready: webdav={} metrics={:?}",
            node.webdav_addr(),
            node.metrics_addr()
        );
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        node.shutdown().await
    });
    runtime.shutdown_timeout(Duration::from_secs(10));
    result
}
