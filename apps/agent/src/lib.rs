#![forbid(unsafe_code)]
//! Standalone `gamja-agent` storage owner binary (`:7000` mTLS multiplex + `:9090` probes/metrics).
//!
//! Owns local SSD/image `pool::approval::Owner` + `Runtime`, container catalog (`Directory` +
//! `UploadActivity`), 2-Tier Quorum + EC/SelfHealer replication, Block RPC + BlockAdmin, and
//! `AgentAdmin` observability & operator RPCs — with ZERO protocol gateway or UI dependencies.

pub mod agent;
pub mod block;
pub mod catalog;
pub mod config;
pub mod lifecycle;
pub mod table_runtime;

pub use agent::AgentNode;
pub use config::AgentConfig;

use model::{Error, Result};
use std::{ffi::OsString, path::Path, time::Duration};

/// Execute the `gamja-agent` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("serve") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => AgentConfig::read(Path::new(path))?,
                None => AgentConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-agent serve [config.toml]",
                    ));
                }
            };
            serve_blocking(config)
        }
        Some("check-config") => {
            let config = match args.get(1) {
                Some(path) if args.len() == 2 => AgentConfig::read(Path::new(path))?,
                None => AgentConfig::from_env()?,
                _ => {
                    return Err(Error::InvalidArgument(
                        "usage: gamja-agent check-config [config.toml]",
                    ));
                }
            };
            config.validate()?;
            println!("gamja-agent configuration is valid; no device was opened or formatted.");
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(
                    "usage: gamja-agent probe <http://127.0.0.1:9090/readyz|livez>",
                ));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            transport::probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja-agent <serve [config.toml] | check-config [config.toml] | probe <url>>",
        )),
    }
}

fn serve_blocking(config: AgentConfig) -> Result<()> {
    let node = AgentNode::start(config)?;
    eprintln!(
        "gamja-agent ready: node_id={} pool_id={} rpc={} metrics={:?}",
        node.node_id(),
        node.pool_id_hex(),
        node.rpc_addr(),
        node.metrics_addr()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_result = runtime.block_on(wait_for_shutdown_signal(&node));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = node.shutdown();
    signal_result.and(shutdown_result)
}

async fn wait_for_shutdown_signal(node: &AgentNode) -> Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = watch.tick() => {
                if let Some(reason) = node.fatal_error() {
                    return Err(reason);
                }
            }
        }
    }
}
