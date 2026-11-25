use gamja_console::{ConsoleConfig, ConsoleNode};
use model::{Error, Result};
use std::{env, ffi::OsString, path::Path, process::ExitCode};

const USAGE: &str = "Usage:
  gamja-console serve [config.toml]
  gamja-console check-config [config.toml]
  gamja-console probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja operations console, IAM/STS endpoint, user storage browser, and
4-layer guarded cluster admin gateway (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja-console: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => println!("{USAGE}"),
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => println!("{USAGE}"),
        [cmd] if cmd == "check-config" => {
            let _ = ConsoleConfig::from_env()?;
            println!("gamja-console configuration is valid.");
        }
        [cmd, path] if cmd == "check-config" => {
            let _ = ConsoleConfig::read(Path::new(path))?;
            println!("gamja-console configuration is valid.");
        }
        [cmd, url] if cmd == "probe" => {
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            transport::probe_loopback(url)?;
        }
        [cmd] if cmd == "serve" => serve(ConsoleConfig::from_env()?)?,
        [cmd, path] if cmd == "serve" => serve(ConsoleConfig::read(Path::new(path))?)?,
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}

fn serve(config: ConsoleConfig) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let node = ConsoleNode::start(config).await?;
        eprintln!("gamja-console listening on http://{}", node.http_addr());
        if let Some(metrics) = node.metrics_addr() {
            eprintln!("gamja-console probes/metrics listening on http://{metrics}");
        }
        wait_shutdown_signal().await?;
        node.shutdown().await
    })
}

async fn wait_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = sigterm.recv() => Ok(()),
            res = tokio::signal::ctrl_c() => res.map_err(Error::Io),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.map_err(Error::Io)
    }
}
