#![forbid(unsafe_code)]
use gamja_console::{ConsoleConfig, ConsoleNode};
use model::Result;
use std::{env, ffi::OsString, process::ExitCode};
use transport::{GatewayCliSpec, GatewayRuntime};

const USAGE: &str = "Usage:
  gamja-console serve [config.toml]
  gamja-console check-config [config.toml]
  gamja-console probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja operations console, IAM/STS endpoint, user storage browser, and
4-layer guarded cluster admin gateway (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).";

const CLI_SPEC: GatewayCliSpec =
    GatewayCliSpec::new("gamja-console", USAGE).with_help_on_empty(true);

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
    transport::run_gateway_cli(&CLI_SPEC, &args, serve)
}

fn serve(config: ConsoleConfig) -> Result<()> {
    transport::run_async_gateway(
        GatewayRuntime::multi_thread(2),
        || async move {
            let node = ConsoleNode::start(config).await?;
            eprintln!("gamja-console listening on http://{}", node.http_addr());
            if let Some(metrics) = node.metrics_addr() {
                eprintln!("gamja-console probes/metrics listening on http://{metrics}");
            }
            Ok(node)
        },
        ConsoleNode::shutdown,
    )
}
