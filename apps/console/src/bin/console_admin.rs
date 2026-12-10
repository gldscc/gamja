#![forbid(unsafe_code)]
//! `gamja-console-admin`: stateless Gamja Admin Console (`:8080` HTTP + `:9090` probes/metrics).

use gamja_console::{ConsoleAdminNode, ConsoleConfig};
use gateway_kit::{CliSpec, GatewayRuntime};
use model::Result;
use std::{env, ffi::OsString, process::ExitCode, time::Duration};

const CONSOLE_WORKER_THREADS: usize = 2;
const CONSOLE_MAX_BLOCKING_THREADS: usize = 16;
const CONSOLE_BLOCKING_THREAD_KEEP_ALIVE: Duration = Duration::from_secs(10);
const BINARY: &str = "gamja-console-admin";

const USAGE: &str = "Usage:
  gamja-console-admin serve [config.toml]
  gamja-console-admin check-config [config.toml]
  gamja-console-admin probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja Admin Console: cluster operations, IAM administration, and 4-layer\nguarded cluster admin gateway (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).";

const CLI_SPEC: CliSpec = CliSpec::new(BINARY, USAGE).with_help_on_empty(true);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            model::log::error(BINARY, &error.to_string(), &[]);
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    gateway_kit::run_cli(&CLI_SPEC, &args, serve)
}

fn console_runtime() -> GatewayRuntime {
    GatewayRuntime::multi_thread_with_blocking(
        CONSOLE_WORKER_THREADS,
        Some(CONSOLE_MAX_BLOCKING_THREADS),
    )
    .with_thread_keep_alive(CONSOLE_BLOCKING_THREAD_KEEP_ALIVE)
}

fn serve(config: ConsoleConfig) -> Result<()> {
    gateway_kit::run_async_gateway(
        console_runtime(),
        || async move {
            let node = ConsoleAdminNode::start(config).await?;
            gamja_console::log_listening(BINARY, node.http_addr(), node.metrics_addr());
            Ok(node)
        },
        ConsoleAdminNode::shutdown,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_runtime_caps_blocking_pool_and_keep_alive() {
        let runtime = console_runtime();
        assert_eq!(runtime.worker_threads(), CONSOLE_WORKER_THREADS);
        assert_eq!(
            runtime.max_blocking_workers(),
            Some(CONSOLE_MAX_BLOCKING_THREADS)
        );
        assert_eq!(
            runtime.thread_keep_alive(),
            Some(CONSOLE_BLOCKING_THREAD_KEEP_ALIVE)
        );
    }
}
