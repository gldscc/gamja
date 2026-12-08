#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("_sandbox-worker") {
        return function::runtime::run_sandbox_worker_stdio();
    }
    gateway_kit::run_daemon("gamja-gw-function", gamja_gw_function::run)
}
