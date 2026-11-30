#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    transport::run_daemon_main("gamja-gw-registry", gamja_gw_registry::run)
}
