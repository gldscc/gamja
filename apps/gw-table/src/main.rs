#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon_main("gamja-gw-table", gamja_gw_table::run)
}
