#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon("gamja-edge", gamja_edge::run)
}
