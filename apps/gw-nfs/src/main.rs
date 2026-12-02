#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon("gamja-gw-nfs", gamja_gw_nfs::run)
}
