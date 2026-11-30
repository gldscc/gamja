#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    transport::run_daemon_main("gamja-gw-s3", gamja_gw_s3::run)
}
