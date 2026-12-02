#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon_main("gamja-gw-webdav", gamja_gw_webdav::run)
}
