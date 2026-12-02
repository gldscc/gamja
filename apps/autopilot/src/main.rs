#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon_main("gamja-autopilot", gamja_autopilot::run)
}
