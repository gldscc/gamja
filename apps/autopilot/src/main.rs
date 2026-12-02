#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    gateway_kit::run_daemon("gamja-autopilot", gamja_autopilot::run)
}
