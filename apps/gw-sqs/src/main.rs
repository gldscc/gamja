#![forbid(unsafe_code)]
use std::process::ExitCode;

// Throwaway leaf-gateway CI scope proof for issue #1427.
fn main() -> ExitCode {
    gateway_kit::run_daemon("gamja-gw-sqs", gamja_gw_sqs::run)
}
