#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    gateway_kit::run_daemon("gamja-operator", gamja_operator::run)
}
