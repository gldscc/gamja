#![forbid(unsafe_code)]
use std::{env, ffi::OsString, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match gamja_autopilot::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja-autopilot: {error}");
            ExitCode::FAILURE
        }
    }
}
