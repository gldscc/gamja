#![forbid(unsafe_code)]
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    match gamja_gw_s3::run(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja-gw-s3: {error}");
            ExitCode::FAILURE
        }
    }
}
