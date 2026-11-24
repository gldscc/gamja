mod backend;
mod block_rpc;
mod command;
pub mod daemon;

use std::{env, ffi::OsString, process::ExitCode, str::FromStr};

use model::{Error, Result};

const USAGE: &str = "Usage:
  gamja native <subcommand> [args...]
  gamja native help

Run `gamja native help` for native raw volume, daemon, block, and control commands.";

pub fn cli_main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja: {error}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn text(value: &OsString) -> Result<&str> {
    value
        .to_str()
        .ok_or(Error::InvalidArgument("argument must be UTF-8"))
}

pub(crate) fn number<T: FromStr>(value: &OsString) -> Result<T> {
    text(value)?
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid numeric argument"))
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, rest @ ..] if command == "native" => command::native::run(rest)?,
        [command] if command == "--help" || command == "-h" || command == "help" => {
            println!("{USAGE}");
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}
