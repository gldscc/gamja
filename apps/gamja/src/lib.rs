//! Slim Gamja Operator CLI (`gamja`).
//!
//! Monolithic all-in-one server mode (`gamja native serve` / `gamja native block serve`) has been
//! hard-cut removed in Gamja MSA. Run standalone `gamja-controller`, `gamja-agent`,
//! `gamja-gw-{s3,nfs,registry,webdav}`, `gamja-console`, and `gamja-csi` binaries instead.
//!
//! This binary provides:
//! - Remote cluster & agent administration (`status`, `nodes`, `join-token`, `audit`, `node`,
//!   `repl`, `gc`, `topology`, `probe`) over `ControllerClient` (`:7443`) and `AgentClient` (`:7000`).
//! - Offline local storage maintenance (`storage ...`) over `pool` & `volume`.
//! - Transitional `native` offline/check-config aliases (`native check-config` and offline
//!   storage subcommands; `native serve` and `native block serve` fail closed with migration guidance).

pub mod check_config;
pub mod probe;
pub mod remote;
pub mod storage;

use model::{Error, Result};
use std::{env, ffi::OsString, path::Path, process::ExitCode, str::FromStr};

pub const HARD_CUT_SERVE_ERROR: &str = "monolithic embedded server (`gamja native serve`) has been hard-cut removed in Gamja MSA; run standalone `gamja-controller`, `gamja-agent`, `gamja-gw-{s3,nfs,registry,webdav}`, `gamja-console`, and `gamja-csi` binaries instead";

const USAGE: &str = "Usage:
  gamja status [--controller <url> --pki-dir <dir> | --agent <host:port>]
  gamja nodes [--controller <url> --pki-dir <dir> | --agent <host:port>]
  gamja join-token issue <role> [--node-id <id>] [--ttl <secs>] [--max-uses <n>]
  gamja join-token list
  gamja join-token revoke <token-32hex>
  gamja audit [--after-seq <n>] [--limit <n>]
  gamja node <cordon|uncordon|drain|maintenance> <node-id> [reason]
  gamja repl status [node-id]
  gamja repl step-down <node-id> <group-32hex> <expected-term> [--timeout-ms <ms>]
  gamja repl promote <node-id> <group-32hex> <new-term> <min-order>
  gamja repl reconcile <node-id>
  gamja gc <node-id> [--dry-run] [--max-pages <n>]
  gamja topology <plan|plan-quorum|plan-stripe> <inventory.json>
  gamja probe <http://127.0.0.1:9090/readyz|livez>
  gamja storage <subcommand> [args...]
  gamja native <offline-subcommand|check-config> [args...]

Note: `gamja native serve` has been hard-cut removed; deploy standalone MSA binaries
(`gamja-controller`, `gamja-agent`, `gamja-gw-*`, `gamja-console`, `gamja-csi`).";

pub fn cli_main() -> ExitCode {
    match run_args(&env::args_os().skip(1).collect::<Vec<_>>()) {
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

pub(crate) fn decode_hex<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    let hex = input.trim();
    if hex.len() != N * 2 || !hex.is_ascii() {
        return Err(Error::InvalidArgument(err));
    }
    let mut out = [0u8; N];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or(Error::InvalidArgument(err))?;
        let lo = hex_nibble(chunk[1]).ok_or(Error::InvalidArgument(err))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn run_args(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "--help" || cmd == "-h" || cmd == "help" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "storage" => storage::run(rest),
        [cmd, rest @ ..] if cmd == "native" => run_native_compat(rest),
        [cmd, url] if cmd == "probe" => probe::run(text(url)?),
        [cmd, rest @ ..]
            if matches!(
                cmd.to_str(),
                Some(
                    "status"
                        | "nodes"
                        | "join-token"
                        | "audit"
                        | "node"
                        | "repl"
                        | "gc"
                        | "topology"
                )
            ) =>
        {
            remote::run(text(cmd)?, rest)
        }
        _ => Err(Error::InvalidArgument(USAGE)),
    }
}

fn run_native_compat(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, ..] if cmd == "serve" => Err(Error::InvalidArgument(HARD_CUT_SERVE_ERROR)),
        [cmd, sub, ..] if cmd == "block" && sub == "serve" => {
            Err(Error::InvalidArgument(HARD_CUT_SERVE_ERROR))
        }
        [cmd] if cmd == "check-config" => {
            check_config::check_env()?;
            println!("Native configuration is valid; no device was opened or formatted.");
            Ok(())
        }
        [cmd, path] if cmd == "check-config" => {
            check_config::check_file(Path::new(path))?;
            println!("Native configuration is valid; no device was opened or formatted.");
            Ok(())
        }
        [cmd, url] if cmd == "probe" => probe::run(text(url)?),
        [cmd, inventory] if cmd == "plan-placement" => {
            println!("{}", placement::plan_json(Path::new(inventory))?);
            Ok(())
        }
        [cmd, inventory] if cmd == "plan-quorum" => {
            println!(
                "{}",
                placement::replication::plan_quorum_json(Path::new(inventory))?
            );
            Ok(())
        }
        [cmd, inventory] if cmd == "plan-stripe" => {
            println!(
                "{}",
                placement::replication::plan_stripe_json(Path::new(inventory))?
            );
            Ok(())
        }
        _ => storage::run(args),
    }
}
