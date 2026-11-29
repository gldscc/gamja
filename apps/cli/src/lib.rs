#![forbid(unsafe_code)]
//! Slim Gamja Operator CLI (`gamja`).
//!
//! Monolithic all-in-one server mode (`gamja native serve` / `gamja native block serve` /
//! `gamja native check-config`) has been hard-cut removed in Gamja MSA. Run standalone
//! `gamja-controller`, `gamja-agent`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-console`,
//! `gamja-autopilot`, and `gamja-csi` binaries instead.
//!
//! This binary provides:
//! - Remote cluster & agent administration (`status`, `nodes`, `join-token`, `audit`, `node`,
//!   `repl`, `gc`, `topology`, `placement`, `table`, `probe`) over `ControllerClient` (`:7443`)
//!   and `AgentClient` (`:7000`).
//! - Day-2 operability, DX & lifecycle (`context`, `completions`, `preflight`, `doctor`, `diag`,
//!   `top`, `events`, `hook`, `backup`, `quota`, `ilm`, `upgrade`, `ask`).
//! - Offline local storage maintenance (`storage ...`) over `pool` & `volume`.

pub mod branch_cmd;
mod branch_http;
pub mod completions;
pub mod context;
pub mod diag;
pub mod http_client;
pub mod lifecycle_cmd;
pub mod mount_cmd;
pub mod ops_cmd;
pub mod output;
pub mod probe;
pub mod rag_cmd;
pub mod remote;
pub mod shield_cmd;
pub mod storage;
pub mod table_cmd;

use model::{Error, Result};
use output::{OutputFormat, extract_global_flags};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
};

pub const HARD_CUT_SERVE_ERROR: &str = "monolithic embedded server (`gamja native serve` / `gamja native check-config`) has been hard-cut removed in Gamja MSA; run standalone `gamja-controller`, `gamja-agent`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-console`, `gamja-autopilot`, and `gamja-csi` binaries instead";

const USAGE: &str = "Usage:
  gamja [--output table|json|yaml] [--context <name>] <command> [args...]

Cluster & Node Administration:
  gamja status [--controller <url> --pki-dir <dir> | --agent <host:port>]
  gamja nodes [--controller <url> --pki-dir <dir> | --agent <host:port>]
  gamja join-token issue <role> [--node-id <id>] [--ttl <secs>] [--max-uses <n>]
  gamja join-token list | revoke <token-32hex>
  gamja audit [--after-seq <n>] [--limit <n>]
  gamja node <cordon|uncordon|drain|maintenance> <node-id> [reason]
  gamja repl <status|step-down|promote|reconcile|force-recover> ...
  gamja gc <node-id> [--dry-run] [--timeout-ms <ms>]
  gamja placement policy [policy-id]
  gamja topology <plan|plan-quorum|plan-stripe> [inventory.json]
  gamja table <list|describe|split-partition|compact-vectors|vector> ...
  gamja probe <http://127.0.0.1:9090/readyz|livez>

Operability, Observability & Lifecycle:
  gamja context <list|use|set|delete> ...
  gamja completions <bash|zsh|fish>
  gamja preflight [--state-dir <dir>]
  gamja doctor [--state-dir <dir>]
  gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]
  gamja top [--window 1m|5m|1h] [--once]
  gamja events watch [--since-seq <n>] [--severity info|warning|critical] [--type <prefix>] [--once] [--sse <url>]
  gamja hook <list|add|delete|test|dlq|replay> ...
  gamja backup <run|verify|restore|schedule> ...
  gamja quota <list|set> ...
  gamja ilm <list|set> ...
  gamja branch <create|list|diff|merge|delete> ...
  gamja mount <create|list|delete> ...
  gamja rag <create|list|status|delete> ...
  gamja shield <status|quarantine|unquarantine|worm-list|worm-seal|worm-restore> ...
  gamja upgrade <plan|verify> --target-version <ver>
  gamja ask \"<question>\" [--autopilot-url <http://host:8082> | --console <http://host:8080>]
  gamja storage <subcommand> [args...]

Note: `gamja native serve` and `gamja native check-config` have been hard-cut removed;
deploy standalone MSA binaries (`gamja-controller`, `gamja-agent`, `gamja-gw-*`,
`gamja-console`, `gamja-autopilot`, `gamja-csi`) and validate configs with each binary's `check-config`.";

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

/// Sequential CLI flag and option-value reader.
pub(crate) struct ArgCursor<'a> {
    args: &'a [OsString],
    pos: usize,
}

impl<'a> ArgCursor<'a> {
    pub(crate) fn new(args: &'a [OsString]) -> Self {
        Self { args, pos: 0 }
    }

    pub(crate) fn next_flag(&mut self) -> Result<Option<&'a str>> {
        let Some(raw) = self.args.get(self.pos) else {
            return Ok(None);
        };
        self.pos += 1;
        Ok(Some(text(raw)?))
    }

    pub(crate) fn next_os(&mut self, err: &'static str) -> Result<&'a OsString> {
        let val = self.args.get(self.pos).ok_or(Error::InvalidArgument(err))?;
        self.pos += 1;
        Ok(val)
    }

    pub(crate) fn next_str(&mut self, err: &'static str) -> Result<&'a str> {
        text(self.next_os(err)?)
    }

    pub(crate) fn next_string(&mut self, err: &'static str) -> Result<String> {
        Ok(self.next_str(err)?.to_owned())
    }

    pub(crate) fn next_path(&mut self, err: &'static str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.next_os(err)?))
    }

    pub(crate) fn next_num<T: FromStr>(&mut self, err: &'static str) -> Result<T> {
        number(self.next_os(err)?)
    }

    pub(crate) fn next_parsed<T>(
        &mut self,
        err: &'static str,
        parse: impl FnOnce(&str) -> Result<T>,
    ) -> Result<T> {
        parse(self.next_str(err)?)
    }
}

pub(crate) fn read_tls_dir(dir: &Path) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    Ok((
        std::fs::read(dir.join("ca.crt"))?,
        std::fs::read(dir.join("tls.crt"))?,
        std::fs::read(dir.join("tls.key"))?,
    ))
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
    let (global, positional) = extract_global_flags(args)?;
    let ctx_output = resolve_context_output(global.context.as_deref())?;
    let output_format = global.output.or(ctx_output).unwrap_or(OutputFormat::Json);
    let dx_format = global.output.or(ctx_output).unwrap_or(OutputFormat::Table);

    match positional.as_slice() {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "--help" || cmd == "-h" || cmd == "help" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, shell] if cmd == "completions" => completions::run(text(shell)?),
        [cmd, rest @ ..] if cmd == "context" => context::run(rest, dx_format),
        [cmd, rest @ ..] if cmd == "storage" => storage::run(rest),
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
                        | "table"
                )
            ) =>
        {
            remote::run_with_options(text(cmd)?, rest, global.context.as_deref(), output_format)
        }
        [cmd, rest @ ..]
            if matches!(
                cmd.to_str(),
                Some(
                    "preflight"
                        | "doctor"
                        | "diag"
                        | "top"
                        | "events"
                        | "hook"
                        | "placement"
                        | "backup"
                        | "quota"
                        | "ilm"
                        | "branch"
                        | "mount"
                        | "rag"
                        | "shield"
                        | "upgrade"
                        | "ask"
                )
            ) =>
        {
            remote::run_with_options(text(cmd)?, rest, global.context.as_deref(), dx_format)
        }
        _ => Err(Error::InvalidArgument(USAGE)),
    }
}

fn resolve_context_output(ctx_name: Option<&str>) -> Result<Option<OutputFormat>> {
    let file = context::ContextsFile::load_default()?;
    let Some((_, profile)) = file.resolve(ctx_name)? else {
        return Ok(None);
    };
    profile
        .output
        .as_deref()
        .map(OutputFormat::parse)
        .transpose()
}
