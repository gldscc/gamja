//! Standard stateless gateway CLI metadata and subcommand dispatch.

use crate::config::GatewayConfig;
use model::{Error, Result};
use std::{ffi::OsString, path::Path, process::ExitCode};
use transport::probe_loopback;

/// Static CLI metadata describing one MSA gateway or daemon binary.
#[derive(Clone, Copy, Debug)]
pub struct GatewayCliSpec {
    pub bin_name: &'static str,
    pub usage: &'static str,
    pub serve_usage: &'static str,
    pub check_config_usage: &'static str,
    pub probe_usage: &'static str,
    pub check_config_ok_message: Option<&'static str>,
    pub help_on_empty: bool,
}

impl GatewayCliSpec {
    /// Construct a CLI spec with uniform usage text across subcommands.
    pub const fn new(bin_name: &'static str, usage: &'static str) -> Self {
        Self {
            bin_name,
            usage,
            serve_usage: usage,
            check_config_usage: usage,
            probe_usage: usage,
            check_config_ok_message: None,
            help_on_empty: false,
        }
    }

    /// Override subcommand-specific usage error strings.
    pub const fn with_subcommand_usages(
        mut self,
        serve_usage: &'static str,
        check_config_usage: &'static str,
        probe_usage: &'static str,
    ) -> Self {
        self.serve_usage = serve_usage;
        self.check_config_usage = check_config_usage;
        self.probe_usage = probe_usage;
        self
    }

    /// Override the stdout confirmation printed by `check-config` on success.
    pub const fn with_check_config_ok_message(mut self, message: &'static str) -> Self {
        self.check_config_ok_message = Some(message);
        self
    }

    /// Print `usage` and exit `Ok(())` when invoked with no arguments (instead of returning `InvalidArgument`).
    pub const fn with_help_on_empty(mut self, help_on_empty: bool) -> Self {
        self.help_on_empty = help_on_empty;
        self
    }
}

/// Standard binary entrypoint wrapper: skips `argv[0]`, dispatches `args`, logs errors to stderr,
/// and returns [`ExitCode::SUCCESS`] or [`ExitCode::FAILURE`].
pub fn run_daemon_main<F>(bin_name: &str, dispatch: F) -> ExitCode
where
    F: FnOnce(&[OsString]) -> Result<()>,
{
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            model::log::error(bin_name, &error.to_string(), &[]);
            ExitCode::FAILURE
        }
    }
}

/// Execute the standard stateless gateway CLI:
/// `serve [config.toml]` | `check-config [config.toml]` | `probe <url>` | `help`.
pub fn run_gateway_cli<C, F>(spec: &GatewayCliSpec, args: &[OsString], serve: F) -> Result<()>
where
    C: GatewayConfig,
    F: FnOnce(C) -> Result<()>,
{
    if args.is_empty() {
        return if spec.help_on_empty {
            println!("{}", spec.usage);
            Ok(())
        } else {
            Err(Error::InvalidArgument(spec.usage))
        };
    }

    match args.first().and_then(|arg| arg.to_str()) {
        Some("help" | "--help" | "-h") if args.len() == 1 => {
            println!("{}", spec.usage);
            Ok(())
        }
        Some("serve") => {
            let config = load_config_arg::<C>(args, spec.serve_usage)?;
            serve(config)
        }
        Some("check-config") => {
            let config = load_config_arg::<C>(args, spec.check_config_usage)?;
            config.validate()?;
            if let Some(message) = spec.check_config_ok_message {
                println!("{message}");
            } else {
                println!("{} configuration is valid.", spec.bin_name);
            }
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(spec.probe_usage));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(spec.usage)),
    }
}

fn load_config_arg<C: GatewayConfig>(args: &[OsString], usage: &'static str) -> Result<C> {
    match args.get(1) {
        Some(path) if args.len() == 2 => C::read(Path::new(path)),
        None => C::from_env(),
        _ => Err(Error::InvalidArgument(usage)),
    }
}
