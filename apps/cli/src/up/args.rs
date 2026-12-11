//! CLI argument parsing for `gamja up`, `gamja down`, and local `gamja status`.

use super::spec::{OptionalService, StackProfile};
use crate::{ArgCursor, split_csv};
use model::{Error, Result};
use std::{ffi::OsString, path::PathBuf};

pub(crate) const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 180;

pub(crate) const UP_USAGE: &str = "Usage:
  gamja up [--profile default|ha|direct|autopilot] [--dir <state-dir>] [--with kvstore,rdb,...] [--compose-dir <dir>] [--project <name>] [--timeout <secs>]";

pub(crate) const DOWN_USAGE: &str = "Usage:
  gamja down [--volumes] [--purge] [--dir <state-dir>] [--profile default|ha|direct|autopilot] [--compose-dir <dir>] [--project <name>]";

pub(crate) const STATUS_USAGE: &str = "Usage:
  gamja status [--dir <state-dir>] [--compose-dir <dir>] [--project <name>]
  gamja status [--controller <url> --pki-dir <dir> | --agent <host:port>]";

#[derive(Clone, Debug)]
pub struct UpArgs {
    pub profile: Option<StackProfile>,
    pub state_dir: Option<PathBuf>,
    pub with: Vec<OptionalService>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct DownArgs {
    pub volumes: bool,
    pub purge: bool,
    pub state_dir: Option<PathBuf>,
    pub profile: Option<StackProfile>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct StatusArgs {
    pub state_dir: Option<PathBuf>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
}

pub(crate) fn parse_up_args(args: &[OsString]) -> Result<Option<UpArgs>> {
    let mut profile = None;
    let mut state_dir = None;
    let mut with = Vec::new();
    let mut compose_dir = None;
    let mut project = None;
    let mut timeout_secs = DEFAULT_WAIT_TIMEOUT_SECS;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--help" | "-h" => return Ok(None),
            "--profile" => {
                profile = Some(cursor.next_parsed(
                    "--profile requires default|ha|direct|autopilot",
                    StackProfile::parse,
                )?);
            }
            "--dir" => {
                state_dir = Some(cursor.next_path("--dir requires a state directory path")?);
            }
            "--with" => {
                let raw = cursor.next_str("--with requires a comma-separated service list")?;
                for item in split_csv(raw) {
                    with.push(OptionalService::parse(&item)?);
                }
            }
            "--compose-dir" => {
                compose_dir = Some(cursor.next_path("--compose-dir requires a directory path")?);
            }
            "--project" => {
                let name = cursor.next_string("--project requires a project name")?;
                if name.trim().is_empty() {
                    return Err(Error::InvalidArgument("--project must not be empty".into()));
                }
                project = Some(name);
            }
            "--timeout" => {
                timeout_secs = cursor.next_num("--timeout requires seconds")?;
                if timeout_secs == 0 {
                    return Err(Error::InvalidArgument(
                        "--timeout must be greater than zero".into(),
                    ));
                }
            }
            other => {
                return Err(Error::InvalidArgument(
                    format!("unknown flag `{other}` for `gamja up`\n{UP_USAGE}").into(),
                ));
            }
        }
    }
    Ok(Some(UpArgs {
        profile,
        state_dir,
        with,
        compose_dir,
        project,
        timeout_secs,
    }))
}

pub(crate) fn parse_down_args(args: &[OsString]) -> Result<Option<DownArgs>> {
    let mut out = DownArgs::default();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--help" | "-h" => return Ok(None),
            "--volumes" | "-v" => out.volumes = true,
            "--purge" => out.purge = true,
            "--dir" => {
                out.state_dir = Some(cursor.next_path("--dir requires a state directory path")?);
            }
            "--profile" => {
                out.profile = Some(cursor.next_parsed(
                    "--profile requires default|ha|direct|autopilot",
                    StackProfile::parse,
                )?);
            }
            "--compose-dir" => {
                out.compose_dir =
                    Some(cursor.next_path("--compose-dir requires a directory path")?);
            }
            "--project" => {
                out.project = Some(cursor.next_string("--project requires a project name")?);
            }
            other => {
                return Err(Error::InvalidArgument(
                    format!("unknown flag `{other}` for `gamja down`\n{DOWN_USAGE}").into(),
                ));
            }
        }
    }
    Ok(Some(out))
}

pub(crate) fn parse_status_args(args: &[OsString]) -> Result<Option<StatusArgs>> {
    let mut out = StatusArgs::default();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--help" | "-h" => return Ok(None),
            "--dir" => {
                out.state_dir = Some(cursor.next_path("--dir requires a state directory path")?);
            }
            "--compose-dir" => {
                out.compose_dir =
                    Some(cursor.next_path("--compose-dir requires a directory path")?);
            }
            "--project" => {
                out.project = Some(cursor.next_string("--project requires a project name")?);
            }
            other => {
                return Err(Error::InvalidArgument(
                    format!("unknown flag `{other}` for `gamja status`\n{STATUS_USAGE}").into(),
                ));
            }
        }
    }
    Ok(Some(out))
}
