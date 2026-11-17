//! Embedded-owner commands. Opening an active volume fails its exclusive ownership lock.
mod objects;
mod probe;
mod volume;

use crate::{daemon::native, number, text};
use model::{Error, Result};
use std::{ffi::OsString, path::Path};

const USAGE: &str = "Usage:
  gamja native create-image <NEW-image> <capacity-bytes>
  gamja native migrate-manifest-image <INACTIVE-v1-image> <NEW-v2-image>
  gamja native format-device <Linux-block-device> --destroy-existing-data [--require-blank-control-area]
  gamja native serve [config.toml] [handoff-token-128hex]
  gamja native check-config [config.toml]
  gamja native probe <http://127.0.0.1:9090/readyz>
  gamja native control <socket> status|nfs-pairing|nfs-batching|frame-reads|drain|handoff|restart
  gamja native control <socket> commit-metrics [phase]
  gamja native replace-device <config.toml> <device-id> <approved-target> [new-image-capacity]
  gamja native remove-device <config.toml> <device-id>
  gamja native operation-status <socket>
  gamja native info <config.toml>
  gamja native gc <config.toml> [max-mark-pages] [relocate-below-percent]
  gamja native gc-physical <config.toml>
  gamja native put <config.toml> <dataset> <key> <source-file>
  gamja native get <config.toml> <dataset> <key> [offset length]
  gamja native head <config.toml> <dataset> <key>
  gamja native list <config.toml> <dataset> <prefix> [after-key]
  gamja native delete <config.toml> <dataset> <key>
  gamja native rename <config.toml> <dataset> <source> <target>
  gamja native join-image <config.toml> <NEW-image> <capacity-bytes>
  gamja native join-device <config.toml> <Linux-block-device> --destroy-existing-data
  gamja native grow-image <config.toml> <device-id> <capacity-bytes>
  gamja native grow-device <config.toml> <device-id>

Serve opens existing volumes only. Control drain stops the owner before offline operations.
After join, add the returned local path to devices in the configuration before reopening.
Offline object commands access the object namespace; shared NFS datasets use the daemon.
Raw device formatting/join is destructive and requires the explicit flag.";

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{USAGE}"),
        [command] if command == "help" || command == "--help" => println!("{USAGE}"),
        [command] if command == "serve" => native::run_env(None)?,
        [command] if command == "check-config" => {
            native::Settings::check_env()?;
            println!("Native configuration is valid; no device was opened or formatted.");
        }
        [command, configuration] if command == "check-config" => {
            native::Settings::check(Path::new(configuration))?;
            println!("Native configuration is valid; no device was opened or formatted.");
        }
        [command, url] if command == "probe" => probe::run(text(url)?)?,
        [command, configuration, rest @ ..] if command == "serve" && rest.len() <= 1 => {
            let token = rest
                .first()
                .map(|value| handoff(text(value)?))
                .transpose()?;
            native::run(Path::new(configuration), token)?;
        }
        [command, socket] if command == "operation-status" => {
            println!("{}", native::operation_status(Path::new(socket))?);
        }
        [command, configuration, device, target, rest @ ..]
            if command == "replace-device" && rest.len() <= 1 =>
        {
            let settings = native::Settings::read(Path::new(configuration))?;
            let request = native::ControlRequest::ReplaceDevice {
                device: number(device)?,
                target: if Path::new(target).is_absolute() {
                    target.into()
                } else {
                    std::env::current_dir()?.join(target)
                },
                image_capacity: rest.first().map(number).transpose()?,
            };
            let reply = native::control(&settings.control_socket, &request)?;
            if !reply.ok {
                return Err(Error::ResourceExhausted(reply.error.unwrap_or_default()));
            }
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, configuration, device] if command == "remove-device" => {
            let settings = native::Settings::read(Path::new(configuration))?;
            let reply = native::control(
                &settings.control_socket,
                &native::ControlRequest::RemoveDevice {
                    device: number(device)?,
                },
            )?;
            if !reply.ok {
                return Err(Error::ResourceExhausted(reply.error.unwrap_or_default()));
            }
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, socket, action, phase] if command == "control" && action == "commit-metrics" => {
            let phase = native::control::CommitMetricPhase::parse(text(phase)?)
                .ok_or(Error::InvalidArgument("unknown commit metric phase"))?;
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::CommitMetrics { phase },
            )?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, socket, action] if command == "control" => {
            let request = match text(action)? {
                "status" => native::ControlRequest::Status,
                "nfs-pairing" => native::ControlRequest::NfsPairing,
                "nfs-batching" => native::ControlRequest::NfsBatching,
                "frame-reads" => native::ControlRequest::FrameReads,
                "commit-metrics" => native::ControlRequest::CommitMetrics {
                    phase: Default::default(),
                },
                "drain" => native::ControlRequest::Drain,
                "handoff" => native::ControlRequest::Handoff,
                "restart" => native::ControlRequest::Restart,
                _ => return Err(Error::InvalidArgument(USAGE)),
            };
            let reply = native::control(Path::new(socket), &request)?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
            if !reply.ok {
                return Err(Error::ResourceExhausted(
                    "owner did not complete the requested operation".into(),
                ));
            }
        }
        [command, ..] if volume::handles(text(command)?) => volume::run(args)?,
        _ => objects::run(args)?,
    }
    Ok(())
}

fn open(configuration: &OsString) -> Result<pool::Pool> {
    let settings = native::Settings::read(Path::new(configuration))?;
    pool::Pool::open(&settings.recovered_members()?, settings.limits()?)
}

fn open_maintenance(configuration: &OsString) -> Result<pool::Pool> {
    let settings = native::Settings::read(Path::new(configuration))?;
    pool::Pool::open_for_maintenance(&settings.recovered_members()?, settings.limits()?)
}

fn handoff(value: &str) -> Result<nfs::HandoffToken> {
    if value.len() != 128 || !value.is_ascii() {
        return Err(Error::InvalidArgument(
            "handoff token must be 128 hex characters",
        ));
    }
    let mut bytes = [0; 64];
    for (target, offset) in bytes.iter_mut().zip((0..128).step_by(2)) {
        *target = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| Error::InvalidArgument("invalid handoff token hex"))?;
    }
    nfs::HandoffToken::decode(&bytes).map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_rejects_length_unicode_and_nonhex() {
        for value in [
            String::new(),
            "a".repeat(127),
            "é".repeat(64),
            "g".repeat(128),
        ] {
            assert!(handoff(&value).is_err());
        }
    }
}
