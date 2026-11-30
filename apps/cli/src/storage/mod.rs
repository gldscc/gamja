//! Offline local storage maintenance and block volume provisioning commands (`gamja storage ...`).
//!
//! Operates directly on stopped local `pool` / `volume` storage images or approved Linux block
//! devices (exclusive ownership lock prevents concurrent mutation of a running `gamja-agent`).
//! Contains ZERO protocol gateway or UI dependencies.

mod config;
mod ops;

pub use ops::{inspect_devices, inspect_stripes};

use crate::number;
use config::OfflineConfig;
use contracts::agent::DeviceOpRequest;
use model::{Error, Result};
use ops::{dispatch_live_device_op, parse_format_device, run_block};
use std::{ffi::OsString, path::Path, time::Duration};
use volume::Limits;

pub(super) const USAGE: &str = "Usage:
  gamja storage create-image <NEW-image> <capacity-bytes> [--approval-directory <DIR>]
  gamja storage format-device <Linux-block-device> --approval-directory <DIR> --destroy-existing-data [--require-blank-device]
  gamja storage inspect-devices <config.toml>
  gamja storage inspect-stripes <config.toml>
  gamja storage info <config.toml>
  gamja storage gc-offline <config.toml> [max-mark-pages] [relocate-below-percent]
  gamja storage gc-physical <config.toml> [--repack-index]
  gamja storage join-image <config.toml> <NEW-image> <capacity-bytes>
  gamja storage join-device <config.toml> <Linux-block-device> --destroy-existing-data
  gamja storage grow-image <config.toml> <device-id> <capacity-bytes>
  gamja storage grow-device <config.toml> <device-id>
  gamja storage replace-device <config.toml> <device-id> <approved-target> [new-image-capacity]
  gamja storage remove-device <config.toml> <device-id>
  gamja storage block <create-volume|attach|detach|retire|move-volume|peer-writer> ...";

/// Dispatch `gamja storage ...` subcommands.
pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "block" => run_block(rest),
        [cmd, path, capacity] if cmd == "create-image" => {
            let pool =
                pool::Pool::create_image(Path::new(path), number(capacity)?, Limits::default())?;
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, path, capacity, flag, approval_dir]
            if cmd == "create-image" && flag == "--approval-directory" =>
        {
            let pool = pool::Pool::create_image_with_approval(
                Path::new(path),
                number(capacity)?,
                Some(Path::new(approval_dir)),
                Limits::default(),
            )?;
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, path, rest @ ..] if cmd == "format-device" && !rest.is_empty() => {
            let (approval_dir, require_blank) = parse_format_device(rest)?;
            let pool = if require_blank {
                pool::Pool::format_device_if_blank(
                    Path::new(path),
                    approval_dir,
                    Limits::default(),
                )?
            } else {
                pool::Pool::format_device(Path::new(path), approval_dir, Limits::default())?
            };
            println!("{:?}", pool.stats()?);
            Ok(())
        }
        [cmd, config] if cmd == "inspect-devices" => {
            println!("{}", inspect_devices(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "inspect-stripes" => {
            println!("{}", inspect_stripes(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "info" => {
            let cfg = OfflineConfig::read(Path::new(config))?;
            let pool = cfg.open_offline()?;
            println!("{:?}", pool.stats()?);
            let backing = serde_json::to_string(&pool.raw_store().stable_backing_ids()?)
                .map_err(|e| Error::Backend(Box::new(e)))?;
            println!("kernel_backing_devices={backing}");
            Ok(())
        }
        [cmd, config, rest @ ..] if (cmd == "gc-offline" || cmd == "gc") && rest.len() <= 2 => {
            let mut options = pool::gc::Options::default();
            if let Some(pages) = rest.first() {
                options.max_mark_pages = number(pages)?;
            }
            if let Some(percent) = rest.get(1) {
                options.relocate_below_percent = number(percent)?;
            }
            let cfg = OfflineConfig::read(Path::new(config))?;
            println!(
                "{:?}",
                pool::Pool::collect_offline(
                    &cfg.devices,
                    cfg.approval_directory.as_deref(),
                    cfg.limits()?,
                    options,
                    Duration::from_secs(60),
                )?
            );
            Ok(())
        }
        [cmd, config] if cmd == "gc-physical" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("{:?}", pool::gc::sweep_indexed(&pool)?);
            Ok(())
        }
        [cmd, config, option] if cmd == "gc-physical" && option == "--repack-index" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("{:?}", pool::gc::repack_indexed(&pool)?);
            Ok(())
        }
        [cmd, config, path, capacity] if cmd == "join-image" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!(
                "device={}",
                pool.join_image(Path::new(path), number(capacity)?)?
            );
            Ok(())
        }
        [cmd, config, path, confirm]
            if cmd == "join-device" && confirm == "--destroy-existing-data" =>
        {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("device={}", pool.join_device(Path::new(path))?);
            Ok(())
        }
        [cmd, config, device, capacity] if cmd == "grow-image" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!(
                "capacity={}",
                pool.grow_image(number(device)?, number(capacity)?)?
            );
            Ok(())
        }
        [cmd, config, device] if cmd == "grow-device" => {
            let pool = OfflineConfig::read(Path::new(config))?.open_physical()?;
            println!("capacity={}", pool.grow_device(number(device)?)?);
            Ok(())
        }
        [cmd, _config, device, candidate, rest @ ..]
            if cmd == "replace-device" && rest.len() <= 1 =>
        {
            let device: u32 = number(device)?;
            let candidate: usize = number(candidate)?;
            let capacity_bytes: Option<u64> = rest.first().map(number).transpose()?;
            dispatch_live_device_op(DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes,
            })
        }
        [cmd, _config, device] if cmd == "remove-device" => {
            let device: u32 = number(device)?;
            dispatch_live_device_op(DeviceOpRequest::Remove { device })
        }
        _ => Err(Error::InvalidArgument(USAGE)),
    }
}
