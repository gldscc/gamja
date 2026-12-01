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
        [cmd, path, capacity] if cmd == "create-image" => run_create_image(path, capacity, None),
        [cmd, path, capacity, flag, approval_dir]
            if cmd == "create-image" && flag == "--approval-directory" =>
        {
            run_create_image(path, capacity, Some(Path::new(approval_dir)))
        }
        [cmd, path, rest @ ..] if cmd == "format-device" && !rest.is_empty() => {
            run_format_device(path, rest)
        }
        [cmd, config] if cmd == "inspect-devices" => {
            println!("{}", inspect_devices(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "inspect-stripes" => {
            println!("{}", inspect_stripes(Path::new(config))?);
            Ok(())
        }
        [cmd, config] if cmd == "info" => run_info(Path::new(config)),
        [cmd, config, rest @ ..] if (cmd == "gc-offline" || cmd == "gc") && rest.len() <= 2 => {
            run_gc_offline(Path::new(config), rest)
        }
        [cmd, config] if cmd == "gc-physical" => run_gc_physical(Path::new(config), false),
        [cmd, config, option] if cmd == "gc-physical" && option == "--repack-index" => {
            run_gc_physical(Path::new(config), true)
        }
        [cmd, config, path, capacity] if cmd == "join-image" => {
            run_join_image(Path::new(config), Path::new(path), capacity)
        }
        [cmd, config, path, confirm]
            if cmd == "join-device" && confirm == "--destroy-existing-data" =>
        {
            run_join_device(Path::new(config), Path::new(path))
        }
        [cmd, config, device, capacity] if cmd == "grow-image" => {
            run_grow_image(Path::new(config), device, capacity)
        }
        [cmd, config, device] if cmd == "grow-device" => run_grow_device(Path::new(config), device),
        [cmd, _config, device, candidate, rest @ ..]
            if cmd == "replace-device" && rest.len() <= 1 =>
        {
            run_replace_device(device, candidate, rest)
        }
        [cmd, _config, device] if cmd == "remove-device" => run_remove_device(device),
        _ => Err(Error::InvalidArgument(USAGE)),
    }
}

fn run_create_image(
    path: &OsString,
    capacity: &OsString,
    approval_dir: Option<&Path>,
) -> Result<()> {
    let pool = match approval_dir {
        Some(dir) => pool::Pool::create_image_with_approval(
            Path::new(path),
            number(capacity)?,
            Some(dir),
            Limits::default(),
        )?,
        None => pool::Pool::create_image(Path::new(path), number(capacity)?, Limits::default())?,
    };
    println!("{:?}", pool.stats()?);
    Ok(())
}

fn run_format_device(path: &OsString, rest: &[OsString]) -> Result<()> {
    let (approval_dir, require_blank) = parse_format_device(rest)?;
    let pool = if require_blank {
        pool::Pool::format_device_if_blank(Path::new(path), approval_dir, Limits::default())?
    } else {
        pool::Pool::format_device(Path::new(path), approval_dir, Limits::default())?
    };
    println!("{:?}", pool.stats()?);
    Ok(())
}

fn run_info(config: &Path) -> Result<()> {
    let cfg = OfflineConfig::read(config)?;
    let pool = cfg.open_offline()?;
    println!("{:?}", pool.stats()?);
    let backing = serde_json::to_string(&pool.raw_store().stable_backing_ids()?)
        .map_err(|e| Error::Backend(Box::new(e)))?;
    println!("kernel_backing_devices={backing}");
    Ok(())
}

fn run_gc_offline(config: &Path, rest: &[OsString]) -> Result<()> {
    let mut options = pool::gc::Options::default();
    if let Some(pages) = rest.first() {
        options.max_mark_pages = number(pages)?;
    }
    if let Some(percent) = rest.get(1) {
        options.relocate_below_percent = number(percent)?;
    }
    let cfg = OfflineConfig::read(config)?;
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

fn run_gc_physical(config: &Path, repack_index: bool) -> Result<()> {
    let pool = OfflineConfig::read(config)?.open_physical()?;
    if repack_index {
        println!("{:?}", pool::gc::repack_indexed(&pool)?);
    } else {
        println!("{:?}", pool::gc::sweep_indexed(&pool)?);
    }
    Ok(())
}

fn run_join_image(config: &Path, path: &Path, capacity: &OsString) -> Result<()> {
    let pool = OfflineConfig::read(config)?.open_physical()?;
    println!("device={}", pool.join_image(path, number(capacity)?)?);
    Ok(())
}

fn run_join_device(config: &Path, path: &Path) -> Result<()> {
    let pool = OfflineConfig::read(config)?.open_physical()?;
    println!("device={}", pool.join_device(path)?);
    Ok(())
}

fn run_grow_image(config: &Path, device: &OsString, capacity: &OsString) -> Result<()> {
    let pool = OfflineConfig::read(config)?.open_physical()?;
    println!(
        "capacity={}",
        pool.grow_image(number(device)?, number(capacity)?)?
    );
    Ok(())
}

fn run_grow_device(config: &Path, device: &OsString) -> Result<()> {
    let pool = OfflineConfig::read(config)?.open_physical()?;
    println!("capacity={}", pool.grow_device(number(device)?)?);
    Ok(())
}

fn run_replace_device(device: &OsString, candidate: &OsString, rest: &[OsString]) -> Result<()> {
    let device: u32 = number(device)?;
    let candidate: usize = number(candidate)?;
    let capacity_bytes: Option<u64> = rest.first().map(number).transpose()?;
    dispatch_live_device_op(DeviceOpRequest::Replace {
        device,
        candidate,
        capacity_bytes,
    })
}

fn run_remove_device(device: &OsString) -> Result<()> {
    let device: u32 = number(device)?;
    dispatch_live_device_op(DeviceOpRequest::Remove { device })
}
