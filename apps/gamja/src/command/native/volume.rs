use super::*;
use std::time::Duration;

fn open_physical(configuration: &std::ffi::OsString) -> Result<pool::OfflinePool> {
    let settings = super::native::Settings::read(Path::new(configuration))?;
    pool::OfflinePool::open_for_physical_maintenance(
        &settings.recovered_members()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )
}

fn parse_format_device(rest: &[OsString]) -> Result<(&Path, bool)> {
    let mut approval_dir: Option<&Path> = None;
    let mut destroy = false;
    let mut require_blank = false;
    let mut index = 0;
    while index < rest.len() {
        let flag = text(&rest[index])?;
        match flag {
            "--approval-directory" => {
                if approval_dir.is_some() || index + 1 >= rest.len() {
                    return Err(Error::InvalidArgument(USAGE));
                }
                approval_dir = Some(Path::new(&rest[index + 1]));
                index += 2;
            }
            "--destroy-existing-data" => {
                if destroy {
                    return Err(Error::InvalidArgument(USAGE));
                }
                destroy = true;
                index += 1;
            }
            "--require-blank-device" => {
                if require_blank {
                    return Err(Error::InvalidArgument(USAGE));
                }
                require_blank = true;
                index += 1;
            }
            _ => return Err(Error::InvalidArgument(USAGE)),
        }
    }
    let approval_dir = approval_dir.ok_or(Error::InvalidArgument(
        "format-device requires --approval-directory <DIR>",
    ))?;
    if !destroy {
        return Err(Error::InvalidArgument(USAGE));
    }
    Ok((approval_dir, require_blank))
}

pub fn handles(command: &str) -> bool {
    matches!(
        command,
        "gc" | "gc-physical"
            | "inspect-devices"
            | "create-image"
            | "format-device"
            | "info"
            | "join-image"
            | "join-device"
            | "grow-image"
            | "grow-device"
    )
}
pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [command, configuration] if command == "inspect-devices" => {
            println!("{}", native::inspect_devices(Path::new(configuration))?);
        }
        [command, path, rest @ ..] if command == "format-device" && !rest.is_empty() => {
            let (approval_dir, require_blank) = parse_format_device(rest)?;
            let pool = if require_blank {
                pool::Pool::format_device_if_blank(
                    Path::new(path),
                    approval_dir,
                    ::volume::Limits::default(),
                )?
            } else {
                pool::Pool::format_device(
                    Path::new(path),
                    approval_dir,
                    ::volume::Limits::default(),
                )?
            };
            println!("{:?}", pool.stats()?);
        }
        [command, path, capacity] if command == "create-image" => {
            let pool = pool::Pool::create_image(
                Path::new(path),
                number(capacity)?,
                ::volume::Limits::default(),
            )?;
            println!("{:?}", pool.stats()?);
        }
        [command, path, capacity, flag, approval_dir]
            if command == "create-image" && flag == "--approval-directory" =>
        {
            let pool = pool::Pool::create_image_with_approval(
                Path::new(path),
                number(capacity)?,
                Some(Path::new(approval_dir)),
                ::volume::Limits::default(),
            )?;
            println!("{:?}", pool.stats()?);
        }
        [command, configuration] if command == "info" => {
            let pool = open_maintenance(configuration)?;
            println!("{:?}", pool.stats()?);
            let backing = serde_json::to_string(&pool.raw_store().stable_backing_ids()?)
                .map_err(|error| Error::Backend(Box::new(error)))?;
            println!("kernel_backing_devices={backing}");
        }
        [command, configuration] if command == "gc-physical" => {
            let pool = open_physical(configuration)?;
            println!("{:?}", pool::gc::sweep_indexed(&pool)?);
        }
        [command, configuration, option]
            if command == "gc-physical" && option == "--repack-index" =>
        {
            let pool = open_physical(configuration)?;
            println!("{:?}", pool::gc::repack_indexed(&pool)?);
        }
        [command, configuration, rest @ ..] if command == "gc" && rest.len() <= 2 => {
            let mut options = pool::gc::Options::default();
            if let Some(pages) = rest.first() {
                options.max_mark_pages = number(pages)?;
            }
            if let Some(percent) = rest.get(1) {
                options.relocate_below_percent = number(percent)?;
            }
            let settings = native::Settings::read(Path::new(configuration))?;
            println!(
                "{:?}",
                pool::Pool::collect_offline(
                    &settings.recovered_members()?,
                    settings.approval_directory.as_deref(),
                    settings.limits()?,
                    options,
                    Duration::from_secs(60),
                )?
            );
        }
        [command, configuration, path, capacity] if command == "join-image" => {
            let pool = open_physical(configuration)?;
            println!(
                "device={}",
                pool.join_image(Path::new(path), number(capacity)?)?
            );
        }
        [command, configuration, path, confirm]
            if command == "join-device" && confirm == "--destroy-existing-data" =>
        {
            let pool = open_physical(configuration)?;
            println!("device={}", pool.join_device(Path::new(path))?);
        }
        [command, configuration, device, capacity] if command == "grow-image" => {
            let pool = open_physical(configuration)?;
            println!(
                "capacity={}",
                pool.grow_image(number(device)?, number(capacity)?)?
            );
        }
        [command, configuration, device] if command == "grow-device" => {
            let pool = open_physical(configuration)?;
            println!("capacity={}", pool.grow_device(number(device)?)?);
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}
