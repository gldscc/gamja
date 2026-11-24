use super::*;
use std::time::Duration;

fn open_physical(configuration: &std::ffi::OsString) -> Result<pool::OfflinePool> {
    let settings = super::native::Settings::read(Path::new(configuration))?;
    pool::OfflinePool::open_for_physical_maintenance(
        &settings.recovered_members()?,
        settings.limits()?,
    )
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
        [command, path, confirm, guard]
            if command == "format-device"
                && confirm == "--destroy-existing-data"
                && guard == "--require-blank-device" =>
        {
            let pool =
                pool::Pool::format_device_if_blank(Path::new(path), ::volume::Limits::default())?;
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
        [command, path, confirm]
            if command == "format-device" && confirm == "--destroy-existing-data" =>
        {
            let pool = pool::Pool::format_device(Path::new(path), ::volume::Limits::default())?;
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
