use super::*;
use std::time::Duration;

pub fn handles(command: &str) -> bool {
    matches!(
        command,
        "gc" | "gc-physical"
            | "create-image"
            | "migrate-manifest-image"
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
        [command, source, destination] if command == "migrate-manifest-image" => {
            pool::migration::manifest_image(
                Path::new(source),
                Path::new(destination),
                ::volume::Limits::default(),
            )?;
            println!("Shared Manifest image migrated; original image is unchanged.");
        }
        [command, path, confirm, guard]
            if command == "format-device"
                && confirm == "--destroy-existing-data"
                && guard == "--require-blank-control-area" =>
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
            println!("{:?}", open_maintenance(configuration)?.stats()?)
        }
        [command, configuration] if command == "gc-physical" => {
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!("{:?}", pool::gc::sweep_indexed(&pool)?);
        }
        [command, configuration, rest @ ..] if command == "gc" && rest.len() <= 2 => {
            let mut options = pool::gc::Options::default();
            if let Some(pages) = rest.first() {
                options.max_mark_pages = number(pages)?;
            }
            if let Some(percent) = rest.get(1) {
                options.relocate_below_percent = number(percent)?;
            }
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!("{:?}", pool::gc::collect(&pool, options)?);
        }
        [command, configuration, path, capacity] if command == "join-image" => {
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!(
                "device={}",
                pool.join_image(Path::new(path), number(capacity)?)?
            );
        }
        [command, configuration, path, confirm]
            if command == "join-device" && confirm == "--destroy-existing-data" =>
        {
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!("device={}", pool.join_device(Path::new(path))?);
        }
        [command, configuration, device, capacity] if command == "grow-image" => {
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!(
                "capacity={}",
                pool.grow_image(number(device)?, number(capacity)?)?
            );
        }
        [command, configuration, device] if command == "grow-device" => {
            let pool = open_maintenance(configuration)?;
            pool.drain(Duration::from_secs(60))?;
            println!("capacity={}", pool.grow_device(number(device)?)?);
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}
