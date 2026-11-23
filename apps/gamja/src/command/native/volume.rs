use super::*;
use std::time::Duration;

fn open_physical(configuration: &std::ffi::OsString) -> Result<pool::Pool> {
    let settings = super::native::Settings::read(Path::new(configuration))?;
    pool::Pool::open_for_physical_maintenance(&settings.recovered_members()?, settings.limits()?)
}

pub fn handles(command: &str) -> bool {
    matches!(
        command,
        "gc" | "gc-physical"
            | "inspect-devices"
            | "create-image"
            | "migrate-manifest-image"
            | "provision-file-journal"
            | "approve-file-overwrite"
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
        [command, configuration, inode, offset, data] if command == "approve-file-overwrite" => {
            use std::io::Read;
            let settings = native::Settings::read(Path::new(configuration))?;
            let mut file = std::fs::File::open(data)?;
            let metadata = file.metadata()?;
            let mut block = [0; filesystem::BLOCK_BYTES];
            if !metadata.is_file() || metadata.len() != block.len() as u64 {
                return Err(Error::InvalidArgument(
                    "Files journal overwrite requires one regular 64 KiB file",
                ));
            }
            file.read_exact(&mut block)?;
            if file.read(&mut [0])? != 0 {
                return Err(Error::InvalidArgument("Files journal input changed size"));
            }
            let (devices, limits) = native::files_journal_target(&settings, None)?;
            pool::Pool::approve_files_overwrite(
                &devices,
                limits,
                number(inode)?,
                number(offset)?,
                &block,
            )?;
            println!("Files overwrite approved.");
        }
        [command, configuration, dataset] if command == "provision-file-journal" => {
            let settings = native::Settings::read(Path::new(configuration))?;
            let dataset = model::DatasetId(number(dataset)?);
            let (devices, limits) = native::files_journal_target(&settings, Some(dataset))?;
            pool::Pool::provision_files_journal(&devices, limits, dataset)?;
            println!("Files journal binding provisioned.");
        }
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
                && guard == "--require-blank-device" =>
        {
            let pool =
                pool::Pool::format_device_if_blank(Path::new(path), ::volume::Limits::default())?;
            println!("{:?}", pool.stats()?);
        }
        [command, path, capacity, options @ ..] if command == "create-image" => {
            let create = match options {
                [] => pool::Pool::create_image_with_packed_tree_pages,
                [option] if option == "--banked-witnesses" => {
                    pool::Pool::create_image_with_banked_witnesses
                }
                _ => return Err(Error::InvalidArgument("unknown Pool image format option")),
            };
            let pool = create(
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
