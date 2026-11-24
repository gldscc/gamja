use super::*;
use model::{DatasetId, ObjectCondition};
use std::{fs::File, io};

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [command, configuration, dataset, key, source] if command == "put" => {
            let settings = native::Settings::read(Path::new(configuration))?;
            let pool = pool::OfflinePool::open(
                &settings.member_devices()?,
                settings.approval_directory.as_deref(),
                settings.limits()?,
            )?;
            native::reject_offline_object_mutation(&pool)?;
            let object = pool
                .user_objects_with_threshold(settings.storage.small_object_threshold_bytes)?
                .put_object(
                    DatasetId(number(dataset)?),
                    text(key)?,
                    &mut File::open(source)?,
                    ObjectCondition::Any,
                    &[],
                )?;
            println!("{object:?}");
        }
        [command, configuration, dataset, key, rest @ ..]
            if command == "get" && (rest.is_empty() || rest.len() == 2) =>
        {
            let pool = open(configuration)?;
            let objects = pool.user_objects();
            let object = objects.head_object(DatasetId(number(dataset)?), text(key)?)?;
            let (offset, length) = if rest.is_empty() {
                (0, object.size)
            } else {
                (number(&rest[0])?, number(&rest[1])?)
            };
            objects.get_range(&object, offset, length, &mut io::stdout().lock())?;
        }
        [command, configuration, dataset, key] if command == "head" => {
            println!(
                "{:?}",
                open(configuration)?
                    .user_objects()
                    .head_object(DatasetId(number(dataset)?), text(key)?)?
            );
        }
        [command, configuration, dataset, prefix, rest @ ..]
            if command == "list" && rest.len() <= 1 =>
        {
            let page = open(configuration)?.user_objects().list_objects(
                DatasetId(number(dataset)?),
                text(prefix)?,
                rest.first().map(text).transpose()?,
                128,
            )?;
            for object in page.objects {
                println!("{object:?}");
            }
            if let Some(cursor) = page.next_cursor {
                eprintln!("next_cursor={cursor:?}");
            }
        }
        [command, configuration, dataset, key] if command == "delete" => {
            let pool = open(configuration)?;
            native::reject_offline_object_mutation(&pool)?;
            pool.user_objects().delete_object(
                DatasetId(number(dataset)?),
                text(key)?,
                ObjectCondition::Any,
            )?;
        }
        [command, configuration, dataset, source, target] if command == "rename" => {
            let pool = open(configuration)?;
            native::reject_offline_object_mutation(&pool)?;
            pool.user_objects().rename_object(
                DatasetId(number(dataset)?),
                text(source)?,
                text(target)?,
            )?;
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}
