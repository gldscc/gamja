use super::*;
use std::path::PathBuf;
use volume::{Limits, device::Group};

#[test]
fn sparse_move_recovers_before_and_after_source_retirement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    exercise_move(dir.path(), JournalChoice::Direct, JournalChoice::Direct)
}

#[test]
fn sector_journal_moves_pending_and_checkpointed_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    exercise_move(
        dir.path(),
        JournalChoice::Sector(&dir.path().join("source-journal")),
        JournalChoice::Sector(&dir.path().join("target-journal")),
    )
}

#[test]
fn cow_and_sector_journal_exchange_logical_sectors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    exercise_move(
        dir.path(),
        JournalChoice::Direct,
        JournalChoice::Sector(&dir.path().join("target-journal")),
    )?;
    let dir = tempfile::tempdir()?;
    exercise_move(
        dir.path(),
        JournalChoice::Sector(&dir.path().join("source-journal")),
        JournalChoice::Direct,
    )
}

#[cfg(feature = "journal-pipeline-experiment")]
#[test]
fn pipeline_and_sector_journals_exchange_logical_sectors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    exercise_move(
        dir.path(),
        JournalChoice::Pipeline(&dir.path().join("source-journal")),
        JournalChoice::Sector(&dir.path().join("target-journal")),
    )?;
    let dir = tempfile::tempdir()?;
    exercise_move(
        dir.path(),
        JournalChoice::Sector(&dir.path().join("source-journal")),
        JournalChoice::Pipeline(&dir.path().join("target-journal")),
    )
}

fn exercise_move(
    dir: &Path,
    source_mode: JournalChoice<'_>,
    target_mode: JournalChoice<'_>,
) -> Result<()> {
    let source_path = dir.join("source");
    let target_path = dir.join("target");
    let alternate_path = dir.join("alternate");
    let shard = ShardId(4);
    let volume = VolumeId([2; 16]);
    let epoch = OwnerEpoch(9);
    let successor = OwnerEpoch(10);
    let capacity = 64 << 20;
    let attachment = Attachment {
        generation: 8,
        writer: [3; 16],
    };
    let next_attachment = Attachment {
        generation: 9,
        writer: [4; 16],
    };
    let open = |path: &PathBuf, mode| -> Result<NativeBlockShard> {
        let group = Group::open(std::slice::from_ref(path))?;
        NativeBlockShard::open(Arc::new(Store::new(group, Limits::default())?), shard, mode)
    };
    for path in [&source_path, &target_path, &alternate_path] {
        Group::create_image(path, capacity)?;
    }
    let source = open(&source_path, source_mode)?;
    let target = open(&target_path, target_mode)?;
    let alternate = open(&alternate_path, JournalChoice::Direct)?;
    source.create_volume(volume, epoch, capacity)?;
    source.attach(volume, epoch, attachment)?;
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };
    let offset = capacity - SECTOR_BYTES as u64;
    let data = [17; SECTOR_BYTES];
    source.write_and_flush(access, 0, &[23; 2 * SECTOR_BYTES])?;
    source.discard(access, 0, SECTOR_BYTES)?;
    source.write_and_flush(access, offset, &data)?;
    assert!(source.move_volume_to(&target, volume, epoch).is_err());
    source.detach(volume, epoch, attachment)?;
    assert!(
        source
            .move_volume(&target, volume, epoch, || Err(conflict("copied")))
            .is_err()
    );
    drop((source, target));

    let source = open(&source_path, source_mode)?;
    let target = open(&target_path, target_mode)?;
    assert!(source.attach(volume, epoch, next_attachment).is_err());
    assert!(target.attach(volume, successor, next_attachment).is_err());
    assert!(source.move_volume_to(&alternate, volume, epoch).is_err());
    let mut boundaries = 0;
    let result = source.move_volume(&target, volume, epoch, || {
        boundaries += 1;
        if boundaries == 2 {
            return Err(conflict("retired"));
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::Conflict(message)) if message == "retired"));
    drop((source, target));

    let source = open(&source_path, source_mode)?;
    let target = open(&target_path, target_mode)?;
    assert!(source.attach(volume, epoch, next_attachment).is_err());
    assert!(target.attach(volume, successor, next_attachment).is_err());
    assert_eq!(source.move_volume_to(&target, volume, epoch)?, successor);
    assert!(target.attach(volume, successor, attachment).is_err());
    target.attach(volume, successor, next_attachment)?;
    assert_eq!(source.move_volume_to(&target, volume, epoch)?, successor);
    let access = Access {
        owner_epoch: successor,
        attachment: next_attachment,
        ..access
    };
    drop(target);
    let target = open(&target_path, target_mode)?;
    let mut read = [0; SECTOR_BYTES];
    target.read(access, offset, &mut read)?;
    assert_eq!(read, data);
    target.read(access, 0, &mut read)?;
    assert_eq!(read, [0; SECTOR_BYTES]);
    target.read(access, SECTOR_BYTES as u64, &mut read)?;
    assert_eq!(read, [23; SECTOR_BYTES]);
    Ok(())
}
