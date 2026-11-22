use super::*;
use contracts::block::BlockImport;
use std::path::PathBuf;
use volume::{Limits, device::Group};

#[test]
fn sparse_move_recovers_before_and_after_source_retirement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    exercise_move(dir.path(), JournalChoice::Direct, JournalChoice::Direct)
}

const LIVE_ACCESS: Access = Access {
    volume: VolumeId([5; 16]),
    shard: ShardId(4),
    owner_epoch: OwnerEpoch(9),
    attachment: Attachment {
        generation: 8,
        writer: [3; 16],
    },
};
const NEXT_ACCESS: Access = Access {
    owner_epoch: OwnerEpoch(10),
    attachment: Attachment {
        generation: 9,
        writer: [3; 16],
    },
    ..LIVE_ACCESS
};
const LIVE_CAPACITY: u64 = 64 << 20;

fn live_owners(dir: &Path, create: bool) -> Result<(NativeBlockShard, NativeBlockShard)> {
    live_owners_with_sector(dir, create, false)
}

fn live_owners_with_sector(
    dir: &Path,
    create: bool,
    sector: bool,
) -> Result<(NativeBlockShard, NativeBlockShard)> {
    let journal = dir.join("source-journal");
    let open = |name: &str| -> Result<NativeBlockShard> {
        let path = dir.join(name);
        let group = if create {
            Group::create_image(&path, LIVE_CAPACITY)?
        } else {
            Group::open(&[path])?
        };
        NativeBlockShard::open(
            Arc::new(Store::new(group, Limits::default())?),
            LIVE_ACCESS.shard,
            if sector && name == "source" {
                JournalChoice::Sector(&journal)
            } else {
                JournalChoice::Direct
            },
        )
    };
    Ok((open("source")?, open("target")?))
}

#[test]
fn live_cow_relocation_recovers_acknowledged_writes_after_sigkill() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    for (sector, stop_after) in [false, true]
        .into_iter()
        .flat_map(|sector| ["0", "1", "2"].map(|stop_after| (sector, stop_after)))
    {
        let dir = tempfile::tempdir()?;
        let result = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::migration::tests::live_cow_crash_child",
                "--ignored",
            ])
            .env("GAMJA_BLOCK_COPY_FIXTURE", dir.path())
            .env("GAMJA_BLOCK_COPY_CUT", stop_after)
            .env("GAMJA_BLOCK_COPY_SECTOR", u8::from(sector).to_string())
            .status()?;
        assert_eq!(
            result.signal(),
            Some(9),
            "process must reach the requested cut"
        );
        let (source, target) = live_owners_with_sector(dir.path(), false, sector)?;
        if stop_after == "0" {
            source.flush(LIVE_ACCESS)?;
        } else {
            assert!(source.flush(LIVE_ACCESS).is_err());
        }
        let next = NEXT_ACCESS;
        let access = LIVE_ACCESS;
        assert!(
            target
                .attach(access.volume, next.owner_epoch, next.attachment)
                .is_err()
        );
        let resumed = source.prepare_cow_relocation(&target, access)?;
        assert_eq!(resumed.check_abort().is_ok(), stop_after == "0");
        assert_eq!(resumed.finish()?, next.owner_epoch);
        target.check_relocation(
            access.volume,
            next.owner_epoch,
            contracts::block::Relocation {
                source_pool: source.store.id(),
                bytes: LIVE_CAPACITY,
                writer_generation: access.attachment.generation,
            },
        )?;
        assert_eq!(
            source.move_volume_to(&target, access.volume, access.owner_epoch)?,
            next.owner_epoch
        );
        assert!(source.flush(access).is_err());
        assert!(
            target
                .attach(access.volume, next.owner_epoch, access.attachment)
                .is_err()
        );
        target.attach(access.volume, next.owner_epoch, next.attachment)?;
        let mut output = [0; 4 * SECTOR_BYTES];
        target.read(next, 0, &mut output)?;
        assert_eq!(&output[..SECTOR_BYTES], &[5; SECTOR_BYTES]);
        assert_eq!(
            &output[SECTOR_BYTES..3 * SECTOR_BYTES],
            &[0; 2 * SECTOR_BYTES]
        );
        assert_eq!(&output[3 * SECTOR_BYTES..], &[6; SECTOR_BYTES]);
    }
    Ok(())
}

#[test]
fn live_cow_cutover_writes_only_the_delta_to_the_target() -> Result<()> {
    fn target_bytes(live: bool) -> Result<(u64, u64)> {
        let dir = tempfile::tempdir()?;
        let (source, target) = live_owners(dir.path(), true)?;
        let access = LIVE_ACCESS;
        let sector = SECTOR_BYTES as u64;
        source.create_volume(access.volume, access.owner_epoch, LIVE_CAPACITY)?;
        source.attach(access.volume, access.owner_epoch, access.attachment)?;
        for index in (0..256).step_by(8) {
            source.write_and_flush(access, index * sector, &[12; 8 * SECTOR_BYTES])?;
        }
        let bytes = || target.store.telemetry().commit.io.write_completed_bytes;
        let prepared = if live {
            Some(source.prepare_cow_relocation(&target, access)?)
        } else {
            None
        };
        source.write_and_flush(access, 8 * sector, &[44; SECTOR_BYTES])?;
        source.discard(access, 9 * sector, SECTOR_BYTES)?;
        source.flush(access)?;
        let before = bytes();
        let epoch = if let Some(prepared) = prepared {
            prepared.finish()?
        } else {
            source.detach(access.volume, access.owner_epoch, access.attachment)?;
            source.move_volume_to(&target, access.volume, access.owner_epoch)?
        };
        let total = bytes();
        target.attach(access.volume, epoch, NEXT_ACCESS.attachment)?;
        let mut data = [0; 2 * SECTOR_BYTES];
        target.read(NEXT_ACCESS, 8 * sector, &mut data)?;
        assert_eq!(&data[..SECTOR_BYTES], &[44; SECTOR_BYTES]);
        assert_eq!(&data[SECTOR_BYTES..], &[0; SECTOR_BYTES]);
        Ok((total - before, total))
    }

    let (offline, offline_total) = target_bytes(false)?;
    let (live, live_total) = target_bytes(true)?;
    eprintln!(
        "target Store bytes at cutover: offline={offline}, live={live}; total: offline={offline_total}, live={live_total}",
    );
    assert!(
        live < offline / 4,
        "the final pre-copy pass is a sparse delta"
    );
    Ok(())
}

#[test]
fn moved_writer_can_activate_once_and_cannot_reactivate_after_revoke() -> Result<()> {
    use contracts::block::{BlockAdmin, Relocation};

    for revoke_before_activation in [false, true] {
        let dir = tempfile::tempdir()?;
        let (source, target) = live_owners(dir.path(), true)?;
        let access = LIVE_ACCESS;
        let next = Access {
            owner_epoch: NEXT_ACCESS.owner_epoch,
            ..access
        };
        source.create_volume(access.volume, access.owner_epoch, LIVE_CAPACITY)?;
        source.attach(access.volume, access.owner_epoch, access.attachment)?;
        source.write_and_flush(access, 0, &[9; SECTOR_BYTES])?;
        let proof = Relocation {
            source_pool: source.store.id(),
            bytes: LIVE_CAPACITY,
            writer_generation: access.attachment.generation,
        };
        let copy = source.prepare_cow_relocation(&target, access)?;
        assert!(
            target
                .activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)
                .is_err()
        );
        copy.finish()?;
        assert!(source.flush(access).is_err());
        if !revoke_before_activation {
            let unrelated = Attachment {
                writer: [15; 16],
                ..access.attachment
            };
            assert!(
                target
                    .activate_relocation(next.volume, next.owner_epoch, proof, unrelated)
                    .is_err()
            );
            target.activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)?;
            target.activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)?;
            let mut data = [0; SECTOR_BYTES];
            target.read(next, 0, &mut data)?;
            assert_eq!(data, [9; SECTOR_BYTES]);
        }
        target.revoke(next.volume, next.owner_epoch, next.attachment)?;
        drop((source, target));
        let (_, target) = live_owners(dir.path(), false)?;
        assert!(
            target
                .activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)
                .is_err()
        );
        assert!(target.flush(next).is_err());
        target.grant(next.volume, next.owner_epoch, NEXT_ACCESS.attachment)?;
        target.flush(NEXT_ACCESS)?;
    }
    Ok(())
}

#[test]
#[ignore = "child entry point for SIGKILL during COW relocation"]
fn live_cow_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_BLOCK_COPY_FIXTURE") else {
        return Ok(());
    };
    let stop_after = std::env::var("GAMJA_BLOCK_COPY_CUT")
        .unwrap()
        .parse::<u8>()
        .unwrap();
    let access = LIVE_ACCESS;
    let next = NEXT_ACCESS;
    let unrelated = Access {
        volume: VolumeId([6; 16]),
        ..access
    };
    let sector = std::env::var("GAMJA_BLOCK_COPY_SECTOR").as_deref() == Ok("1");
    let (source, target) = live_owners_with_sector(Path::new(&path), true, sector)?;
    for grant in [access, unrelated] {
        source.create_volume(grant.volume, grant.owner_epoch, LIVE_CAPACITY)?;
        source.attach(grant.volume, grant.owner_epoch, grant.attachment)?;
    }
    let page = SECTOR_BYTES as u64;
    source.write_and_flush(access, 0, &[1; 2 * SECTOR_BYTES])?;
    let stale = source.prepare_cow_at(&target, access, || {
        std::thread::scope(|threads| {
            threads
                .spawn(|| source.write_and_flush(access, 0, &[2; SECTOR_BYTES]))
                .join()
                .expect("foreground write completes during pre-copy")
        })
    })?;
    assert!(
        target
            .attach(access.volume, next.owner_epoch, next.attachment)
            .is_err()
    );
    source.discard(access, page, SECTOR_BYTES)?;
    let prepared = source.prepare_cow_relocation(&target, access)?;
    assert!(stale.finish().is_err());
    source.write_and_flush(access, 0, &[3; SECTOR_BYTES])?;
    source.write_and_flush(access, 2 * page, &[4; SECTOR_BYTES])?;
    let prepared = prepared.catch_up()?;
    // A wide sector write changes the index without advancing its journal sequence.
    source.write_and_flush(access, 0, &[5; 2 * SECTOR_BYTES])?;
    source.discard(access, page, SECTOR_BYTES)?;
    source.discard(access, 2 * page, SECTOR_BYTES)?;
    source.write_and_flush(access, 3 * page, &[6; SECTOR_BYTES])?;
    source.flush(access)?;
    assert!(
        target
            .attach(access.volume, next.owner_epoch, next.attachment)
            .is_err()
    );
    let kill = || -> Result<()> {
        std::process::Command::new("kill")
            .args(["-KILL", &std::process::id().to_string()])
            .status()?;
        panic!("crash fixture survived SIGKILL");
    };
    if stop_after == 0 {
        return kill();
    }
    let mut boundaries = 0;
    prepared.finish_at(|| {
        boundaries += 1;
        assert!(source.write(access, 0, &[9; SECTOR_BYTES]).is_err());
        assert!(
            target
                .attach(access.volume, next.owner_epoch, next.attachment)
                .is_err()
        );
        source.write_and_flush(unrelated, 0, &[7; SECTOR_BYTES])?;
        if boundaries == stop_after {
            kill()?;
        }
        Ok(())
    })?;
    panic!("crash fixture missed the cutover boundary");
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

#[test]
fn relocation_drain_waits_for_an_admitted_move_and_releases_its_snapshot() -> Result<()> {
    use contracts::block::{RelocationAction, RelocationRequest, RelocationState};
    use std::time::Instant;

    let dir = tempfile::tempdir()?;
    let (source, target) = live_owners_with_sector(dir.path(), true, true)?;
    let source = Arc::new(source);
    let target = Arc::new(target);
    let access = LIVE_ACCESS;
    source.create_volume(access.volume, access.owner_epoch, LIVE_CAPACITY)?;
    source.attach(access.volume, access.owner_epoch, access.attachment)?;
    source.write_and_flush(access, 0, &[6; SECTOR_BYTES])?;
    let request = RelocationRequest {
        id: [18; 16],
        source: access,
        target_pool: target.store.id(),
    };
    let admin = RelocationAdmin::new(source.clone(), target.clone())?;

    std::thread::scope(|threads| -> Result<()> {
        let target_writer = target.store.begin_write()?;
        let copy = threads.spawn(|| admin.relocate(request, RelocationAction::Prepare));
        let deadline = Instant::now() + Duration::from_secs(1);
        while (source.store.activity().read_views == 0
            || target.store.activity().write_waiters == 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let blocked =
            source.store.activity().read_views > 0 && target.store.activity().write_waiters > 0;
        admin.begin_drain();
        let busy = admin.try_quiesce();
        drop(target_writer);
        assert!(blocked);
        assert!(!busy?);
        assert_eq!(copy.join().unwrap()?, RelocationState::Prepared);
        Ok(())
    })?;

    assert!(source.store.activity().read_views > 0);
    assert!(admin.try_quiesce()?);
    assert_eq!(source.store.activity().read_views, 0);
    assert!(matches!(
        admin.relocate(request, RelocationAction::Prepare),
        Err(Error::ResourceExhausted(message)) if message == "Block relocation is draining"
    ));
    source.store.drain(Duration::from_secs(2))?;
    Ok(())
}

fn import_full_window(
    target: &NativeBlockShard,
    import: contracts::block::RelocationImport,
    revision: u64,
    body: &[u8; SECTOR_BYTES],
) -> Result<()> {
    let changes: Vec<_> = (0..contracts::block::MAX_RELOCATION_SECTORS as u64)
        .map(|index| contracts::block::RelocationChange {
            index,
            data: (index != 3).then_some(body),
        })
        .collect();
    target.import_batch(import, revision, 1, &changes)
}

#[test]
fn target_import_window_replays_or_retries_atomically_after_sigkill() -> Result<()> {
    use contracts::block::{MAX_RELOCATION_SECTORS, RelocationImport};
    use std::os::unix::process::ExitStatusExt;

    for cut in ["before-publication", "after-publication"] {
        let dir = tempfile::tempdir()?;
        let process = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::migration::tests::target_import_window_crash_child",
                "--ignored",
            ])
            .env("GAMJA_BLOCK_IMPORT_FIXTURE", dir.path())
            .env("GAMJA_BLOCK_IMPORT_CUT", cut)
            .status()?;
        assert_eq!(process.signal(), Some(9), "target did not reach {cut}");
        let (source, target) = live_owners(dir.path(), false)?;
        let import = RelocationImport {
            volume: LIVE_ACCESS.volume,
            epoch: NEXT_ACCESS.owner_epoch,
            source_pool: source.store.id(),
            bytes: LIVE_CAPACITY,
            attachment: LIVE_ACCESS.attachment,
        };
        let already_durable = cut == "after-publication";
        target.check_import(import, 1, u64::from(already_durable))?;
        if !already_durable {
            assert!(target.import_rows(import, 1, None)?.is_empty());
        }
        let before = target.store.telemetry().commit.device_commit.count;
        import_full_window(&target, import, 1, &[0x82; SECTOR_BYTES])?;
        assert_eq!(
            target.store.telemetry().commit.device_commit.count - before,
            u64::from(!already_durable)
        );
        assert!(matches!(
            import_full_window(&target, import, 1, &[0x91; SECTOR_BYTES]),
            Err(Error::Conflict(_))
        ));
        let rows = target.import_rows(import, 1, None)?;
        assert_eq!(rows.len(), MAX_RELOCATION_SECTORS - 1);
        assert!(rows.iter().all(|row| {
            row.index != 3 && row.digest == *blake3::hash(&[0x82; SECTOR_BYTES]).as_bytes()
        }));
    }
    Ok(())
}

#[test]
#[ignore = "child process for interrupted target import"]
fn target_import_window_crash_child() -> Result<()> {
    use contracts::block::{MAX_RELOCATION_SECTORS, RelocationImport};
    use volume::device::{FaultAction, FaultInjection};

    let Some(dir) = std::env::var_os("GAMJA_BLOCK_IMPORT_FIXTURE") else {
        return Ok(());
    };
    let (source, target) = live_owners(Path::new(&dir), true)?;
    let import = RelocationImport {
        volume: LIVE_ACCESS.volume,
        epoch: NEXT_ACCESS.owner_epoch,
        source_pool: source.store.id(),
        bytes: LIVE_CAPACITY,
        attachment: LIVE_ACCESS.attachment,
    };
    let ticket = target.begin_import(import, false)?;
    assert_eq!(ticket.batch_sectors, MAX_RELOCATION_SECTORS);
    let before_publication =
        std::env::var("GAMJA_BLOCK_IMPORT_CUT").as_deref() == Ok("before-publication");
    if before_publication {
        let mut tx = target.store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
    }
    let result = import_full_window(&target, import, ticket.revision, &[0x82; SECTOR_BYTES]);
    assert_eq!(result.is_err(), before_publication);
    std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status()?;
    panic!("target fixture survived SIGKILL");
}

#[test]
fn import_batch_negotiates_existing_operation_and_transfer_limits() -> Result<()> {
    use contracts::block::{RelocationChange, RelocationImport};

    for (transfer_sectors, expected) in [(64, 36), (32, 32)] {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("target"), LIVE_CAPACITY)?,
            Limits {
                max_write_operations: 40,
                max_transfer_bytes: transfer_sectors * SECTOR_BYTES,
                ..Limits::default()
            },
        )?);
        let target = NativeBlockShard::open(store, LIVE_ACCESS.shard, JournalChoice::Direct)?;
        let import = RelocationImport {
            volume: LIVE_ACCESS.volume,
            epoch: NEXT_ACCESS.owner_epoch,
            source_pool: [17; 16],
            bytes: LIVE_CAPACITY,
            attachment: LIVE_ACCESS.attachment,
        };
        let ticket = target.begin_import(import, false)?;
        assert_eq!(ticket.batch_sectors, expected);
        let page = [41; SECTOR_BYTES];
        let changes: Vec<_> = (0..expected as u64)
            .map(|index| RelocationChange {
                index,
                data: Some(&page),
            })
            .collect();
        target.import_batch(import, ticket.revision, 1, &changes)?;
        target.check_import(import, ticket.revision, 1)?;
    }
    Ok(())
}

#[test]
fn relocation_refits_a_rejected_window_under_the_existing_append_budget() -> Result<()> {
    use contracts::block::MAX_RELOCATION_SECTORS;
    let dir = tempfile::tempdir()?;
    let (source, _) = live_owners(dir.path(), true)?;
    let target = NativeBlockShard::open(
        Arc::new(Store::new(
            // The unpacked layout uses two overflow pages for each full sector.
            Group::create_image(dir.path().join("small-append-budget"), LIVE_CAPACITY)?,
            Limits {
                max_write_bytes: MAX_RELOCATION_SECTORS * SECTOR_BYTES * 2,
                ..Limits::default()
            },
        )?),
        LIVE_ACCESS.shard,
        JournalChoice::Direct,
    )?;
    source.create_volume(LIVE_ACCESS.volume, LIVE_ACCESS.owner_epoch, LIVE_CAPACITY)?;
    source.attach(
        LIVE_ACCESS.volume,
        LIVE_ACCESS.owner_epoch,
        LIVE_ACCESS.attachment,
    )?;
    let input = vec![42; MAX_RELOCATION_SECTORS * SECTOR_BYTES];
    source.write_and_flush(LIVE_ACCESS, 0, &input)?;

    let before = target.store.telemetry().commit.device_commit.count;
    let copied = source.prepare_cow_relocation(&target, LIVE_ACCESS)?;
    assert_eq!(
        target.store.telemetry().commit.device_commit.count - before,
        3
    );

    copied.finish()?;
    target.attach(
        NEXT_ACCESS.volume,
        NEXT_ACCESS.owner_epoch,
        NEXT_ACCESS.attachment,
    )?;
    let mut actual = vec![0; input.len()];
    target.read(NEXT_ACCESS, 0, &mut actual)?;
    assert_eq!(actual, input);
    Ok(())
}
