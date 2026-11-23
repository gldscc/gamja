use super::*;
use crate::Pool;
use contracts::block::VolumeLayout;
use std::path::Path;
use volume::Limits;

const VOLUME: VolumeId = VolumeId([5; 16]);
const EPOCH: OwnerEpoch = OwnerEpoch(7);
const OLD: Attachment = Attachment {
    generation: 1,
    writer: [3; 16],
};
const NEW: Attachment = Attachment {
    generation: 2,
    writer: [9; 16],
};

#[test]
fn sector_provisioning_replays_acknowledgments_and_prunes_only_the_retired_volume() -> Result<()> {
    use contracts::block::BlockAdmin;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let sidecar = directory.path().join("sectors");
    let shard = ShardId(3);
    let pool = Pool::create_image(&path, 64 << 20, Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::open(store.clone(), shard, JournalChoice::Sector(&sidecar))?;
    let other = VolumeId([6; 16]);
    let current = access(shard, OLD);
    let sibling = Access {
        volume: other,
        ..current
    };
    for volume in [VOLUME, other] {
        owner.create(volume, EPOCH, (2 * SECTOR_BYTES) as u64)?;
        owner.grant(volume, EPOCH, OLD)?;
    }
    assert!(owner.import().is_none());
    let generation = store.generation()?;
    owner.write_and_flush(current, 0, &[27; SECTOR_BYTES])?;
    owner.write_and_flush(sibling, 0, &[36; SECTOR_BYTES])?;
    assert_eq!(
        store.generation()?,
        generation,
        "sector approvals bypass the COW writer"
    );
    drop((owner, store, pool));

    let pool = Pool::open(&[path.clone()], Limits::default())?;
    let owner = NativeBlockShard::open(pool.raw_store(), shard, JournalChoice::Sector(&sidecar))?;
    let mut page = [0; SECTOR_BYTES];
    owner.read(current, 0, &mut page)?;
    assert_eq!(page, [27; SECTOR_BYTES]);
    owner.revoke(VOLUME, EPOCH, OLD)?;
    assert!(
        owner
            .write_and_flush(current, 0, &[47; SECTOR_BYTES])
            .is_err()
    );
    owner.delete(VOLUME, EPOCH)?;
    owner.delete(VOLUME, EPOCH)?;
    assert!(owner.grant(VOLUME, EPOCH, NEW).is_err());
    assert!(
        owner
            .journal
            .as_ref()
            .unwrap()
            .index
            .checkpointed_pages(Scope::new(shard, VOLUME)?.key())?
            .next_row(&mut [0; SECTOR_KEY_BYTES])?
            .is_none()
    );
    owner.write_and_flush(sibling, SECTOR_BYTES as u64, &[53; SECTOR_BYTES])?;
    drop((owner, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::open(pool.raw_store(), shard, JournalChoice::Sector(&sidecar))?;
    owner.read(sibling, 0, &mut page)?;
    assert_eq!(page, [36; SECTOR_BYTES]);
    owner.read(sibling, SECTOR_BYTES as u64, &mut page)?;
    assert_eq!(page, [53; SECTOR_BYTES]);
    assert!(owner.flush(current).is_err());
    Ok(())
}

#[test]
fn identical_cow_write_reuses_durable_root_only_for_the_current_writer() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let pool = Pool::create_image_with_packed_tree_pages(&path, 64 << 20, Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let current = access(shard, OLD);
    let mut input = [[7; SECTOR_BYTES], [11; SECTOR_BYTES]];
    owner.write(current, 0, input.as_flattened())?;
    let generation = store.generation()?;
    let commits = store.telemetry().commit.device_commit.count;
    owner.write_and_flush(current, 0, input.as_flattened())?;
    assert_eq!(store.generation()?, generation);
    assert_eq!(store.telemetry().commit.device_commit.count, commits);

    input[1].fill(19);
    owner.write_and_flush(current, 0, input.as_flattened())?;
    assert_eq!(store.generation()?, generation + 1);
    assert_eq!(store.telemetry().commit.device_commit.count, commits + 1);
    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    let generation = store.generation()?;
    assert!(matches!(
        owner.write_and_flush(current, 0, input.as_flattened()),
        Err(Error::Unauthorized)
    ));
    assert_eq!(store.generation()?, generation);
    drop((owner, store, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    let mut output = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, NEW), 0, output.as_flattened_mut())?;
    assert_eq!(output, input);
    owner.flush(access(shard, NEW))?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn tight_checkpoint_budget_creates_the_single_record_layout() -> Result<()> {
    use std::io::Read;

    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 3,
        ..Limits::default()
    };
    let group = volume::device::Group::create_image(dir.path().join("pool"), 128 << 20)?;
    let store = Arc::new(volume::Store::new(group, limits)?);
    let path = dir.path().join("pipeline");
    let _owner = NativeBlockShard::new(store, ShardId(3)).with_pipeline_journal(&path)?;
    let mut magic = [0; 8];
    let mut file = std::fs::File::open(path.join("pipeline"))?;
    file.read_exact(&mut magic)?;
    assert_eq!(&magic, b"GJPIPE01");
    assert_eq!(file.metadata()?.len(), 256 << 20);
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn pipeline_owner_replays_pairs_and_fences_a_reattached_writer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool.img");
    let journal = dir.path().join("pipeline");
    let choice = JournalChoice::select(Some(&journal), true)?;
    let shard = ShardId(3);
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::open(pool.raw_store(), shard, choice)?;
    assert_eq!(
        std::fs::metadata(journal.join("pipeline"))?.len(),
        (256 << 20) - 3 * volume::PAGE_BYTES as u64
    );
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let mut first = 0;
    assert!(matches!(
        owner.try_write_ready_pair(
            [
                ready(access(shard, OLD), 0, &[7; SECTOR_BYTES]),
                ready(access(shard, OLD), SECTOR_BYTES as u64, &[9; SECTOR_BYTES]),
            ],
            &mut || first += 1
        )?,
        PairApproval::BothApproved
    ));
    assert_eq!(first, 1);
    drop((owner, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::open(pool.raw_store(), shard, choice)?;
    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    assert!(matches!(
        owner.write_and_flush(access(shard, OLD), 0, &[1; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    let mut data = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, NEW), 0, data.as_flattened_mut())?;
    assert_eq!(data, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);
    let before = pool.raw_store().telemetry().commit.root_publish.count;
    owner.write_and_flush(access(shard, NEW), 0, &[17; 2 * SECTOR_BYTES])?;
    assert_eq!(
        pool.raw_store().telemetry().commit.root_publish.count,
        before
    );
    owner.read(access(shard, NEW), 0, data.as_flattened_mut())?;
    assert_eq!(data, [[17; SECTOR_BYTES], [17; SECTOR_BYTES]]);
    owner.discard(access(shard, NEW), SECTOR_BYTES as u64, SECTOR_BYTES)?;
    owner.read(access(shard, NEW), 0, data.as_flattened_mut())?;
    assert_eq!(data, [[17; SECTOR_BYTES], [0; SECTOR_BYTES]]);
    Ok(())
}

#[test]
fn failed_journal_open_leaves_owner_and_cursor_unbound() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let pool = Pool::create_image(directory.path().join("pool"), 32 << 20, Limits::default())?;
    let store = pool.raw_store();
    let path = directory.path().join("journal");
    let shard = ShardId(7);
    std::fs::write(&path, b"occupied")?;
    let before = store.generation()?;
    assert!(NativeBlockShard::open(store.clone(), shard, JournalChoice::Sector(&path)).is_err());
    assert_eq!(store.generation()?, before);
    assert!(!journal::validate_owner(&store, shard)?);
    assert!(!volume::journal::Shard::has_binding(
        &store,
        journal::SEGMENTED_BINDING
    )?);
    std::fs::remove_file(&path)?;
    let _owner = NativeBlockShard::open(store.clone(), shard, JournalChoice::Sector(&path))?;
    assert!(journal::validate_owner(&store, shard)?);
    assert!(volume::journal::Shard::has_binding(
        &store,
        journal::SEGMENTED_BINDING
    )?);
    assert_eq!(store.generation()?, before + 1);
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn pipeline_ready_pair_validates_each_volume_and_reopens_equal_offsets() -> Result<()> {
    for grouped in [false, true] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let path = dir.path().join("pipeline");
        let shard = ShardId(3);
        let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
        let store = pool.raw_store();
        if !grouped {
            journal::bind_store(&store, shard)?;
            drop(volume::journal::PipelineShard::create(
                &path,
                store.clone(),
                journal::SEGMENTED_BINDING,
                64,
            )?);
        }
        let owner = NativeBlockShard::new(store.clone(), shard).with_pipeline_journal(&path)?;
        let first = access(shard, OLD);
        let second = Access {
            volume: VolumeId([6; 16]),
            ..access(shard, NEW)
        };
        for access in [first, second] {
            owner.create_volume(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
            owner.attach(access.volume, access.owner_epoch, access.attachment)?;
        }
        assert_eq!(
            owner.ready_sector_pairing(),
            ReadySectorPairing::AtDispatch {
                cross_volume: grouped
            }
        );
        let stale = Access {
            attachment: OLD,
            ..second
        };
        assert!(matches!(
            owner.try_write_ready_pair(
                [
                    ready(first, 0, &[5; SECTOR_BYTES]),
                    ready(stale, 0, &[6; SECTOR_BYTES])
                ],
                &mut || panic!("stale pair acknowledged"),
            )?,
            PairApproval::Declined
        ));
        let mut data = [0; SECTOR_BYTES];
        owner.read(first, 0, &mut data)?;
        assert_eq!(data, [0; SECTOR_BYTES]);
        let mut callbacks = 0;
        let result = owner.try_write_ready_pair(
            [
                ready(first, 0, &[7; SECTOR_BYTES]),
                ready(second, 0, &[9; SECTOR_BYTES]),
            ],
            &mut || callbacks += 1,
        )?;
        assert_eq!(callbacks, usize::from(grouped));
        if grouped {
            assert!(matches!(result, PairApproval::BothApproved));
        } else {
            assert!(matches!(result, PairApproval::Declined));
        }
        drop((owner, store, pool));

        let pool = Pool::open(&[image], Limits::default())?;
        let owner = NativeBlockShard::new(pool.raw_store(), shard).with_pipeline_journal(&path)?;
        for (access, byte) in [(first, 7), (second, 9)] {
            owner.read(access, 0, &mut data)?;
            assert_eq!(data, [if grouped { byte } else { 0 }; SECTOR_BYTES]);
        }
    }
    Ok(())
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn pipeline_peer_failure_does_not_retract_the_first_approval() -> Result<()> {
    check_pipeline_publication_at_callback(false)?;
    check_pipeline_publication_at_callback(true)
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn pipeline_zero_write_shares_the_pending_checkpoint_with_a_tight_byte_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("pool");
    let paths = std::slice::from_ref(&image);
    let path = dir.path().join("pipeline");
    let shard = ShardId(3);
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_pipeline_journal(&path)?;
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    drop((owner, pool));

    let limits = Limits {
        max_write_bytes: SECTOR_BYTES + 256,
        ..Limits::default()
    };
    let pool = Pool::open(paths, limits.clone())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard).with_pipeline_journal(&path)?;
    let old = access(shard, OLD);
    let before = store.generation()?;
    owner.write_and_flush(old, 0, &[7; SECTOR_BYTES])?;
    owner.write_and_flush(old, SECTOR_BYTES as u64, &[9; SECTOR_BYTES])?;
    assert_eq!(store.generation()?, before);
    owner.write_and_flush(old, 0, &[0; SECTOR_BYTES])?;
    assert_eq!(store.generation()? - before, 1);
    drop((owner, store, pool));

    let pool = Pool::open(paths, limits)?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_pipeline_journal(&path)?;
    let mut data = [[0; SECTOR_BYTES]; 2];
    owner.read(old, 0, &mut data[0])?;
    owner.read(old, SECTOR_BYTES as u64, &mut data[1])?;
    assert_eq!(data, [[0; SECTOR_BYTES], [9; SECTOR_BYTES]]);
    Ok(())
}

#[cfg(feature = "journal-pipeline-experiment")]
fn check_pipeline_publication_at_callback(grouped: bool) -> Result<()> {
    use volume::device::{FaultAction, FaultInjection};
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("pool");
    let path = dir.path().join("pipeline");
    let shard = ShardId(3);
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let store = pool.raw_store();
    if !grouped {
        journal::bind_store(&store, shard)?;
        drop(volume::journal::PipelineShard::create(
            &path,
            store.clone(),
            journal::SEGMENTED_BINDING,
            64,
        )?);
    }
    let owner = NativeBlockShard::new(store.clone(), shard).with_pipeline_journal(&path)?;
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let mut acked = false;
    let result = owner.try_write_ready_pair(
        [
            ready(access(shard, OLD), 0, &[7; SECTOR_BYTES]),
            ready(access(shard, OLD), SECTOR_BYTES as u64, &[9; SECTOR_BYTES]),
        ],
        &mut || {
            acked = true;
            let mut tx = store.begin_write().unwrap();
            tx.inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            }))
            .unwrap();
            tx.put(b"unrelated", b"interrupted").unwrap();
            assert!(tx.commit().is_err());
        },
    );
    assert!(acked);
    if grouped {
        assert!(matches!(result?, PairApproval::BothApproved));
    } else {
        assert!(matches!(
            result?,
            PairApproval::FirstApproved {
                second_error: Error::OutcomeUnknown(_)
            }
        ));
    }
    assert_eq!(store.activity().journal_appends, 0);
    drop((owner, store, pool));

    let pool = Pool::open(&[image], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_pipeline_journal(&path)?;
    let mut data = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, OLD), 0, data.as_flattened_mut())?;
    assert_eq!(
        data,
        [
            [7; SECTOR_BYTES],
            [if grouped { 9 } else { 0 }; SECTOR_BYTES]
        ]
    );
    Ok(())
}

#[test]
fn native_sector_journal_preserves_wide_writes_and_persistent_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("pool");
    let journal = dir.path().join("sector-journal");
    let choice = JournalChoice::select(Some(&journal), false)?;
    let shard = ShardId(3);
    let old_access = access(shard, OLD);
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let owner =
        NativeBlockShard::open(pool.raw_store(), shard, choice)?.with_projected_checkpoint();
    owner.create_volume(VOLUME, EPOCH, (SECTOR_BYTES * 4) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let cow = NativeBlockShard::new(pool.raw_store(), shard);
    assert!(cow.flush(old_access).is_err());
    assert!(cow.write(old_access, 0, &[99; SECTOR_BYTES]).is_err());
    owner.write(old_access, 0, &[3; SECTOR_BYTES * 2])?;

    let generation = pool.raw_store().generation()?;
    owner.write(old_access, 0, &[7; SECTOR_BYTES])?;
    assert_eq!(pool.raw_store().generation()?, generation);
    owner.discard(old_access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
    for value in 1..=96 {
        owner.write(
            old_access,
            (SECTOR_BYTES * 2) as u64,
            &[value; SECTOR_BYTES],
        )?;
        if value == 30 {
            assert_eq!(
                owner.journal.as_ref().unwrap().index.pending_approvals()?,
                32
            );
            assert_eq!(pool.raw_store().generation()?, generation);
        }
        if value == 31 {
            assert_eq!(
                owner.journal.as_ref().unwrap().index.pending_approvals()?,
                1
            );
            assert_eq!(pool.raw_store().generation()?, generation + 1);
        }
    }
    assert!(pool.raw_store().generation()? > generation);
    owner.flush(old_access)?;
    drop((cow, owner));
    pool.drain(Duration::from_secs(2))?;
    assert!(crate::gc::repack_indexed(&pool)?.free_segments > 0);
    drop(pool);

    let pool = Pool::open(&[image], Limits::default())?;
    let missing_journal = dir.path().join("missing");
    assert!(
        NativeBlockShard::open(
            pool.raw_store(),
            shard,
            JournalChoice::Sector(&missing_journal)
        )
        .is_err()
    );
    let owner = NativeBlockShard::open(pool.raw_store(), shard, choice)?;
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert!(owner.flush(old_access).is_err());
    assert!(owner.write(old_access, 0, &[99; SECTOR_BYTES]).is_err());
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut observed = [[0; SECTOR_BYTES]; 3];
    owner.read(access(shard, NEW), 0, observed.as_flattened_mut())?;
    assert_eq!(
        observed,
        [[7; SECTOR_BYTES], [0; SECTOR_BYTES], [96; SECTOR_BYTES]]
    );

    owner.write(access(shard, NEW), 0, &[11; SECTOR_BYTES * 2])?;
    owner.discard(
        access(shard, NEW),
        (SECTOR_BYTES * 2) as u64,
        SECTOR_BYTES * 2,
    )?;
    owner.read(access(shard, NEW), 0, observed.as_flattened_mut())?;
    assert_eq!(
        observed,
        [[11; SECTOR_BYTES], [11; SECTOR_BYTES], [0; SECTOR_BYTES]]
    );
    Ok(())
}

#[test]
fn background_checkpoint_keeps_a_prefix_after_the_live_window_grows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("pool"), 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard)
        .with_sector_journal(&dir.path().join("sectors"))?
        .with_background_checkpoint();
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let access = access(shard, OLD);
    for value in 1..=40 {
        owner.write(access, 0, &[value; SECTOR_BYTES])?;
    }
    let request = owner.admin_gate()?;
    assert!(owner.background_checkpoint_due());
    assert_eq!(owner.try_sector_publication_sequences(), Some((40, 0)));
    owner.checkpoint_background()?;
    assert!(!owner.background_checkpoint_due());
    assert_eq!(owner.try_sector_publication_sequences(), Some((40, 28)));
    drop(request);
    owner.flush(access)?;
    let mut data = [0; SECTOR_BYTES];
    owner.read(access, 0, &mut data)?;
    assert_eq!(data, [40; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn background_checkpoint_recovers_when_pending_window_outgrows_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("pool"), 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard)
        .with_sector_journal(&dir.path().join("sectors"))?
        .with_background_checkpoint();
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let access = access(shard, OLD);
    let key = owner.access_scope(access)?.sector(0);
    let index = &owner.journal.as_ref().unwrap().index;
    for value in 1..=40 {
        index.put(&key, &[value; SECTOR_BYTES])?;
    }
    assert!(owner.background_checkpoint_due());
    owner.checkpoint_background()?;
    assert_eq!(index.pending_approvals()?, 8);
    assert!(!owner.background_checkpoint_due());
    let mut body = [0; SECTOR_BYTES];
    owner.read(access, 0, &mut body)?;
    assert_eq!(body, [40; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn full_window_fallback_stages_the_suffix_before_the_next_approval() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("pool"), 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard)
        .with_sector_journal(&dir.path().join("sectors"))?
        .with_background_checkpoint();
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let access = access(shard, OLD);
    let key = owner.access_scope(access)?.sector(0);
    let journal = owner.journal.as_ref().unwrap();
    // Restore a full window without an in-memory prepared cut.
    for value in 1..=volume::journal::SLOTS as u8 {
        journal.index.put(&key, &[value; SECTOR_BYTES])?;
    }
    owner.write(access, 0, &[65; SECTOR_BYTES])?;
    assert_eq!(journal.index.pending_approvals()?, 33);
    owner.checkpoint_background()?;
    assert_eq!(journal.index.pending_approvals()?, 1);
    let mut data = [0; SECTOR_BYTES];
    owner.read(access, 0, &mut data)?;
    assert_eq!(data, [65; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn cow_peer_claim_waits_for_the_writer_and_recovers_both_sectors() -> Result<()> {
    use std::{os::unix::process::ExitStatusExt, process::Command};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block");
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "block::tests::cow_peer_claim_crash_child",
            "--ignored",
        ])
        .env("GAMJA_COW_PEER_FIXTURE", &path)
        .status()?;
    assert_eq!(status.signal(), Some(9));

    let shard = ShardId(3);
    let pool = Pool::open(&[path.clone()], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let mut read = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, OLD), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);
    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    drop((owner, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let stale = access(shard, OLD);
    let before = owner.store.generation()?;
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(stale, 0, 11), &mut || {
        Some(buffered(stale, SECTOR_BYTES as u64, 13))
    });
    assert!(matches!(first, Err(Error::Unauthorized)));
    assert!(matches!(peer, Some(Err(Error::Unauthorized))));
    assert_eq!(owner.store.generation()?, before);
    owner.read(access(shard, NEW), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);

    owner.store.drain(Duration::from_secs(1))?;
    let current = access(shard, NEW);
    let mut claims = 0;
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(current, 0, 11), &mut || {
        claims += 1;
        Some(buffered(current, SECTOR_BYTES as u64, 13))
    });
    assert_eq!(claims, 1);
    assert!(matches!(first, Err(Error::ResourceExhausted(_))));
    assert!(matches!(peer, Some(Err(Error::ResourceExhausted(_)))));
    Ok(())
}

#[test]
#[ignore = "child process for SIGKILL after a shared COW approval"]
fn cow_peer_claim_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_COW_PEER_FIXTURE") else {
        return Ok(());
    };
    let pool = Pool::create_image(path, 64 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let capacity = 2 * SECTOR_BYTES as u64;
    owner.create_volume(VOLUME, EPOCH, capacity)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    assert_eq!(owner.ready_sector_pairing(), ReadySectorPairing::AtWriter);
    let access = access(shard, OLD);

    for bad_first in [false, true] {
        let before = owner.store.generation()?;
        let (first, second) = if bad_first {
            (capacity, 0)
        } else {
            (0, capacity)
        };
        let (first, peer) = owner
            .write_and_claim_ready_peer(buffered(access, first, 4), &mut || {
                Some(buffered(access, second, 5))
            });
        let (valid, invalid) = if bad_first {
            (peer.unwrap(), first)
        } else {
            (first, peer.unwrap())
        };
        valid?;
        assert!(matches!(invalid, Err(Error::InvalidArgument(_))));
        assert_eq!(owner.store.generation()?, before + 1);
    }

    let before = owner.store.generation()?;
    let peer = std::sync::Mutex::new(None);
    std::thread::scope(|threads| -> Result<()> {
        let writer = owner.store.begin_write()?;
        let request = threads.spawn(|| {
            owner.write_and_claim_ready_peer(buffered(access, 0, 7), &mut || {
                peer.lock().unwrap().take()
            })
        });
        let until = std::time::Instant::now() + Duration::from_secs(1);
        while owner.store.activity().write_waiters == 0 {
            assert!(std::time::Instant::now() < until, "COW writer did not wait");
            std::thread::yield_now();
        }
        *peer.lock().unwrap() = Some(buffered(access, SECTOR_BYTES as u64, 9));
        writer.abort()?;
        let (first, second) = request.join().unwrap();
        first?;
        second.expect("waiting writer did not claim its peer")?;
        Ok(())
    })?;
    assert_eq!(owner.store.generation()?, before + 1);
    std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status()?;
    panic!("crash fixture survived SIGKILL");
}

fn buffered(access: Access, offset: u64, value: u8) -> BufferedSectorWrite {
    BufferedSectorWrite {
        access,
        offset,
        body: bytes::Bytes::from(vec![value; SECTOR_BYTES]),
    }
}

#[test]
fn buffered_writes_share_a_commit_and_revalidate_the_durable_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block.img");
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let access = access(shard, OLD);
    for detach in [false, true] {
        let before = owner.store.generation()?;
        let mut writer = owner.store.begin_write()?;
        std::thread::scope(|threads| -> Result<()> {
            let wait_for = |expected| {
                let until = std::time::Instant::now() + Duration::from_secs(1);
                while owner.pairs.as_ref().unwrap().waiting() != expected {
                    assert!(std::time::Instant::now() < until, "block pair did not form");
                    std::thread::yield_now();
                }
            };
            let first = threads.spawn(|| {
                owner.write_buffered(
                    access,
                    0,
                    bytes::Bytes::from(vec![if detach { 11 } else { 7 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, false));
            let second = threads.spawn(|| {
                owner.write_buffered(
                    access,
                    SECTOR_BYTES as u64,
                    bytes::Bytes::from(vec![if detach { 13 } else { 9 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, true));
            if detach {
                let scope = owner.access_scope(access)?;
                let mut state = load(writer.get(scope.key())?)?;
                state.status = Status::Detached;
                writer.put(scope.key(), &state.encode())?;
                writer.commit()?;
                assert!(matches!(first.join().unwrap(), Err(Error::Unauthorized)));
                assert!(matches!(second.join().unwrap(), Err(Error::Unauthorized)));
            } else {
                writer.abort()?;
                first.join().unwrap()?;
                second.join().unwrap()?;
                owner.flush(access)?;
            }
            Ok(())
        })?;
        assert_eq!(owner.store.generation()?, before + 1);
    }
    drop((owner, pool));
    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    assert!(owner.flush(access).is_err());
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut data = [0; SECTOR_BYTES * 2];
    owner.read(super::tests::access(shard, NEW), 0, &mut data)?;
    assert_eq!(data[..SECTOR_BYTES], [7; SECTOR_BYTES]);
    assert_eq!(data[SECTOR_BYTES..], [9; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn cow_pair_shares_publication_across_volumes_and_checks_both_fences() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block.img");
    let pool = Pool::create_image_with_packed_tree_pages(&path, 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_cross_volume_coalescing();
    let first = access(shard, OLD);
    let second = Access {
        volume: VolumeId([6; 16]),
        ..access(shard, NEW)
    };
    for request in [first, second] {
        owner.create_volume(request.volume, request.owner_epoch, SECTOR_BYTES as u64)?;
        owner.attach(request.volume, request.owner_epoch, request.attachment)?;
    }
    for request in [first, second] {
        owner.write(request, 0, &[2; SECTOR_BYTES])?;
    }
    let individual_before = owner.store.telemetry().commit;
    for request in [first, second] {
        owner.write(request, 0, &[4; SECTOR_BYTES])?;
    }
    let individual_after = owner.store.telemetry().commit;
    let individual_bytes =
        individual_after.io.write_completed_bytes - individual_before.io.write_completed_bytes;
    assert_eq!(
        individual_after.device_commit.count - individual_before.device_commit.count,
        2
    );
    let paired_before = owner.store.telemetry().commit;
    for stale in [false, true] {
        let before = owner.store.generation()?;
        let held = owner.store.begin_write()?;
        let peer = if stale {
            Access {
                attachment: OLD,
                ..second
            }
        } else {
            second
        };
        std::thread::scope(|threads| -> Result<()> {
            let wait_for = |expected| {
                let until = std::time::Instant::now() + Duration::from_secs(1);
                while owner.pairs.as_ref().unwrap().waiting() != expected {
                    assert!(
                        std::time::Instant::now() < until,
                        "cross-volume pair did not form"
                    );
                    std::thread::yield_now();
                }
            };
            let leader = threads.spawn(|| {
                owner.write_buffered(
                    first,
                    0,
                    bytes::Bytes::from(vec![if stale { 13 } else { 7 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, false));
            let follower = threads.spawn(|| {
                owner.write_buffered(
                    peer,
                    0,
                    bytes::Bytes::from(vec![if stale { 17 } else { 9 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, true));
            held.abort()?;
            leader.join().unwrap()?;
            if stale {
                assert!(matches!(follower.join().unwrap(), Err(Error::Unauthorized)));
            } else {
                follower.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(owner.store.generation()?, before + 1);
        if !stale {
            let after = owner.store.telemetry().commit;
            let paired_bytes =
                after.io.write_completed_bytes - paired_before.io.write_completed_bytes;
            assert_eq!(
                after.device_commit.count - paired_before.device_commit.count,
                1
            );
            assert!(paired_bytes < individual_bytes);
            eprintln!(
                "cow_pair_bytes separate={individual_bytes} shared={paired_bytes} separate_commits=2 shared_commits=1"
            );
        }
    }
    drop((owner, pool));
    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    let mut bytes = [0; SECTOR_BYTES];
    owner.read(first, 0, &mut bytes)?;
    assert_eq!(bytes, [13; SECTOR_BYTES]);
    owner.read(second, 0, &mut bytes)?;
    assert_eq!(bytes, [9; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn buffered_sector_pair_shares_one_approval_and_reopens_both_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool");
    let journal = dir.path().join("sector-journal");
    let limits = Limits {
        max_write_operations: 4,
        ..Limits::default()
    };
    let shard = ShardId(3);
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_sector_journal(&journal)?;
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    drop((owner, pool));

    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard)
        .with_sector_journal(&journal)?
        .with_coalesced_writes();
    let old = access(shard, OLD);
    let gate = owner.admin_gate()?;
    std::thread::scope(|threads| -> Result<()> {
        let lane = owner.pairs.as_ref().unwrap();
        let wait_for = |expected| {
            let until = std::time::Instant::now() + Duration::from_secs(1);
            while lane.waiting() != expected {
                assert!(std::time::Instant::now() < until);
                std::thread::yield_now();
            }
        };
        let left = threads.spawn(|| owner.write_buffered(old, 0, vec![7; SECTOR_BYTES].into()));
        wait_for((true, false));
        let right = threads
            .spawn(|| owner.write_buffered(old, SECTOR_BYTES as u64, vec![9; SECTOR_BYTES].into()));
        wait_for((true, true));
        drop(gate);
        left.join().unwrap()?;
        right.join().unwrap()
    })?;
    assert_eq!(
        owner.journal.as_ref().unwrap().index.pending_approvals()?,
        1
    );
    owner.flush(old)?;
    drop((owner, pool));

    let pool = Pool::open(&[path], limits)?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_sector_journal(&journal)?;
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert!(owner.flush(old).is_err());
    assert!(matches!(
        owner.write_buffered(old, 0, vec![99; SECTOR_BYTES].into()),
        Err(Error::Unauthorized)
    ));
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut data = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, NEW), 0, data.as_flattened_mut())?;
    assert_eq!(data, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);
    {
        let _gate = owner.admin_gate()?;
        let index = &owner.journal.as_ref().unwrap().index;
        let scope = owner.access_scope(access(shard, NEW))?;
        index.put_pair([
            (&scope.sector(0), &[17; SECTOR_BYTES]),
            (&scope.sector(1), &[19; SECTOR_BYTES]),
        ])?;
        assert_eq!(index.pending_approvals()?, 2);
    }
    owner.reclaim_sector_segments()?;
    owner.read(access(shard, NEW), 0, data.as_flattened_mut())?;
    assert_eq!(data, [[17; SECTOR_BYTES], [19; SECTOR_BYTES]]);
    Ok(())
}

fn access(shard: ShardId, attachment: Attachment) -> Access {
    Access {
        volume: VOLUME,
        shard,
        owner_epoch: EPOCH,
        attachment,
    }
}

#[cfg(feature = "journal-pipeline-experiment")]
fn ready(access: Access, offset: u64, bytes: &[u8]) -> ReadySectorWrite<'_> {
    ReadySectorWrite {
        access,
        offset,
        bytes,
    }
}

fn create(path: &Path, shard: ShardId, layout: &VolumeLayout) -> Result<NativeBlockShard> {
    let pool = Pool::create_image(path, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, layout.shard_bytes(shard).unwrap())?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    Ok(owner)
}

#[test]
fn journal_reuses_scope_only_at_the_same_root_and_fences_a_reattached_writer() -> Result<()> {
    check_journal_scope_cache(false)
}

#[test]
#[cfg(feature = "journal-pipeline-experiment")]
fn pipeline_reuses_scope_only_at_the_same_root_and_fences_a_reattached_writer() -> Result<()> {
    check_journal_scope_cache(true)
}

fn check_journal_scope_cache(pipeline: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        cache_bytes: 0,
        max_read_views: 1,
        ..Limits::default()
    };
    let pool = Pool::create_image(dir.path().join("block.img"), 128 << 20, limits)?;
    let store = pool.raw_store();
    let shard = ShardId(3);
    let path = dir.path().join("journal");
    let journal = JournalChoice::select(Some(&path), pipeline)?;
    let owner = NativeBlockShard::open(store.clone(), shard, journal)?;
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let old = access(shard, OLD);
    let other = VolumeId([6; 16]);
    owner.create_volume(other, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(other, EPOCH, NEW)?;
    owner.flush(old)?;
    assert!(matches!(
        owner.flush(Access {
            volume: other,
            ..old
        }),
        Err(Error::Unauthorized)
    ));
    let reads = store.telemetry().reads;
    owner.write_and_flush(old, 0, &[5; SECTOR_BYTES])?;
    owner.write_and_flush(old, 0, &[7; SECTOR_BYTES])?;
    assert_eq!(store.telemetry().reads, reads + 1);

    store.transaction(|tx| tx.put(b"unrelated", b"new root"))?;
    let reads = store.telemetry().reads;
    owner.flush(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);
    owner.flush(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);

    let remaining = store.limits().memory_bytes - store.budget_stats().used_bytes;
    let held = store.reserve_memory(remaining - SECTOR_BYTES)?;
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    owner.flush(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);
    drop(held);

    let view = store.snapshot()?;
    assert!(matches!(
        owner.flush(old),
        Err(Error::ResourceExhausted(message)) if message == "raw read-view limit reached"
    ));
    drop(view);

    let writer = store.begin_write()?;
    std::thread::scope(|threads| {
        let (sent, flushed) = std::sync::mpsc::channel();
        let owner = &owner;
        threads.spawn(move || sent.send(owner.flush(old)).unwrap());
        let result = flushed.recv_timeout(std::time::Duration::from_secs(2));
        drop(writer);
        result.expect("cached fence must not wait for the unrelated writer")
    })?;

    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    assert!(matches!(
        owner.write_and_flush(old, 0, &[9; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(owner.flush(old), Err(Error::Unauthorized)));
    let mut output = [0; SECTOR_BYTES];
    owner.read(access(shard, NEW), 0, &mut output)?;
    assert_eq!(output, [7; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn flush_checks_the_published_fence_while_an_unrelated_writer_is_open() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard = ShardId(3);
    let pool = Pool::create_image(dir.path().join("block.img"), 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let alias = NativeBlockShard::new(owner.store.clone(), shard);
    owner.write(access(shard, OLD), 0, &[7; SECTOR_BYTES])?;
    std::thread::scope(|scope| {
        let (began, admitted) = std::sync::mpsc::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let writer = scope.spawn(move || {
            owner.store.transaction_wait(WRITE_WAIT, |tx| {
                tx.put(b"unrelated", b"entry")?;
                began.send(()).unwrap();
                waiting.recv().unwrap();
                Ok(())
            })
        });
        admitted.recv().unwrap();
        let before = alias.store.telemetry().commit.io;
        let flushed = alias.flush(access(shard, OLD));
        let after = alias.store.telemetry().commit.io;
        release.send(()).unwrap();
        writer.join().unwrap()?;
        assert_eq!(after.flush_calls, before.flush_calls);
        assert_eq!(after.write_calls, before.write_calls);
        flushed
    })?;
    alias.detach(VOLUME, EPOCH, OLD)?;
    assert!(alias.flush(access(shard, OLD)).is_err());
    Ok(())
}

#[test]
fn stripes_survive_reopen_and_the_expired_writer_cannot_overwrite_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let first = ShardId(1);
    let second = ShardId(3);
    let paths = [dir.path().join("first.img"), dir.path().join("second.img")];
    let layout = VolumeLayout::new(
        VOLUME,
        (SECTOR_BYTES * 6) as u64,
        (SECTOR_BYTES * 2) as u64,
        vec![first, second],
    )?;
    let owners = [
        create(&paths[0], first, &layout)?,
        create(&paths[1], second, &layout)?,
    ];
    let mut input = vec![0; SECTOR_BYTES * 3];
    for (i, sector) in input
        .as_chunks_mut::<SECTOR_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        sector.fill(i as u8 + 1);
    }
    for span in layout.segments(SECTOR_BYTES as u64, input.len())? {
        let owner = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        owner.write(
            access(span.shard, OLD),
            span.offset,
            &input[span.buffer_offset..][..span.len],
        )?;
        owner.flush(access(span.shard, OLD))?;
    }
    assert!(owners[0].attach(VOLUME, EPOCH, NEW).is_err());
    for (owner, shard) in owners.iter().zip([first, second]) {
        owner.detach(VOLUME, EPOCH, OLD)?;
        owner.detach(VOLUME, EPOCH, OLD)?;
        assert!(owner.attach(VOLUME, EPOCH, OLD).is_err());
        assert!(owner.flush(access(shard, OLD)).is_err());
        owner.attach(VOLUME, EPOCH, NEW)?;
        owner.attach(VOLUME, EPOCH, NEW)?;
    }
    drop(owners);

    let first_pool = Pool::open(&[paths[0].clone()], Limits::default())?;
    let second_pool = Pool::open(&[paths[1].clone()], Limits::default())?;
    let owners = [
        NativeBlockShard::new(first_pool.raw_store(), first),
        NativeBlockShard::new(second_pool.raw_store(), second),
    ];
    let mut output = vec![0xFF; layout.size() as usize];
    for span in layout.segments(0, output.len())? {
        let owner = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        owner.read(
            access(span.shard, NEW),
            span.offset,
            &mut output[span.buffer_offset..][..span.len],
        )?;
    }
    assert!(output[..SECTOR_BYTES].iter().all(|&byte| byte == 0));
    assert_eq!(&output[SECTOR_BYTES..SECTOR_BYTES * 4], &input);
    assert!(output[SECTOR_BYTES * 4..].iter().all(|&byte| byte == 0));
    assert!(
        owners[0]
            .write(access(first, OLD), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(second, NEW), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(first, NEW), u64::MAX, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[1]
            .write(
                access(second, NEW),
                SECTOR_BYTES as u64,
                &input[..SECTOR_BYTES * 2]
            )
            .is_err()
    );
    let mut sector = [0; SECTOR_BYTES];
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert!(sector.iter().all(|&byte| byte == 3));
    owners[1].discard(access(second, NEW), SECTOR_BYTES as u64, SECTOR_BYTES)?;
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert_eq!(sector, [0; SECTOR_BYTES]);

    owners[1].detach(VOLUME, EPOCH, NEW)?;
    owners[1].retire_volume(VOLUME, EPOCH)?;
    drop(owners);
    drop(second_pool);
    let second_pool = Pool::open(&[paths[1].clone()], Limits::default())?;
    let owner = NativeBlockShard::new(second_pool.raw_store(), second);
    assert!(
        owner
            .attach(
                VOLUME,
                EPOCH,
                Attachment {
                    generation: 3,
                    writer: [7; 16]
                }
            )
            .is_err()
    );
    assert!(
        owner
            .create_volume(VOLUME, OwnerEpoch(8), (SECTOR_BYTES * 2) as u64)
            .is_err()
    );
    Ok(())
}

fn fill_block_metadata(path: &Path) -> Result<()> {
    use volume::{PAGE_BYTES, SEGMENT_BYTES, device::Group};

    let shard = ShardId(3);
    let pool = Pool::create_image_with_packed_tree_pages(
        path,
        (512 << 10) + 4 * SEGMENT_BYTES,
        Limits::default(),
    )?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.create_volume(VolumeId([6; 16]), EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    owner.write_and_flush(access(shard, OLD), 0, &[7; SECTOR_BYTES])?;
    drop((owner, pool));

    // Fill the ordinary metadata allocation without replacing the acknowledged tree.
    let mut group = Group::open(&[path.to_path_buf()])?;
    let root = group.root();
    loop {
        match group.append_page(&[0; PAGE_BYTES]) {
            Ok(_) => {}
            Err(error) if error.is_segment_reserve_exhausted() => break,
            Err(error) => return Err(error),
        }
    }
    assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
    group.commit(root)?;
    Ok(())
}

#[test]
fn block_revoke_can_publish_after_normal_metadata_reserve_is_reached() -> Result<()> {
    use contracts::block::BlockAdmin;
    use volume::{PAGE_BYTES, SEGMENT_BYTES, device::Group};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    let absent = VolumeId([6; 16]);
    fill_block_metadata(&path)?;

    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    assert!(matches!(
        owner.detach(VOLUME, EPOCH, NEW),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        owner.detach(VOLUME, OwnerEpoch(EPOCH.0 + 1), OLD),
        Err(Error::Conflict(_))
    ));
    let full = owner
        .write_and_flush(current, 0, &[8; SECTOR_BYTES])
        .unwrap_err();
    assert!(full.is_segment_reserve_exhausted(), "{full}");
    assert_eq!(store.generation()?, generation);
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert_eq!(store.generation()?, generation + 1);
    // Ordinary writes cannot borrow remaining pages of the new fence cursor.
    assert!(
        store
            .transaction(|tx| tx.put(b"ordinary", b"value"))
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    drop((owner, store, pool));

    let group = Group::open(std::slice::from_ref(&path))?;
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    drop(group);
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    assert!(matches!(
        owner.write_and_flush(current, 0, &[9; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        store
            .get(&Scope::new(shard, VOLUME)?.sector(0))?
            .unwrap()
            .as_ref(),
        &[7; SECTOR_BYTES]
    );
    assert!(
        store
            .transaction(|tx| tx.put(b"ordinary-after-reopen", b"value"))
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert_eq!(store.generation()?, generation);
    // Revoke must also fence a grant that arrived at other owners but not this one.
    owner.revoke(absent, EPOCH, NEW)?;
    assert!(matches!(
        owner.grant(absent, EPOCH, NEW),
        Err(Error::Conflict(_))
    ));
    drop((owner, store, pool));
    let mut group = Group::open(std::slice::from_ref(&path))?;
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    // Populate the ordinary headroom cache before exercising reclamation.
    assert!(
        group
            .append_page(&[0; PAGE_BYTES])
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    assert!(group.collect_segments(|_, _| Ok(()))?.free_segments >= 1);
    group.append_page(&[0; PAGE_BYTES])?;
    group.rollback_uncommitted()?;
    drop(group);

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut page = [0; SECTOR_BYTES];
    owner.read(access(shard, NEW), 0, &mut page)?;
    assert_eq!(page, [7; SECTOR_BYTES]);
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}

#[test]
fn block_revoke_on_legacy_full_group_does_not_spend_the_collection_extent() -> Result<()> {
    use volume::{PAGE_BYTES, SEGMENT_BYTES};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    fill_block_metadata(&path)?;

    // Recreate the old allocator's geometry: one empty extent and a full metadata cursor.
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    store.drain(WRITE_WAIT)?;
    store.maintenance(|session| {
        let group = session.group();
        let root = group.root();
        for _ in 0..(SEGMENT_BYTES as usize / PAGE_BYTES - 1) {
            group.append_page(&[0; PAGE_BYTES])?;
        }
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 1);
        group.commit(root)?;
        Ok(())
    })?;
    drop((store, pool));

    for _ in 0..2 {
        let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
        let store = pool.raw_store();
        let owner = NativeBlockShard::new(store.clone(), shard);
        let before = store.generation()?;
        assert!(
            owner
                .detach(VOLUME, EPOCH, OLD)
                .unwrap_err()
                .is_segment_reserve_exhausted()
        );
        assert_eq!(store.generation()?, before);
        // An unsuccessful revoke must leave this exact writer and its acknowledged data intact.
        let mut page = [0; SECTOR_BYTES];
        owner.read(current, 0, &mut page)?;
        assert_eq!(page, [7; SECTOR_BYTES]);
    }
    Ok(())
}

#[test]
fn block_revoke_does_not_acknowledge_a_failed_reserve_write() -> Result<()> {
    use volume::device::{FaultAction, FaultInjection};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    fill_block_metadata(&path)?;

    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    let failure = owner.change_state(VOLUME, EPOCH, WriterTransition::Revoke, |state, _, tx| {
        assert_eq!(state.attachment, OLD);
        state.status = Status::Detached;
        // The first write opens the revocation extent at the ordinary reserve boundary.
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        Ok(true)
    });
    assert!(
        matches!(failure, Err(Error::Io(_) | Error::OutcomeUnknown(_))),
        "{failure:?}"
    );
    assert!(store.is_fenced());
    drop((owner, store, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    assert_eq!(store.generation()?, generation);
    let mut page = [0; SECTOR_BYTES];
    owner.read(current, 0, &mut page)?;
    assert_eq!(page, [7; SECTOR_BYTES]);
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}
