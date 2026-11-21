use contracts::MetadataPort;
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::Pool;
use std::{fs, time::Duration};
use volume::Limits;

#[test]
fn s3_and_block_checkpoint_commit_one_root_and_recover_both() -> Result<()> {
    use contracts::{
        block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use pool::block::NativeBlockShard;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool");
    let sectors = dir.path().join("sectors");
    let mut pool = Pool::create_image(&path, 256 << 20, Limits::default())?;
    pool.enable_object_journal()?;
    let access = Access {
        volume: VolumeId([7; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [3; 16],
        },
    };
    let block = NativeBlockShard::new(pool.raw_store(), access.shard)
        .with_sector_journal(&sectors)?
        .with_checkpoint_with_s3();
    block.create_volume(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
    block.attach(access.volume, access.owner_epoch, access.attachment)?;
    let before = pool.raw_store().generation()?;
    for value in 1..=29 {
        block.write(access, 0, &[value; SECTOR_BYTES])?;
    }
    block.flush(access)?;
    let object = pool.user_objects().put_object_bytes(
        DatasetId(7),
        "shared",
        &[9; 65536],
        ObjectCondition::Missing,
        &[],
    )?;
    assert_eq!(pool.raw_store().generation()?, before);
    assert_eq!(
        pool.checkpoint_object_journal_with_block(Some(&block), None)?,
        1
    );
    assert_eq!(block.shared_checkpoint_count(), 1);
    assert_eq!(pool.raw_store().generation()?, before + 1);
    drop((block, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let block =
        NativeBlockShard::new(pool.raw_store(), access.shard).with_sector_journal(&sectors)?;
    let mut page = [0; SECTOR_BYTES];
    block.read(access, 0, &mut page)?;
    assert_eq!(page, [29; SECTOR_BYTES]);
    assert!(pool.metadata().head(DatasetId(7), "shared").is_ok());
    assert_eq!(
        pool.user_objects().head_object(DatasetId(7), "shared")?,
        object
    );
    Ok(())
}

#[test]
fn journal_acknowledges_before_cow_and_recovery_preserves_identity_through_gc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pool");
    let limits = Limits::default();
    let mut pool = Pool::create_image(&path, 256 << 20, limits.clone())?;
    pool.enable_object_journal()?;
    let dataset = DatasetId(7);
    let body = vec![19; 1 << 20];
    let duplicate = vec![37; 1 << 20];
    let objects = pool.user_objects();
    let initial = pool.raw_store().generation()?;
    let first =
        objects.put_object_bytes(dataset, "key", &body, ObjectCondition::Missing, b"meta")?;
    let pinned = objects.open_read(dataset, "key").unwrap()?;
    assert_eq!(pinned.object, first);
    assert!(matches!(
        objects.put_object_bytes(dataset, "key", &[], ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    let latest = objects.put_object_bytes(
        dataset,
        "key",
        &duplicate,
        ObjectCondition::Version(first.version),
        b"new metadata",
    )?;
    let other =
        objects.put_object_bytes(dataset, "other", &duplicate, ObjectCondition::Any, &[])?;
    assert_eq!(objects.head_object(dataset, "key")?, latest);
    assert_eq!(pool.raw_store().generation()?, initial);
    assert!(matches!(
        pool.metadata().head(dataset, "key"),
        Err(Error::NotFound)
    ));
    let mut stored = Vec::new();
    pinned.body.copy(64, 128, &mut stored)?;
    assert_eq!(stored, body[64..192]);
    // Simulate abrupt owner loss with every accepted object still outside the COW root.
    drop(objects);
    drop(pool);

    let owner = Pool::open_for_physical_maintenance(std::slice::from_ref(&path), limits.clone())?;
    assert!(matches!(
        pool::gc::collect(&owner, Default::default()),
        Err(Error::Conflict(_))
    ));
    pool::gc::sweep_indexed(&owner)?;
    drop(owner);

    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.user_objects();
    assert_eq!(objects.head_object(dataset, "key")?, latest);
    assert_eq!(objects.head_object(dataset, "other")?, other);
    assert_eq!(
        objects.list_objects(dataset, "", None, 10)?.objects.len(),
        2
    );
    let receipt = |info: &model::ObjectInfo| match &info.reference {
        model::ObjectReference::Blob(receipt) => receipt.clone(),
        _ => panic!("expected Blob"),
    };
    let mut left = pool.blob().manifest(&receipt(&latest))?;
    let mut right = pool.blob().manifest(&receipt(&other))?;
    assert_eq!(
        left.next_chunk()?.unwrap().handle,
        right.next_chunk()?.unwrap().handle
    );
    let mut selected = pool.blob().manifest(&receipt(&latest))?;
    let handle = selected.next_chunk()?.unwrap().handle;
    assert!(volume::journal::is_segment_address(
        selected.locator(handle)?.address
    ));
    drop(selected);
    drop(left);
    drop(right);
    let dedup = objects.put_object(
        dataset,
        "streamed",
        &mut duplicate.as_slice(),
        ObjectCondition::Missing,
        b"same chunks",
    )?;
    let pending = objects.open_read(dataset, "streamed").unwrap()?;
    assert_eq!(pending.object, dedup);
    let mut bytes = Vec::new();
    pending.body.copy(0, dedup.size, &mut bytes)?;
    assert_eq!(bytes, duplicate);
    objects.delete_object(dataset, "key", ObjectCondition::Version(latest.version))?;
    drop(objects);
    pool.drain(Duration::from_secs(5))?;
    pool.drain(Duration::from_secs(5))?;
    pool::gc::collect(
        &pool,
        pool::gc::Options {
            relocate_below_percent: 0,
            ..Default::default()
        },
    )?;
    let mut instances = fs::read_dir(dir.path().join("pool.s3-journal"))?;
    let journal = instances
        .next()
        .expect("one newly provisioned journal")?
        .path();
    assert!(instances.next().is_none());
    for id in ["0", "1"] {
        assert_eq!(
            fs::metadata(journal.join(id).join("payload"))?.len(),
            volume::PAGE_BYTES as u64
        );
    }
    drop(pool);

    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.user_objects();
    assert!(matches!(
        objects.head_object(dataset, "key"),
        Err(Error::NotFound)
    ));
    assert_eq!(objects.head_object(dataset, "other")?, other);
    assert_eq!(objects.head_object(dataset, "streamed")?, dedup);
    let mut read = Vec::new();
    objects.get_range(&other, 0, other.size, &mut read)?;
    assert_eq!(read, duplicate);
    objects.delete_object(dataset, "other", ObjectCondition::Any)?;
    objects.delete_object(dataset, "streamed", ObjectCondition::Any)?;
    drop(objects);
    pool.drain(Duration::from_secs(5))?;
    assert!(pool::gc::collect(&pool, Default::default())?.reclaimed_journal_segments > 0);
    for id in ["0", "1"] {
        assert!(!fs::read_dir(journal.join(id))?.any(|file| {
            file.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("payload-")
        }));
    }
    drop(pool);
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let objects = pool.user_objects();
    let appended =
        objects.put_object_bytes(dataset, "key", &[27; 8192], ObjectCondition::Missing, &[])?;
    drop(objects);
    drop(pool);
    let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
    let mut read = Vec::new();
    pool.user_objects()
        .get_range(&appended, 0, appended.size, &mut read)?;
    assert_eq!(read, [27; 8192]);
    drop(pool);
    fs::rename(&journal, dir.path().join("offline"))?;
    assert!(Pool::open(&[path], limits).is_err());
    Ok(())
}
