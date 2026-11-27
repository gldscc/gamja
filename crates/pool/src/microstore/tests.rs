use super::*;
use model::ObjectCondition;
use std::{thread, time::Instant};

fn spec(id: &str, path: PathBuf, media: MediaClass, shards: Option<usize>) -> DiskSpec {
    DiskSpec {
        disk_id: id.into(),
        control_path: path,
        devices: vec![],
        media_class: media,
        shards_override: shards,
    }
}

fn put(pool: &Pool, ds: DatasetId, key: &str, data: &[u8]) -> Result<()> {
    pool.user_objects()
        .put_object_bytes(ds, key, data, ObjectCondition::Missing, &[])?;
    Ok(())
}

fn check_obj(pool: &Pool, ds: DatasetId, key: &str, expected: &[u8]) -> Result<()> {
    let objects = pool.user_objects();
    let info = objects.head_object(ds, key)?;
    let mut out = Vec::new();
    objects.get_range(&info, 0, info.size, &mut out)?;
    assert_eq!(out, expected);
    Ok(())
}

#[test]
fn hdd_enforces_single_shard_and_nvme_scales_single_and_multi_shard() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();

    // 1. HDD ALWAYS creates strictly 1 Micro-Store per disk even when shards_override is set.
    let hdd = spec("hdd-0", p.join("hdd0.img"), MediaClass::Hdd, Some(4));
    let cfg_multi = MicroStoreConfig {
        nvme_shards_per_disk: 4,
        ssd_shards_per_disk: 2,
        ..Default::default()
    };
    let hdd_router = MicroStoreRouter::open(cfg_multi, vec![hdd])?;
    assert_eq!(hdd_router.shards().len(), 1);
    assert_eq!(hdd_router.shards()[0].media_class, MediaClass::Hdd);
    assert!(p.join("hdd0.img").is_file());
    drop(hdd_router);

    // 2. NVMe K=1 single-path parity: opens/creates single file path directly.
    let single_path = p.join("nvme-single.img");
    let make_single = || DiskSpec {
        devices: vec![single_path.clone()],
        ..spec("nvme-1x", single_path.clone(), MediaClass::Nvme, Some(1))
    };
    let single = MicroStoreRouter::open(MicroStoreConfig::default(), vec![make_single()])?;
    assert_eq!(single.shards().len(), 1);
    put(
        &single.shards()[0].pool,
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    drop(single);
    // Re-open existing single-path image cleanly.
    let reopened = MicroStoreRouter::open(MicroStoreConfig::default(), vec![make_single()])?;
    assert_eq!(reopened.shards().len(), 1);
    check_obj(
        &reopened.shards()[0].pool,
        DatasetId(7),
        "parity-key",
        b"single-path-ok",
    )?;
    drop(reopened);

    // 3. NVMe K=3 creates 3 independent Micro-Stores with isolated COW roots & stores.
    let multi_disk = spec("nvme-3x", p.join("nvme-3x"), MediaClass::Nvme, Some(3));
    let multi = MicroStoreRouter::open(
        MicroStoreConfig {
            approval_root: Some(p.join("approval")),
            nvme_shards_per_disk: 4,
            ..Default::default()
        },
        vec![multi_disk],
    )?;
    let shards = multi.shards();
    assert_eq!(shards.len(), 3);
    let store_ids: BTreeSet<[u8; 16]> = shards.iter().map(|s| s.store.id()).collect();
    assert_eq!(store_ids.len(), 3, "each shard must own a distinct Store");

    // Deterministic routing returns the same shard repeatedly.
    assert_eq!(
        multi.shard_for_key(b"object-alpha").shard_id,
        multi.shard_for_key(b"object-alpha").shard_id
    );
    assert_eq!(
        multi.shard_for_dataset(DatasetId(42)).shard_id,
        multi.shard_for_dataset(DatasetId(42)).shard_id
    );
    Ok(())
}

#[test]
fn four_parallel_disk_microstores_scale_writes_and_support_live_hot_disk_add() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path();
    let disks: Vec<DiskSpec> = (0..4u8)
        .map(|i| {
            spec(
                &format!("nvme-{i}"),
                p.join(format!("nvme-{i}.img")),
                MediaClass::Nvme,
                Some(1),
            )
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open(MicroStoreConfig::default(), disks)?);
    assert_eq!(router.shards().len(), 4);

    // Drive 4 parallel writer threads across the 4 independent Micro-Stores (zero shared mutex).
    let start = Instant::now();
    let shards = router.shards();
    thread::scope(|scope| -> Result<()> {
        let handles: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(w, shard)| {
                scope.spawn(move || -> Result<()> {
                    let payload = vec![0xA0u8.wrapping_add(w as u8); 4096];
                    for op in 0..12u32 {
                        put(
                            &shard.pool,
                            DatasetId(100 + w as u64),
                            &format!("w{w}/obj-{op:03}"),
                            &payload,
                        )?;
                    }
                    shard.pool.checkpoint()?;
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join().expect("parallel microstore writer panicked")?;
        }
        Ok(())
    })?;
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 30,
        "4-shard parallel writes took unexpectedly long: {elapsed:?}"
    );

    // Verify deterministic distribution before hot-add and live hot-disk addition without downtime.
    let mut pre_counts = std::collections::BTreeMap::<u32, usize>::new();
    for i in 0..400u32 {
        *pre_counts
            .entry(router.shard_for_key(&i.to_be_bytes()).shard_id)
            .or_default() += 1;
    }
    assert_eq!(pre_counts.len(), 4);

    // Concurrently read/route on existing shards while hot-adding a 2-shard NVMe disk live!
    let reader_router = Arc::clone(&router);
    let reader = thread::spawn(move || -> Result<()> {
        for i in 0..50u32 {
            assert!(
                reader_router
                    .shard_for_key(format!("live-{i}").as_bytes())
                    .store
                    .generation()?
                    >= 1
            );
        }
        Ok(())
    });

    let hot_ids = router.add_disk(spec(
        "nvme-hot-4",
        p.join("nvme-hot-4"),
        MediaClass::Nvme,
        Some(2),
    ))?;
    reader.join().expect("reader thread panicked")?;

    assert_eq!(hot_ids, vec![4, 5]);
    let live_shards = router.shards();
    assert_eq!(live_shards.len(), 6);

    // Existing shard data remains intact and readable after live swap, and new shards accept writes!
    check_obj(
        &live_shards[0].pool,
        DatasetId(100),
        "w0/obj-000",
        &[0xA0u8; 4096],
    )?;
    let hot_shard = live_shards.iter().find(|s| s.shard_id == 4).unwrap();
    put(
        &hot_shard.pool,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    check_obj(
        &hot_shard.pool,
        DatasetId(200),
        "hot-disk-obj",
        b"live-capacity-added",
    )?;
    Ok(())
}
