//! Regression tests for MicroStore cold expansion, stable shard identities, untruncated
//! backfill, and per-disk failure isolation when Shard 0 is fenced.
#![forbid(unsafe_code)]

use super::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter, PrimaryDiskMicroStoreSpec,
    routing::{self, MAX_PINNED_ROUTES, RouterTopology},
};
use crate::test_support::DispatchWorkers;
use contracts::{
    block::{BlockAdmin, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use std::sync::Arc;
use tempfile::TempDir;

fn write_inline_object(
    shard: &super::MicroStoreShard,
    ds: DatasetId,
    key: &str,
    body: &[u8],
) -> Result<()> {
    let w = DispatchWorkers::start(shard.runtime(), 1);
    let res = shard.pool().default_user_objects.put_object_bytes(
        ds,
        key,
        body,
        ObjectCondition::Missing,
        &[],
    );
    w.shutdown()?;
    res?;
    Ok(())
}

fn read_inline_object(shard: &super::MicroStoreShard, ds: DatasetId, key: &str) -> Result<Vec<u8>> {
    let info = shard.pool().default_user_objects.head_object(ds, key)?;
    let mut buf = Vec::new();
    shard
        .pool()
        .default_user_objects
        .get_range(&info, 0, info.size, &mut buf)?;
    Ok(buf)
}

fn find_dataset_changing_owner(old_ids: &[u32], new_ids: &[u32], start: u64) -> DatasetId {
    let score = |sid: u32, ds: DatasetId| -> (u64, u32) {
        let mut h = blake3::Hasher::new();
        h.update(routing::DATASET_ROUTE_DOMAIN);
        h.update(&sid.to_be_bytes());
        h.update(&ds.0.to_be_bytes());
        let d = h.finalize();
        let b = d.as_bytes();
        (
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            sid,
        )
    };
    let winner = |ids: &[u32], ds: DatasetId| -> u32 {
        *ids.iter().max_by_key(|&&sid| score(sid, ds)).unwrap()
    };
    for raw in start..start + 10_000 {
        let ds = DatasetId(raw);
        if winner(old_ids, ds) != winner(new_ids, ds) {
            return ds;
        }
    }
    panic!("no dataset changed rendezvous winner");
}

#[test]
fn cold_expansion_recovers_legacy_inline_objects_in_both_constructors() -> Result<()> {
    let legacy_ds = find_dataset_changing_owner(&[0], &[0, 1], 100);

    // 1. `open_with_fabric` cold expansion without prior live `add_disk`.
    {
        let dir = TempDir::new()?;
        let d0_path = dir.path().join("disk-0.img");
        let d1_path = dir.path().join("disk-1.img");

        // Write legacy inline object directly onto a single-disk store (no route pins, no shard self key).
        {
            let lim = volume::Limits::default();
            drop(crate::Pool::create_image(&d0_path, 32 << 20, lim.clone())?);
            let owner = Arc::new(crate::approval::Owner::open_for_serving(
                std::slice::from_ref(&d0_path),
                lim,
            )?);
            let w = DispatchWorkers::start(owner.runtime(), 1);
            owner.pool().default_user_objects.put_object_bytes(
                legacy_ds,
                "legacy/key",
                b"legacy-fabric-payload",
                ObjectCondition::Missing,
                &[],
            )?;
            w.shutdown()?;
        }

        // Cold restart with expanded disk list `[disk-0, disk-1]` — must recover legacy route before serving.
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0_path.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1_path,
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
        )?;
        let owner_shard = router.shard_for_dataset_healthy(legacy_ds)?;
        assert_eq!(owner_shard.shard_id, 0);
        assert_eq!(
            read_inline_object(&owner_shard, legacy_ds, "legacy/key")?,
            b"legacy-fabric-payload"
        );
    }

    // 2. `open_with_primary_disk` cold expansion without prior live `add_disk`.
    {
        let dir = TempDir::new()?;
        let primary_path = dir.path().join("primary.img");
        let extra_path = dir.path().join("extra-1.img");
        let lim = volume::Limits::default();
        drop(crate::Pool::create_image(
            &primary_path,
            32 << 20,
            lim.clone(),
        )?);
        {
            let owner = Arc::new(crate::approval::Owner::open_for_serving(
                std::slice::from_ref(&primary_path),
                lim.clone(),
            )?);
            let w = DispatchWorkers::start(owner.runtime(), 1);
            owner.pool().default_user_objects.put_object_bytes(
                legacy_ds,
                "legacy/primary",
                b"legacy-primary-payload",
                ObjectCondition::Missing,
                &[],
            )?;
            w.shutdown()?;
        }

        let primary_owner = Arc::new(crate::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_path),
            lim.clone(),
        )?);
        let budget = Arc::new(volume::budget::MemoryBudget::new(lim)?);
        let router = MicroStoreRouter::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner,
            primary_disk: DiskSpec {
                disk_id: "disk-0".into(),
                control_path: primary_path,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            primary_replica_id: None,
            extra_disks: vec![DiskSpec {
                disk_id: "disk-1".into(),
                control_path: extra_path,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            }],
            image_capacity: 32 << 20,
            fabric: None,
            memory_budget: budget,
        })?;
        let owner_shard = router.shard_for_dataset_healthy(legacy_ds)?;
        assert_eq!(owner_shard.shard_id, 0);
        assert_eq!(
            read_inline_object(&owner_shard, legacy_ds, "legacy/primary")?,
            b"legacy-primary-payload"
        );
    }
    Ok(())
}

#[test]
fn inserting_disk_before_secondary_preserves_persisted_shard_ids_and_pins() -> Result<()> {
    let dir = TempDir::new()?;
    let d0 = dir.path().join("disk-0.img");
    let d1 = dir.path().join("disk-1.img");
    let d_new = dir.path().join("disk-new.img");

    let pinned_ds = {
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
        )?;
        // Pick a dataset that hashes to shard 1 (`disk-1`).
        let mut target_ds = None;
        for id in 1u64..1000 {
            let ds = DatasetId(id);
            if router.shard_for_dataset_healthy(ds)?.shard_id == 1 {
                target_ds = Some(ds);
                break;
            }
        }
        let ds = target_ds.expect("dataset hashing to shard 1");
        let s1 = router.pin_dataset_healthy(ds)?;
        assert_eq!(s1.shard_id, 1);
        assert_eq!(s1.disk_id, "disk-1");
        write_inline_object(&s1, ds, "k", b"on-disk-1")?;
        ds
    };

    // Reopen with `disk-new` inserted BEFORE `disk-1`.
    let reopened = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            DiskSpec {
                disk_id: "disk-0".into(),
                control_path: d0,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-new".into(),
                control_path: d_new,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-1".into(),
                control_path: d1,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
        ],
        32 << 20,
        None,
    )?;

    let s1 = reopened.shard_for_dataset_healthy(pinned_ds)?;
    assert_eq!(s1.shard_id, 1);
    assert_eq!(s1.disk_id, "disk-1");
    assert_eq!(read_inline_object(&s1, pinned_ds, "k")?, b"on-disk-1");

    let shards = reopened.shards();
    let s_new = shards
        .iter()
        .find(|s| s.disk_id == "disk-new")
        .expect("disk-new mounted");
    assert_eq!(s_new.shard_id, 2);
    Ok(())
}

#[test]
fn backfill_counts_only_new_pins_and_rejects_when_capacity_exceeded() -> Result<()> {
    let dir = TempDir::new()?;
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(1),
        }],
        32 << 20,
        None,
    )?;
    let s0 = router.primary_shard();

    // Write 3 datasets on shard 0: ds 1 and 2 are already pinned; ds 3 is an unpinned legacy dataset.
    for id in 1u64..=3 {
        write_inline_object(&s0, DatasetId(id), "k", b"v")?;
    }

    // Build a topology with `MAX_PINNED_ROUTES - 1` existing pins (including ds 1 and ds 2) -> budget = 1.
    // Even though ds 1 and ds 2 appear before ds 3 in OBJECTS, ds 3 MUST still be discovered!
    let mut existing_ds = std::collections::HashMap::new();
    existing_ds.insert(DatasetId(1), 0);
    existing_ds.insert(DatasetId(2), 0);
    let mut existing_keys = std::collections::HashMap::new();
    for i in 0..(MAX_PINNED_ROUTES - 3) {
        existing_keys.insert(format!("pad-{i}").into_bytes(), 0);
    }
    let topo_one_slot = RouterTopology::new(
        vec![Arc::clone(&s0)],
        existing_ds.clone(),
        existing_keys.clone(),
    );
    let discovered = routing::discover_unpinned_routes(&topo_one_slot)?;
    assert_eq!(discovered.datasets.len(), 1);
    assert_eq!(discovered.datasets.get(&DatasetId(3)), Some(&0));

    // With 0 remaining slots, ds 3 behind already-pinned ds 1 & ds 2 MUST fail with ResourceExhausted.
    existing_keys.insert(b"pad-last".to_vec(), 0);
    let topo_full = RouterTopology::new(vec![Arc::clone(&s0)], existing_ds, existing_keys);
    let err = routing::discover_unpinned_routes(&topo_full)
        .err()
        .expect("full route table must reject expansion when unpinned legacy dataset exists");
    assert!(matches!(err, Error::ResourceExhausted(_)), "got {err:?}");
    Ok(())
}

#[test]
fn backfill_enumerates_more_than_1024_block_volumes_without_truncation() -> Result<()> {
    let dir = TempDir::new()?;
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(1),
        }],
        64 << 20,
        None,
    )?;
    let s0 = router.primary_shard();
    let w = DispatchWorkers::start(s0.runtime(), 1);
    let admin = crate::block::NativeBlockShard::new_for_test(s0.store.clone(), ShardId(0));

    // Create 1,030 distinct block volumes (> MAX_LIST_BLOCK_VOLUMES = 1,024) without pinning.
    let mut volumes = Vec::with_capacity(1_030);
    for i in 1u128..=1_030 {
        let vol = VolumeId(i.to_be_bytes());
        admin.create(vol, OwnerEpoch(1), 4096)?;
        volumes.push(vol);
    }
    w.shutdown()?;

    // Add a second disk: backfill MUST discover and pin ALL 1,030 volumes (not just 1,024).
    router.add_disk(DiskSpec {
        disk_id: "disk-1".into(),
        control_path: dir.path().join("disk-1.img"),
        devices: vec![],
        media_class: MediaClass::Hdd,
        shards_override: Some(1),
    })?;

    for vol in &volumes {
        assert_eq!(
            router.shard_for_key_healthy(&vol.0)?.shard_id,
            0,
            "volume {:?} was truncated during backfill",
            vol
        );
    }
    Ok(())
}

#[test]
fn fencing_shard_zero_still_allows_unpinned_writes_on_healthy_siblings() -> Result<()> {
    let dir = TempDir::new()?;
    let d0 = dir.path().join("disk-0.img");
    let d1 = dir.path().join("disk-1.img");

    let (pinned_on_zero, unpinned_after_fence_ds, unpinned_after_fence_key) = {
        let router = MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            vec![
                DiskSpec {
                    disk_id: "disk-0".into(),
                    control_path: d0.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
                DiskSpec {
                    disk_id: "disk-1".into(),
                    control_path: d1.clone(),
                    devices: vec![],
                    media_class: MediaClass::Hdd,
                    shards_override: Some(1),
                },
            ],
            32 << 20,
            None,
        )?;

        // Pin one dataset on shard 0 before fencing.
        let mut ds_zero = None;
        for id in 1u64..1000 {
            let ds = DatasetId(id);
            if router.shard_for_dataset_healthy(ds)?.shard_id == 0 {
                ds_zero = Some(ds);
                break;
            }
        }
        let ds_zero = ds_zero.expect("dataset hashing to shard 0");
        assert_eq!(router.pin_dataset_healthy(ds_zero)?.shard_id, 0);

        // Fence shard 0 (`disk-0`).
        let _ = router.fence_disk("disk-0", "simulated EIO");

        // Existing dataset pinned to shard 0 MUST fail closed (never redirected).
        assert!(matches!(
            router.pin_dataset_healthy(ds_zero),
            Err(Error::Conflict(_))
        ));

        // Unpinned dataset and unpinned key MUST succeed on healthy shard 1 even while shard 0 is fenced.
        let new_ds = DatasetId(90_001);
        let s_ds = router.pin_dataset_healthy(new_ds)?;
        assert_eq!(s_ds.shard_id, 1);
        write_inline_object(&s_ds, new_ds, "after-fence", b"ok-on-shard-1")?;

        let new_key = b"unpinned-key-after-fence".to_vec();
        let s_key = router.pin_key_healthy(&new_key)?;
        assert_eq!(s_key.shard_id, 1);

        (ds_zero, new_ds, new_key)
    };

    // Reopen with both disks healthy: pins committed on shard 1 while shard 0 was fenced MUST survive.
    let reopened = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        vec![
            DiskSpec {
                disk_id: "disk-0".into(),
                control_path: d0,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
            DiskSpec {
                disk_id: "disk-1".into(),
                control_path: d1,
                devices: vec![],
                media_class: MediaClass::Hdd,
                shards_override: Some(1),
            },
        ],
        32 << 20,
        None,
    )?;
    assert_eq!(
        reopened.shard_for_dataset_healthy(pinned_on_zero)?.shard_id,
        0
    );
    let s1 = reopened.shard_for_dataset_healthy(unpinned_after_fence_ds)?;
    assert_eq!(s1.shard_id, 1);
    assert_eq!(
        read_inline_object(&s1, unpinned_after_fence_ds, "after-fence")?,
        b"ok-on-shard-1"
    );
    assert_eq!(
        reopened
            .shard_for_key_healthy(&unpinned_after_fence_key)?
            .shard_id,
        1
    );
    Ok(())
}
