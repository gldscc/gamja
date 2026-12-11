use super::*;

struct RetireFixture {
    catalog: Arc<Catalog>,
    _workers: crate::lifecycle::ApprovalWorkers,
    slab: Arc<replication::slab::SlabFabric>,
}

impl RetireFixture {
    fn reopen(dir: &std::path::Path) -> Result<Self> {
        let image = dir.join("catalog.img");
        let limits = volume::Limits::default();
        if !image.exists() {
            drop(pool::Pool::create_image(&image, 32 << 20, limits.clone())?);
        }
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            limits.clone(),
        )?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let router = Arc::new(pool::MicroStoreRouter::open_with_fabric(
            pool::MicroStoreConfig {
                limits,
                ..Default::default()
            },
            vec![pool::DiskSpec {
                disk_id: "retire-data".into(),
                control_path: dir.join("data"),
                devices: Vec::new(),
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            32 << 20,
            Some(Arc::clone(&slab)),
        )?);
        let shards = router.shards();
        assert_eq!(shards.len(), 4);
        let owners: Vec<_> = std::iter::once((owner.as_ref(), 1))
            .chain(shards.iter().map(|shard| (shard.owner.as_ref(), 1)))
            .collect();
        let workers = crate::lifecycle::ApprovalWorkers::start(&owners)?;
        drop(shards);
        let catalog = Catalog::open(
            owner,
            router,
            &toml::from_str("devices = []")
                .map_err(|err| Error::InvalidArgument(format!("{err}").into()))?,
            None,
            Arc::new(NoUploads),
        )?;
        Ok(Self {
            catalog,
            _workers: workers,
            slab,
        })
    }
}

#[test]
fn retire_history_reopens_after_each_stage_and_drains_racing_pin() -> Result<()> {
    use contracts::{
        branch::BranchId,
        branch_cow::pins::{self, HistoryPinKind},
    };

    let dir = tempfile::tempdir()?;
    let mut fixture = RetireFixture::reopen(dir.path())?;
    let bucket = create_bucket(&fixture.catalog, "retire-history")?;
    let dataset = DatasetId(bucket.dataset);
    let other = DatasetId(create_bucket(&fixture.catalog, "retire-history-neighbor")?.dataset);
    let operation = RetireKind::Bucket.record_key(dataset.0);
    let pin_id = BranchId::parse("retire-history-window")?;
    {
        let shard = fixture
            .catalog
            .microstore_router
            .shard_for_dataset_healthy(dataset)?;
        let objects = shard.user_objects();
        objects.put_object_bytes(
            dataset,
            "large",
            &vec![0x61; 96 * 1024],
            model::ObjectCondition::Missing,
            b"",
        )?;
    }
    let mut anchors = Vec::new();
    let retention = HistoryPinKind::Retention {
        expires_at_ms: u64::MAX,
    };
    for shard in &*fixture.catalog.microstore_router.shards() {
        let branch = shard.branch_store();
        let generation = branch.record_timestamp(42)?;
        branch.pin_history(dataset, generation, retention, &pin_id)?;
        branch.pin_history(other, generation, retention, &pin_id)?;
        anchors.push(generation);
    }

    fixture
        .catalog
        .microstore_router
        .shard_for_dataset_healthy(dataset)?
        .user_objects()
        .delete_object(dataset, "large", model::ObjectCondition::Any)?;
    fixture
        .catalog
        .delete(Kind::Bucket, &bucket.name, bucket.revision)?;
    drop(fixture);
    fixture = RetireFixture::reopen(dir.path())?;
    {
        let shard = fixture.catalog.microstore_router.primary_shard();
        let branch = shard.branch_store();
        let generation = shard.read_snapshot().generation()?;
        let race = BranchId::parse("retire-history-race")?;
        let result = std::thread::scope(|scope| -> Result<_> {
            let create = scope
                .spawn(|| branch.pin_history(dataset, generation, HistoryPinKind::PitSaga, &race));
            assert!(fixture.catalog.retire_step_once()?);
            Ok(create.join().unwrap())
        })?;
        assert!(matches!(result, Ok(()) | Err(Error::DatasetRetiring)));
        assert!(matches!(
            branch.pin_history(dataset, generation, HistoryPinKind::PitSaga, &race),
            Err(Error::DatasetRetiring)
        ));
        assert!(matches!(
            branch.check_dataset_history(dataset),
            Err(Error::NotFound)
        ));
    }

    let mut phases = Vec::new();
    for _ in 0..24 {
        drop(fixture);
        fixture = RetireFixture::reopen(dir.path())?;
        let Some(bytes) = fixture.catalog.records.load(&operation)? else {
            break;
        };
        phases.push(decode::<RetiredRecord>(&bytes)?.phase);
        assert!(fixture.catalog.retire_step_once()?);
    }
    assert!(fixture.catalog.records.load(&operation)?.is_none());
    for phase in [
        RetirePhase::DropHistoryPins,
        RetirePhase::PurgeMetadata,
        RetirePhase::PurgeBlobs,
        RetirePhase::ReleaseRoute,
    ] {
        assert!(phases.contains(&phase), "missing persisted phase {phase:?}");
    }
    for (shard, generation) in fixture
        .catalog
        .microstore_router
        .shards()
        .iter()
        .zip(anchors)
    {
        let snapshot = shard.read_snapshot().snapshot()?;
        assert!(
            snapshot
                .scan_prefix(&pins::retire_fence_prefix(dataset), None, 1)?
                .entries
                .is_empty()
        );
        assert!(
            snapshot
                .get(&contracts::branch_cow::branch_ts_key(42, generation))?
                .is_some()
        );
        let rows = snapshot.scan_prefix(pins::PREFIX, None, 16)?;
        assert_eq!(rows.entries.len(), 1);
        let (key, value) = &rows.entries[0];
        assert_eq!(pins::decode(key, value)?.dataset, other);
        assert!(shard.pool().dataset_residual_counts(dataset)?.is_zero());
    }
    assert_eq!(fixture.slab.cas_index().live_bytes(), 0);
    for slab_id in fixture.slab.directory().list_slab_ids(None, usize::MAX) {
        assert_eq!(
            fixture
                .slab
                .cas_index()
                .slab_live_extents(slab_id)
                .unwrap_or_default(),
            0
        );
    }
    Ok(())
}
