#![forbid(unsafe_code)]

use super::{AgentSnapshotRuntime, exec::SnapshotCaptureLimits};
use crate::{
    catalog::Catalog,
    lifecycle::dataset::{ResolvedDataset, scheduled_principal_id, scheduled_snapshot_id},
};
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind, UploadActivity},
    ops::SnapshotSchedule,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::WormLockStore;
use std::sync::Arc;

struct TestHarness {
    _dir: tempfile::TempDir,
    storage: Arc<volume::Store>,
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
    runtime: AgentSnapshotRuntime,
}

impl TestHarness {
    fn open(name: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join(format!("{name}.img"));
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> Result<bool> {
                Ok(false)
            }
        }
        let uploads = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
        let catalog = Catalog::open(
            owner.clone(),
            Arc::clone(&router),
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let storage = owner.raw_store();
        let objects = owner.pool().offline_user_objects();
        let runtime = AgentSnapshotRuntime::new(
            router,
            owner.runtime().clone(),
            Arc::clone(&catalog),
            Arc::clone(&objects),
        );
        Ok(Self {
            _dir: dir,
            storage,
            catalog,
            objects,
            runtime,
        })
    }

    fn create_bucket(&self, name: &str) -> Result<ResolvedDataset> {
        let created = self.catalog.create(Create {
            kind: Kind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        Ok(ResolvedDataset {
            name: created.name,
            dataset_id: DatasetId(created.dataset),
        })
    }

    fn put_obj(&self, ds: DatasetId, key: &str, payload: &[u8]) -> Result<()> {
        self.objects
            .put_object_bytes(ds, key, payload, ObjectCondition::Missing, b"")?;
        Ok(())
    }
}

fn test_schedule(id: &str, dataset: &str) -> SnapshotSchedule {
    SnapshotSchedule {
        schedule_id: id.into(),
        dataset: dataset.into(),
        interval_secs: 60,
        keep_last: 3,
        max_age_secs: 0,
        enabled: true,
        last_run_ms: None,
    }
}

#[test]
fn snapshot_within_and_at_exact_limits_seals_completely_and_succeeds() -> Result<()> {
    let h = TestHarness::open("exact-limits")?;
    let ds = h.create_bucket("analytics")?;

    // 3 user objects totaling exactly 30 bytes + 1 internal system key (must be excluded).
    h.put_obj(ds.dataset_id, "a.bin", &[b'a'; 10])?;
    h.put_obj(ds.dataset_id, "b.bin", &[b'b'; 10])?;
    h.put_obj(ds.dataset_id, "c.bin", &[b'c'; 10])?;
    h.put_obj(ds.dataset_id, "_gamja_ops/internal.state", &[b'x'; 64])?;

    // Force multi-page pagination (page_limit=2) right across the exact 3-object boundary.
    let limits = SnapshotCaptureLimits {
        max_objects: 3,
        page_limit: 2,
    };

    let worm = pool::WormLockStore::new(Arc::clone(&h.storage));
    let collected = h
        .runtime
        .collect_dataset_objects_with_limits(&worm, ds.dataset_id, limits)?;
    assert_eq!(collected.len(), 3);
    assert!(collected.iter().all(|o| !o.key.starts_with("_gamja_ops/")));

    let sched = test_schedule("hourly-analytics", "analytics");
    h.runtime.sync_schedules(&[sched])?;

    let report = h.runtime.tick_at_with_limits(60_000, None, limits)?;
    assert_eq!(report.schedules_evaluated, 1);
    assert_eq!(report.snapshots_created, 1);
    assert_eq!(report.snapshots_failed, 0);

    let stats = h.runtime.stats();
    assert_eq!(stats.snapshots_created_total, 1);
    assert_eq!(stats.snapshots_failed_total, 0);

    let locks = h.runtime.list_schedule_snapshots("hourly-analytics")?;
    assert_eq!(locks.len(), 1);
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let restored = worm.restore_into_object_service(&locks[0].lock_id, h.objects.as_ref())?;
    assert_eq!(restored.verified_objects, 3);
    assert_eq!(restored.verified_bytes, 30);
    Ok(())
}

#[test]
fn snapshot_exceeding_max_objects_fails_closed_with_zero_worm_seals() -> Result<()> {
    let h = TestHarness::open("exceed-objects")?;
    let ds = h.create_bucket("many")?;

    // 4 user objects; limit is 3.
    for i in 1..=4 {
        h.put_obj(ds.dataset_id, &format!("k{i}.bin"), b"data")?;
    }

    let sched = test_schedule("snap-many", "many");
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let principal = scheduled_principal_id(&sched.schedule_id);
    let snap_id = scheduled_snapshot_id(&sched.schedule_id, 1);
    let ctx = super::ScheduleEvalContext {
        worm: &worm,
        schedule: &sched,
        target: &ds,
        is_wildcard: false,
        existing_locks: &[],
        now_ms: 60_000,
    };

    // Case 1: Page boundary aligns exactly with max_objects=3, so 4th object is on page 2.
    let multi_page_limits = SnapshotCaptureLimits {
        max_objects: 3,
        page_limit: 3,
    };
    let err = h
        .runtime
        .create_scheduled_snapshot_with_limits(&ctx, &snap_id, &principal, multi_page_limits)
        .unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(ref msg) if msg.contains("MAX_SNAPSHOT_OBJECTS")),
        "expected ResourceExhausted mentioning MAX_SNAPSHOT_OBJECTS, got {err:?}"
    );
    assert!(
        worm.list_worm_locks()?.is_empty(),
        "multi-page object limit breach must create zero WORM snapshot seals"
    );

    // Case 2: All 4 objects returned on a single page (`page_limit=128`), `tick_at_with_limits`
    // records `snapshots_failed == 1` and leaves zero WORM snapshot seals.
    let single_page_limits = SnapshotCaptureLimits {
        max_objects: 3,
        page_limit: 128,
    };
    h.runtime.sync_schedules(&[sched])?;
    let report = h
        .runtime
        .tick_at_with_limits(60_000, None, single_page_limits)?;
    assert_eq!(report.schedules_evaluated, 1);
    assert_eq!(report.snapshots_created, 0);
    assert_eq!(report.snapshots_failed, 1);
    assert_eq!(h.runtime.stats().snapshots_failed_total, 1);
    assert!(h.runtime.list_schedule_snapshots("snap-many")?.is_empty());
    assert!(worm.list_worm_locks()?.is_empty());
    Ok(())
}

#[test]
fn tick_propagates_catalog_errors_without_recording_tick_or_sealing_and_preserves_valid_empty()
-> Result<()> {
    let h = TestHarness::open("catalog-error")?;
    let ds = h.create_bucket("logs")?;
    h.put_obj(ds.dataset_id, "app.log", b"line1\n")?;
    let worm = WormLockStore::new(Arc::clone(&h.storage));

    // Valid empty selector: increments skipped_missing_dataset and records the tick cleanly.
    h.runtime
        .sync_schedules(&[test_schedule("sched-missing", "nonexistent")])?;
    let empty_report = h.runtime.tick_at(60_000, None)?;
    assert_eq!(empty_report.skipped_missing_dataset, 1);
    assert_eq!(empty_report.snapshots_created, 0);
    assert_eq!(h.runtime.stats().ticks_total, 1);
    assert!(worm.list_worm_locks()?.is_empty());

    // Corrupt CatalogKv control row: tick must fail with Corruption without incrementing
    // skipped_missing_dataset or ticks_total and without creating any WORM seal.
    h.runtime
        .sync_schedules(&[test_schedule("sched-logs", "logs")])?;
    let control_key = b"\x81pool/protocol/v1/\x0acontainers\0control";
    let original = h
        .storage
        .snapshot()?
        .get(control_key)?
        .expect("catalog control row must exist")
        .to_vec();
    let mut corrupted = original.clone();
    corrupted[0] ^= 0xFF;
    h.storage
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(control_key, &corrupted)
        })?;

    let err = h.runtime.tick_at(120_000, None).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected catalog Corruption error, got {err:?}"
    );
    assert_eq!(
        h.runtime.stats().ticks_total,
        1,
        "catalog error must not record a completed tick"
    );
    assert!(
        worm.list_worm_locks()?.is_empty(),
        "catalog error must not create any scheduled snapshot seal"
    );

    // After catalog recovery, the next tick seals cleanly.
    h.storage
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(control_key, &original)
        })?;
    let recovered = h.runtime.tick_at(180_000, None)?;
    assert_eq!(recovered.skipped_missing_dataset, 0);
    assert_eq!(recovered.snapshots_created, 1);
    assert_eq!(h.runtime.stats().ticks_total, 2);
    assert_eq!(worm.list_worm_locks()?.len(), 1);
    Ok(())
}
