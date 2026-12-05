#![forbid(unsafe_code)]

use super::{
    AgentSnapshotRuntime, ScheduleEvalContext,
    exec::{DEFAULT_CAPTURE_LIMITS, SnapshotCaptureLimits},
};
use crate::{
    catalog::{Catalog, StateUploadActivity},
    lifecycle::dataset::{ResolvedDataset, scheduled_principal_id, scheduled_snapshot_id},
};
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind},
    ops::SnapshotSchedule,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{IntoPoolStorageAccess, PoolStorageAccess, WormLockStore};
use std::sync::Arc;

struct TestHarness {
    _dir: tempfile::TempDir,
    storage: Arc<dyn PoolStorageAccess>,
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
            None,
            volume::Limits::default(),
        )?);
        let uploads = StateUploadActivity::open(owner.as_ref())?;
        let catalog = Catalog::open(
            owner.clone(),
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let storage = owner.raw_store().into_storage_access();
        let objects = owner.pool().user_objects();
        let runtime = AgentSnapshotRuntime::new(
            Arc::clone(&storage),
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
        max_bytes: 30,
        page_limit: 2,
    };

    let collected = h
        .runtime
        .collect_dataset_objects_with_limits(ds.dataset_id, limits)?;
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
    let restored = worm.restore_from_worm_lock(&locks[0].lock_id)?;
    assert_eq!(restored.verified_objects, 3);
    assert_eq!(restored.verified_bytes, 30);
    Ok(())
}

#[test]
fn snapshot_exceeding_max_bytes_fails_closed_with_zero_worm_seals() -> Result<()> {
    let h = TestHarness::open("exceed-bytes")?;
    let big = h.create_bucket("big")?;
    let small = h.create_bucket("small")?;

    // `big` has 31 bytes (exceeds max_bytes = 30), `small` has 8 bytes (within limit).
    h.put_obj(big.dataset_id, "part-1.bin", &[b'1'; 15])?;
    h.put_obj(big.dataset_id, "part-2.bin", &[b'2'; 16])?;
    h.put_obj(small.dataset_id, "ok.bin", b"healthy!")?;

    let limits = SnapshotCaptureLimits {
        max_objects: DEFAULT_CAPTURE_LIMITS.max_objects,
        max_bytes: 30,
        page_limit: 2,
    };

    let big_sched = test_schedule("snap-big", "big");
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let principal = scheduled_principal_id(&big_sched.schedule_id);
    let snap_id = scheduled_snapshot_id(&big_sched.schedule_id, 1);
    let ctx = ScheduleEvalContext {
        worm: &worm,
        schedule: &big_sched,
        target: &big,
        is_wildcard: false,
        existing_locks: &[],
        now_ms: 60_000,
    };

    let err = h
        .runtime
        .create_scheduled_snapshot_with_limits(&ctx, &snap_id, &principal, limits)
        .unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(ref msg) if msg.contains("MAX_SNAPSHOT_BYTES")),
        "expected ResourceExhausted mentioning MAX_SNAPSHOT_BYTES, got {err:?}"
    );
    assert!(
        worm.list_worm_locks()?.is_empty(),
        "failed snapshot must create zero WORM snapshot seals"
    );

    // Tick with both `big` and `small`: `big` fails closed without sealing; `small` still succeeds.
    let small_sched = test_schedule("snap-small", "small");
    h.runtime.sync_schedules(&[big_sched, small_sched])?;
    let report = h.runtime.tick_at_with_limits(60_000, None, limits)?;
    assert_eq!(report.schedules_evaluated, 2);
    assert_eq!(report.snapshots_failed, 1);
    assert_eq!(report.snapshots_created, 1);
    assert_eq!(h.runtime.stats().snapshots_failed_total, 1);
    assert_eq!(h.runtime.stats().snapshots_created_total, 1);
    assert!(h.runtime.list_schedule_snapshots("snap-big")?.is_empty());
    assert_eq!(h.runtime.list_schedule_snapshots("snap-small")?.len(), 1);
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
    let ctx = ScheduleEvalContext {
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
        max_bytes: DEFAULT_CAPTURE_LIMITS.max_bytes,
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
        max_bytes: DEFAULT_CAPTURE_LIMITS.max_bytes,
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
