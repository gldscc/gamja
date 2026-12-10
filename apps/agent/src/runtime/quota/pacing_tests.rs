//! Regression coverage for #1015: buffered and streaming bandwidth pacing under a controlled
//! clock across rates and chunk sizes, and zero-charge multi-scope refusal semantics.

use super::{AgentQuotaRuntime, PacingClock};
use crate::catalog::Catalog;
use contracts::{
    ObjectService,
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{EntryCondition, FilesIoPort, FilesMetaPort},
    ops::{QuotaRule, TenantQuota},
    puts::{PreparingPut, PutFuture, PutPreparation, PutWork, PutWorker, VerifiedPut},
    test_support::MemFiles,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result, time::Clock};
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, QuotaScope, RateLimitDecision};
use std::{
    io::{Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

struct ControlledClock(AtomicU64);

impl ControlledClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl Clock for ControlledClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

impl PacingClock for ControlledClock {
    fn wait(&self, delay: Duration) {
        self.advance(u64::try_from(delay.as_millis()).unwrap());
    }
}

struct PacingFixture {
    clock: Arc<ControlledClock>,
    quota: Arc<AgentQuotaRuntime>,
    dataset: DatasetId,
    objects: Arc<dyn ObjectService>,
    _approval: crate::lifecycle::ApprovalWorkers,
    _dir: tempfile::TempDir,
}

fn fixture(bucket_name: &str, quotas: &[TenantQuota]) -> Result<PacingFixture> {
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let dir = tempfile::tempdir()?;
    let router = Arc::new(MicroStoreRouter::open_with_image_capacity(
        MicroStoreConfig::default(),
        vec![DiskSpec {
            disk_id: "pacing".into(),
            control_path: dir.path().join("disk"),
            devices: Vec::new(),
            media_class: placement::MediaClass::Nvme,
            shards_override: Some(4),
        }],
        16 << 20,
    )?);
    assert_eq!(router.shards().len(), 4);
    let shards = router.shards();
    let specs: Vec<_> = shards.iter().map(|s| (s.owner.as_ref(), 1)).collect();
    let approval = crate::lifecycle::ApprovalWorkers::start(&specs)?;
    drop(shards);
    let owner = router.primary_owner();
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner, Arc::clone(&router), &cfg, None, Arc::new(NoUploads))?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: bucket_name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let dataset = DatasetId(bucket.dataset);
    let objects = router.shard_for_dataset_healthy(dataset)?.user_objects();
    let clock = ControlledClock::new(1_000);
    let quota = Arc::new(AgentQuotaRuntime::with_clock(
        router,
        catalog,
        Arc::clone(&clock) as Arc<dyn PacingClock>,
    ));
    quota.sync_from_quotas(quotas)?;
    Ok(PacingFixture {
        clock,
        quota,
        dataset,
        objects,
        _approval: approval,
        _dir: dir,
    })
}

fn bw_quota(tenant_id: &str, max_iops: u64, max_bandwidth_bps: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 0,
            max_iops,
            max_bandwidth_bps,
            warn_at_pct: 80,
        },
    }
}

#[test]
fn buffered_writes_make_finite_progress_across_rates() -> Result<()> {
    for rate_bps in [2_000u64, 4_096u64] {
        // 1. Buffered writes larger than the 1s burst (2.5x rate) make finite progress at rate_bps.
        let buffered_size = rate_bps * 5 / 2;
        let fix = fixture("buf-paced", &[bw_quota("bucket:buf-paced", 100, rate_bps)])?;
        let scopes = fix.quota.resolve_scopes(fix.dataset, false);

        // First oversized buffered write succeeds at t=1000ms (burst + 1.5s debt).
        let _r1 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;
        // Immediate retry is rejected without extending debt.
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        // Still throttled at +2499ms, then admitted at +2500ms (= buffered_size / rate_bps).
        fix.clock.advance(2_499);
        assert!(matches!(
            fix.quota
                .admit_known_write(fix.dataset, &scopes, 0, buffered_size),
            Err(Error::ResourceExhausted(_))
        ));
        fix.clock.advance(1);
        let _r2 = fix
            .quota
            .admit_known_write(fix.dataset, &scopes, 0, buffered_size)?;
    }
    Ok(())
}

#[test]
fn multi_scope_refusal_leaves_non_throttled_scope_uncharged() -> Result<()> {
    let fix = fixture(
        "multi-scope",
        &[
            bw_quota("bucket:multi-scope", 2, 1_000),
            bw_quota("*", 1, 500),
        ],
    )?;
    let bucket_scope = QuotaScope::bucket("multi-scope");
    let wildcard_scope = QuotaScope::tenant("*");
    let scopes = vec![bucket_scope.clone(), wildcard_scope.clone()];

    // First 500-byte write consumes wildcard's full IOPS (1/1) and bandwidth (500/500),
    // and leaves bucket:multi-scope with 1 IOPS and 500 bytes.
    let _r1 = fix.quota.admit_known_write(fix.dataset, &scopes, 0, 500)?;

    // Second buffered write fails on wildcard; bucket:multi-scope must NOT be partially charged.
    assert!(matches!(
        fix.quota.admit_known_write(fix.dataset, &scopes, 0, 400),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // The nonblocking streaming grant also refuses without debiting the wide scope.
    assert!(
        fix.quota
            .enforcer()
            .grant_stream_bandwidth(&scopes, 400, fix.clock.now_ms())
            .is_err()
    );
    assert_eq!(
        fix.quota
            .enforcer()
            .bandwidth_read_budget(std::slice::from_ref(&bucket_scope), fix.clock.now_ms()),
        Some(500)
    );

    // bucket:multi-scope's remaining 1 IOPS and 500 bytes are still completely available.
    assert_eq!(
        fix.quota
            .enforcer()
            .check_rate_limit(&bucket_scope, 1, 500, fix.clock.now_ms())?,
        (RateLimitDecision::Allow, RateLimitDecision::Allow)
    );
    Ok(())
}

/// Test sink whose streamed reader uses an exact caller buffer size and whose staged
/// preparation publishes the bytes fed to it through the real storage backend.
struct SizedObjects {
    inner: Arc<dyn ObjectService>,
    read_size: usize,
}

impl ObjectService for SizedObjects {
    contracts::delegate_object_service!(self => self.inner;
        head_object, get_range, list_objects, delete_object, rename_object,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buffer = vec![0; self.read_size];
        let mut body = Vec::new();
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buffer[..n]);
        }
        self.inner
            .put_object_bytes(dataset, key, &body, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        Ok(Some(PutPreparation::Ingest(Box::new(TestPut {
            inner: self.inner.clone(),
            dataset,
            key: key.into(),
            body: Vec::with_capacity(bytes),
        }))))
    }
}

struct TestPut {
    inner: Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: String,
    body: Vec<u8>,
}

impl PreparingPut for TestPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.body.extend_from_slice(bytes);
        Ok(())
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        _: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        Box::pin(async move {
            self.inner.put_object_bytes(
                self.dataset,
                &self.key,
                &self.body,
                put.condition,
                &put.metadata,
            )
        })
    }
}

struct InlineWorker;

impl PutWorker for InlineWorker {
    fn run(&self, work: PutWork) -> PutFuture<'_, ()> {
        work();
        Box::pin(async { Ok(()) })
    }
}

fn assert_published(
    fix: &PacingFixture,
    info: &ObjectInfo,
    payload: &[u8],
    scope: &QuotaScope,
) -> Result<()> {
    assert_eq!(info.size, payload.len() as u64);
    let mut output = Vec::new();
    fix.objects.get_range(info, 0, info.size, &mut output)?;
    assert_eq!(output, payload);
    assert_eq!(fix.quota.enforcer().reserved_bytes(scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 0);
    Ok(())
}

#[test]
fn streaming_and_staged_publication_paces_independently_of_buffer_and_feed_size() -> Result<()> {
    for rate in [2_000u64, 4_096] {
        let fix = fixture("paced", &[bw_quota("bucket:paced", 100, rate)])?;
        let scope = QuotaScope::bucket("paced");
        let payload: Vec<_> = (0..rate * 3).map(|i| (i % 251) as u8).collect();
        for size in [512, rate as usize, 65_536] {
            let svc = fix.quota.wrap_objects(Arc::new(SizedObjects {
                inner: fix.objects.clone(),
                read_size: size,
            }));
            let start = fix.clock.now_ms();
            let info = svc.put_object(
                fix.dataset,
                "stream",
                &mut Cursor::new(&payload),
                ObjectCondition::Any,
                b"",
            )?;
            assert_published(&fix, &info, &payload, &scope)?;
            // Only the production pacing loop advances this clock during the upload. The
            // initial burst plus 2 seconds of refill suffice, including the final EOF probe.
            assert_eq!(fix.clock.now_ms() - start, 2_000);
            fix.clock.advance(1_000); // Refill between independent uploads.

            let start = fix.clock.now_ms();
            let Some(PutPreparation::Ingest(mut put)) =
                svc.prepare_put(fix.dataset, "staged", payload.len())?
            else {
                panic!("expected prepared ingest");
            };
            for chunk in payload.chunks(size) {
                put.feed(chunk)?;
            }
            let mut publish = put.publish(
                VerifiedPut {
                    condition: ObjectCondition::Any,
                    metadata: vec![],
                    hold: Box::new(()),
                },
                &InlineWorker,
            );
            // The test publisher uses synchronous storage and the target lock is
            // uncontended; poll outside Tokio to avoid blocking its reactor.
            let Poll::Ready(info) = publish
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("uncontended staged publication did not finish");
            };
            let info = info?;
            assert_published(&fix, &info, &payload, &scope)?;
            assert_eq!(fix.clock.now_ms() - start, 2_000);
            assert_eq!(
                fix.quota.enforcer().usage(&scope)?.logical_bytes,
                2 * payload.len() as u64
            );
            fix.clock.advance(1_000);
        }

        // Exercise the production idempotent publication port on the actual storage
        // backend as well as the sized test sink above.
        let service = fix.quota.wrap_objects(fix.objects.clone());
        let request = model::PublicationRequest {
            dataset_id: fix.dataset,
            key: "receipt".into(),
            request_id: model::ChunkId::from_bytes(b"receipt"),
            signature: model::ChunkId::from_bytes(&payload),
            condition: ObjectCondition::Missing,
            application_metadata: Vec::new(),
        };
        let start = fix.clock.now_ms();
        let info = service
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Cursor::new(&payload))?;
        assert_published(&fix, &info, &payload, &scope)?;
        assert_eq!(fix.clock.now_ms() - start, 2_000);
    }
    Ok(())
}

#[test]
fn file_stream_paces_to_eof_and_hard_quota_refusal_does_not_wait() -> Result<()> {
    let rate = 1_000;
    let fix = fixture("file-paced", &[bw_quota("*", 100, rate)])?;
    let scope = QuotaScope::tenant("*");
    let mem = Arc::new(MemFiles::new(1));
    let root = mem.export_info()?.root;
    let port = fix.quota.wrap_files(fix.dataset, mem);
    let payload = vec![0xAF; (rate * 3) as usize];
    let start = fix.clock.now_ms();
    let attrs = port.replace_file(
        root,
        "file",
        EntryCondition::Missing,
        b"",
        None,
        &mut Cursor::new(&payload),
    )?;
    assert_eq!(attrs.size, payload.len() as u64);
    let mut output = vec![0; payload.len()];
    assert_eq!(port.read(attrs.inode, 0, &mut output)?, payload.len());
    assert_eq!(output, payload);
    assert_eq!(fix.clock.now_ms() - start, 2_000);
    assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 0);

    // At an empty bandwidth bucket, a true capacity refusal must not wait, or publish
    // the replacement. Depleting the rate budget alone did not reject the preceding file.
    let mut hard = bw_quota("*", 100, rate);
    hard.limits.hard_bytes = payload.len() as u64;
    fix.quota.sync_from_quotas(&[hard])?;
    let start = fix.clock.now_ms();
    let svc = fix.quota.wrap_objects(fix.objects.clone());
    assert!(matches!(
        svc.put_object(
            fix.dataset,
            "over",
            &mut Cursor::new([1]),
            ObjectCondition::Missing,
            b""
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        svc.head_object(fix.dataset, "over"),
        Err(Error::NotFound)
    ));
    assert_eq!(fix.clock.now_ms(), start);
    assert_eq!(fix.quota.enforcer().reserved_bytes(&scope), 0);
    assert_eq!(fix.quota.hard_rejections_total(), 1);
    Ok(())
}
