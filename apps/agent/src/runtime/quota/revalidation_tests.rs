//! Regression coverage for #1012 review findings: replacement credits are bound to the version a
//! write actually replaces, staged puts revalidate their hold against the active quota before
//! publication, and the soft warning never counts other writers' pending holds.

use super::reservation_tests::{Fixture, HARD, HookObjects, fixture, is_exhausted};
use contracts::{
    ObjectService,
    ops::{QuotaRule, TenantQuota},
    puts::{PreparingPut, PutFuture, PutPreparation, PutWork, PutWorker, VerifiedPut},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use pool::QuotaScope;
use std::{
    io::{Cursor, Read, Write},
    sync::{
        Arc, Barrier, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};

/// Object backend whose `prepare_put` always stages an ingest put that buffers the body and
/// publishes it through the raw backend, so the quota wrapper's staged path is exercised.
struct StagedObjects {
    inner: Arc<dyn ObjectService>,
}

struct BufferingPut {
    inner: Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: String,
    body: Vec<u8>,
}

impl PreparingPut for BufferingPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            self.body.extend_from_slice(bytes);
            Ok(())
        })
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        _worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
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

impl ObjectService for StagedObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.inner
            .put_object(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, len, out)
    }

    fn delete_object(&self, dataset: DatasetId, key: &str, cond: ObjectCondition) -> Result<()> {
        self.inner.delete_object(dataset, key, cond)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        Ok(Some(PutPreparation::Ingest(Box::new(BufferingPut {
            inner: Arc::clone(&self.inner),
            dataset,
            key: key.to_owned(),
            body: Vec::with_capacity(bytes),
        }))))
    }
}

struct InlinePutWorker;

impl PutWorker for InlinePutWorker {
    fn run(&self, work: PutWork) -> PutFuture<'_, ()> {
        work();
        Box::pin(async { Ok(()) })
    }
}

fn staged_service(fx: &Fixture) -> Arc<dyn ObjectService> {
    fx.quota.wrap_objects(Arc::new(StagedObjects {
        inner: fx.owner.user_objects(),
    }))
}

fn prepare(
    svc: &Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: &str,
    len: usize,
) -> Result<Box<dyn PreparingPut>> {
    match Arc::clone(svc).prepare_put(dataset, key, len)? {
        Some(PutPreparation::Ingest(put)) => Ok(put),
        _ => Err(Error::InvalidArgument(
            "staged backend must prepare an ingest put".into(),
        )),
    }
}

fn feed(put: &mut dyn PreparingPut, bytes: &[u8]) -> Result<()> {
    let control = contracts::upload::UploadControl::current();
    let mut future = put.ingest(bytes, &control);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("unthrottled ingress unexpectedly pending"),
    }
}

/// Drive a staged publish to completion outside any async runtime: the test backend publishes
/// inline with blocking storage calls, and an uncontended target lock never parks.
fn publish(put: Box<dyn PreparingPut>, condition: ObjectCondition) -> Result<ObjectInfo> {
    let mut fut = put.publish(
        VerifiedPut {
            condition,
            metadata: vec![],
            hold: Box::new(()),
        },
        &InlinePutWorker,
    );
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result.map(model::PutOutcome::into_info),
        Poll::Pending => Err(Error::InvalidArgument(
            "staged publish unexpectedly pending".into(),
        )),
    }
}

fn set_hard(fx: &Fixture, tenant_id: &str, hard_bytes: u64) -> Result<()> {
    fx.quota.sync_from_quotas(&[TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;
    Ok(())
}

#[test]
fn concurrent_same_target_replacements_credit_the_replaced_version_once() -> Result<()> {
    const WRITERS: usize = 8;
    let fx = fixture("same", "bucket:same")?;
    let scope = QuotaScope::bucket("same");
    let ds = fx.dataset;
    let hook = Arc::new(HookObjects {
        inner: fx.owner.user_objects(),
        during_publish: OnceLock::new(),
        fail_publish: AtomicBool::new(false),
    });
    let svc = fx.quota.wrap_objects(hook.clone());
    svc.put_object_bytes(ds, "base", &[b'b'; 200], ObjectCondition::Missing, b"")?
        .into_info();
    svc.put_object_bytes(ds, "obj", &[b'o'; 700], ObjectCondition::Missing, b"")?
        .into_info();
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 900);

    // The target stays exclusively held from sampling the replaced size through publication.
    let observed = Arc::new(AtomicBool::new(false));
    {
        let (quota, observed) = (Arc::clone(&fx.quota), Arc::clone(&observed));
        let installed = hook.during_publish.set(Box::new(move || {
            if !observed.load(Ordering::Acquire) {
                assert!(quota.object_targets.is_held(ds, "obj"));
                observed.store(true, Ordering::Release);
            }
        }));
        assert!(installed.is_ok());
    }

    // Every writer replaces the same 700-byte object with 400 bytes. Each replaced version is
    // credited exactly once, so usage tracks the stored bytes instead of drifting below them.
    let barrier = Barrier::new(WRITERS);
    std::thread::scope(|s| {
        for writer in 0..WRITERS {
            let (svc, barrier) = (&svc, &barrier);
            s.spawn(move || {
                barrier.wait();
                let body = [b'r'; 400];
                let result = if writer % 2 == 0 {
                    svc.put_object_bytes(ds, "obj", &body, ObjectCondition::Any, b"")
                } else {
                    svc.put_object(ds, "obj", &mut Cursor::new(body), ObjectCondition::Any, b"")
                };
                assert!(result.is_ok(), "{result:?}");
            });
        }
    });
    assert!(observed.load(Ordering::Acquire));
    assert_eq!(svc.head_object(ds, "obj")?.size, 400);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 600);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // No phantom headroom: a distinct write may use exactly the real remaining 400 bytes.
    assert!(is_exhausted(&svc.put_object_bytes(
        ds,
        "x",
        &[b'x'; 401],
        ObjectCondition::Missing,
        b""
    )));
    svc.put_object_bytes(ds, "x", &[b'x'; 400], ObjectCondition::Missing, b"")?
        .into_info();
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, HARD);

    // Concurrent deletes of one object credit it once.
    std::thread::scope(|s| {
        for _ in 0..WRITERS {
            let (svc, barrier) = (&svc, &barrier);
            s.spawn(move || {
                barrier.wait();
                drop(svc.delete_object(ds, "obj", ObjectCondition::Any));
            });
        }
    });
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 600);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn staged_put_revalidates_its_hold_against_the_active_quota_before_publish() -> Result<()> {
    let fx = fixture("staged", "bucket:staged")?;
    let scope = QuotaScope::bucket("staged");
    let ds = fx.dataset;
    let svc = staged_service(&fx);

    // Every byte is already held when the cap drops below the hold: publication fails closed.
    let mut lowered = prepare(&svc, ds, "lowered", 600)?;
    feed(lowered.as_mut(), &[b'l'; 600])?;
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 600);
    set_hard(&fx, "bucket:staged", 500)?;
    assert!(is_exhausted(&publish(lowered, ObjectCondition::Missing)));
    assert!(svc.head_object(ds, "lowered").is_err());
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 0);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // The rule is removed and reinstalled: the old hold never charged the new counter, which
    // another writer fills to 500 bytes, so the staged 600 bytes no longer fit.
    set_hard(&fx, "bucket:staged", HARD)?;
    let mut recreated = prepare(&svc, ds, "recreated", 600)?;
    feed(recreated.as_mut(), &[b'r'; 600])?;
    fx.quota.sync_from_quotas(&[])?;
    set_hard(&fx, "bucket:staged", HARD)?;
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    svc.put_object_bytes(ds, "other", &[b'o'; 500], ObjectCondition::Missing, b"")?
        .into_info();
    assert!(is_exhausted(&publish(recreated, ObjectCondition::Missing)));
    assert!(svc.head_object(ds, "recreated").is_err());
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 500);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // A staged put that still fits the active rule publishes and settles exactly.
    let mut fits = prepare(&svc, ds, "fits", 500)?;
    feed(fits.as_mut(), &[b'f'; 500])?;
    assert_eq!(publish(fits, ObjectCondition::Missing)?.size, 500);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, HARD);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn soft_warning_ignores_a_pending_hold_that_later_aborts() -> Result<()> {
    // Warning threshold is 80% of HARD (800 bytes).
    let fx = fixture("pending", "bucket:pending")?;
    let scope = QuotaScope::bucket("pending");
    let ds = fx.dataset;
    let svc = staged_service(&fx);
    svc.put_object_bytes(ds, "a", &[b'a'; 650], ObjectCondition::Missing, b"")?
        .into_info();

    // A separate 200-byte staged put is pending while a 100-byte write commits: committed usage
    // (750) stays below the threshold, so no warning is raised. The staged put then aborts.
    let pending = prepare(&svc, ds, "pending", 200)?;
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 200);
    svc.put_object_bytes(ds, "b", &[b'b'; 100], ObjectCondition::Missing, b"")?
        .into_info();
    drop(pending);
    assert_eq!(fx.quota.soft_warnings_total(), 0);
    assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);

    // This write's own committed growth crosses the threshold.
    svc.put_object_bytes(ds, "c", &[b'c'; 100], ObjectCondition::Missing, b"")?
        .into_info();
    assert_eq!(fx.quota.soft_warnings_total(), 1);
    assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, 850);
    Ok(())
}

#[test]
fn concurrent_idempotent_publications_settle_each_receipt_once() -> Result<()> {
    let fx = fixture("receipts", "bucket:receipts")?;
    let service = fx.quota.wrap_objects(fx.owner.user_objects());
    let publisher = service.publication().unwrap();
    let body = [42; 200];
    let domain = service.cloning().unwrap().domain_id();
    let scope = QuotaScope::bucket("receipts");
    for (key, composed, expected) in [("stream", false, 200), ("compose", true, 400)] {
        let request = model::PublicationRequest {
            dataset_id: fx.dataset,
            key: key.into(),
            request_id: model::ChunkId::from_bytes(key.as_bytes()),
            signature: model::ChunkId::from_bytes(&body),
            condition: ObjectCondition::Missing,
            application_metadata: Vec::new(),
        };
        let source = composed
            .then(|| service.head_object(fx.dataset, "stream"))
            .transpose()?;
        let publish = || {
            if let Some(ref source) = source {
                publisher.put_composed_once(&request, domain, std::slice::from_ref(source))
            } else {
                publisher
                    .put_object_once(&request, &mut body.as_slice())
                    .map(model::PutOutcome::into_info)
            }
        };
        let start = Barrier::new(8);
        std::thread::scope(|threads| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    threads.spawn(|| {
                        start.wait();
                        publish()
                    })
                })
                .collect();
            let receipts = workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<Result<Vec<_>>>()
                .unwrap_or_else(|e| panic!("{key} publication: {e}"));
            assert!(receipts.iter().all(|info| info == &receipts[0]));
        });
        assert_eq!(fx.quota.enforcer().usage(&scope)?.logical_bytes, expected);
        assert_eq!(fx.quota.tracked_dataset_bytes(fx.dataset), expected);
        assert_eq!(fx.quota.enforcer().reserved_bytes(&scope), 0);
    }
    Ok(())
}

#[test]
fn staged_prepare_put_and_principal_tenant_scope_enforce_quota() -> Result<()> {
    use crate::runtime::with_shield_principal;

    let fx = fixture("staged", "bucket:staged")?;
    let quota = &fx.quota;
    let ds = fx.dataset;
    quota.sync_from_quotas(&[
        TenantQuota {
            tenant_id: "bucket:staged".into(),
            limits: QuotaRule {
                soft_bytes: 200_000,
                hard_bytes: 300_000,
                max_iops: 0,
                max_bandwidth_bps: 0,
                warn_at_pct: 80,
            },
        },
        TenantQuota {
            tenant_id: "acme".into(),
            limits: QuotaRule {
                soft_bytes: 150_000,
                hard_bytes: 250_000,
                max_iops: 0,
                max_bandwidth_bps: 0,
                warn_at_pct: 80,
            },
        },
    ])?;

    let raw_objects = fx.owner.user_objects();
    let svc: Arc<dyn ObjectService> = quota.wrap_objects(raw_objects);

    // Over-quota staged prepare_put rejected upfront before feeding any body bytes.
    assert!(matches!(
        svc.clone().prepare_put(ds, "too-big", 400_000),
        Err(Error::ResourceExhausted(_))
    ));

    // Staged ingest put under tenant principal "acme" (hard=250_000) succeeds for 200_000 bytes
    // and updates BOTH bucket:staged and tenant:acme usage counters.
    let prep = with_shield_principal("acme", || svc.clone().prepare_put(ds, "big1", 200_000))?;
    if let Some(PutPreparation::Ingest(mut ingest)) = prep {
        feed(ingest.as_mut(), &vec![b'z'; 200_000])?;
        let info = publish(ingest, ObjectCondition::Missing)?;
        assert_eq!(info.size, 200_000);
    } else {
        // Fallback buffered path if pool threshold returned None.
        with_shield_principal("acme", || {
            svc.put_object_bytes(
                ds,
                "big1",
                &vec![b'z'; 200_000],
                ObjectCondition::Missing,
                b"",
            )
        })?;
    }
    assert_eq!(
        quota
            .enforcer()
            .usage(&QuotaScope::bucket("staged"))?
            .logical_bytes,
        200_000
    );
    assert_eq!(
        quota
            .enforcer()
            .usage(&QuotaScope::tenant("acme"))?
            .logical_bytes,
        200_000
    );

    // Second 60_000-byte write under principal "acme" exceeds acme's 250_000 hard limit
    // even though bucket:staged still has 100_000 bytes of headroom!
    assert!(matches!(
        with_shield_principal("acme", || {
            svc.put_object_bytes(
                ds,
                "big2",
                &vec![b'y'; 60_000],
                ObjectCondition::Missing,
                b"",
            )
        }),
        Err(Error::ResourceExhausted(_))
    ));
    // Without principal "acme", bucket:staged still accepts 60_000 bytes (260_000 <= 300_000).
    svc.put_object_bytes(
        ds,
        "big2",
        &vec![b'y'; 60_000],
        ObjectCondition::Missing,
        b"",
    )?
    .into_info();
    assert_eq!(
        quota
            .enforcer()
            .usage(&QuotaScope::bucket("staged"))?
            .logical_bytes,
        260_000
    );
    Ok(())
}
