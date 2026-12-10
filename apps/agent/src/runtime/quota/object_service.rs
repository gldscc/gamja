#![forbid(unsafe_code)]
//! `ObjectService` decorator enforcing [`AgentQuotaRuntime`] hard limits and usage accounting.

use super::{AgentQuotaRuntime, QuotaCountingReader, signed_delta};
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    frames::VerifiedFrameSource,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, PublicationRequest, Result};
use pool::{QuotaReservation, QuotaScope};
use std::{io::Read, sync::Arc};

/// Size of the object currently stored at `key`, which a write to that target replaces and
/// credits back. Callers sample it while holding the target's [`ObjectTargets`] lock and keep
/// holding it through publication and settlement, so no concurrent mutation of the same target
/// can replace that version first and claim the same credit.
///
/// [`ObjectTargets`]: super::ObjectTargets
fn existing_size(
    objects: &dyn ObjectService,
    quota: &AgentQuotaRuntime,
    dataset: DatasetId,
    key: &str,
    condition: ObjectCondition,
    has_scopes: bool,
) -> u64 {
    if condition == ObjectCondition::Missing {
        return 0;
    }
    if !has_scopes && quota.tracked_dataset_bytes(dataset) == 0 {
        return 0;
    }
    objects
        .head_object(dataset, key)
        .ok()
        .map_or(0, |info| info.size)
}

struct QuotaPreparingPut {
    inner: Box<dyn PreparingPut>,
    objects: Arc<dyn ObjectService>,
    quota: Arc<AgentQuotaRuntime>,
    dataset: DatasetId,
    key: String,
    /// Every scope the put may be charged against, captured with the caller's principal at
    /// prepare time and re-filtered against the active rules on each reservation change.
    candidates: Vec<QuotaScope>,
    /// Replaced size sampled at prepare time; only an admission estimate; publication re-samples
    /// it under the target lock before settling.
    prev_size: u64,
    /// Hard-quota growth held for this staged put; released on drop if it is never published.
    reservation: QuotaReservation,
    fed_bytes: u64,
}

impl PreparingPut for QuotaPreparingPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        let next = self.fed_bytes.saturating_add(bytes.len() as u64);
        let scopes = self.quota.active_scopes(&self.candidates);
        self.quota.grow_reservation(
            &mut self.reservation,
            &scopes,
            next.saturating_sub(self.prev_size),
        )?;
        self.quota
            .check_stream_bandwidth(&scopes, bytes.len() as u64)?;
        self.fed_bytes = next;
        self.inner.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        let Self {
            inner,
            objects,
            quota,
            dataset,
            key,
            candidates,
            prev_size: _,
            mut reservation,
            fed_bytes,
        } = *self;
        Box::pin(async move {
            let _target = quota.object_targets.lock_async(dataset, &key).await;
            // Revalidate against the rules active now (a cap lowered or a rule re-created since
            // prepare) and the version this publish actually replaces, even when every byte is
            // already held.
            let scopes = quota.active_scopes(&candidates);
            let prev_size = existing_size(
                objects.as_ref(),
                &quota,
                dataset,
                &key,
                put.condition,
                !scopes.is_empty(),
            );
            quota.grow_reservation(
                &mut reservation,
                &scopes,
                fed_bytes.saturating_sub(prev_size),
            )?;
            let info = inner.publish(put, worker).await?;
            quota.record_delta(
                dataset,
                &scopes,
                signed_delta(info.size, prev_size),
                reservation,
            );
            Ok(info)
        })
    }
}

/// [`ObjectService`] wrapper enforcing tenant/bucket byte quotas and rate limits on live writes
/// and crediting freed bytes on overwrites, renames, and deletions.
///
/// Every mutation holds its target's lock from sampling the replaced size until its usage delta
/// is settled, so each replaced version is credited exactly once.
pub struct QuotaObjectService {
    inner: Arc<dyn ObjectService>,
    quota: Arc<AgentQuotaRuntime>,
}

impl QuotaObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, quota: Arc<AgentQuotaRuntime>) -> Self {
        Self { inner, quota }
    }

    fn existing_size(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        has_scopes: bool,
    ) -> u64 {
        existing_size(
            self.inner.as_ref(),
            &self.quota,
            dataset,
            key,
            condition,
            has_scopes,
        )
    }

    fn admit_buffered_and_commit(
        &self,
        dataset: DatasetId,
        key: &str,
        new_bytes: u64,
        condition: ObjectCondition,
        commit: impl FnOnce() -> Result<ObjectInfo>,
    ) -> Result<ObjectInfo> {
        let _target = self.quota.object_targets.lock(dataset, &[key]);
        let scopes = self.quota.resolve_scopes(dataset, false);
        let prev_size = self.existing_size(dataset, key, condition, !scopes.is_empty());
        let net_add = new_bytes.saturating_sub(prev_size);
        let reservation = self
            .quota
            .admit_known_write(dataset, &scopes, net_add, new_bytes)?;
        let info = commit()?;
        self.quota.record_delta(
            dataset,
            &scopes,
            signed_delta(info.size, prev_size),
            reservation,
        );
        Ok(info)
    }

    /// Settle a streamed write: commit the published delta and release its reservation in one
    /// step, or surface the quota error that aborted the stream. Dropping `reservation` releases
    /// the hold.
    fn commit_streamed(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        prev_size: u64,
        reservation: QuotaReservation,
        result: Result<ObjectInfo>,
        exceeded: Option<Error>,
    ) -> Result<ObjectInfo> {
        match result {
            Ok(info) => {
                self.quota.record_delta(
                    dataset,
                    scopes,
                    signed_delta(info.size, prev_size),
                    reservation,
                );
                Ok(info)
            }
            Err(err) => Err(exceeded.unwrap_or(err)),
        }
    }
}

impl ObjectService for QuotaObjectService {
    contracts::delegate_object_service!(self => self.inner;
        shard,
        open_read,
        head_object,
        get_range,
        list_objects,
        cloning_as_self,
        verified_frames_as_self,
        publication_as_self,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let _target = self.quota.object_targets.lock(dataset, &[key]);
        let scopes = self.quota.resolve_scopes(dataset, false);
        let prev_size = self.existing_size(dataset, key, condition, !scopes.is_empty());
        if scopes.is_empty() {
            let info = self
                .inner
                .put_object(dataset, key, input, condition, metadata)?;
            self.quota
                .record_dataset_delta(dataset, signed_delta(info.size, prev_size));
            return Ok(info);
        }
        let mut reservation = self.quota.admit_known_write(dataset, &scopes, 0, 0)?;
        let (result, exceeded) = {
            let mut reader =
                QuotaCountingReader::new(input, &self.quota, &scopes, &mut reservation, prev_size);
            let result = self
                .inner
                .put_object(dataset, key, &mut reader, condition, metadata);
            (result, reader.take_exceeded())
        };
        self.commit_streamed(dataset, &scopes, prev_size, reservation, result, exceeded)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let candidates = self.quota.scope_candidates(dataset, false);
        let scopes = self.quota.active_scopes(&candidates);
        let prev_size = self.existing_size(dataset, key, ObjectCondition::Any, !scopes.is_empty());
        let net_add = (bytes as u64).saturating_sub(prev_size);
        let reservation = self.quota.admit_known_write(dataset, &scopes, net_add, 0)?;
        match self.inner.clone().prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(prep)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(QuotaPreparingPut {
                    inner: prep,
                    objects: Arc::clone(&self.inner),
                    quota: Arc::clone(&self.quota),
                    dataset,
                    key: key.to_owned(),
                    candidates,
                    prev_size,
                    reservation,
                    fed_bytes: 0,
                }))))
            }
            // Fall back to `put_object_bytes` / `put_verified_buffered` through this wrapper
            // so buffered puts never bypass post-commit usage accounting.
            Some(PutPreparation::Buffered(_)) | None => Ok(None),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.admit_buffered_and_commit(dataset, key, input.len() as u64, condition, || {
            self.inner
                .put_object_bytes(dataset, key, input, condition, metadata)
        })
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let len = input.as_slice().len() as u64;
        self.admit_buffered_and_commit(dataset, key, len, condition, || {
            self.inner
                .put_verified_buffered(dataset, key, input, condition, metadata)
        })
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let _target = self.quota.object_targets.lock(dataset, &[key]);
        let scopes = self.quota.resolve_scopes(dataset, false);
        let prev_size = self.existing_size(dataset, key, ObjectCondition::Any, !scopes.is_empty());
        self.inner.delete_object(dataset, key, condition)?;
        if prev_size > 0 {
            self.quota.record_delta(
                dataset,
                &scopes,
                signed_delta(0, prev_size),
                QuotaReservation::default(),
            );
        }
        Ok(())
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let _targets = self
            .quota
            .object_targets
            .lock(dataset, &[source, destination]);
        let scopes = self.quota.resolve_scopes(dataset, false);
        let prev_dest = if source == destination {
            0
        } else {
            self.existing_size(
                dataset,
                destination,
                ObjectCondition::Any,
                !scopes.is_empty(),
            )
        };
        self.inner.rename_object(dataset, source, destination)?;
        if prev_dest > 0 {
            self.quota.record_delta(
                dataset,
                &scopes,
                signed_delta(0, prev_dest),
                QuotaReservation::default(),
            );
        }
        Ok(())
    }
}

impl ObjectCloning for QuotaObjectService {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let cloner = self
            .inner
            .cloning()
            .ok_or_else(|| Error::InvalidArgument("object cloning unavailable".into()))?;
        self.admit_buffered_and_commit(source.dataset_id, target, source.size, condition, || {
            cloner.clone_object(domain, source, target, condition, application_metadata)
        })
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        let total_size = sources
            .iter()
            .try_fold(0u64, |sum, source| sum.checked_add(source.size))
            .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))?;
        let cloner = self
            .inner
            .cloning()
            .ok_or_else(|| Error::InvalidArgument("object cloning unavailable".into()))?;
        self.admit_buffered_and_commit(first.dataset_id, target, total_size, condition, || {
            cloner.compose_objects(domain, sources, target, condition, application_metadata)
        })
    }
}

impl ObjectPublication for QuotaObjectService {
    contracts::delegate_object_publication!(
        self => self.inner, "publication service unavailable".into();
        lookup_publication,
    );

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication service unavailable".into()))?;
        if let Some(existing) = pub_svc.lookup_publication(request)? {
            return Ok(existing);
        }
        let total_size = sources
            .iter()
            .try_fold(0u64, |sum, source| sum.checked_add(source.size))
            .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))?;
        self.admit_buffered_and_commit(
            request.dataset_id,
            &request.key,
            total_size,
            request.condition,
            || pub_svc.put_composed_once(request, domain, sources),
        )
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or_else(|| Error::InvalidArgument("publication service unavailable".into()))?;
        if let Some(existing) = pub_svc.lookup_publication(request)? {
            return Ok(existing);
        }
        let dataset = request.dataset_id;
        let _target = self.quota.object_targets.lock(dataset, &[&request.key]);
        let scopes = self.quota.resolve_scopes(dataset, false);
        let prev_size =
            self.existing_size(dataset, &request.key, request.condition, !scopes.is_empty());
        if scopes.is_empty() {
            let info = pub_svc.put_object_once(request, input)?;
            self.quota
                .record_dataset_delta(dataset, signed_delta(info.size, prev_size));
            return Ok(info);
        }
        let mut reservation = self.quota.admit_known_write(dataset, &scopes, 0, 0)?;
        let (result, exceeded) = {
            let mut reader =
                QuotaCountingReader::new(input, &self.quota, &scopes, &mut reservation, prev_size);
            let result = pub_svc.put_object_once(request, &mut reader);
            (result, reader.take_exceeded())
        };
        self.commit_streamed(dataset, &scopes, prev_size, reservation, result, exceeded)
    }
}

impl VerifiedFrameSource for QuotaObjectService {
    contracts::delegate_verified_frame_source!(self => self.inner, fallback_copy);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::Catalog, runtime::with_shield_principal};
    use contracts::{
        containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
        ops::{QuotaRule, TenantQuota},
        puts::{PutWork, VerifiedPut},
    };
    use pool::{Pool, QuotaScope};
    use std::future::Future;

    struct InlinePutWorker;

    impl PutWorker for InlinePutWorker {
        fn run(&self, work: PutWork) -> PutFuture<'_, ()> {
            work();
            Box::pin(async { Ok(()) })
        }
    }

    fn run_ready<F: Future>(fut: F) -> F::Output {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(fut)
    }

    #[test]
    fn staged_prepare_put_and_principal_tenant_scope_enforce_quota() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("staged-quota.img");
        drop(Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        let _approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> model::Result<bool> {
                Ok(false)
            }
        }
        let uploads = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
        let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        cfg.datasets.buckets_enabled = true;
        let catalog = Catalog::open(owner.clone(), Arc::clone(&router), &cfg, None, uploads)?;
        let bucket = catalog.create(Create {
            kind: ContainerKind::Bucket,
            name: "staged".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ds = DatasetId(bucket.dataset);

        let quota = Arc::new(AgentQuotaRuntime::new(router, catalog));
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

        let raw_objects = owner.user_objects();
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
            ingest.feed(&vec![b'z'; 200_000])?;
            let worker = InlinePutWorker;
            let info = run_ready(ingest.publish(
                VerifiedPut {
                    condition: ObjectCondition::Missing,
                    metadata: vec![],
                    hold: Box::new(()),
                },
                &worker,
            ))?;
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
        )?;
        assert_eq!(
            quota
                .enforcer()
                .usage(&QuotaScope::bucket("staged"))?
                .logical_bytes,
            260_000
        );
        Ok(())
    }
}
