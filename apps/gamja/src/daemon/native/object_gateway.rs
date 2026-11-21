//! Control-plane publication for one remote S3 range at a time.
use super::{
    ControlRequest, ObjectRouteChange, Settings, catalog::Catalog,
    config::object_routing as routing,
};
use contracts::routing::ShardId;
use model::{Error, Result};
use std::{sync::Arc, thread};
use tokio::sync::oneshot;

pub(super) fn restore(settings: &mut Settings, pool: &pool::Pool) -> Result<()> {
    let catalog = pool.protocol_records("containers")?;
    let detached = routing::gateway::enrollment::restore(
        &mut settings.object_routing,
        catalog.as_ref(),
        false,
    )?;
    if settings.s3.as_ref().is_some_and(|s3| {
        s3.buckets
            .values()
            .any(|dataset| detached.contains(dataset))
    }) {
        return Err(Error::Conflict(
            "configured bucket refers to a detached object enrollment".into(),
        ));
    }
    let records = pool.protocol_records(routing::gateway::RECORD_SCOPE)?;
    routing::gateway::merge(settings.object_routing.as_mut(), records.as_ref())?;
    routing::gateway::enrollment::prune_detached(settings.object_routing.as_mut(), &detached);
    routing::gateway::check_endpoints(settings.object_routing.as_ref(), records.as_ref())
}

pub(super) struct Publisher {
    current: Arc<routing::Settings>,
    limits: routing::PeerLimits,
}

pub(super) enum Prepared {
    Transfer {
        next: routing::Settings,
        update: routing::gateway::Override,
        shard: ShardId,
        client: transport::ObjectClient,
    },
    Enrollment {
        enrollment: routing::gateway::enrollment::Enrollment,
        next: routing::Settings,
        service: Option<Arc<node::RangeObjects>>,
    },
}

impl Publisher {
    pub(super) fn new(settings: &Settings) -> Option<Self> {
        settings.s3.as_ref()?;
        Some(Self {
            current: Arc::new(
                settings
                    .object_routing
                    .clone()
                    .unwrap_or_else(routing::gateway::enrollment::empty_gateway),
            ),
            limits: settings.into(),
        })
    }

    pub(super) async fn retire(
        &self,
        pool: Arc<pool::Pool>,
        address: std::net::SocketAddr,
    ) -> Result<()> {
        let current = self.current.clone();
        tokio::task::spawn_blocking(move || {
            let records = pool.protocol_records(routing::gateway::RECORD_SCOPE)?;
            let catalog = pool.protocol_records("containers")?;
            let mut effective = Some(current.as_ref().clone());
            let detached =
                routing::gateway::enrollment::restore(&mut effective, catalog.as_ref(), true)?;
            routing::gateway::retire_endpoint(
                effective.as_ref().expect("current object routes"),
                records.as_ref(),
                address,
                &detached,
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("object endpoint retirement worker stopped".into()))?
    }

    /// The worker cannot publish and holds no storage handles, so drain may drop its result.
    pub(super) fn begin(
        &self,
        request: ControlRequest,
    ) -> Result<oneshot::Receiver<Result<Prepared>>> {
        let current = self.current.clone();
        let limits = self.limits;
        let (send, receive) = oneshot::channel();
        thread::Builder::new()
            .name("gamja-route-probe".into())
            .spawn(move || {
                let result = match request {
                    ControlRequest::PublishObjectOwner(change) => prepare(&current, limits, change),
                    ControlRequest::EnrollObjectBucket(change) => {
                        Settings::check(&change.candidate).and_then(|candidate| {
                            let (enrollment, next, service) =
                                routing::gateway::enrollment::Enrollment::prepare(
                                    &current, &candidate, limits, change,
                                )?;
                            Ok(Prepared::Enrollment {
                                enrollment,
                                next,
                                service,
                            })
                        })
                    }
                    _ => Err(Error::InvalidArgument(
                        "invalid object route publication request",
                    )),
                };
                let _ = send.send(result);
            })?;
        Ok(receive)
    }

    pub(super) async fn publish(
        &mut self,
        catalog: Arc<Catalog>,
        pool: Arc<pool::Pool>,
        prepared: Prepared,
    ) -> Result<()> {
        self.current = tokio::task::spawn_blocking(move || {
            let records = pool.protocol_records(routing::gateway::RECORD_SCOPE)?;
            let next = match prepared {
                Prepared::Transfer {
                    next,
                    update,
                    shard,
                    client,
                } => {
                    let dataset = update.dataset();
                    let service = catalog
                        .object_range_snapshot(dataset)?
                        .with_replaced_owner(shard, next.epoch, Arc::new(client))?;
                    catalog.publish_object_range(dataset, Arc::new(service), || {
                        update.apply(records.as_ref())
                    })?;
                    next
                }
                Prepared::Enrollment {
                    enrollment,
                    next,
                    service,
                } => {
                    routing::gateway::ensure_endpoint_live(records.as_ref(), enrollment.address())?;
                    catalog.enroll_object_bucket(&enrollment, service)?;
                    next
                }
            };
            Ok::<_, Error>(Arc::new(next))
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("object route publication worker stopped".into())
        })??;
        Ok(())
    }
}

fn prepare(
    current: &routing::Settings,
    limits: routing::PeerLimits,
    change: ObjectRouteChange,
) -> Result<Prepared> {
    let candidate = Settings::check(&change.candidate)?;
    let proposed = candidate
        .object_routing
        .as_ref()
        .ok_or(Error::InvalidArgument(
            "candidate object routing is not configured",
        ))?;
    if let Some(expected) = &change.expected
        && routing::gateway::remote_address(proposed, change.dataset, change.shard)?
            != expected.target_address
    {
        return Err(Error::Conflict(
            "object endpoint differs from the approved placement".into(),
        ));
    }
    let (proof, client) = routing::probe_remote(
        proposed,
        limits,
        change.dataset,
        change.shard,
        &change.authorization,
        &change.source_public_key,
    )?;
    if change.expected.as_ref().is_some_and(|expected| {
        expected.source_pool != proof.pool || expected.source_epoch != proof.source_epoch
    }) {
        return Err(Error::Conflict(
            "object activation differs from the planned Pool or epoch".into(),
        ));
    }
    let update =
        routing::gateway::Override::new(current, proposed, change.dataset, change.shard, proof)?;
    let mut next = current.clone();
    update.install(&mut next)?;
    Ok(Prepared::Transfer {
        next,
        update,
        shard: ShardId(change.shard),
        client,
    })
}
