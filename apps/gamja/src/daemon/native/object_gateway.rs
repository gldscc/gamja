//! Control-plane publication for one remote S3 range at a time.
use super::{
    ControlRequest, ObjectRouteChange, Settings, catalog::Catalog,
    config::object_routing as routing,
};
use contracts::{
    routing::ShardId,
    state::{StateCondition, StateMutation, StateStore},
};
use model::{Error, Result};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};
use tokio::sync::oneshot;
use transport::control::{Client, Placement, Request};

pub(super) fn restore(settings: &mut Settings, pool: &pool::Pool) -> Result<()> {
    let records = pool.protocol_records(routing::gateway::RECORD_SCOPE)?;
    pin_managed_gateway(settings, records.as_ref())?;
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
    routing::gateway::merge(settings.object_routing.as_mut(), records.as_ref())?;
    routing::gateway::enrollment::prune_detached(settings.object_routing.as_mut(), &detached);
    routing::gateway::check_endpoints(settings.object_routing.as_ref(), records.as_ref())
}

// An operator config reload cannot activate a reserved interval or bypass the
// authority gate. Start from the originally pinned topology and replay deltas.
fn pin_managed_gateway(settings: &Settings, records: &dyn StateStore) -> Result<()> {
    const KEY: &str = "managed-bootstrap";
    let saved = records.load(KEY)?;
    if saved.is_none()
        && (settings.control_plane.is_none() || (settings.s3.is_none() && settings.nfs.is_none()))
    {
        return Ok(());
    }
    if settings.control_plane.is_none() {
        return Err(Error::Conflict(
            "managed gateway requires a control plane client".into(),
        ));
    }
    let base = serde_json::to_vec(&(
        1u8,
        settings.s3.as_ref().map(|s3| &s3.buckets),
        &settings.object_routing,
        settings.nfs.as_ref().map(|nfs| nfs.dataset),
    ))
    .map_err(|error| Error::Backend(Box::new(error)))?;
    if let Some(saved) = saved {
        return if saved.as_ref() == base {
            Ok(())
        } else {
            Err(Error::Conflict(
                "managed gateway bootstrap routes changed; publish through the control plane"
                    .into(),
            ))
        };
    }
    probe(settings.control_plane.as_deref())?;
    records.apply(&[StateMutation {
        key: KEY.into(),
        condition: StateCondition::Missing,
        value: Some(base),
    }])
}

pub(super) struct Publisher {
    current: Arc<routing::Settings>,
    limits: routing::PeerLimits,
    control: Option<PathBuf>,
    gateway: [u8; 16],
}

pub(super) enum Prepared {
    Activation {
        next: routing::Settings,
        reservation: routing::gateway::reservation::Reservation,
        fresh: bool,
        client: transport::ObjectClient,
    },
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
    pub(super) fn new(settings: &Settings, gateway: [u8; 16]) -> Option<Self> {
        settings.s3.as_ref()?;
        Some(Self {
            current: Arc::new(
                settings
                    .object_routing
                    .clone()
                    .unwrap_or_else(routing::gateway::enrollment::empty_gateway),
            ),
            limits: settings.into(),
            control: settings.control_plane.clone(),
            gateway,
        })
    }

    pub(super) async fn retire(
        &self,
        owner: Arc<pool::approval::Owner>,
        address: std::net::SocketAddr,
    ) -> Result<()> {
        let current = self.current.clone();
        let control = self.control.clone();
        tokio::task::spawn_blocking(move || {
            probe(control.as_deref())?;
            let records = owner.protocol_records(routing::gateway::RECORD_SCOPE)?;
            let catalog = owner.protocol_records("containers")?;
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
        let control = self.control.clone();
        let gateway = self.gateway;
        let (send, receive) = oneshot::channel();
        thread::Builder::new()
            .name("gamja-route-probe".into())
            .spawn(move || {
                let result = (|| match request {
                    ControlRequest::ActivateObjectRange {
                        candidate,
                        placement,
                    } => {
                        let config = control.as_deref().ok_or(Error::InvalidArgument(
                            "range activation requires an independent control plane",
                        ))?;
                        let client = Client::load(config)?;
                        let bytes = transport::control::read_file(&placement, 16 * 1024)?;
                        let placement: Placement = serde_json::from_slice(&bytes)
                            .map_err(|_| Error::InvalidArgument("invalid range placement"))?;
                        if placement.gateway_pool != gateway {
                            return Err(Error::Conflict(
                                "placement belongs to a different gateway Pool".into(),
                            ));
                        }
                        let candidate = Settings::check(&candidate)?;
                        let proposed =
                            candidate
                                .object_routing
                                .as_ref()
                                .ok_or(Error::InvalidArgument(
                                    "candidate object routing is not configured",
                                ))?;
                        let (reservation, client, fresh) =
                            routing::gateway::reservation::Reservation::prepare(
                                &current, proposed, limits, &client, placement,
                            )?;
                        let mut next = current.as_ref().clone();
                        reservation.install(&mut next)?;
                        Ok(Prepared::Activation {
                            next,
                            reservation,
                            client,
                            fresh,
                        })
                    }
                    ControlRequest::PublishObjectOwner(change) => {
                        let prepared = prepare(&current, limits, change)?;
                        probe(control.as_deref())?;
                        Ok(prepared)
                    }
                    ControlRequest::EnrollObjectBucket(change) => {
                        let candidate = Settings::check(&change.candidate)?;
                        let (enrollment, next, service) =
                            routing::gateway::enrollment::Enrollment::prepare(
                                &current, &candidate, limits, change,
                            )?;
                        probe(control.as_deref())?;
                        Ok(Prepared::Enrollment {
                            enrollment,
                            next,
                            service,
                        })
                    }
                    _ => Err(Error::InvalidArgument(
                        "invalid object route publication request",
                    )),
                })();
                let _ = send.send(result);
            })?;
        Ok(receive)
    }

    pub(super) async fn publish(
        &mut self,
        catalog: Arc<Catalog>,
        owner: Arc<pool::approval::Owner>,
        prepared: Prepared,
    ) -> Result<()> {
        self.current = tokio::task::spawn_blocking(move || {
            let records = owner.protocol_records(routing::gateway::RECORD_SCOPE)?;
            let next = match prepared {
                Prepared::Activation {
                    next,
                    reservation,
                    client,
                    fresh,
                } => {
                    let dataset = reservation.dataset();
                    let service = catalog
                        .object_range_snapshot(dataset)?
                        .with_replaced_owner(reservation.shard(), next.epoch, Arc::new(client))?;
                    catalog.publish_object_range(dataset, Arc::new(service), || {
                        reservation.apply(records.as_ref(), fresh)
                    })?;
                    next
                }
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

pub(super) fn probe(path: Option<&Path>) -> Result<()> {
    if let Some(path) = path {
        Client::load(path)?.call(&Request::Probe)?;
    }
    Ok(())
}
