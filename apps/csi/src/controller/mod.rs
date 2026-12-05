//! Wiring for the CSI controller and its owner clients.
mod control;
mod ledger;
mod rpc;

use crate::{
    blocking::{KeyedGate, volume_key},
    config::{self, ControllerConfig},
    credentials::OwnerTls,
    failover::Failover,
};
use contracts::routing::ShardId;
use control::{Control, DetachAuthority, Target};
use ledger::Ledger;
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::{BlockAdminClient, ControllerClient};

pub use crate::protocol::{PublishGrant, check_capabilities, parse_node_id};
pub use control::{HeldLane, LaneRelocation, LiveRelocation, ResumedLane, RouteChange};

pub struct Controller {
    control: Arc<Control>,
    gate: KeyedGate<String>,
}

impl Controller {
    fn from_control(control: Control) -> Self {
        Self {
            control: Arc::new(control),
            gate: KeyedGate::default_bounded(),
        }
    }

    pub fn open(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<Self> {
        Ok(Self::from_control(Self::open_control(config, failover)?))
    }

    pub fn rebind(config: &ControllerConfig, change: RouteChange) -> model::Result<()> {
        Self::open_control(config, None)?.rebind(change)
    }

    pub fn fence_relocation(
        config: &ControllerConfig,
        intent: LiveRelocation,
    ) -> model::Result<()> {
        Self::open_control(config, None)?.fence_live(intent)
    }

    pub fn finish_relocation(
        config: &ControllerConfig,
        intent: LiveRelocation,
    ) -> model::Result<PublishGrant> {
        Self::open_control(config, None)?.finish_live(intent)
    }

    async fn run_lane<U: Send + 'static>(
        &self,
        volume_id: &str,
        call: impl FnOnce(&Control) -> model::Result<U> + Send + 'static,
    ) -> Result<U, tonic::Status> {
        let control = self.control.clone();
        self.gate
            .run(
                volume_key(volume_id),
                "a CSI operation is in progress",
                move || call(&control).map_err(rpc::backend_status),
            )
            .await
            .map(tonic::Response::into_inner)
    }

    pub async fn prepare_lane(
        &self,
        request: LaneRelocation,
        catch_up: bool,
    ) -> Result<(), tonic::Status> {
        let volume_id = request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| {
            control.prepare_lane(request, catch_up)
        })
        .await
    }

    pub async fn cut_over_lane(&self, held: HeldLane) -> Result<PublishGrant, tonic::Status> {
        let volume_id = held.request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| control.cut_over_lane(held))
            .await
    }

    pub async fn complete_lane(&self, resumed: ResumedLane) -> Result<(), tonic::Status> {
        let volume_id = resumed.request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| control.complete_lane(resumed))
            .await
    }

    fn open_control(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<Control> {
        let cluster = config::identity(&config.cluster)?;
        let ledger = Ledger::open(&config.state, &cluster)?;
        let tls = OwnerTls::read(&config.credentials)?;
        let mut targets = BTreeMap::new();
        let mut pools = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for target in &config.owners {
            let route = &target.route;
            let pool = config::identity(&route.pool)?;
            if !pools.insert(pool) || !addresses.insert(route.address) {
                return Err(Error::InvalidArgument(
                    "CSI owner routes need distinct Pools and endpoints".into(),
                ));
            }
            let admin = Arc::new(BlockAdminClient::with_tls(
                tls.client(route.address),
                ShardId(route.shard),
                pool,
                &tls.ca,
                &tls.certificate,
                &tls.key,
            )?);
            targets.insert(
                route.pool.clone(),
                Target {
                    route: route.clone(),
                    capacity: target.capacity_bytes,
                    node: target.node.clone(),
                    weight: target.weight,
                    admin,
                },
            );
        }
        let authority = failover.map(|policy| policy as Arc<dyn DetachAuthority>);
        let seeds = config.effective_controller_seeds();
        let control_plane = if seeds.is_empty() {
            None
        } else {
            Some(ControllerClient::connect_mtls(
                seeds,
                &tls.ca,
                &tls.certificate,
                &tls.key,
            )?)
        };
        Control::new(
            ledger,
            cluster,
            targets,
            authority,
            control_plane,
            config.rendezvous,
        )
    }
}

impl DetachAuthority for Failover {
    fn authorize_revoke(&self, node: &str) -> model::Result<()> {
        Failover::authorize_revoke(self, node)
    }
}

#[cfg(test)]
mod tests;
