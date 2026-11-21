//! Wiring for the CSI controller and its owner clients.
mod control;
mod ledger;
mod rpc;

use crate::{
    blocking::Serial,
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
use transport::BlockAdminClient;

pub use crate::protocol::{PublishGrant, check_capabilities, parse_node_id};
pub use control::RouteChange;

pub struct Controller {
    operations: Serial<Control>,
}

impl Controller {
    pub fn open(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<Self> {
        Ok(Self {
            operations: Serial::new(Self::open_control(config, failover)?),
        })
    }

    pub fn rebind(config: &ControllerConfig, change: RouteChange) -> model::Result<()> {
        Self::open_control(config, None)?.rebind(change)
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
                    "CSI owner routes need distinct Pools and endpoints",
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
        Control::new(
            ledger,
            cluster,
            targets,
            authority,
            config
                .control_plane
                .as_deref()
                .map(transport::control::Client::load)
                .transpose()?,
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
