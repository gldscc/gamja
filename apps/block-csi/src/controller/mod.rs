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

pub struct Controller {
    operations: Serial<Control>,
}

impl Controller {
    pub fn open(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<Self> {
        let cluster = config::identity(&config.cluster)?;
        let ledger = Ledger::open(&config.state, &cluster)?;
        let tls = OwnerTls::read(&config.credentials)?;
        let mut targets = BTreeMap::new();
        let mut pools = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for target in &config.owners {
            let route = &target.route;
            let pool = config::identity(&route.pool)?;
            if targets.contains_key(&route.shard)
                || !pools.insert(pool)
                || !addresses.insert(route.address)
            {
                return Err(Error::InvalidArgument(
                    "CSI owner routes need distinct shards, Pools and endpoints",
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
                route.shard,
                Target {
                    route: route.clone(),
                    capacity: target.capacity_bytes,
                    admin,
                },
            );
        }
        let authority = failover.map(|policy| policy as Arc<dyn DetachAuthority>);
        Ok(Self {
            operations: Serial::new(Control::new(
                ledger,
                cluster,
                targets,
                authority,
                config
                    .control_plane
                    .as_deref()
                    .map(transport::control::Client::load)
                    .transpose()?,
            )?),
        })
    }
}

impl DetachAuthority for Failover {
    fn authorize_revoke(&self, node: &str) -> model::Result<()> {
        Failover::authorize_revoke(self, node)
    }
}

#[cfg(test)]
mod tests;
