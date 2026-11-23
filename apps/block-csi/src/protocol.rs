//! Shared controller-to-node attachment data and validation at the CSI boundary.
use crate::{
    config::{self, Route},
    csi,
};
use contracts::{
    block::{BlockRouteOwner, VolumeId, VolumeLayout},
    routing::{OwnerEpoch, ShardId},
};
use model::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tonic::Status;

const GRANT_KEY: &str = "gamja.grant";

pub(crate) fn is_route_successor(source: &Route, next: &Route) -> bool {
    fn owner(route: &Route) -> model::Result<BlockRouteOwner> {
        Ok(BlockRouteOwner {
            shard: ShardId(route.shard),
            pool: config::identity(&route.pool)?,
            epoch: OwnerEpoch(route.epoch),
        })
    }
    let (Ok(source), Ok(next)) = (owner(source), owner(next)) else {
        return false;
    };
    source
        .relocate_to(next.shard, next.pool)
        .is_ok_and(|expected| expected == next)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishGrant {
    pub bytes: u64,
    pub generation: u64,
    pub routes: Vec<Route>,
}

impl PublishGrant {
    pub(crate) fn placement(&self, volume: VolumeId) -> model::Result<(VolumeLayout, u64)> {
        let layout = VolumeLayout::new(
            volume,
            self.bytes,
            config::STRIPE_BYTES,
            self.routes
                .iter()
                .map(|route| ShardId(route.shard))
                .collect(),
        )?;
        // A published replacement increments exactly one durable lane epoch.
        let epoch = self.routes.iter().try_fold(0u64, |epoch, route| {
            route.validate()?;
            epoch
                .checked_add(route.epoch)
                .ok_or(Error::InvalidArgument("Block placement epoch exhausted"))
        })?;
        Ok((layout, epoch))
    }

    pub(crate) fn into_context(self) -> Result<HashMap<String, String>, Status> {
        let grant =
            serde_json::to_string(&self).map_err(|_| Status::internal("invalid CSI grant"))?;
        Ok(HashMap::from([(GRANT_KEY.into(), grant)]))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_context(context: &HashMap<String, String>) -> Result<Self, Status> {
        let grant = context
            .get(GRANT_KEY)
            .ok_or_else(|| Status::invalid_argument("missing controller attachment grant"))?;
        if grant.len() > 16 * 1024 {
            return Err(Status::invalid_argument(
                "controller attachment grant is too large",
            ));
        }
        serde_json::from_str(grant)
            .map_err(|_| Status::invalid_argument("invalid controller attachment grant"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocation_uses_pool_identity_instead_of_its_hex_spelling() {
        let source = Route {
            shard: 7,
            epoch: 2,
            pool: "ab".repeat(16),
            address: ([127, 0, 0, 1], 2000).into(),
        };
        let mut next = source.clone();
        next.epoch = 3;
        next.pool = source.pool.to_uppercase();
        assert!(!is_route_successor(&source, &next));
        next.pool = "ac".repeat(16);
        assert!(is_route_successor(&source, &next));
        next.shard += 1;
        assert!(!is_route_successor(&source, &next));
    }

    #[test]
    fn placement_preserves_lane_order_and_advances_for_any_relocated_lane() {
        let stripe = config::STRIPE_BYTES;
        let mut grant = PublishGrant {
            bytes: stripe * 8,
            generation: 5,
            routes: [7, 2, 5, 3]
                .into_iter()
                .enumerate()
                .map(|(lane, shard)| Route {
                    shard,
                    epoch: lane as u64 + 2,
                    pool: format!("{:032x}", lane + 1),
                    address: ([127, 0, 0, 1], 2000 + lane as u16).into(),
                })
                .collect(),
        };
        let volume = VolumeId([1; 16]);
        let (layout, epoch) = grant.placement(volume).unwrap();
        assert_eq!(
            layout.shards(),
            [ShardId(7), ShardId(2), ShardId(5), ShardId(3)]
        );
        assert_eq!(
            layout
                .segments(stripe * 5, 4096)
                .unwrap()
                .next()
                .unwrap()
                .offset,
            stripe
        );
        grant.routes[1].epoch += 1;
        assert_eq!(grant.placement(volume).unwrap().1, epoch + 1);
        grant.routes[1].epoch = u64::MAX;
        assert!(grant.placement(volume).is_err());
        grant.routes[1].epoch = 1;
        grant.routes[1].shard = grant.routes[0].shard;
        assert!(grant.placement(volume).is_err());
    }
}

pub(crate) struct WriterIdentity<'a> {
    pub name: &'a str,
    pub writer: [u8; 16],
}

impl<'a> WriterIdentity<'a> {
    pub(crate) fn parse(node: &'a str) -> model::Result<Self> {
        let (name, writer) = node.rsplit_once('@').ok_or(Error::InvalidArgument(
            "missing writer identity in CSI node ID",
        ))?;
        if name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        {
            return Err(Error::InvalidArgument("invalid CSI node name"));
        }
        let writer = config::identity(writer)?;
        Ok(Self { name, writer })
    }
}

pub fn parse_node_id(node: &str) -> Result<[u8; 16], Status> {
    WriterIdentity::parse(node)
        .map(|identity| identity.writer)
        .map_err(|error| match error {
            Error::InvalidArgument(reason) => Status::invalid_argument(reason),
            _ => Status::invalid_argument("invalid CSI writer identity"),
        })
}

pub fn check_capabilities(capabilities: &[csi::VolumeCapability]) -> Result<(), Status> {
    use csi::volume_capability::{AccessType, access_mode::Mode};
    if capabilities.is_empty()
        || capabilities.iter().any(|capability| {
            !matches!(capability.access_type, Some(AccessType::Block(_)))
                || !capability.access_mode.as_ref().is_some_and(|access| {
                    access.mode == Mode::SingleNodeWriter as i32
                        || access.mode == Mode::SingleNodeSingleWriter as i32
                })
        })
    {
        return Err(Status::invalid_argument(
            "use raw Block with single-node write access",
        ));
    }
    Ok(())
}
