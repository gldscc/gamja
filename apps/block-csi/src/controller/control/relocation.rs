//! Publish a completed offline move under the exclusive CSI ledger lock.
use super::*;
use contracts::block::Relocation;
use model::Result;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteChange {
    pub volume: String,
    pub source: Route,
    pub destination: Route,
}

impl Control {
    pub(in crate::controller) fn rebind(&self, change: RouteChange) -> Result<()> {
        change.source.validate()?;
        change.destination.validate()?;
        if change.source.shard != change.destination.shard
            || change.source.pool == change.destination.pool
            || change.source.epoch.checked_add(1) != Some(change.destination.epoch)
        {
            return Err(Error::InvalidArgument(
                "Block relocation requires the same shard and its exact successor epoch",
            ));
        }
        let volume = VolumeId(config::identity(&change.volume)?);
        let mut record = self.ledger.find(&change.volume)?.ok_or(Error::NotFound)?;
        if record.phase != Phase::Ready || record.attachment != Attachment::Detached {
            return Err(Error::Conflict(
                "detach the CSI volume before publishing a relocation".into(),
            ));
        }
        let index = record
            .routes
            .iter()
            .position(|route| route.shard == change.source.shard)
            .ok_or(Error::InvalidArgument(
                "relocated shard is absent from the CSI volume",
            ))?;
        if record.routes[index] == change.destination {
            return Ok(());
        }
        if record.routes[index] != change.source {
            return Err(Error::Conflict(
                "CSI source route changed before relocation publication".into(),
            ));
        }
        let sibling = &self.targets[&record.routes[1 - index].pool];
        let target = self
            .targets
            .get(&change.destination.pool)
            .filter(|target| target.route == change.destination)
            .ok_or(Error::InvalidArgument(
                "configure the exact successor owner on the CSI controller",
            ))?;
        if target.route.pool == sibling.route.pool
            || (target.node.is_some() && target.node == sibling.node)
        {
            return Err(Error::InvalidArgument(
                "relocation would share the surviving stripe's Pool or node",
            ));
        }
        let bytes = Self::layout(&record)?
            .shard_bytes(ShardId(change.source.shard))
            .ok_or(Error::InvalidArgument("relocated stripe has no data range"))?;
        let (_, reserved) = self.reserved()?;
        if bytes
            > target
                .capacity
                .saturating_sub(reserved.get(&target.route.pool).copied().unwrap_or(0))
        {
            return Err(Error::ResourceExhausted(
                "CSI successor has insufficient unreserved capacity".into(),
            ));
        }
        target.admin.verify_relocation(
            volume,
            OwnerEpoch(change.destination.epoch),
            Relocation {
                source_pool: config::identity(&change.source.pool)?,
                bytes,
                writer_generation: record.generation,
            },
        )?;
        self.admit_mutation()?;
        let publication = placement::PublishedOwner::new(
            config::identity(&change.source.pool)?,
            change.source.epoch,
            config::identity(&change.destination.pool)?,
        )?;
        record.routes[index] = change.destination;
        self.ledger.publish_relocation(&record, index, publication)
    }
}
