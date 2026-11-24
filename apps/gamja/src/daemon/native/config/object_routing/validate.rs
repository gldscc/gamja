//! Validation of active S3 routing layouts, peer authentication, and namespace boundaries.

use super::{Native, Settings};
use contracts::{ObjectService, routing::OwnerMap};
use model::{DatasetId, Error, Result};
use node::RangeObjects;
use std::{collections::BTreeSet, path::Path};

pub(super) const MAX_DATASET: u64 = 1 << 63; // Managed catalog IDs begin here.

impl Settings {
    pub(in super::super) fn validate(&self, native: &Native) -> Result<()> {
        if self.epoch == 0 || (self.datasets.is_empty() && self.owner.is_none()) {
            return Err(Error::InvalidArgument(
                "object routing needs an epoch and active routes or owner",
            ));
        }
        let mut embedded = BTreeSet::new();
        let mut devices = BTreeSet::new();
        for placement in &self.pools {
            if !embedded.insert(placement.shard)
                || placement.memory_bytes == 0
                || !(1..=32).contains(&placement.devices.len())
                || placement
                    .devices
                    .iter()
                    .any(|path| !valid_path(path) || !devices.insert(path))
            {
                return Err(Error::InvalidArgument(
                    "invalid embedded object Pool placement",
                ));
            }
        }
        let mut used = BTreeSet::new();
        let mut datasets = BTreeSet::new();
        for route in &self.datasets {
            validate_dataset(native, route.dataset)?;
            if !has_bucket(native, route.dataset) || !datasets.insert(route.dataset) {
                return Err(Error::InvalidArgument(
                    "object route must select a distinct configured S3 dataset",
                ));
            }
            let ranges = route.layout();
            let reserved = route.reservations();
            let map = OwnerMap::new(
                self.epoch,
                ranges
                    .iter()
                    .filter(|range| !reserved.contains(&range.shard))
                    .map(|range| (range.shard, ())),
            )?;
            RangeObjects::validate_layout_with_reservations(&ranges, &map, &reserved)?;
            let mut local = None;
            for (index, range) in route.ranges.iter().enumerate() {
                if !(1..=self.epoch).contains(&range.epoch(self.epoch)) {
                    return Err(Error::InvalidArgument(
                        "object owner epoch exceeds active map bounds",
                    ));
                }
                if range.reserved {
                    if native.control_plane.is_none()
                        || self.owner.is_some()
                        || range.address.is_some()
                        || range.token_file.is_some()
                        || range.tls.is_some()
                        || embedded.contains(&range.shard)
                    {
                        return Err(Error::InvalidArgument(
                            "reserved range cannot have an active owner",
                        ));
                    }
                    continue;
                }
                match range.address {
                    Some(address) => {
                        if embedded.contains(&range.shard) {
                            return Err(Error::InvalidArgument(
                                "remote object range cannot bind an embedded Pool",
                            ));
                        }
                        if address.port() == 0
                            || address.ip().is_unspecified()
                            || address.ip().is_multicast()
                            || (!address.ip().is_loopback() && range.tls.is_none())
                            || range
                                .token_file
                                .as_ref()
                                .is_none_or(|path| !valid_path(path))
                            || range.tls.as_ref().is_some_and(|tls| !tls.valid_paths())
                        {
                            return Err(Error::InvalidArgument(
                                "invalid remote object owner address or authentication",
                            ));
                        }
                    }
                    None => {
                        if range.token_file.is_some() || range.tls.is_some() {
                            return Err(Error::InvalidArgument(
                                "local object range cannot use peer credentials",
                            ));
                        }
                        if embedded.contains(&range.shard) {
                            used.insert(range.shard);
                        } else if local.replace(index).is_some() {
                            return Err(Error::InvalidArgument(
                                "object dataset permits one primary local range",
                            ));
                        }
                    }
                }
            }
            if let Some(owner) = &self.owner
                && owner.dataset == route.dataset
            {
                let local = local.ok_or(Error::InvalidArgument(
                    "configured object owner must have a primary local route",
                ))?;
                let end = route
                    .ranges
                    .get(local + 1)
                    .map(|range| range.start.as_str());
                if route.ranges[local].start != owner.start
                    || end != owner.end.as_deref()
                    || route.ranges[local].epoch(self.epoch) != self.epoch
                {
                    return Err(Error::InvalidArgument(
                        "local object route differs from owner scope or epoch",
                    ));
                }
            }
        }
        if used != embedded {
            return Err(Error::InvalidArgument(
                "embedded object Pool must serve a local range",
            ));
        }
        if let Some(owner) = &self.owner {
            validate_dataset(native, owner.dataset)?;
            RangeObjects::validate_scope(&owner.start, owner.end.as_deref())?;
            if owner.bind.ip().is_multicast()
                || (!owner.bind.ip().is_loopback() && owner.tls.is_none())
                || !valid_path(&owner.token_file)
                || owner
                    .transfer_public_key_file
                    .as_ref()
                    .is_some_and(|path| !valid_path(path))
                || owner.tls.as_ref().is_some_and(|tls| !tls.valid_paths())
                || owner.max_stream_bytes == Some(0)
            {
                return Err(Error::InvalidArgument(
                    "invalid object owner listener or authentication",
                ));
            }
            if has_bucket(native, owner.dataset)
                && !datasets.contains(&owner.dataset)
                && (!owner.start.is_empty() || owner.end.is_some())
            {
                return Err(Error::InvalidArgument(
                    "public S3 dataset needs routing when its local owner serves only one range",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
}

pub(super) fn check_no_filesystem(pool: &pool::Pool, dataset: DatasetId) -> Result<()> {
    match pool.filesystem(dataset, false) {
        Ok(_) => Err(Error::InvalidArgument(
            "object routing conflicts with an existing filesystem dataset",
        )),
        Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn check_local_namespace(
    local: &dyn ObjectService,
    dataset: DatasetId,
    scope: Option<(&str, Option<&str>)>,
) -> Result<()> {
    let misplaced =
        || Error::Conflict("existing local objects fall outside the configured owner range".into());
    let Some((start, end)) = scope else {
        if !local.list_objects(dataset, "", None, 1)?.objects.is_empty() {
            return Err(misplaced());
        }
        return Ok(());
    };
    if !start.is_empty()
        && local
            .list_objects(dataset, "", None, 1)?
            .objects
            .first()
            .is_some_and(|first| first.key.as_str() < start)
    {
        return Err(misplaced());
    }
    if let Some(end) = end {
        match local.head_object(dataset, end) {
            Ok(_) => return Err(misplaced()),
            Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
        if !local
            .list_objects(dataset, "", Some(end), 1)?
            .objects
            .is_empty()
        {
            return Err(misplaced());
        }
    }
    Ok(())
}

fn validate_dataset(native: &Native, dataset: u64) -> Result<()> {
    if dataset >= MAX_DATASET
        || native
            .nfs
            .as_ref()
            .is_some_and(|nfs| nfs.dataset == dataset)
    {
        return Err(Error::InvalidArgument(
            "object routing conflicts with the native filesystem or managed dataset namespace",
        ));
    }
    Ok(())
}

fn has_bucket(native: &Native, dataset: u64) -> bool {
    native
        .s3
        .as_ref()
        .is_some_and(|s3| s3.buckets.values().any(|id| *id == dataset))
}
