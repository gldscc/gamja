//! Construction of live S3 range routes, embedded Pool checks, and peer owner RPC listeners.

use super::{
    Dataset, Native, Range, Service, Settings, gateway, rpc_timeout, token, transfer,
    validate::{check_local_namespace, check_no_filesystem},
};
use contracts::routing::{OwnerMap, ShardId};
use model::{DatasetId, Error, Result};
use node::{ObjectRange, RangeObjects};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::{ServerConfig, ServerHandle};

impl Settings {
    pub(super) fn check_embedded<T>(&self, embedded: &BTreeMap<ShardId, T>) -> Result<()> {
        if embedded.len() != self.pools.len()
            || self
                .pools
                .iter()
                .any(|pool| !embedded.contains_key(&ShardId(pool.shard)))
        {
            return Err(Error::InvalidArgument(
                "embedded object owners differ from configured Pools",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_embedded_filesystems(&self, pool: &pool::Pool) -> Result<()> {
        for route in &self.datasets {
            check_no_filesystem(pool, DatasetId(route.dataset))?;
        }
        Ok(())
    }

    pub(crate) fn build_routes_with_embedded(
        &self,
        native: &Native,
        pool: &pool::Pool,
        local: &Service,
        embedded: &BTreeMap<ShardId, Service>,
    ) -> Result<BTreeMap<DatasetId, Arc<RangeObjects>>> {
        self.check_embedded(embedded)?;
        let mut routes = BTreeMap::new();
        for dataset in self
            .datasets
            .iter()
            .map(|entry| entry.dataset)
            .chain(self.owner.iter().map(|owner| owner.dataset))
        {
            check_no_filesystem(pool, DatasetId(dataset))?;
        }
        if let Some(s3) = &native.s3 {
            let mut datasets: BTreeMap<_, _> = s3.buckets.values().map(|&id| (id, None)).collect();
            for route in &self.datasets {
                datasets.insert(route.dataset, Some(route));
            }
            for (&shard, service) in embedded {
                for (&dataset, route) in &datasets {
                    let scope = route
                        .and_then(|route| route.local_scope(|range| ShardId(range.shard) == shard));
                    check_local_namespace(service.as_ref(), DatasetId(dataset), scope)?;
                }
            }
        }
        for route in &self.datasets {
            let scope = route.local_scope(|range| !embedded.contains_key(&ShardId(range.shard)));
            check_local_namespace(local.as_ref(), DatasetId(route.dataset), scope)?;
            let owners = route
                .ranges
                .iter()
                .filter(|range| !range.reserved)
                .map(|range| {
                    let shard = ShardId(range.shard);
                    let service = if range.address.is_some() {
                        Arc::new(range.connect(native.into(), self.epoch)?) as Service
                    } else {
                        embedded.get(&shard).unwrap_or(local).clone()
                    };
                    Ok((shard, service))
                })
                .collect::<Result<Vec<_>>>()?;
            let objects = RangeObjects::with_reservations(
                DatasetId(route.dataset),
                route.layout(),
                Arc::new(OwnerMap::new(self.epoch, owners)?),
                &route.reservations(),
            )?;
            routes.insert(DatasetId(route.dataset), Arc::new(objects));
        }
        if let Some(owner) = &self.owner
            && !routes.contains_key(&DatasetId(owner.dataset))
        {
            check_local_namespace(
                local.as_ref(),
                DatasetId(owner.dataset),
                Some((&owner.start, owner.end.as_deref())),
            )?;
        }
        Ok(routes)
    }

    pub(crate) fn start_owner(
        &self,
        native: &Native,
        local: Service,
        pool: &pool::Pool,
    ) -> Result<Option<ServerHandle>> {
        let Some(owner) = &self.owner else {
            return Ok(None);
        };
        let service = Arc::new(RangeObjects::scoped_owner(
            self.epoch,
            DatasetId(owner.dataset),
            owner.start.clone(),
            owner.end.clone(),
            local,
        )?);
        let mut config = ServerConfig::loopback(owner.bind.port(), token(&owner.token_file)?);
        config.object_activation_digest = transfer::activation_digest(self, pool)?;
        if config.object_activation_digest.is_none()
            && self.datasets.is_empty()
            && native.s3.is_none()
            && native.nfs.is_none()
            && native.registry.is_none()
            && native.block.is_none()
        {
            config.object_activation_digest =
                Some(if owner.start.is_empty() && owner.end.is_none() {
                    gateway::enrollment::proof(pool.id(), owner.dataset, self.epoch)
                } else {
                    transport::control::owner_proof(
                        pool.id(),
                        owner.dataset,
                        self.epoch,
                        &owner.start,
                        owner.end.as_deref(),
                    )?
                });
        }
        config.bind = owner.bind;
        config.max_workers = config.max_workers.min(native.max_blocking_workers);
        config.request_timeout = rpc_timeout(native);
        let store = pool.raw_store();
        config.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store.reserve_memory(bytes)?))
        }));
        if let Some(maximum) = owner.max_stream_bytes {
            config.max_stream_bytes = maximum;
        }
        let server = if let Some(tls) = &owner.tls {
            let pem = tls.read()?;
            transport::start_objects_tls(
                config,
                service,
                self.epoch,
                &pem.certificate,
                &pem.key,
                &pem.ca,
            )?
        } else {
            transport::start_objects(config, service, self.epoch)?
        };
        Ok(Some(server))
    }
}

impl Dataset {
    pub(super) fn reservations(&self) -> BTreeSet<ShardId> {
        self.ranges
            .iter()
            .filter(|range| range.reserved)
            .map(|range| ShardId(range.shard))
            .collect()
    }

    pub(super) fn local_scope(
        &self,
        select: impl Fn(&Range) -> bool,
    ) -> Option<(&str, Option<&str>)> {
        let index = self
            .ranges
            .iter()
            .position(|range| !range.reserved && range.address.is_none() && select(range))?;
        Some((
            self.ranges[index].start.as_str(),
            self.ranges.get(index + 1).map(|range| range.start.as_str()),
        ))
    }

    pub(super) fn layout(&self) -> Vec<ObjectRange> {
        self.ranges
            .iter()
            .map(|range| ObjectRange {
                start: range.start.clone(),
                shard: ShardId(range.shard),
            })
            .collect()
    }
}
